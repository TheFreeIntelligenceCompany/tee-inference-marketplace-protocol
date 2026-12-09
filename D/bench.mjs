import { mkdtemp, cp, rm, writeFile } from 'node:fs/promises';
import { arch, cpus, platform, release, tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';
import { buildFixture } from './governance.mjs';
import { makeManifest, modelId } from './identity.mjs';
import { fixtureCount, fixtureEngine, httpEngine } from './engine.mjs';
import { createPolicy, fixtureManifest, fixtureRoot, modelFiles, startFixture } from './fixture.mjs';
import { json, listen, readJson } from './http.mjs';
import { Affinity, cost, rank } from './market.mjs';

const summary = values => {
  const sorted = [...values].sort((a, b) => a - b);
  const quantile = probability => Number(sorted[Math.ceil(sorted.length * probability) - 1].toFixed(3));
  return { n: values.length, p50_ms: quantile(0.5), p95_ms: quantile(0.95) };
};

async function time(count, fn) {
  const values = [];
  for (let i = 0; i < count + 5; i++) {
    const start = performance.now();
    await fn(i);
    if (i >= 5) values.push(performance.now() - start);
  }
  return summary(values);
}

function chat(f, index, stream = false) {
  return fetch(f.origin + '/v1/chat/completions', { method: 'POST', headers: {
    authorization: 'Bearer ' + f.token, 'content-type': 'application/json',
  }, body: JSON.stringify({ model: 'fixture/model', messages: [
    { role: 'system', content: 'Repeated synthetic context.' }, { role: 'user', content: 'Request ' + index },
  ], max_completion_tokens: 32, stream }) });
}

const hostname = { cpu: cpus()[0].model.trim(), platform: platform(), architecture: arch(),
  kernel: release(), node: process.version, timestamp: new Date().toISOString() };
const results = { environment: hostname };
const temporary = await mkdtemp(join(tmpdir(), 'market-bench-'));
try {
  const modelDir = join(temporary, 'model');
  await cp(join(fixtureRoot, 'model'), modelDir, { recursive: true });
  await writeFile(join(modelDir, 'weights.dat'), Buffer.alloc(32 * 1024 * 1024, 0x61));
  const originalManifest = await fixtureManifest();
  results.D1 = { fixture_model_id: modelId(originalManifest), weight_file_MiB: 32,
    manifest_and_hash: await time(20, async () => modelId(await makeManifest(modelDir, modelFiles, 'synthetic-int8'))) };

  results.D2 = {};
  for (const source of ['http', 'address-hints', 'finalized-snapshot']) {
    const f = await startFixture({ source });
    try {
      results.D2[source] = await time(100, async () => {
        if ((await f.discover(f.model)).length !== 2) throw new Error('discovery incomplete');
      });
    } finally {
      await f.close();
    }
  }

  let pressure = 0;
  const f = await startFixture({ balance: 100_000_000,
    overrides: Array.from({ length: 2 }, (_, index) => ({
      ...(index === 0 ? { pressure: () => pressure } : {}),
      engine: fixtureEngine({ delay: () => setTimeout(8) }),
    })) });
  try {
    results.D3 = [];
    for (const active of [0, 1, 2]) {
      pressure = active;
      const selections = [0, 0];
      for (let i = 0; i < 20; i++) {
        const response = await chat(f, i);
        if (response.status !== 200) throw new Error(await response.text());
        selections[f.providers.findIndex(entry => entry.provider === response.headers.get('x-fixture-provider'))]++;
        await response.arrayBuffer();
      }
      results.D3.push({ background_slots_at_provider_zero: active, selections });
    }

    pressure = 0;
    const prices = [0, 0];
    const hits = [0, 0];
    const scenario = await f.discover(f.model);
    const workload = { input: 1000, output: 150, messages: [
      { role: 'system', content: 'Shared synthetic context.' }, { role: 'user', content: 'Question' },
    ] };
    const affinity = new Affinity();
    const cases = [];
    for (const inputPrice of [4, 5, 6, 9]) {
      const quoteA = { payload: { ...scenario[0].payload, prices: { input: inputPrice, cached: 1, output: 6 } } };
      const quoteB = { payload: { ...scenario[1].payload, prices: { input: 5, cached: 1, output: 6 } } };
      affinity.remember(quoteA.payload, workload.messages, 800, 100);
      const chosen = rank([quoteA, quoteB], workload, affinity, 101)[0].offer;
      cases.push({ first_input_price: inputPrice, chosen: chosen === quoteA ? 'A' : 'B',
        first_if_warm_charge: cost(quoteA.payload.prices, { ...workload, cached: 800 }),
        second_if_cold_charge: cost(quoteB.payload.prices, workload) });
    }
    for (let i = 0; i < 2; i++) {
      const payload = { model: 'fixture/model', messages: [
        { role: 'system', content: 'Separate cold-then-warm context.' }, { role: 'user', content: 'Question' + i },
      ], max_completion_tokens: 32 };
      const response = await fetch(f.origin + '/v1/chat/completions', { method: 'POST', headers: {
        authorization: 'Bearer ' + f.token, 'content-type': 'application/json',
      }, body: JSON.stringify(payload) });
      prices[i] = Number(response.headers.get('x-fixture-charge'));
      hits[i] = (await response.json()).usage.prompt_tokens_details.cached_tokens;
    }
    results.D4 = { cold_then_warm_charges: prices, cold_then_warm_cached_tokens: hits, bounded_affinity_sweep: cases,
      note: 'simulated token usage and fixture monetary units' };

    results.D6 = { provider_delay_ms: 8, sequential: await time(100, async i => {
      const response = await chat(f, i, i % 2 === 0);
      if (response.status !== 200) throw new Error(await response.text());
      await response.arrayBuffer();
    }), bursts: [] };
    for (const concurrency of [1, 2, 4]) {
      const statuses = {};
      const samples = [];
      for (let i = 0; i < 15; i++) {
        await Promise.all(Array.from({ length: concurrency }, async (_, j) => {
          const start = performance.now();
          const response = await chat(f, i + j);
          await response.arrayBuffer();
          statuses[response.status] = (statuses[response.status] ?? 0) + 1;
          if (response.ok) samples.push(performance.now() - start);
        }));
      }
      results.D6.bursts.push({ concurrency, statuses, successful_latency: samples.length ? summary(samples) : null });
    }
  } finally {
    await f.close();
  }

  const mockUpstream = await listen(async (req, res) => {
    const { messages } = await readJson(req);
    const input = fixtureCount(messages);
    json(res, 200, { choices: [{ message: { role: 'assistant', content: 'fixture reply' }, finish_reason: 'stop' }],
      usage: { prompt_tokens: input, completion_tokens: 13, total_tokens: input + 13 } });
  });
  results.D5 = {};
  try {
    for (const kind of ['vllm', 'sglang']) {
      const engine = httpEngine({ kind, origin: mockUpstream.origin, upstreamModel: 'mock' });
      results.D5[kind] = await time(100, () => engine({
        messages: [{ role: 'user', content: 'fixture prompt' }], maxCompletionTokens: 32, cacheSalt: 'synthetic',
      }));
    }
  } finally {
    await mockUpstream.close();
  }

  const { policy, config, runtime, signPolicy } = await createPolicy();
  results.D7 = { pack_same_host: await time(100, () => buildFixture(join(fixtureRoot, 'runtime'))),
    verify_two_signed_policy_endorsements: await time(100, i => {
      const next = { ...config, epoch: i + 2 };
      policy.update(signPolicy(next), Date.now());
      policy.admit(runtime, Date.now());
    }),
  };
  const sortedResults = Object.fromEntries(Object.entries(results).sort(([a], [b]) => a.localeCompare(b, 'en')));
  process.stdout.write(JSON.stringify(sortedResults, null, 2) + '\n');
} finally {
  await rm(temporary, { force: true, recursive: true });
}
