import assert from 'node:assert/strict';
import { cp, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { setTimeout } from 'node:timers/promises';
import test from 'node:test';
import { authenticate, canonical, keys, makeManifest, modelId, signed } from '../identity.mjs';
import { AddressHints, Directory, FinalizedSnapshot, marketPrices, providerId, verifyQuote } from '../discovery.mjs';
import { fixtureCount, fixtureEngine, httpEngine, normalizeEngineResponse } from '../engine.mjs';
import { createPolicy, fixtureManifest, fixtureRoot, independentBuilds, modelFiles, startFixture } from '../fixture.mjs';
import { json, listen, localOrigin, readJson, request } from '../http.mjs';
import { Affinity, FixtureLedger, authorize, rank } from '../market.mjs';

const messages = (content = 'Question') => [{ role: 'system', content: 'Synthetic prefix' }, { role: 'user', content }];
const parameters = { model: 'fixture/model', messages: messages(), max_tokens: 32 };
const complete = (fixture, body = parameters, token = fixture.token, signal) => fetch(fixture.origin + '/v1/chat/completions', {
  method: 'POST', body: JSON.stringify(body), headers: { 'content-type': 'application/json', authorization: 'Bearer ' + token }, signal,
});

test('D1 canonical model artifact identity survives file order and binds every model component', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'market-model-'));
  t.after(() => rm(dir, { force: true, recursive: true }));
  await cp(join(fixtureRoot, 'model'), dir, { recursive: true });
  const manifest = await fixtureManifest();
  const original = modelId(manifest);
  assert.equal(original, 'sha256:3c9b291db3b51d0b35463af0169e9622c8b99891733eb27551015588954c3f67');
  assert.equal(modelId(await makeManifest(dir, [...modelFiles].reverse(), manifest.quantization)), original);
  assert.notEqual(modelId({ ...manifest, quantization: 'synthetic-int4' }), original);
  for (const file of manifest.files) {
    assert.notEqual(modelId({ ...manifest, files: manifest.files.map(entry =>
      entry.path === file.path ? { ...entry, size: entry.size + 1 } : entry) }), original);
  }
  await writeFile(join(dir, 'weights.dat'), 'different contents');
  assert.notEqual(modelId(await makeManifest(dir, modelFiles, manifest.quantization)), original);
  await assert.rejects(makeManifest(dir, [...modelFiles, { path: '../weights.dat', role: 'weights' }], 'synthetic-int8'), /path/);
  await assert.rejects(makeManifest(dir, [...modelFiles, modelFiles[0]], 'synthetic-int8'), /path/);
  await assert.rejects(makeManifest(dir, modelFiles.slice(1), 'synthetic-int8'), /missing model role weights/);
  await symlink('weights.dat', join(dir, 'shortcut'));
  await assert.rejects(makeManifest(dir, [...modelFiles, { path: 'shortcut', role: 'weights' }], 'synthetic-int8'), /symlink/);
  assert.throws(() => canonical({ a: 1.5 }), /canonical/);
  assert.throws(() => canonical({ a: '\ud800' }), /Unicode/);
  assert.notEqual(canonical({ a: 'é' }), canonical({ a: 'e\u0301' }));
});

test('D2 signed HTTP discovery is common to bootstrap, address hints and finalized snapshot lookup', async () => {
  for (const source of ['http', 'address-hints', 'finalized-snapshot']) {
    const f = await startFixture({ source });
    try {
      const discovered = await f.discover(f.model);
      assert.equal(discovered.length, 2);
      assert.deepEqual(new Set(discovered.map(x => x.payload.provider)), new Set(f.providers.map(x => x.provider)));
    } finally {
      await f.close();
    }
  }
  const hints = new AddressHints();
  hints.announce('x', 'http://127.0.0.1:1234');
  assert.deepEqual(hints.lookup('y'), []);
  const snapshot = new FinalizedSnapshot();
  snapshot.apply({ height: 7, registrations: [] });
  assert.throws(() => snapshot.apply({ height: 6, registrations: [] }), /rollback/);
  assert.throws(() => localOrigin('http://localhost:9000'), /loopback/);
});

test('D2 rejects forged prices, wrong endpoint, expiry, key mismatch, and sequence rollback', async t => {
  const key = keys();
  const model = modelId(await fixtureManifest());
  const now = 1000;
  let envelope;
  const server = await listen((_req, res) => json(res, 200, envelope));
  t.after(server.close);
  const data = { version: 1, provider: providerId(key.public), model, runtime: model, origin: server.origin,
    sequence: 2, active: 0, capacity: 1, prices: { input: 2, cached: 1, output: 3 }, issued: now, expires: now + 1000 };
  envelope = signed('quote', data, key);
  const directory = new Directory();
  assert.equal((await directory.collect([server.origin], () => now)).length, 1);
  assert.equal((await directory.collect([server.origin], () => now)).length, 1);
  assert.equal((await directory.collect([server.origin], () => now, () => 'wrong-key')).length, 0);
  assert.throws(() => verifyQuote(envelope, 'http://127.0.0.1:7111', now), /mismatch/);
  assert.throws(() => verifyQuote(envelope, server.origin, now + 1000), /stale/);
  const forgery = structuredClone(envelope);
  forgery.payload.prices.cached = 0;
  assert.throws(() => verifyQuote(forgery, server.origin, now), /signature/);
  envelope = signed('quote', { ...data, sequence: 1 }, key);
  assert.deepEqual(await directory.collect([server.origin], () => now), []);
  envelope = signed('quote', { ...data, prices: { ...data.prices, input: 3 } }, key);
  assert.deepEqual(await directory.collect([server.origin], () => now), []);
});

test('D3 dynamic utilization reverses route choice and a full provider is skipped', async t => {
  let pressure = 0;
  const f = await startFixture({ overrides: [{ pressure: () => pressure }] });
  t.after(f.close);
  for (const [index, expected] of [[0, 0], [1, 1], [2, 1], [0, 0]]) {
    pressure = index;
    const result = await complete(f);
    assert.equal(result.status, 200, await result.clone().text());
    assert.equal(result.headers.get('x-fixture-provider'), f.providers[expected].provider);
    await result.arrayBuffer();
  }
  assert.deepEqual(marketPrices({ input: 4, cached: 1, output: 6 }, 1, 2), { input: 6, cached: 2, output: 9 });
  assert.equal(f.ledger.earnings(f.providers[0].provider) > 0, true);
  assert.equal(f.ledger.earnings(f.providers[1].provider) > 0, true);
});

test('D4 signed metering discounts a warm prefix and local hints or salts never enter discovery', async t => {
  const selectedRequests = [];
  const f = await startFixture({ overrides: [{ observe: value => selectedRequests.push(value) }] });
  t.after(f.close);
  const first = await complete(f);
  const second = await complete(f, { ...parameters, messages: messages('Question 2') });
  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  const firstBody = await first.json();
  const secondBody = await second.json();
  assert.equal(firstBody.usage.prompt_tokens_details.cached_tokens, 0);
  assert.equal(secondBody.usage.prompt_tokens_details.cached_tokens, fixtureCount(messages().slice(0, 1)));
  assert.ok(Number(second.headers.get('x-fixture-charge')) < Number(first.headers.get('x-fixture-charge')));
  assert.equal(selectedRequests.length, 2);
  assert.equal(selectedRequests[0].cacheSalt, selectedRequests[1].cacheSalt);
  for (const { origin } of f.providers) {
    const announcement = JSON.stringify(await request(origin, '/market/announcement'));
    assert.ok(!announcement.includes('Synthetic prefix') && !announcement.includes(selectedRequests[0].cacheSalt));
    assert.ok(!announcement.includes('cacheSalt'));
  }
});

test('D4 affinity is scoped, expires, and cannot overcome a price difference above 10%', async () => {
  const affinity = new Affinity({ ttl: 20 });
  const otherBuyer = new Affinity();
  const model = modelId(await fixtureManifest());
  const a = { payload: { provider: 'a', model, runtime: 'runtime-a', active: 0, capacity: 1,
    prices: { input: 8, cached: 1, output: 8 } } };
  const b = { payload: { ...a.payload, provider: 'b', prices: { input: 6, cached: 1, output: 6 } } };
  const workload = { messages: messages(), input: 50, output: 50 };
  affinity.remember(a.payload, workload.messages, 50, 100);
  assert.equal(affinity.estimate(a.payload, workload.messages, 101), 50);
  assert.equal(affinity.estimate(b.payload, workload.messages, 101), 0);
  assert.equal(otherBuyer.estimate(a.payload, workload.messages, 101), 0);
  assert.equal(affinity.estimate({ ...a.payload, runtime: 'runtime-upgrade' }, workload.messages, 101), 0);
  assert.notEqual(affinity.namespace(a.payload), affinity.namespace(b.payload));
  assert.notEqual(affinity.namespace(a.payload), otherBuyer.namespace(a.payload));
  assert.equal(rank([a, b], workload, affinity, 101)[0].offer, b);
  assert.equal(affinity.estimate(a.payload, workload.messages, 120), 0);
});

const engineReply = { choices: [{ message: { role: 'assistant', content: 'fixture reply' }, finish_reason: 'stop' }],
  usage: { prompt_tokens: 40, completion_tokens: 6, total_tokens: 46 } };

test('D5 vLLM/SGLang loopback engine adapters exercise real HTTP and meter mappings with fixture replies', async t => {
  for (const kind of ['vllm', 'sglang']) {
    const server = await listen(async (req, res) => {
      assert.equal(req.url, '/v1/chat/completions');
      const received = await readJson(req);
      assert.equal(received.model, 'upstream-alias');
      assert.equal(received.max_completion_tokens, 20);
      assert.equal(received.cache_salt, 'selected-provider-salt');
      assert.equal(received.stream, false);
      const payload = structuredClone(engineReply);
      payload.usage.prompt_tokens_details = { cached_tokens: 12 };
      if (kind === 'vllm') payload.usage.completion_tokens_details = { reasoning_tokens: 2 };
      else payload.usage.reasoning_tokens = 2;
      json(res, 200, payload);
    });
    t.after(server.close);
    const result = await httpEngine({ kind, origin: server.origin, upstreamModel: 'upstream-alias' })({
      messages: messages(), maxCompletionTokens: 20, cacheSalt: 'selected-provider-salt',
    });
    assert.deepEqual(result.usage, { input: 40, cached: 12, output: 6, reasoning: 2 });
  }
  assert.deepEqual(normalizeEngineResponse(engineReply, 10).usage, { input: 40, cached: 0, output: 6, reasoning: 0 });
  assert.throws(() => normalizeEngineResponse(engineReply, 5), /usage/);
  assert.throws(() => normalizeEngineResponse({ ...engineReply, usage: { ...engineReply.usage,
    prompt_tokens_details: { cached_tokens: 41 } } }, 10), /usage/);
  assert.throws(() => normalizeEngineResponse({ ...engineReply, usage: { ...engineReply.usage, total_tokens: 51 } }, 10), /total/);
  assert.throws(() => normalizeEngineResponse({ ...engineReply, usage: { ...engineReply.usage, reasoning_tokens: 2,
    completion_tokens_details: { reasoning_tokens: 3 } } }, 10), /conflicting/);
});

test('D5 a separately listening OpenAI-shaped engine can participate in verified fixture settlement', async t => {
  const upstream = await listen(async (req, res) => {
    const received = await readJson(req);
    const input = fixtureCount(received.messages);
    json(res, 200, { ...engineReply, usage: { prompt_tokens: input, completion_tokens: 6, total_tokens: input + 6 } });
  });
  t.after(upstream.close);
  const f = await startFixture({ overrides: [
    { pressure: () => 2 },
    { engine: httpEngine({ kind: 'sglang', origin: upstream.origin, upstreamModel: 'model-fixture' }) },
  ] });
  t.after(f.close);
  const response = await complete(f);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('x-fixture-provider'), f.providers[1].provider);
  assert.equal((await response.json()).usage.completion_tokens, 6);
  assert.equal(f.ledger.earnings(f.providers[1].provider), Number(response.headers.get('x-fixture-charge')));
});

test('D5 strict cache reporting distinguishes missing or malformed counts, explicit zero, and a hit', async t => {
  let details;
  const upstream = await listen(async (_req, res) => {
    const payload = structuredClone(engineReply);
    payload.usage.prompt_tokens_details = details;
    json(res, 200, payload);
  });
  t.after(upstream.close);
  const run = httpEngine({ kind: 'vllm', origin: upstream.origin, upstreamModel: 'fixture', requireCacheReport: true });
  const input = { messages: messages(), maxCompletionTokens: 20, cacheSalt: 'test-salt' };
  for (const value of [undefined, null, {}, { cached_tokens: null }, { cached_tokens: '0' },
    { cached_tokens: 1.5 }, { cached_tokens: -1 }, { cached_tokens: 41 }]) {
    details = value;
    await assert.rejects(run(input), /missing or invalid cached token report/);
  }
  for (const value of [0, 12]) {
    details = { cached_tokens: value };
    assert.equal((await run(input)).usage.cached, value);
  }
  const f = await startFixture({ overrides: [{ engine: run }] });
  t.after(f.close);
  const available = f.ledger.balance;
  details = undefined;
  assert.equal((await complete(f)).status, 502);
  assert.equal(f.ledger.balance, available);
  assert.equal(f.ledger.earnings(f.providers[0].provider), 0);
  details = { cached_tokens: 0 };
  const uncached = await complete(f);
  details = { cached_tokens: 12 };
  const cached = await complete(f);
  assert.equal(uncached.status, 200);
  assert.equal(cached.status, 200);
  assert.ok(Number(cached.headers.get('x-fixture-charge')) < Number(uncached.headers.get('x-fixture-charge')));
});

test('D6 authenticated OpenAI subset: models, chat, SSE and capped debit', async t => {
  const f = await startFixture();
  t.after(f.close);
  const auth = { authorization: 'Bearer ' + f.token };
  const models = await fetch(f.origin + '/v1/models', { headers: auth });
  assert.deepEqual((await models.json()).data.map(x => x.id), ['fixture/model', f.model]);
  assert.equal((await complete(f, parameters, 'wrong')).status, 401);
  assert.equal((await complete(f, { ...parameters, model: 'variable-alias' })).status, 404);
  assert.equal((await complete(f, { ...parameters, tools: [] })).status, 400);
  assert.equal((await complete(f, { ...parameters, max_completion_tokens: 64 })).status, 400);
  assert.equal((await complete(f, { ...parameters, messages: messages('x'.repeat(129 * 1024)) })).status, 413);
  const start = f.ledger.balance;
  const regular = await complete(f, { ...parameters, model: f.model });
  assert.equal(regular.status, 200);
  assert.equal((await regular.json()).choices[0].message.content, 'fixture reply');
  const streamed = await complete(f, { ...parameters, stream: true, stream_options: { include_usage: true } });
  assert.match(streamed.headers.get('content-type'), /^text\/event-stream/);
  const wire = await streamed.text();
  assert.match(wire, /chat.completion.chunk/);
  assert.match(wire, /"choices":\[\],"usage":/);
  assert.match(wire, /data: \[DONE\]/);
  const charged = Number(regular.headers.get('x-fixture-charge')) + Number(streamed.headers.get('x-fixture-charge'));
  assert.equal(start - f.ledger.balance, charged);
  assert.equal(f.ledger.earnings(f.providers[0].provider), charged);
});

test('D6 rejects bad attestation before prompt disclosure and uses eligible alternate', async t => {
  let firstSawPrompt = false;
  const f = await startFixture({ overrides: [{
    transformEvidence: evidence => ({ ...evidence, payload: { ...evidence.payload, challenge: 'forged' } }),
    observe: () => { firstSawPrompt = true; },
  }] });
  t.after(f.close);
  const response = await complete(f);
  assert.equal(response.status, 200);
  assert.equal(response.headers.get('x-fixture-provider'), f.providers[1].provider);
  assert.equal(firstSawPrompt, false);
  assert.equal(f.ledger.earnings(f.providers[0].provider), 0);
});

test('D6 rejects receipt tampering, overspend, cancelled requests and replay', async t => {
  const tampered = await startFixture({ overrides: [
    { transformResult: envelope => ({ ...envelope, result: { ...envelope.result, content: 'tampered' } }) },
  ] });
  t.after(tampered.close);
  const balance = tampered.ledger.balance;
  assert.equal((await complete(tampered)).status, 502);
  assert.equal(tampered.ledger.balance, balance);
  assert.equal(tampered.ledger.earnings(tampered.providers[0].provider), 0);
  const invalidMeter = await startFixture({ overrides: [{ engine: async () => ({
    content: 'fixture output', finish: 'stop', usage: { input: 40, cached: 41, output: 10, reasoning: 0 },
  }) }] });
  t.after(invalidMeter.close);
  assert.equal((await complete(invalidMeter)).status, 502);
  assert.equal(invalidMeter.ledger.balance, balance);
  const unfunded = await startFixture({ balance: 1 });
  t.after(unfunded.close);
  assert.equal((await complete(unfunded)).status, 402);
  assert.equal(unfunded.ledger.balance, 1);

  let started;
  const running = new Promise(resolve => { started = resolve; });
  const f = await startFixture({ overrides: [{
    engine: fixtureEngine({ delay: async () => { started(); await setTimeout(200); } }),
  }] });
  t.after(f.close);
  const controller = new AbortController();
  const initial = f.ledger.balance;
  const completion = complete(f, parameters, f.token, controller.signal);
  const rejected = assert.rejects(completion, /aborted/);
  await running;
  controller.abort();
  await rejected;
  await setTimeout(250);
  assert.equal(f.ledger.balance, initial);
  assert.equal(f.ledger.earnings(f.providers[0].provider), 0);

  const wallet = keys();
  const ledger = new FixtureLedger(wallet, 100);
  const cap = { nonce: 'request', provider: 'seller-a', maximum: 60, expires: 200 };
  const auth = authorize(wallet, ledger, cap);
  ledger.reserve(auth, 100);
  assert.throws(() => ledger.reserve(auth, 100), /repeated/);
  assert.throws(() => ledger.reserve(authorize(wallet, ledger, { ...cap, nonce: 'other', provider: 'seller-b' }), 100), /funds/);
  assert.throws(() => ledger.begin(auth, { provider: 'seller-b' }, 100), /scope/);
  ledger.begin(auth, { provider: 'seller-a' }, 100);
  assert.throws(() => ledger.begin(auth, { provider: 'seller-a' }, 100), /already/);
  assert.throws(() => ledger.settle(cap.nonce, 61, 100), /exceeds/);
  ledger.settle(cap.nonce, 25, 100);
  ledger.release(cap.nonce);
  assert.equal(ledger.balance, 75);
  assert.throws(() => ledger.settle(cap.nonce, 25, 100), /unavailable/);
});

test('D7 distinct rebuild witnesses match and buyer policy rejects rollback, revocation removal, stale policy', async () => {
  let clock = 10_000;
  const [a, b] = await independentBuilds();
  assert.equal(a.runtime, b.runtime);
  assert.deepEqual(a.artifact, b.artifact);
  const { policy, runtime, manifest, reports, config, signPolicy } = await createPolicy(() => clock);
  assert.equal(policy.admit(runtime, clock).epoch, 1);
  assert.throws(() => policy.register(manifest, [reports[0], reports[0]]), /duplicate/);
  assert.throws(() => policy.register({ ...manifest, recipe: 'different-recipe' }, reports), /mismatch/);
  assert.throws(() => policy.update(signPolicy({ ...config, epoch: 2 }, [0, 0]), clock), /duplicate/);
  assert.throws(() => policy.update(signPolicy({ ...config, epoch: 2 }, [1]), clock), /insufficient/);
  assert.throws(() => policy.update(signPolicy(config), clock), /rollback/);
  const revoked = { ...config, epoch: 2, revoked: [runtime] };
  policy.update(signPolicy(revoked), clock);
  assert.throws(() => policy.admit(runtime, clock), /rejected/);
  assert.throws(() => policy.update(signPolicy({ ...config, epoch: 3 }), clock), /revocation/);
  clock = config.expires;
  assert.throws(() => policy.admit(runtime, clock), /stale|expired/);
  assert.throws(() => authenticate('quote', signPolicy(config)[0]), /signature/);
});

test('D7 revocation blocks chat before a prompt can reach any provider', async t => {
  let promptCount = 0;
  const overrides = Array.from({ length: 2 }, () => ({ observe: () => { promptCount++; } }));
  const f = await startFixture({ overrides });
  t.after(f.close);
  f.policy.update(f.signPolicy({ ...f.config, epoch: 2, revoked: [f.runtime] }), Date.now());
  assert.equal((await complete(f)).status, 502);
  assert.equal(promptCount, 0);
});

test('D7 a policy change during generation invalidates the admitted session before settlement', async t => {
  let f;
  f = await startFixture({ overrides: [{ engine: fixtureEngine({ delay: async () => {
    f.policy.update(f.signPolicy({ ...f.config, epoch: 2, revoked: [f.runtime] }), Date.now());
  } }) }] });
  t.after(f.close);
  const balance = f.ledger.balance;
  assert.equal((await complete(f)).status, 502);
  assert.equal(f.ledger.balance, balance);
});
