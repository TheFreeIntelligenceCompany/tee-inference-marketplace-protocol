import assert from 'node:assert/strict';
import { createHash, randomBytes } from 'node:crypto';
import { httpEngine } from '../engine.mjs';

const [kind, origin, upstreamModel, option, ...unexpected] = process.argv.slice(2);
if (!['vllm', 'sglang'].includes(kind) || !origin || !upstreamModel
  || (option !== undefined && option !== '--require-cache-report') || unexpected.length) {
  process.stderr.write('Usage: node D/engine-trials/probe.mjs <vllm|sglang> <http://127.0.0.1:port> <model-id> [--require-cache-report]\n');
  process.exit(2);
}

const requireCacheReport = option === '--require-cache-report';
const run = httpEngine({ kind, origin, upstreamModel, requireCacheReport });
const salts = Object.fromEntries(['A', 'B'].map(label => [label, randomBytes(32).toString('base64url')]));
const messages = [
  { role: 'system', content: 'Use short direct answers. ' + 'A red kite flies over a field. '.repeat(56) },
  { role: 'user', content: 'Name the animal that says meow.' },
];
const observations = [];
for (const [index, label] of ['A', 'A', 'B', 'B', 'A'].entries()) {
  const start = performance.now();
  const result = await run({ messages, maxCompletionTokens: 16, cacheSalt: salts[label], temperature: 0 });
  const milliseconds = Number((performance.now() - start).toFixed(2));
  assert.ok(result.usage.input > 128);
  assert.ok(result.usage.output > 0 && result.content.trim());
  observations.push({
    request: index + 1,
    salt: label,
    elapsedMs: milliseconds,
    usage: result.usage,
    finish: result.finish,
    responseSha256: createHash('sha256').update(result.content).digest('hex'),
  });
}
const [firstA, secondA, firstB, secondB, thirdA] = observations.map(row => row.usage.cached);
const sameSaltReuseObserved = secondA > firstA && secondB > firstB && thirdA > firstA;
process.stdout.write(JSON.stringify({
  engine: kind, model: upstreamModel, requireCacheReport, requestCount: observations.length, observations,
  sameSaltReuseObserved,
  saltIsolationObserved: sameSaltReuseObserved && firstA === 0 && firstB === 0,
  allCompletionDigestsEqual: new Set(observations.map(row => row.responseSha256)).size === 1,
}, null, 2) + '\n');
