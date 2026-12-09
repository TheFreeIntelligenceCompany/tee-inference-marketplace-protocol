// A client process outside the gateway. Check public replies with D's engine normalizer.
import assert from 'node:assert/strict';
import { normalizeEngineResponse } from '../../D/engine.mjs';

const [origin, model] = process.argv.slice(2);
const token = process.env.FIXTURE_CLIENT_TOKEN;
async function post(prompt, name = model, key = token, limit = 5) {
  return fetch(origin + '/v1/chat/completions', { method: 'POST',
    headers: { 'content-type': 'application/json', authorization: 'Bearer ' + key },
    body: JSON.stringify({model: name, messages: [{role: 'user', content: prompt}],
      temperature: 0, stream: false, max_completion_tokens: limit}),
    signal: AbortSignal.timeout(8000) });
}
assert.equal((await post('red', model, 'incorrect-key')).status, 401);
assert.equal((await post('red', 'unpinned-model')).status, 400);
assert.equal((await post('red', model, token, 99)).status, 400);
const samples = [];
for (const prompt of ['red blue', 'gold green red']) {
  const response = await post(prompt);
  assert.equal(response.status, 200);
  const body = await response.json();
  assert.equal(body.object, 'chat.completion');
  assert.equal(body.model, model);
  const normalized = normalizeEngineResponse(body, 5);
  samples.push({prompt, body, normalized, charge: Number(response.headers.get('x-fixture-charge'))});
}
process.stdout.write(JSON.stringify(samples));
