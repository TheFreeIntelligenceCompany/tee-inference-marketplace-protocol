import { randomBytes } from 'node:crypto';
import { httpEngine } from './engine.mjs';

const [kind, origin, upstreamModel] = process.argv.slice(2);
if (!upstreamModel) {
  process.stderr.write('Usage: node D/smoke-engine.mjs <vllm|sglang> <http://127.0.0.1:port> <upstream-model-id>\n');
  process.exitCode = 2;
} else {
  // Explicit opt-in against an already running engine. Uses synthetic text.
  const run = httpEngine({ kind, origin, upstreamModel });
  const cacheSalt = randomBytes(32).toString('base64url');
  for (const content of ['Reply with one word.', 'Reply with two words.']) {
    const result = await run({ messages: [
      { role: 'system', content: 'Test data. '.repeat(256) }, { role: 'user', content },
    ], maxCompletionTokens: 32, cacheSalt, temperature: 0 });
    process.stdout.write(JSON.stringify({ kind, usage: result.usage, finish: result.finish }) + '\n');
  }
}
