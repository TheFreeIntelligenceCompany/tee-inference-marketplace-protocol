import { check, id, integer } from './identity.mjs';
import { request } from './http.mjs';
import { meterLimit, prefix, validateUsage } from './market.mjs';
import { fixtureReply } from './fixtures/runtime/worker.mjs';

const wire = messages => messages.map(message => message.role + ': ' + message.content + '\n').join('');
export const fixtureCount = messages => Buffer.byteLength(wire(messages));

export function fixtureEngine({ delay = async () => {}, ttl = 30_000, now = Date.now } = {}) {
  const cache = new Map();
  return async ({ messages, maxCompletionTokens, cacheSalt }) => {
    await delay();
    const leading = prefix(messages);
    const cacheKey = id('fixture-engine-cache', { cacheSalt, leading });
    const prefixTokens = fixtureCount(leading);
    const started = now();
    const cached = cache.get(cacheKey) > started ? prefixTokens : 0;
    cache.delete(cacheKey);
    cache.set(cacheKey, started + ttl);
    if (cache.size > 256) cache.delete(cache.keys().next().value);
    const reply = fixtureReply(messages);
    const content = reply.text.slice(0, maxCompletionTokens);
    return { content, finish: content === reply.text ? 'stop' : 'length',
      usage: validateUsage({ input: reply.input, output: content.length, cached, reasoning: 0 }) };
  };
}

export function normalizeEngineResponse(raw, maxCompletionTokens, { requireCacheReport = false } = {}) {
  check(Array.isArray(raw?.choices) && raw.choices.length === 1, 'expected one upstream choice');
  const [choice] = raw.choices;
  check(choice.message?.role === 'assistant' && typeof choice.message.content === 'string'
    && !choice.message.tool_calls?.length && ['stop', 'length'].includes(choice.finish_reason),
  'unsupported upstream completion');
  const usage = raw.usage;
  const details = usage?.completion_tokens_details?.reasoning_tokens;
  const legacyReasoning = usage?.reasoning_tokens;
  const cached = usage?.prompt_tokens_details?.cached_tokens;
  check(details == null || legacyReasoning == null || details === legacyReasoning, 'conflicting reasoning usage');
  if (requireCacheReport) {
    check(integer(cached, usage?.prompt_tokens), 'missing or invalid cached token report');
  }
  const normalized = validateUsage({
    input: usage?.prompt_tokens,
    cached: cached ?? 0,
    output: usage?.completion_tokens,
    reasoning: details ?? legacyReasoning ?? 0,
  }, { input: meterLimit, output: maxCompletionTokens });
  check(integer(usage.total_tokens) && usage.total_tokens === normalized.input + normalized.output, 'inconsistent total usage');
  return { content: choice.message.content, finish: choice.finish_reason, usage: normalized };
}

export function httpEngine({ kind, origin, upstreamModel, timeout = 120_000, requireCacheReport = false }) {
  check(kind === 'vllm' || kind === 'sglang', 'unsupported engine');
  return async ({ messages, maxCompletionTokens, cacheSalt, temperature }) => {
    const raw = await request(origin, '/v1/chat/completions', { timeout, payload: {
      model: upstreamModel,
      messages,
      stream: false,
      max_completion_tokens: maxCompletionTokens,
      cache_salt: cacheSalt,
      ...(temperature === undefined ? {} : { temperature }),
    } });
    return normalizeEngineResponse(raw, maxCompletionTokens, { requireCacheReport });
  };
}
