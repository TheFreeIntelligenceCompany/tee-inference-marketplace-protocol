import { randomBytes } from 'node:crypto';
import { authenticate, check, integer, keys, sha256, signed } from './identity.mjs';
import { HttpError, json, listen, readJson, request } from './http.mjs';
import { marketPrices, providerId, quoteId, verifyQuote } from './discovery.mjs';
import { authorize, cost, meterLimit, prefix, rank, validateUsage } from './market.mjs';

export const requestDigest = input => sha256('market.request.v1\0' + JSON.stringify(input));

function evidenceScope(offer, challenge) {
  const { provider, origin, model, runtime } = offer.payload;
  return { provider, origin, model, runtime, challenge, quote: quoteId(offer) };
}

export function fixtureVerifier(authority, policy) {
  return {
    async attest(offer, challenge, { now, signal }) {
      const scope = evidenceScope(offer, challenge);
      const decision = policy.admit(scope.runtime, now());
      const envelope = await request(scope.origin, '/market/attestation', {
        payload: { challenge, offer, epoch: decision.epoch }, signal,
      });
      const claims = authenticate('fixture-attestation', envelope, authority);
      const time = now();
      const fresh = policy.admit(scope.runtime, time);
      check(Object.entries(scope).every(([field, value]) => claims[field] === value)
        && claims.measurement === fresh.measurement && claims.platform === fresh.platform && claims.epoch === fresh.epoch
        && typeof claims.sessionKey === 'string' && claims.scheme === 'local-fixture-only', 'attestation scope mismatch');
      check(integer(claims.issued, time) && integer(claims.expires, claims.issued + 10_000, time + 1),
        'stale fixture attestation');
      return claims;
    },

    verify(offer, claims, input, result, envelope, maximumInput, now) {
      const decision = policy.admit(offer.payload.runtime, now);
      check(claims.epoch === decision.epoch && now < claims.expires, 'attestation stale at settlement');
      const receipt = authenticate('receipt', envelope, claims.sessionKey);
      check(receipt.provider === claims.provider && receipt.model === claims.model && receipt.runtime === claims.runtime
        && receipt.challenge === claims.challenge && receipt.quote === claims.quote && receipt.request === requestDigest(input)
        && receipt.result === requestDigest(result), 'metering receipt scope mismatch');
      check(typeof result.content === 'string' && result.content.isWellFormed()
        && ['stop', 'length'].includes(result.finish), 'invalid model response');
      const usage = validateUsage(result.usage, { input: maximumInput, output: input.maxCompletionTokens });
      return cost(offer.payload.prices, usage);
    },
  };
}

export async function startProvider({ model, runtime, manifest, authority, ledger, engine, capacity, base,
  pressure = () => 0, now = Date.now, transformEvidence = value => value,
  transformResult = value => value, observe = () => {} }) {
  const identity = keys();
  const session = keys();
  const provider = providerId(identity.public);
  let sequence = 0;
  let active = 0;
  const load = () => Math.min(capacity, active + pressure());

  function validOffer(offer) {
    const quote = verifyQuote(offer, server.origin, now());
    check(offer.key === identity.public && quote.provider === provider && quote.model === model && quote.runtime === runtime,
      'quote is not issued by this provider');
    return quote;
  }

  const server = await listen(async (incoming, response) => {
    if (incoming.method === 'GET' && incoming.url === '/market/announcement') {
      const issued = now();
      const utilization = load();
      return json(response, 200, signed('quote', { version: 1, origin: server.origin, provider, model, runtime,
        issued, expires: issued + 8_000, sequence: ++sequence, capacity, active: utilization,
        prices: marketPrices(base, utilization, capacity),
      }, identity));
    }
    if (incoming.method !== 'POST') throw new HttpError(404, 'unknown provider route');
    if (incoming.url === '/market/attestation') {
      const { challenge, offer, epoch } = await readJson(incoming);
      validOffer(offer);
      check(typeof challenge === 'string' && /^[0-9a-f]{32}$/.test(challenge) && integer(epoch),
        'invalid challenge');
      const issued = now();
      const claims = { ...evidenceScope(offer, challenge), sessionKey: session.public, measurement: manifest.measurement,
        scheme: 'local-fixture-only', platform: manifest.platform, issued, expires: issued + 9_000, epoch };
      return json(response, 200, transformEvidence(signed('fixture-attestation', claims, authority)));
    }
    if (incoming.url !== '/market/infer') throw new HttpError(404, 'unknown provider route');
    const { offer, authorization, input } = await readJson(incoming);
    validOffer(offer);
    if (load() >= capacity) throw new HttpError(503, 'provider already at capacity');
    const digest = requestDigest(input);
    const cap = ledger.begin(authorization, { provider, model, runtime, quote: quoteId(offer), request: digest }, now());
    active++;
    try {
      observe(structuredClone(input));
      const result = await engine(input);
      const receipt = signed('receipt', { provider, model, runtime, quote: quoteId(offer),
        challenge: cap.nonce, request: digest, result: requestDigest(result),
      }, session);
      json(response, 200, transformResult({ result, receipt }));
    } finally {
      active--;
    }
  });

  return { origin: server.origin, close: server.close, provider };
}

function parseCompletion(body) {
  const fields = ['model', 'messages', 'max_completion_tokens', 'max_tokens', 'temperature', 'stream', 'stream_options'];
  if (!body || typeof body !== 'object' || Object.keys(body).some(field => !fields.includes(field))) {
    throw new HttpError(400, 'unsupported completion parameters');
  }
  const messages = body.messages;
  if (!Array.isArray(messages) || messages.length === 0 || messages.length > 100
    || messages.some(message => !message || typeof message !== 'object'
      || Object.keys(message).some(field => !['role', 'content'].includes(field))
      || !['system', 'developer', 'user', 'assistant'].includes(message.role)
      || typeof message.content !== 'string' || !message.content.isWellFormed())) {
    throw new HttpError(400, 'only role and text content are supported for messages');
  }
  const maxCompletionTokens = body.max_completion_tokens ?? body.max_tokens ?? 64;
  if (!integer(maxCompletionTokens, 4096, 1) || ('max_completion_tokens' in body && 'max_tokens' in body)
    || (body.temperature !== undefined && !(typeof body.temperature === 'number' && Number.isFinite(body.temperature)
      && body.temperature >= 0 && body.temperature <= 2))
    || (body.stream !== undefined && typeof body.stream !== 'boolean')
    || (body.stream_options !== undefined && (body.stream !== true || !body.stream_options
      || typeof body.stream_options.include_usage !== 'boolean'
      || Object.keys(body.stream_options).length !== 1))) {
    throw new HttpError(400, 'invalid completion options');
  }
  return { messages: messages.map(({ role, content }) => ({ role, content })), maxCompletionTokens,
    ...(body.temperature === undefined ? {} : { temperature: body.temperature }) };
}

function respond(output, body, result, charge, provider, nonce, now) {
  const completion = { id: 'chatcmpl-' + nonce, created: Math.floor(now / 1000), model: body.model };
  const usage = {
    prompt_tokens: result.usage.input,
    completion_tokens: result.usage.output,
    total_tokens: result.usage.input + result.usage.output,
    prompt_tokens_details: { cached_tokens: result.usage.cached },
    completion_tokens_details: { reasoning_tokens: result.usage.reasoning },
  };
  const headers = { 'x-fixture-charge': String(charge), 'x-fixture-provider': provider };
  if (body.stream !== true) {
    return json(output, 200, { ...completion, object: 'chat.completion',
      choices: [{ index: 0, message: { role: 'assistant', content: result.content }, finish_reason: result.finish }],
      usage,
    }, headers);
  }
  output.writeHead(200, { ...headers, 'content-type': 'text/event-stream', 'cache-control': 'no-store' });
  const chunk = { ...completion, object: 'chat.completion.chunk' };
  const chunks = [
    { ...chunk, choices: [{ index: 0, delta: { role: 'assistant' }, finish_reason: null }] },
    { ...chunk, choices: [{ index: 0, delta: { content: result.content }, finish_reason: null }] },
    { ...chunk, choices: [{ index: 0, delta: {}, finish_reason: result.finish }] },
  ];
  if (body.stream_options?.include_usage) {
    for (const value of chunks) value.usage = null;
    chunks.push({ ...chunk, choices: [], usage });
  }
  output.end(chunks.map(value => 'data: ' + JSON.stringify(value) + '\n\n').join('') + 'data: [DONE]\n\n');
}

export function startProxy({ discover, models, verifier, ledger, wallet, affinity, countInput, token,
  maximumCharge = 100_000, port = 0, now = Date.now }) {
  return listen(async (incoming, output) => {
    if (incoming.headers.authorization !== 'Bearer ' + token) throw new HttpError(401, 'invalid proxy API key');
    if (incoming.url === '/v1/models' && incoming.method === 'GET') {
      return json(output, 200, { object: 'list', data: [...models.keys()].map(id => ({
        id, object: 'model', created: 0, owned_by: 'local-market-fixture',
      })) });
    }
    if (incoming.url !== '/v1/chat/completions' || incoming.method !== 'POST') {
      throw new HttpError(404, 'unknown OpenAI-compatible route');
    }
    const abort = new AbortController();
    output.on('close', () => { if (!output.writableEnded) abort.abort(); });
    const body = await readJson(incoming, 128 * 1024);
    const input = parseCompletion(body);
    const model = models.get(body.model);
    if (!model) throw new HttpError(404, 'unknown model');
    const maximumInput = await countInput(input.messages);
    check(integer(maximumInput, meterLimit), 'invalid input bound');
    const leading = prefix(input.messages);
    const maximumPrefix = leading.length ? await countInput(leading) : 0;
    check(integer(maximumPrefix, maximumInput), 'invalid prefix bound');
    const offers = (await discover(model)).filter(offer => offer.payload.model === model);
    abort.signal.throwIfAborted();
    const ranked = rank(offers, { input: maximumInput, output: input.maxCompletionTokens,
      messages: input.messages }, affinity, now());
    if (!ranked.length) throw new HttpError(503, 'no provider capacity');
    const candidates = ranked.filter(candidate => candidate.maximum <= Math.min(maximumCharge, ledger.balance));
    if (!candidates.length) throw new HttpError(402, 'price exceeds spending limit or available funds');

    for (const { offer, maximum } of candidates) {
      const challenge = randomBytes(16).toString('hex');
      let claims;
      try {
        claims = await verifier.attest(offer, challenge, { now, signal: abort.signal });
      } catch {
        abort.signal.throwIfAborted();
        continue;
      }
      const quote = offer.payload;
      const payload = { ...input, cacheSalt: affinity.namespace(quote) };
      const authorization = authorize(wallet, ledger, { maximum, nonce: challenge, quote: quoteId(offer),
        provider: quote.provider, model, runtime: quote.runtime, request: requestDigest(payload), expires: now() + 15_000 });
      abort.signal.throwIfAborted();
      try {
        ledger.reserve(authorization, now());
      } catch {
        throw new HttpError(402, 'wallet reservation rejected');
      }
      try {
        const { result, receipt } = await request(quote.origin, '/market/infer', {
          payload: { offer, authorization, input: payload }, signal: abort.signal,
        });
        abort.signal.throwIfAborted();
        const charge = verifier.verify(offer, claims, payload, result, receipt, maximumInput, now());
        ledger.settle(challenge, charge, now());
        affinity.remember(quote, input.messages, Math.max(result.usage.cached, maximumPrefix), now());
        return respond(output, body, result, charge, quote.provider, challenge, now());
      } catch {
        ledger.release(challenge);
        throw new HttpError(502, 'completion or local verification failed');
      }
    }
    throw new HttpError(502, 'no provider passed local verification');
  }, port);
}
