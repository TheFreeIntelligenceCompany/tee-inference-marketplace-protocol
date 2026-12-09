import { createHmac, randomBytes } from 'node:crypto';
import { authenticate, canonical, check, id, integer, signed } from './identity.mjs';

export const meterLimit = 1_000_000;

export function validateUsage(usage, { input = meterLimit, output = meterLimit } = {}) {
  check(usage && integer(usage.input, input) && integer(usage.output, output)
    && integer(usage.cached, usage.input) && integer(usage.reasoning, usage.output), 'invalid usage');
  return usage;
}

export function cost(prices, { input, output, cached = 0 }) {
  return (input - cached) * prices.input + cached * prices.cached + output * prices.output;
}

export class FixtureLedger {
  #wallet;
  #balance;
  #holds = new Map();
  #earned = new Map();

  constructor(wallet, balance) {
    check(integer(balance), 'invalid wallet balance');
    this.#wallet = wallet.public;
    this.#balance = balance;
    this.namespace = randomBytes(16).toString('hex');
  }

  reserve(authorization, now) {
    const cap = authenticate('authorization', authorization, this.#wallet);
    check(cap.ledger === this.namespace && integer(cap.maximum) && integer(cap.expires, now + 30_000, now + 1)
      && typeof cap.nonce === 'string' && !this.#holds.has(cap.nonce), 'invalid or repeated authorization');
    check(cap.maximum <= this.#balance, 'insufficient fixture funds');
    this.#balance -= cap.maximum;
    this.#holds.set(cap.nonce, { cap: structuredClone(cap), status: 'reserved' });
  }

  begin(authorization, expected, now) {
    const cap = authenticate('authorization', authorization, this.#wallet);
    const hold = this.#holds.get(cap.nonce);
    check(hold?.status === 'reserved' && id('authorization', hold.cap) === id('authorization', cap),
      'authorization unavailable or already submitted');
    check(cap.expires > now && Object.entries(expected).every(([field, value]) => cap[field] === value),
      'authorization scope mismatch');
    hold.status = 'running';
    return cap;
  }

  settle(nonce, amount, now) {
    const hold = this.#holds.get(nonce);
    check(hold?.status === 'running' && hold.cap.expires > now && integer(amount, hold.cap.maximum),
      'settlement exceeds authorization or is unavailable');
    this.#balance += hold.cap.maximum - amount;
    this.#earned.set(hold.cap.provider, (this.#earned.get(hold.cap.provider) ?? 0) + amount);
    hold.status = 'settled';
  }

  release(nonce) {
    const hold = this.#holds.get(nonce);
    if (hold?.status === 'reserved' || hold?.status === 'running') {
      this.#balance += hold.cap.maximum;
      hold.status = 'released';
    }
  }

  get balance() { return this.#balance; }
  earnings(provider) { return this.#earned.get(provider) ?? 0; }
}

export function authorize(wallet, ledger, values) {
  return signed('authorization', { ...values, ledger: ledger.namespace }, wallet);
}

export function prefix(messages) {
  return messages.length > 1 ? messages.slice(0, -1) : [];
}

export class Affinity {
  #secret;
  #entries = new Map();

  constructor({ secret = randomBytes(32), ttl = 30_000, limit = 1024 } = {}) {
    check(integer(ttl, 300_000, 1) && integer(limit, 100_000, 1), 'invalid affinity policy');
    this.#secret = secret;
    this.ttl = ttl;
    this.limit = limit;
  }

  #digest(domain, value) {
    return createHmac('sha256', this.#secret).update(domain + '\0' + canonical(value)).digest('base64url');
  }

  namespace(quote) {
    return this.#digest('engine cache namespace', { provider: quote.provider, model: quote.model, runtime: quote.runtime });
  }

  #hint(quote, messages) {
    return this.#digest('local affinity', {
      provider: quote.provider, model: quote.model, runtime: quote.runtime, prefix: prefix(messages),
    });
  }

  estimate(quote, messages, now) {
    if (messages.length < 2) return 0;
    const key = this.#hint(quote, messages);
    const entry = this.#entries.get(key);
    if (!entry || entry.expires > now) return entry?.tokens ?? 0;
    this.#entries.delete(key);
    return 0;
  }

  remember(quote, messages, tokenEstimate, now) {
    if (messages.length < 2 || tokenEstimate <= 0) return;
    const key = this.#hint(quote, messages);
    this.#entries.delete(key);
    this.#entries.set(key, { tokens: tokenEstimate, expires: now + this.ttl });
    if (this.#entries.size > this.limit) this.#entries.delete(this.#entries.keys().next().value);
  }
}

export function rank(offers, workload, cache, now) {
  return offers.filter(offer => offer.payload.active < offer.payload.capacity)
    .map(offer => {
      const quote = offer.payload;
      const maximum = cost(quote.prices, workload);
      const cached = Math.min(workload.input, cache.estimate(quote, workload.messages, now));
      // At most 10% quote preference, so cache friction cannot dominate choice.
      const discount = Math.min(Math.floor(maximum / 10), cached * (quote.prices.input - quote.prices.cached));
      return { offer, maximum, score: maximum - discount };
    })
    .sort((left, right) => left.score - right.score || left.offer.payload.active - right.offer.payload.active
      || left.offer.payload.provider.localeCompare(right.offer.payload.provider, 'en'));
}
