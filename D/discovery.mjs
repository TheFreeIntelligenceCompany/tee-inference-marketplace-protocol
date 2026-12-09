import { authenticate, check, id, integer, isDigest } from './identity.mjs';
import { localOrigin, request } from './http.mjs';

export const maxPrice = 1_000_000;
export const providerId = key => id('provider', { key });
export const quoteId = envelope => id('quote', envelope.payload);

export function marketPrices(base, active, capacity) {
  check(integer(active, capacity) && integer(capacity, 1024, 1), 'invalid provider capacity');
  // Quadratic utilization premium reaches 3x at capacity. Round prices up.
  return Object.fromEntries(Object.entries(base).map(([kind, price]) => [
    kind,
    Math.ceil(price * (capacity * capacity + 2 * active * active) / (capacity * capacity)),
  ]));
}

export function verifyQuote(envelope, expectedOrigin, now) {
  const quote = authenticate('quote', envelope);
  check(quote.version === 1 && quote.provider === providerId(envelope.key)
    && quote.origin === localOrigin(expectedOrigin), 'quote identity mismatch');
  check(isDigest(quote.model) && isDigest(quote.runtime), 'invalid quote model or runtime');
  check(integer(quote.capacity, 1024, 1) && integer(quote.active, quote.capacity), 'invalid quote capacity');
  check(integer(quote.issued, now) && integer(quote.expires, quote.issued + 10_000, now + 1)
    && integer(quote.sequence, Number.MAX_SAFE_INTEGER, 1), 'stale or invalid quote');
  check(quote.prices && ['input', 'cached', 'output'].every(field => integer(quote.prices[field], maxPrice))
    && quote.prices.cached <= quote.prices.input, 'invalid quote prices');
  return quote;
}

export class AddressHints {
  #topics = new Map();

  announce(model, origin) {
    localOrigin(origin);
    if (!this.#topics.has(model)) this.#topics.set(model, new Set());
    this.#topics.get(model).add(origin);
  }

  lookup(model) {
    return [...this.#topics.get(model) ?? []];
  }
}

export class FinalizedSnapshot {
  #height = 0;
  #registrations = [];

  // Inert model for comparing semantics. Caller supplies already finalized state.
  apply({ height, registrations }) {
    check(integer(height, Number.MAX_SAFE_INTEGER, this.#height + 1), 'finalized snapshot rollback');
    check(Array.isArray(registrations), 'invalid registration set');
    for (const entry of registrations) {
      localOrigin(entry.origin);
      check(isDigest(entry.provider) && isDigest(entry.model), 'invalid registration');
    }
    this.#height = height;
    this.#registrations = structuredClone(registrations);
  }

  lookup(model) {
    return this.#registrations.filter(entry => entry.model === model).map(entry => entry.origin);
  }

  expectedProvider(model, origin) {
    return this.#registrations.find(entry => entry.model === model && entry.origin === origin)?.provider;
  }
}

export class Directory {
  #watermarks = new Map();

  async collect(origins, now, expectedProvider = () => undefined) {
    const outcomes = await Promise.allSettled([...new Set(origins)].map(async origin => {
      const envelope = await request(origin, '/market/announcement');
      const quote = verifyQuote(envelope, origin, now());
      const required = expectedProvider(quote.model, origin);
      check(required === undefined || quote.provider === required, 'provider registration mismatch');
      const previous = this.#watermarks.get(quote.provider);
      check(previous === undefined || quote.sequence > previous.sequence
        || (quote.sequence === previous.sequence && quoteId(envelope) === previous.digest), 'quote replay');
      this.#watermarks.set(quote.provider, { sequence: quote.sequence, digest: quoteId(envelope) });
      return envelope;
    }));
    return outcomes.filter(outcome => outcome.status === 'fulfilled').map(outcome => outcome.value);
  }
}
