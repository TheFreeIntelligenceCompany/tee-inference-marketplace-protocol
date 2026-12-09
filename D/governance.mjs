import { readFile } from 'node:fs/promises';
import { join } from 'node:path';
import { authenticate, canonical, check, id, integer, isDigest, sha256 } from './identity.mjs';

export async function buildFixture(root) {
  // Fixed paths, modes and ordering. No absolute paths, mtimes or host metadata.
  const files = await Promise.all(['package.json', 'worker.mjs'].map(async path => ({
    path,
    mode: '0644',
    data: (await readFile(join(root, path))).toString('base64'),
  })));
  const artifact = Buffer.from(canonical({ format: 'market-runtime-bundle-v1', files }));
  const manifest = {
    version: 1,
    source: id('source', files),
    artifact: sha256(artifact),
    recipe: 'market-runtime-bundle-v1',
    measurement: id('fixture-measurement', { artifact: sha256(artifact) }),
    platform: 'fixture-node-v1',
  };
  return { artifact, manifest, runtime: id('runtime', manifest) };
}

function quorum(domain, envelopes, trustedKeys, required) {
  check(Array.isArray(envelopes) && envelopes.length >= required && envelopes.length <= 32, 'insufficient attestations');
  const witnesses = new Set();
  let first;
  for (const envelope of envelopes) {
    check(trustedKeys.has(envelope?.key) && !witnesses.has(envelope.key), 'untrusted or duplicate witness');
    const value = authenticate(domain, envelope);
    first ??= value;
    check(id(domain, first) === id(domain, value), 'conflicting witness claims');
    witnesses.add(envelope.key);
  }
  return first;
}

export class RuntimePolicy {
  #rootKeys;
  #builderKeys;
  #threshold;
  #buildThreshold;
  #policy;
  #runtimes = new Map();

  constructor({ rootKeys, builderKeys, threshold, buildThreshold, epochFloor = 1 }) {
    this.#rootKeys = new Set(rootKeys);
    this.#builderKeys = new Set(builderKeys);
    check(integer(threshold, this.#rootKeys.size, 1) && integer(buildThreshold, this.#builderKeys.size, 1),
      'invalid local trust configuration');
    check(integer(epochFloor, Number.MAX_SAFE_INTEGER, 1), 'invalid epoch floor');
    this.#threshold = threshold;
    this.#buildThreshold = buildThreshold;
    this.#policy = { epoch: epochFloor - 1, expires: 0, revoked: [], platforms: [] };
  }

  update(envelopes, now) {
    const next = quorum('policy', envelopes, this.#rootKeys, this.#threshold);
    check(integer(next.epoch, Number.MAX_SAFE_INTEGER, this.#policy.epoch + 1), 'policy rollback');
    check(integer(next.validFrom, now) && integer(next.expires, now + 604800_000, now + 1), 'policy time invalid');
    check(Array.isArray(next.platforms) && next.platforms.every(value => typeof value === 'string'), 'invalid platforms');
    check(Array.isArray(next.revoked) && next.revoked.every(isDigest)
      && this.#policy.revoked.every(runtime => next.revoked.includes(runtime)), 'invalid revocation state');
    this.#policy = structuredClone(next);
  }

  register(manifest, endorsements) {
    check(manifest?.version === 1 && typeof manifest.platform === 'string' && typeof manifest.recipe === 'string'
      && ['source', 'artifact', 'measurement'].every(field => isDigest(manifest[field])), 'invalid runtime manifest');
    const runtime = id('runtime', manifest);
    const report = quorum('build', endorsements, this.#builderKeys, this.#buildThreshold);
    check(report.runtime === runtime && report.artifact === manifest.artifact && report.source === manifest.source,
      'build evidence mismatch');
    this.#runtimes.set(runtime, structuredClone(manifest));
    return runtime;
  }

  admit(runtime, now) {
    check(this.#policy.validFrom <= now && now < this.#policy.expires, 'policy expired or absent');
    const manifest = this.#runtimes.get(runtime);
    check(manifest && !this.#policy.revoked.includes(runtime) && this.#policy.platforms.includes(manifest.platform),
      'runtime rejected by policy');
    return { epoch: this.#policy.epoch, measurement: manifest.measurement, platform: manifest.platform };
  }
}
