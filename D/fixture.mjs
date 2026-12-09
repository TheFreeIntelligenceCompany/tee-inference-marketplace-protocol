import { mkdtemp, cp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { resolve, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { check, keys, makeManifest, modelId, signed } from './identity.mjs';
import { buildFixture, RuntimePolicy } from './governance.mjs';
import { AddressHints, Directory, FinalizedSnapshot } from './discovery.mjs';
import { Affinity, FixtureLedger } from './market.mjs';
import { fixtureCount, fixtureEngine } from './engine.mjs';
import { fixtureVerifier, startProvider, startProxy } from './protocol.mjs';

export const fixtureRoot = fileURLToPath(new URL('./fixtures/', import.meta.url));
export const modelFiles = [
  { path: 'weights.dat', role: 'weights' },
  { path: 'architecture.json', role: 'architecture' },
  { path: 'tokenizer.json', role: 'tokenizer' },
  { path: 'template.txt', role: 'chat-template' },
];
export const fixtureManifest = () => makeManifest(resolve(fixtureRoot, 'model'), modelFiles, 'synthetic-int8');

export async function independentBuilds() {
  const temporary = await mkdtemp(join(tmpdir(), 'market-runtime-'));
  const source = resolve(fixtureRoot, 'runtime');
  try {
    await Promise.all(['builder-a', 'builder-b'].map(path => cp(source, join(temporary, path), { recursive: true })));
    return await Promise.all(['builder-a', 'builder-b'].map(path => buildFixture(join(temporary, path))));
  } finally {
    await rm(temporary, { force: true, recursive: true });
  }
}

export async function createPolicy(now = Date.now) {
  const builders = [keys(), keys(), keys()];
  const governors = [keys(), keys(), keys()];
  const policy = new RuntimePolicy({ rootKeys: governors.map(key => key.public),
    builderKeys: builders.map(key => key.public), threshold: 2, buildThreshold: 2 });
  const [first, second] = await independentBuilds();
  check(first.artifact.equals(second.artifact), 'fixture rebuilds disagree');
  const reports = [first, second].map(({ runtime, manifest }, index) => signed('build', {
    runtime, artifact: manifest.artifact, source: manifest.source,
  }, builders[index]));
  const runtime = policy.register(first.manifest, reports);
  const config = { epoch: 1, platforms: ['fixture-node-v1'], revoked: [], validFrom: now(), expires: now() + 3600_000 };
  const signPolicy = (value, indices = [0, 1]) => indices.map(index => signed('policy', value, governors[index]));
  policy.update(signPolicy(config), now());
  return { policy, manifest: first.manifest, runtime, reports, signPolicy, config };
}

export async function startFixture({ port, token = 'fixture-local-key', balance = 1_000_000, maximumCharge,
  now = Date.now, overrides = [], source = 'http' } = {}) {
  const model = modelId(await fixtureManifest());
  const { policy, manifest, runtime, signPolicy, config } = await createPolicy(now);
  const authority = keys();
  const wallet = keys();
  const ledger = new FixtureLedger(wallet, balance);
  const providers = [];
  const directory = new Directory();
  const hints = new AddressHints();
  const chain = new FinalizedSnapshot();
  const defaultTerms = [
    { capacity: 2, base: { input: 4, cached: 1, output: 6 } },
    { capacity: 4, base: { input: 5, cached: 1, output: 7 } },
  ];
  try {
    for (const [index, terms] of defaultTerms.entries()) {
      providers.push(await startProvider({ model, runtime, manifest, authority, ledger, now,
        engine: fixtureEngine({ now }), ...terms, ...overrides[index] }));
    }
    const origins = providers.map(provider => provider.origin);
    for (const origin of origins) hints.announce(model, origin);
    chain.apply({ height: 1, registrations: providers.map(({ provider, origin }) => ({ model, provider, origin })) });
    const discover = target => {
      if (source === 'address-hints') return directory.collect(hints.lookup(target), now);
      if (source === 'finalized-snapshot') {
        return directory.collect(chain.lookup(target), now, (id, origin) => chain.expectedProvider(id, origin) ?? false);
      }
      return directory.collect(origins, now);
    };
    const proxy = await startProxy({ discover, verifier: fixtureVerifier(authority.public, policy),
      models: new Map([['fixture/model', model], [model, model]]), token, ledger, wallet,
      affinity: new Affinity(), countInput: fixtureCount, port, now, maximumCharge });
    return {
      ...proxy, model, runtime, token, providers, ledger, policy, config, signPolicy, discover,
      close: async () => { await Promise.all([proxy.close(), ...providers.map(provider => provider.close())]); },
    };
  } catch (error) {
    await Promise.all(providers.map(provider => provider.close()));
    throw error;
  }
}
