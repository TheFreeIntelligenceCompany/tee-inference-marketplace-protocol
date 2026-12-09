import { startFixture } from './fixture.mjs';

const port = Number(process.env.MARKET_PORT ?? 8787);
const token = process.env.MARKET_KEY ?? 'fixture-local-key';
const source = process.env.MARKET_DISCOVERY ?? 'http';
if (!['http', 'address-hints', 'finalized-snapshot'].includes(source)) throw new Error('unknown discovery mode');
if (!Number.isInteger(port) || port < 0 || port > 65535 || !token) throw new Error('invalid fixture port or key');

const fixture = await startFixture({ port, token, source });
process.stdout.write(JSON.stringify({ baseUrl: fixture.origin + '/v1', model: 'fixture/model',
  canonicalModel: fixture.model, runtime: fixture.runtime, providers: fixture.providers.map(({ origin, provider }) => ({
    origin, provider,
  })),
}) + '\n');
for (const signal of ['SIGINT', 'SIGTERM']) process.once(signal, () => { void fixture.close(); });
