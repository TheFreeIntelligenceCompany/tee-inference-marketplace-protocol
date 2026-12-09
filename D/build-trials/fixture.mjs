import { buildFixture } from '../governance.mjs';
import { fileURLToPath } from 'node:url';

const root = fileURLToPath(new URL('../fixtures/runtime', import.meta.url));
const { artifact, manifest, runtime } = await buildFixture(root);
process.stdout.write(JSON.stringify({ node: process.version, platform: process.platform,
  arch: process.arch, runtime, artifact: manifest.artifact, bytes: artifact.length,
  content: artifact.toString('base64') }));
