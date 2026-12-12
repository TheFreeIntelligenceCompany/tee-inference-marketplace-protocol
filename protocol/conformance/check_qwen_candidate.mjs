// Independent check of the first candidate using Git objects and the D1 reference.
// Usage: node protocol/conformance/check_qwen_candidate.mjs <local-model-repo>
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { modelId, sha256 } from '../../D/identity.mjs';

const revision = 'a09a35458c702b33eeacc393d103063234e8bc28';
const repo = process.argv[2];
assert(repo, 'Pass the path of a local Qwen/Qwen2.5-7B-Instruct Git repository');
const git = (...args) => execFileSync('git', ['--no-replace-objects', '-C', repo, ...args], {
  maxBuffer: 16 * 1024 * 1024,
  env: { PATH: process.env.PATH, GIT_NO_LAZY_FETCH: '1', GIT_ALLOW_PROTOCOL: '' },
});
const blob = path => git('cat-file', 'blob', revision + ':' + path);
const roles = {
  'config.json': 'architecture',
  'generation_config.json': 'architecture',
  'merges.txt': 'tokenizer',
  'model.safetensors.index.json': 'weights',
  'tokenizer.json': 'tokenizer',
  'tokenizer_config.json': 'chat-template',
  'vocab.json': 'tokenizer',
};
const index = JSON.parse(blob('model.safetensors.index.json'));
const shards = [...new Set(Object.values(index.weight_map))].sort();
assert.equal(shards.length, 4);
for (const path of shards) {
  assert.match(path, /^model-0000[1-4]-of-00004\.safetensors$/);
  roles[path] = 'weights';
}
const tree = git('ls-tree', '-r', '--name-only', revision).toString().trim().split('\n');
assert.deepEqual(tree, [...Object.keys(roles), '.gitattributes', 'LICENSE', 'README.md'].sort());
const files = Object.keys(roles).sort().map(path => {
  const bytes = blob(path);
  const role = roles[path];
  if (!shards.includes(path)) return { path, role, size: bytes.length, digest: sha256(bytes) };
  const pointer = /^version https:\/\/git-lfs\.github\.com\/spec\/v1\noid (sha256:[a-f0-9]{64})\nsize ([1-9][0-9]*)\n$/.exec(bytes.toString());
  assert(pointer, 'Expected Git LFS metadata for ' + path);
  return { path, role, size: Number(pointer[2]), digest: pointer[1] };
});
const identity = { version: 1, quantization: 'none', files };
const digest = modelId(identity);
const candidate = JSON.parse(readFileSync(new URL('./qwen-7b-candidate.json', import.meta.url)));
assert.equal(candidate.revision, revision);
assert.equal(candidate.synthetic, false);
assert.deepEqual(candidate.identity, identity);
assert.equal(candidate.model_id, digest);
assert.deepEqual(candidate.generation_defaults, JSON.parse(blob('generation_config.json')));
console.log(revision, files.length + ' artifacts', digest);
