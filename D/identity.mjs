import { createHash, createPublicKey, generateKeyPairSync, sign, verify } from 'node:crypto';
import { createReadStream } from 'node:fs';
import { lstat, realpath } from 'node:fs/promises';
import { resolve, sep } from 'node:path';

const digestPattern = /^sha256:[0-9a-f]{64}$/;
export const isDigest = value => typeof value === 'string' && digestPattern.test(value);
const pathPattern = /^(?:[a-zA-Z0-9_-][a-zA-Z0-9._-]*\/)*[a-zA-Z0-9_-][a-zA-Z0-9._-]*$/;

export function check(condition, message) {
  if (!condition) throw new Error(message);
}

export function integer(value, maximum = Number.MAX_SAFE_INTEGER, minimum = 0) {
  return Number.isSafeInteger(value) && value >= minimum && value <= maximum;
}

// D wire format v1 uses ASCII object keys and safe integers. String values use
// Unicode scalar values and are preserved byte-for-byte through UTF-8 encoding.
export function canonical(value) {
  if (typeof value === 'string') {
    check(value.isWellFormed(), 'invalid Unicode scalar value');
    return JSON.stringify(value);
  }
  if (value === null || typeof value === 'boolean' || Number.isSafeInteger(value)) {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return '[' + Array.from(value, canonical).join(',') + ']';
  check(value && Object.getPrototypeOf(value) === Object.prototype, 'unsupported canonical value');
  return '{' + Object.keys(value).sort().map(key => {
    check(/^[A-Za-z0-9_.:/-]+$/.test(key), 'unsupported canonical object key');
    return JSON.stringify(key) + ':' + canonical(value[key]);
  }).join(',') + '}';
}

export function sha256(bytes) {
  return 'sha256:' + createHash('sha256').update(bytes).digest('hex');
}

export function id(domain, value) {
  return sha256('market.' + domain + '.v1\0' + canonical(value));
}

export function keys() {
  const pair = generateKeyPairSync('ed25519');
  return {
    public: pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url'),
    secret: pair.privateKey,
  };
}

export function signed(domain, payload, key) {
  const signature = sign(null, Buffer.from(id(domain, payload)), key.secret).toString('base64url');
  return { payload, key: key.public, signature };
}

export function authenticate(domain, envelope, expectedKey = envelope?.key) {
  check(typeof expectedKey === 'string' && /^[A-Za-z0-9_-]{59}$/.test(expectedKey)
    && envelope?.key === expectedKey && typeof envelope.signature === 'string'
    && /^[A-Za-z0-9_-]{86}$/.test(envelope.signature), 'invalid ' + domain + ' signature');
  const key = createPublicKey({ key: Buffer.from(expectedKey, 'base64url'), type: 'spki', format: 'der' });
  check(key.asymmetricKeyType === 'ed25519'
    && key.export({ type: 'spki', format: 'der' }).toString('base64url') === expectedKey
    && verify(null, Buffer.from(id(domain, envelope.payload)), key, Buffer.from(envelope.signature, 'base64url')),
  'invalid ' + domain + ' signature');
  return envelope.payload;
}

export const roles = ['architecture', 'chat-template', 'tokenizer', 'weights'];

export async function makeManifest(root, files, quantization) {
  check(Array.isArray(files) && files.length > 0, 'missing model files');
  check(typeof quantization === 'string' && /^[a-z0-9][a-z0-9._-]*$/.test(quantization), 'invalid quantization');
  const rootPath = await realpath(root);
  const descriptors = [];
  const paths = new Set();
  for (const { path, role } of files) {
    check(typeof path === 'string' && pathPattern.test(path) && !paths.has(path), 'invalid model path');
    check(roles.includes(role), 'invalid model file role');
    paths.add(path);
    const absolute = resolve(rootPath, path);
    const status = await lstat(absolute);
    check(status.isFile() && await realpath(absolute) === rootPath + sep + path.split('/').join(sep),
      'model files must be regular and cannot use symlinks');
    const hash = createHash('sha256');
    let size = 0;
    for await (const part of createReadStream(absolute)) {
      hash.update(part);
      size += part.length;
    }
    descriptors.push({ path, role, size, digest: 'sha256:' + hash.digest('hex') });
  }
  for (const role of roles) {
    check(descriptors.some(file => file.role === role), 'missing model role ' + role);
  }
  descriptors.sort((left, right) => left.path < right.path ? -1 : 1);
  return { version: 1, quantization, files: descriptors };
}

export const modelId = manifest => id('model', manifest);
