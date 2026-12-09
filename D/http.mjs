import { createServer } from 'node:http';
import { check } from './identity.mjs';

export class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

export async function readJson(source, limit = 256 * 1024) {
  const parts = [];
  let total = 0;
  const stream = typeof source.iterator === 'function' ? source.iterator({ destroyOnReturn: false }) : source;
  for await (const part of stream) {
    total += part.length;
    if (total > limit) {
      source.resume?.();
      throw new HttpError(413, 'request exceeds size limit');
    }
    parts.push(part);
  }
  try {
    return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(parts)));
  } catch {
    throw new HttpError(400, 'invalid JSON');
  }
}

export function json(response, status, payload, headers = {}) {
  response.writeHead(status, { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers });
  response.end(JSON.stringify(payload));
}

export function localOrigin(input) {
  const url = new URL(input);
  check(url.origin === input && url.protocol === 'http:' && ['127.0.0.1', '[::1]'].includes(url.hostname)
    && url.port, 'only explicit loopback HTTP origins are accepted by this fixture');
  return input;
}

export async function request(origin, path, { payload, timeout = 2500, signal } = {}) {
  localOrigin(origin);
  const timeoutSignal = AbortSignal.timeout(timeout);
  const result = await fetch(origin + path, {
    redirect: 'error',
    method: payload === undefined ? 'GET' : 'POST',
    ...(payload === undefined ? {} : { headers: { 'content-type': 'application/json' }, body: JSON.stringify(payload) }),
    signal: signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal,
  });
  if (!result.ok) {
    await result.body?.cancel();
    throw new HttpError(result.status, 'upstream returned HTTP ' + result.status);
  }
  return readJson(result.body);
}

export async function listen(handler, port = 0) {
  const server = createServer(async (input, output) => {
    try {
      await handler(input, output);
    } catch (error) {
      if (!output.destroyed && !output.headersSent) {
        json(output, error instanceof HttpError ? error.status : 500, {
          error: { message: error instanceof HttpError ? error.message : 'internal marketplace fixture error' },
        });
      } else if (!output.destroyed) {
        output.destroy();
      }
    }
  });
  server.requestTimeout = 10_000;
  server.headersTimeout = 5_000;
  await new Promise((resolve, reject) => {
    server.once('error', reject);
    server.listen(port, '127.0.0.1', resolve);
  });
  return {
    origin: 'http://127.0.0.1:' + server.address().port,
    close: () => new Promise(resolve => {
      server.close(resolve);
      server.closeAllConnections();
    }),
  };
}
