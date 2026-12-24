// The relay against a local TLS server with a fresh self-signed certificate, like a restarted enclave.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync } from "node:fs";
import { createServer } from "node:https";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";

let server, handler;
const seen = [];

before(async () => {
  const dir = mkdtempSync(join(tmpdir(), "timp-relay-"));
  execFileSync("openssl", ["req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=localhost",
    "-keyout", join(dir, "key"), "-out", join(dir, "crt")], { stdio: "ignore" });
  server = createServer({ key: readFileSync(join(dir, "key")), cert: readFileSync(join(dir, "crt")) }, (req, res) => {
    seen.push(req.url);
    res.writeHead(200, { "content-type": "application/json" }).end('{"ok":true}');
  });
  rmSync(dir, { recursive: true });
  await new Promise((r) => server.listen(0, "localhost", r));
  process.env.TIMP_ENCLAVE_HOST = "localhost";
  process.env.TIMP_ENCLAVE_PORT = String(server.address().port);
  handler = (await import("../api/relay.js")).default;
});

after(() => server.close());

async function call(method, path, body) {
  const out = { headers: {} };
  const res = {
    setHeader: (k, v) => ((out.headers[k.toLowerCase()] = v), res),
    status: (s) => ((out.status = s), res),
    json: (j) => (out.body = JSON.stringify(j)),
    send: (b) => (out.body = b.toString()),
    end: () => {},
  };
  await handler({ method, query: { path }, body }, res);
  return out;
}

const sealed = (prefix) => ({ messages: [{ role: "user", content: prefix + "abc" }] });

test("forwards a sealed request to an enclave whose certificate is new", async () => {
  const out = await call("POST", "v1/infer", sealed("TIMP-E2EE-v2:"));
  assert.equal(out.status, 200, out.body);
  assert.equal(out.headers["x-timp-pinned-spki"], undefined);
});

test("refuses v1 envelopes, plain text and unknown paths without contacting the enclave", async () => {
  const before = seen.length;
  assert.equal((await call("POST", "v1/infer", sealed("TIMP-E2EE-v1:"))).status, 400);
  assert.equal((await call("POST", "v1/infer", sealed(""))).status, 400);
  assert.equal((await call("GET", "v1/admin")).status, 404);
  assert.equal(seen.length, before);
});
