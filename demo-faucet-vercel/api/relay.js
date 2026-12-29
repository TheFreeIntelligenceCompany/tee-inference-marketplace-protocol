import { connect as tlsConnect } from "node:tls";

const ENCLAVE_HOST =
  process.env.TIMP_ENCLAVE_HOST ||
  "536e8313ae69369f7a81b091726fb51cc9e44172-8788s.dstack-pha1-use1.phala.network";
const ENCLAVE_PORT = Number(process.env.TIMP_ENCLAVE_PORT || "443");
const ALLOWED_GET = new Set(["/healthz", "/v1/quote", "/v1/attestation"]);
const ALLOWED_POST = new Set(["/v1/infer"]);
const MAX_BODY_BYTES = 4 * 1024 * 1024;

function setCors(res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization, Accept");
  res.setHeader("Access-Control-Max-Age", "86400");
  res.setHeader("X-TIMP-Blind-Relay", "1");
}

function decodeChunked(bodyBuf) {
  const parts = [];
  let pos = 0;
  while (pos < bodyBuf.length) {
    const lineEnd = bodyBuf.indexOf("\r\n", pos);
    if (lineEnd === -1) break;
    const sizeHex = bodyBuf.subarray(pos, lineEnd).toString("ascii").split(";")[0].trim();
    const size = parseInt(sizeHex, 16);
    if (!Number.isFinite(size) || size <= 0) break;
    pos = lineEnd + 2;
    parts.push(bodyBuf.subarray(pos, pos + size));
    pos += size + 2;
  }
  return Buffer.concat(parts);
}

// The page and the model server allow 120 s. The relay waits 150 s so that it does not give up first, and the
// function lives 180 s (maxDuration in vercel.json) so that the relay can still send its own error.
function forwardTls({ method, pathWithQuery, bodyBuf, timeoutMs = 150_000 }) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, value) => {
      if (settled) return;
      settled = true;
      socket.destroy();
      if (err) reject(err);
      else resolve(value);
    };

    // No certificate check: the enclave signs its own certificate and replaces it at every start.
    // The relay only carries sealed content; clients verify the enclave from its hardware quote.
    const socket = tlsConnect(
      { host: ENCLAVE_HOST, port: ENCLAVE_PORT, servername: ENCLAVE_HOST, rejectUnauthorized: false },
      () => {
      const headers = [
        `${method} ${pathWithQuery} HTTP/1.1`,
        `Host: ${ENCLAVE_HOST}`,
        `Accept: application/json`,
        `User-Agent: timp-blind-relay/1.0`,
        `Connection: close`,
      ];
      if (bodyBuf && bodyBuf.length > 0) {
        headers.push(`Content-Type: application/json`);
        headers.push(`Content-Length: ${bodyBuf.length}`);
      }
      socket.write(headers.join("\r\n") + "\r\n\r\n");
      if (bodyBuf && bodyBuf.length > 0) {
        socket.write(bodyBuf);
      }
      },
    );

    const chunks = [];
    let total = 0;
    socket.setTimeout(timeoutMs, () => finish(new Error("Enclave request timed out")));
    socket.on("error", (err) => finish(err));
    socket.on("data", (chunk) => {
      total += chunk.length;
      if (total > 16 * 1024 * 1024) {
        finish(new Error("Enclave response exceeded 16 MiB"));
        return;
      }
      chunks.push(chunk);
    });
    socket.on("end", () => {
      const raw = Buffer.concat(chunks);
      const sep = raw.indexOf("\r\n\r\n");
      if (sep === -1) {
        finish(new Error("Malformed HTTP response from enclave"));
        return;
      }
      const headStr = raw.subarray(0, sep).toString("utf8");
      let body = raw.subarray(sep + 4);
      const statusMatch = /^HTTP\/\d\.\d\s+(\d{3})/.exec(headStr);
      const status = statusMatch ? Number(statusMatch[1]) : 502;
      if (/transfer-encoding:\s*chunked/i.test(headStr)) {
        body = decodeChunked(body);
      }
      const ctMatch = /^content-type:\s*([^\r\n]+)/im.exec(headStr);
      const contentType = ctMatch ? ctMatch[1].trim() : "application/json; charset=utf-8";
      finish(null, { status, contentType, body });
    });
  });
}

async function readRawBody(req) {
  if (typeof req.body === "string") return Buffer.from(req.body, "utf8");
  if (Buffer.isBuffer(req.body)) return req.body;
  if (req.body && typeof req.body === "object") {
    return Buffer.from(JSON.stringify(req.body), "utf8");
  }
  const chunks = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
    total += buf.length;
    if (total > MAX_BODY_BYTES) throw new Error("Request body too large");
    chunks.push(buf);
  }
  return Buffer.concat(chunks);
}

export default async function handler(req, res) {
  setCors(res);
  if (req.method === "OPTIONS") {
    res.status(204).end();
    return;
  }

  const rawPathParam = Array.isArray(req.query?.path) ? req.query.path.join("/") : String(req.query?.path || "");
  const cleanPath = "/" + rawPathParam.replace(/^\/+/, "");

  if (req.method === "GET") {
    if (!ALLOWED_GET.has(cleanPath)) {
      res.status(404).json({ error: "not_found", message: `Unsupported relay GET path: ${cleanPath}` });
      return;
    }
    let pathWithQuery = cleanPath;
    if (cleanPath === "/v1/attestation") {
      const nonce = typeof req.query?.nonce === "string" ? req.query.nonce : "";
      if (!/^[0-9a-fA-F]{16,128}$/.test(nonce)) {
        res.status(400).json({ error: "invalid_nonce", message: "hex nonce query parameter required" });
        return;
      }
      pathWithQuery = `/v1/attestation?nonce=${nonce}`;
    }
    try {
      const out = await forwardTls({ method: "GET", pathWithQuery });
      res.status(out.status).setHeader("Content-Type", out.contentType).send(out.body);
    } catch (err) {
      res.status(502).json({ error: "relay_upstream_error", message: err?.message || String(err) });
    }
    return;
  }

  if (req.method === "POST") {
    if (!ALLOWED_POST.has(cleanPath)) {
      res.status(404).json({ error: "not_found", message: `Unsupported relay POST path: ${cleanPath}` });
      return;
    }
    let bodyBuf;
    try {
      bodyBuf = await readRawBody(req);
      // Blind-relay invariant: refuse plaintext prompts; only TIMP-E2EE-v2 envelopes allowed.
      const parsed = JSON.parse(bodyBuf.toString("utf8"));
      const msgs = parsed?.messages;
      const isE2ee =
        Array.isArray(msgs) &&
        msgs.length === 1 &&
        typeof msgs[0]?.content === "string" &&
        msgs[0].content.startsWith("TIMP-E2EE-v2:");
      if (!isE2ee) {
        res.status(400).json({
          error: "e2ee_required",
          message: "Blind relay only accepts TIMP-E2EE-v2 encrypted envelopes",
        });
        return;
      }
    } catch (err) {
      res.status(400).json({ error: "invalid_body", message: err?.message || String(err) });
      return;
    }

    try {
      const out = await forwardTls({ method: "POST", pathWithQuery: cleanPath, bodyBuf });
      res.status(out.status).setHeader("Content-Type", out.contentType).send(out.body);
    } catch (err) {
      res.status(502).json({ error: "relay_upstream_error", message: err?.message || String(err) });
    }
    return;
  }

  res.status(405).json({ error: "method_not_allowed" });
}
