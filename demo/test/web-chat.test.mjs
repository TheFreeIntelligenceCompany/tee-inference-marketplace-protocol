// The web chat in a real headless browser, against a fake enclave, chain and wallet.
// Only Intel's signature check is replaced; everything else is the page's own code.
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { createServer } from "node:http";
import { createRequire } from "node:module";
import { extname, join } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { AbiCoder, Interface, Wallet, concat, getBytes, hexlify, keccak256, toUtf8Bytes } from "ethers";
import { chromium } from "playwright";

const sodium = createRequire(import.meta.url)("libsodium-wrappers");
const SITE = process.env.SITE_DIR || join(fileURLToPath(new URL(".", import.meta.url)), "..");
const RELAY = "https://timp-sepolia-faucet.vercel.app/relay";
const CONTRACT = "0x6da15Ff27118f7504641DaB20c2100C32E529963";
const PROVIDER = "0xABF213a288Db79dE020794aE4b56ce7A39E64dC9";
const MODEL = "Jaython/Qwen4-35B-A3B-FP8-Uncensored";
const RATES = [300000, 60000, 1200000, 1200000];
const MRTD = "83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97";
const RTMR = "ab".repeat(48); // stands for the measurements a release would pin
const ZERO = "0x" + "0".repeat(64);
const hex32 = (b) => "0x" + b.repeat(32);

const canonical = (v, key) =>
  Array.isArray(v)
    ? "[" + v.map((x) => canonical(x)).join(",") + "]"
    : v && typeof v === "object"
      ? "{" + Object.keys(v).sort().filter((k) => v[k] !== undefined).map((k) => JSON.stringify(k) + ":" + canonical(v[k], k)).join(",") + "}"
      : key === "temperature" && Number.isInteger(v)
        ? v.toFixed(1)
        : JSON.stringify(v);

const chain = new Interface([
  "function balanceOf(address) view returns (uint256)",
  "function allowance(address,address) view returns (uint256)",
  "function approve(address,uint256) returns (bool)",
  "function state(bytes32) view returns (tuple(tuple(address provider,address meter,bytes32 reader,uint64 deadline,uint32[4] rates,uint8 authMode) terms,address buyer,uint128 deposited,uint128 spent,bool closed))",
  "function credit(address) view returns (uint256)",
  "function channelFor(address,bytes32,tuple(address,address,bytes32,uint64,uint32[4],uint8),uint128) view returns (bytes32)",
  "event Funded(bytes32 indexed channel,address indexed buyer,address indexed provider,uint128 deposited)",
]);

const buyer = new Wallet(hex32("b7"));
let server, browser, origin;

before(async () => {
  await sodium.ready;
  const types = { ".html": "text/html", ".js": "text/javascript", ".json": "application/json" };
  server = createServer(async (req, res) => {
    const path = new URL(req.url, "http://x").pathname.replace(/^\/$/, "/index.html");
    try {
      const body = await readFile(join(SITE, path));
      res.writeHead(200, { "content-type": types[extname(path)] || "application/octet-stream" }).end(body);
    } catch {
      res.writeHead(404).end();
    }
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  origin = `http://127.0.0.1:${server.address().port}`;
  browser = await chromium.launch();
});

after(async () => {
  await browser?.close();
  server?.close();
});

/** A fake enclave. `restart()` changes all its keys, as a real restart does. */
function makeEnclave() {
  const e = { tamper: {}, quotes: 0 };
  e.restart = () => {
    e.meter = Wallet.createRandom();
    e.tls = "0x" + createHash("sha256").update(e.meter.address).digest("hex");
    e.box = sodium.crypto_box_keypair();
    e.e2ee = hexlify(e.box.publicKey);
  };
  e.restart();
  e.tdxQuote = (nonce) => {
    const reportData = createHash("sha256")
      .update(Buffer.concat([Buffer.from("timp.attest.v2\0"), ...[e.meter.address, e.tls, e.e2ee].map((x) => Buffer.from(getBytes(x))), Buffer.from(nonce, "hex")]))
      .digest("hex");
    const quote = Buffer.alloc(48 + 584 + 4);
    quote.writeUInt16LE(4, 0);
    quote.writeUInt32LE(0x81, 4); // TDX
    Buffer.from(MRTD, "hex").copy(quote, 48 + 136);
    for (let i = 0; i < 4; i++) Buffer.from(RTMR, "hex").copy(quote, 48 + 328 + 48 * i);
    Buffer.from(reportData, "hex").copy(quote, 48 + 520);
    return "0x" + quote.toString("hex");
  };
  e.attestation = (nonce) => ({
    report_data_scheme: "timp.attest.v2",
    meter_address: e.meter.address,
    tls_pubkey_sha256: e.tls,
    e2ee_x25519_pubkey: e.e2ee,
    tdx_quote: e.tdxQuote(nonce),
    ...e.tamper.attestation,
  });
  e.quote = async () => {
    const body = {
      chain_id: 8453, contract: CONTRACT, provider: PROVIDER, meter: e.meter.address, model_id: MODEL,
      rates: RATES, min_margin_seconds: 90, tls_pubkey_sha256: e.tls, e2ee_x25519_pubkey: e.e2ee,
      ...e.tamper.quote,
    };
    const digest = keccak256(concat([toUtf8Bytes("TIMPQuoteV1/"), toUtf8Bytes(canonical(body))]));
    return { ...body, quote_digest: digest, quote_sig: e.meter.signingKey.sign(digest).serialized };
  };
  e.infer = async (req) => {
    const outer = JSON.parse(Buffer.from(req.messages[0].content.split(":")[1], "base64url"));
    const sealed = Buffer.from(outer.ct, "base64url");
    const client = getBytes(outer.cpk);
    const opened = JSON.parse(Buffer.from(sodium.crypto_box_open_easy(sealed.subarray(24), sealed.subarray(0, 24), client, e.box.privateKey)));
    assert.equal(opened.type, "request");
    assert.equal(opened.v, 2);
    const nonce = sodium.randombytes_buf(24);
    const answer = { type: e.tamper.answerType || "response", rid: opened.rid, content: "sealed reply" };
    const ct = sodium.crypto_box_easy(JSON.stringify(answer), nonce, client, e.box.privateKey);
    const content = "TIMP-E2EE-v2:" + Buffer.from(JSON.stringify({ v: 2, epk: e.e2ee, ct: Buffer.from(getBytes(concat([nonce, ct]))).toString("base64url") })).toString("base64url");

    const { channel, job } = req.voucher;
    const reader = getBytes(req.reader_pk);
    const aad = getBytes(concat([toUtf8Bytes("InferenceDeliveryV1/"), channel, job, reader]));
    const inner = sodium.crypto_box_seal(getBytes(concat([aad, toUtf8Bytes(JSON.stringify({ content }))])), reader);
    const key = sodium.randombytes_buf(32);
    const n2 = sodium.randombytes_buf(24);
    const encrypted = hexlify(concat([n2, sodium.crypto_aead_xchacha20poly1305_ietf_encrypt(inner, aad, null, n2, key)]));
    const releaseKey = hexlify(key);
    const counters = { uncached: 100, cached: 0, visible: 100, reasoning: 0 };
    const receipt = { job, counters, package_hash: keccak256(encrypted), release_hash: keccak256(releaseKey) };
    const witness = await e.meter.signTypedData(
      { name: "BilateralChannel", version: "1", chainId: 8453, verifyingContract: CONTRACT },
      {
        FinalReceipt: ["channel bytes32", "job bytes32", "uncached uint32", "cached uint32", "visible uint32", "reasoning uint32", "packageHash bytes32", "releaseHash bytes32"]
          .map((f) => ({ name: f.split(" ")[0], type: f.split(" ")[1] })),
      },
      { channel, job, ...counters, packageHash: receipt.package_hash, releaseHash: receipt.release_hash }
    );
    if (e.tamper.counters) receipt.counters = e.tamper.counters;
    return { envelope: { channel, receipt, witness_sig: witness, encrypted, release_key: releaseKey }, charge: 1, usage: { uncached: 1 } };
  };
  return e;
}

/** Channels on the fake chain, keyed by ID. */
function makeChain() {
  const channels = new Map();
  const add = (id, meter, reader = ZERO, block = 73_023_900) =>
    channels.set(id, { meter, reader, block, deadline: Math.floor(Date.now() / 1000) + 3600, deposited: 1_000_000n });
  const call = (data) => {
    const { name, args } = chain.parseTransaction({ data });
    const out = (values) => chain.encodeFunctionResult(name, values);
    if (name === "balanceOf") return out([5_000_000n]);
    if (name === "allowance") return out([10_000_000n]);
    if (name === "credit") return out([0n]);
    const c = channels.get(args[0]);
    if (!c) return out([[[PROVIDER, "0x" + "00".repeat(20), ZERO, 0, [0, 0, 0, 0], 0], "0x" + "00".repeat(20), 0n, 0n, false]]);
    return out([[[PROVIDER, c.meter, c.reader, c.deadline, RATES, 0], buyer.address, c.deposited, 0n, false]]);
  };
  const rpc = ({ id, method, params }) => {
    let result = null;
    if (method === "eth_chainId") result = "0x2105";
    else if (method === "eth_blockNumber") result = "0x" + (73_030_000).toString(16);
    else if (method === "eth_getBalance") result = "0xde0b6b3a7640000";
    else if (method === "eth_call") result = call(params[0].data);
    else if (method === "eth_getLogs") {
      const [from, to] = [Number(params[0].fromBlock), Number(params[0].toBlock)];
      result = [...channels].filter(([, c]) => c.block >= from && c.block <= to).map(([channel, c], i) => ({
        address: CONTRACT, blockNumber: "0x" + c.block.toString(16), blockHash: ZERO, transactionHash: ZERO,
        transactionIndex: "0x0", logIndex: "0x" + i.toString(16), removed: false,
        ...chain.encodeEventLog("Funded", [channel, buyer.address, PROVIDER, 1_000_000n]),
      }));
    }
    return { jsonrpc: "2.0", id, result };
  };
  return { channels, add, rpc };
}

/** Opens the page. `intel: true` uses the real verification library instead of the stand-in. */
async function openPage({ intel = false, context } = {}) {
  const enclave = makeEnclave();
  const net = makeChain();
  const ctx = context || (await browser.newContext());
  const page = await ctx.newPage();
  const problems = [];
  const external = [];
  page.on("pageerror", (e) => problems.push(e.message));
  page.on("console", (m) => m.type() === "error" && problems.push(m.text()));
  page.on("request", (r) => r.resourceType() === "script" && !r.url().startsWith(origin) && external.push(r.url()));

  // The pinned measurements of a release, filled into the page as apply_mainnet_pins.py does.
  await page.route(`${origin}/timp-web3-chat.js`, async (route) => {
    let js = await readFile(join(SITE, "timp-web3-chat.js"), "utf8");
    for (const i of [0, 1, 2, 3]) js = js.replace(new RegExp(`(pinnedRtmr${i}:\\s*)"[^"]*"`), `$1"${RTMR}"`);
    await route.fulfill({ contentType: "text/javascript", body: js });
  });
  if (!intel) {
    const fake = `export const qvl = { PHALA_PCCS_URL: "", getCollateral: async () => ({}), verify: async () => ({ status: "UpToDate" }) };`;
    await page.route(`${origin}/vendor/timp-libs.js`, async (route) =>
      route.fulfill({ contentType: "text/javascript", body: `export * from "./timp-libs.js?real";\n${fake}` })
    );
  }
  await page.route("https://mainnet.base.org/**", async (route) => {
    const body = route.request().postDataJSON();
    await route.fulfill({ json: Array.isArray(body) ? body.map(net.rpc) : net.rpc(body) });
  });
  const cors = { "access-control-allow-origin": "*", "access-control-allow-headers": "*" };
  await page.route(`${RELAY}/**`, async (route) => {
    const url = new URL(route.request().url());
    if (route.request().method() === "OPTIONS") return route.fulfill({ status: 204, headers: cors });
    let json;
    if (url.pathname.endsWith("/v1/attestation")) json = enclave.attestation(url.searchParams.get("nonce"));
    else if (url.pathname.endsWith("/v1/quote")) json = await enclave.quote();
    else json = await enclave.infer(route.request().postDataJSON());
    await route.fulfill({ json, headers: cors });
  });
  const signed = [];
  await page.exposeFunction("walletRequest", async ({ method, params }) => {
    if (method === "eth_signTypedData_v4") signed.push(params[1]);
    if (method === "eth_requestAccounts" || method === "eth_accounts") return [buyer.address];
    if (method === "eth_chainId") return "0x2105";
    if (method === "eth_signTypedData_v4") {
      const { domain, types, message } = JSON.parse(params[1]);
      delete types.EIP712Domain;
      return buyer.signTypedData(domain, types, message);
    }
    return net.rpc({ id: 1, method, params }).result;
  });
  await page.addInitScript(() => {
    window.ethereum = { request: (a) => window.walletRequest(a), on() {} };
  });
  await page.goto(origin);
  await page.waitForFunction(() => !document.querySelector("#w3-attest-client-pk").textContent.includes("Generating"));
  return { page, ctx, enclave, net, problems, external, signed };
}

const text = (page, sel) => page.locator(sel).innerText();
const until = (page, sel, re) =>
  page.waitForFunction(([s, r]) => new RegExp(r).test(document.querySelector(s).innerText), [sel, re.source], { timeout: 15000 });
const badge = (page) => until(page, "#w3-attest-badge", /VERIFIED|MISMATCH|ERROR|BLOCKED|Verified|mismatch|fail|Block/i)
  .then(() => text(page, "#w3-attest-badge"));
const verify = async (page) => {
  await page.click("#w3-verify-btn");
  await page.waitForFunction(() => !/checking|not checked|verifying/i.test(document.querySelector("#w3-attest-badge").innerText), null, { timeout: 15000 });
  return text(page, "#w3-attest-badge");
};
const storageKey = `timp_web_channels_v1_${buyer.address.toLowerCase()}`;
const stored = (page) => page.evaluate((k) => JSON.parse(localStorage.getItem(k) || "[]"), storageKey);

/** `quote` changes the enclave's quote; `fund` changes the chain before the wallet connects. */
async function connected({ quote, fund, ...options } = {}) {
  const env = await openPage(options);
  if (quote) env.enclave.tamper = { quote };
  assert.match(await verify(env.page), /^Verified/i);
  const reader = await env.page.evaluate(() => JSON.parse(localStorage.getItem("timp_web_x25519_keypair_v1")).pk);
  env.net.add(hex32("c1"), env.enclave.meter.address, reader);
  fund?.(env.net.channels, env.net.add, env.enclave.meter.address, reader);
  await env.page.click("#w3-connect-btn");
  await until(env.page, "#w3-bal-chan-meta", /^of /);
  return env;
}

async function send(page) {
  await page.fill("#w3-chat-input", "hello");
  await page.click("#w3-send-btn");
  await until(page, "#w3-tx-status", /Send failed|Decrypted locally/);
  return text(page, "#w3-tx-status");
}

test("an amount below 0.0001 USDC is shown exactly, not as zero", async () => {
  const source = await readFile(join(SITE, "timp-web3-chat.js"), "utf-8");
  const formatUsdc = new Function(`return ${source.match(/^function formatUsdc[\s\S]*?^}/m)[0]}`)();
  assert.equal(formatUsdc(1n), "0.000001");
  assert.equal(formatUsdc(50n), "0.00005");
  assert.equal(formatUsdc(1_500_000n), "1.5000");
  assert.equal(formatUsdc(10n ** 24n + 1n, 2), "1000000000000000000.000001");
});

test("the page loads its libraries from itself, without errors", async () => {
  const { page, ctx, problems, external } = await openPage({ intel: true });
  await page.waitForTimeout(500);
  assert.deepEqual(external, []);
  assert.deepEqual(problems, []);
  assert.match(await page.locator('meta[http-equiv="Content-Security-Policy"]').getAttribute("content"), /script-src 'self' 'wasm-unsafe-eval';/);
  await ctx.close();
});

test("a quote that Intel did not sign is refused", async () => {
  const { page, ctx, problems } = await openPage({ intel: true });
  assert.doesNotMatch(await verify(page), /^Verified/i);
  assert.match(await text(page, "#w3-attest-note"), /Attestation failed|blocked/i);
  assert.ok(!problems.some((p) => /Content Security Policy/i.test(p)), problems.join("\n"));
  await ctx.close();
});

test("an enclave with new keys is verified from its hardware quote, with no pinned meter or TLS key", async () => {
  const { page, ctx } = await openPage();
  assert.match(await verify(page), /^Verified · Intel TDX$/i);
  assert.doesNotMatch(await text(page, "body"), /H200 CC · verified|nonce binding: MATCH/i);
  await ctx.close();
});

for (const [name, tamper] of [
  ["a TLS key that the hardware quote does not bind", { attestation: { tls_pubkey_sha256: hex32("ee") } }],
  ["an E2EE key that the hardware quote does not bind", { attestation: { e2ee_x25519_pubkey: hex32("ee") } }],
  ["a meter that the hardware quote does not bind", { attestation: { meter_address: PROVIDER } }],
  ["a /v1/quote with another E2EE key", { quote: { e2ee_x25519_pubkey: hex32("ee") } }],
  ["a /v1/quote with another meter", { quote: { meter: PROVIDER } }],
]) {
  test(`refuses ${name}`, async () => {
    const env = await openPage();
    env.enclave.tamper = tamper;
    assert.doesNotMatch(await verify(env.page), /^Verified/i);
    await env.ctx.close();
  });
}

test("the charge shown comes from the meter-signed receipt", async () => {
  const { page, ctx } = await connected();
  await send(page);
  assert.match(await text(page, "#w3-chat-log"), /sealed reply/);
  assert.match(await text(page, "#w3-chat-log"), /150 µUSDC/); // 100*0.3 + 100*1.2
  assert.equal((await stored(page))[0].localSpentMicro, 150);
  await ctx.close();
});

for (const [name, tamper, expected] of [
  ["a receipt whose counters were changed", { counters: { uncached: 1, cached: 0, visible: 1, reasoning: 0 } }, /not signed by the verified/],
  ["an answer sealed as a request (reflection)", { answerType: "request" }, /not a response/],
]) {
  test(`refuses ${name}, and keeps the paid job reserved`, async () => {
    const env = await connected();
    env.enclave.tamper = tamper;
    assert.match(await send(env.page), expected);
    assert.doesNotMatch(await text(env.page, "#w3-chat-log"), /sealed reply/);
    const pending = await env.page.evaluate(() => Object.keys(localStorage).filter((k) => k.startsWith("timp_web_pending_v1_")));
    assert.equal(pending.length, 1);
    await env.ctx.close();
  });
}

test("after an enclave restart the old channel is not used and no new voucher goes to it", async () => {
  const { page, ctx, enclave } = await connected();
  enclave.restart();
  assert.match(await send(page), /Open a Base Mainnet USDC channel first/);
  await until(page, "#w3-bal-chan-meta", /restarted/);
  assert.equal((await stored(page)).length, 1, "the channel ID is kept for reclaiming");
  await ctx.close();
});

test("channels are merged across tabs and rebuilt from Funded events", async () => {
  const context = await browser.newContext();
  const a = await connected({ context });
  const b = await openPage({ context });
  Object.assign(b.enclave, a.enclave); // the same enclave, seen from a second tab
  assert.match(await verify(b.page), /^Verified/i);
  b.net.channels.set(hex32("c2"), { ...a.net.channels.get(hex32("c1")), block: 73_029_950 });
  await b.page.click("#w3-connect-btn");
  await until(b.page, "#w3-bal-chan-meta", /^of /);
  await b.page.waitForFunction(([k]) => JSON.parse(localStorage.getItem(k) || "[]").length === 2, [storageKey]);
  await send(a.page); // the first tab still holds only its own channel in memory, and saves it
  assert.deepEqual((await stored(a.page)).map((c) => c.id).sort(), [hex32("c1"), hex32("c2")]);
  await context.close();
});

test("a nearly empty first channel is passed over for one that can pay", async () => {
  const { page, ctx } = await connected({
    fund: (channels, add, meter, reader) => {
      channels.get(hex32("c1")).deposited = 10n;
      add(hex32("c2"), meter, reader, 73_023_901);
    },
  });
  await page.waitForFunction(([k]) => JSON.parse(localStorage.getItem(k) || "[]").length === 2, [storageKey]);
  assert.match(await send(page), /Decrypted locally/);
  assert.equal((await stored(page)).find((c) => c.id === hex32("c2")).localSpentMicro, 150);
  await ctx.close();
});

// The shipped enclave keeps 300 seconds for the keeper, and the model may work for 120.
for (const [left, expected, signatures] of [
  [415, /about to expire/, 0],
  [500, /Decrypted locally/, 1],
]) {
  test(`a channel that ends in ${left} seconds ${signatures ? "is used" : "is refused before the wallet is asked"}`, async () => {
    const env = await connected({ quote: { min_margin_seconds: 300 } });
    env.net.channels.get(hex32("c1")).deadline = Math.floor(Date.now() / 1000) + left;
    await env.page.click("#w3-connect-btn"); // reads the channel again
    await env.page.waitForFunction(() => !/1h|59m/.test(document.querySelector("#w3-bal-chan-meta").innerText));
    assert.match(await send(env.page), expected);
    assert.equal(env.signed.length, signatures);
    await env.ctx.close();
  });
}

// The same digest is asserted in the Python tests, so both sides hash the same bytes.
test("report_data matches the shared timp.attest.v2 test vector", async () => {
  const { page, ctx } = await openPage();
  const digest = await page.evaluate(async () => {
    const { computeReportData } = await import("./timp-web3-chat.js");
    const fill = (byte, n) => byte.repeat(n);
    return computeReportData("0x" + fill("11", 20), "0x" + fill("22", 32), "0x" + fill("33", 32), new Uint8Array(32).fill(0x44));
  });
  assert.equal(digest.replace(/^0x/, ""), "43abf030d0efd5f4a9a929461eb7852c9ea4d9feb85275ce6692f5b4b5f13f14");
  await ctx.close();
});
