import {
  AbiCoder,
  BrowserProvider,
  Contract,
  JsonRpcProvider,
  concat,
  formatEther,
  formatUnits,
  getAddress,
  getBytes,
  hexlify,
  keccak256,
  parseUnits,
  recoverAddress,
  toUtf8Bytes,
} from "https://esm.sh/ethers@6.13.5";
import _sodium from "https://esm.sh/libsodium-wrappers@0.7.15";

// ---------------------------------------------------------------------------
// Live Deployment & Pinned Hardware Constants (Base Mainnet + Phala H200)
// ---------------------------------------------------------------------------

const CONFIG = {
  chainId: 8453,
  chainIdHex: "0x2105",
  chainName: "Base",
  rpcUrl: "https://mainnet.base.org",
  explorerUrl: "https://basescan.org",
  usdcAddress: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
  contractAddress: "0x6da15Ff27118f7504641DaB20c2100C32E529963",
  defaultEnclaveUrl:
    "https://timp-sepolia-faucet.vercel.app/relay",
  directEnclaveUrl:
    "https://536e8313ae69369f7a81b091726fb51cc9e44172-8788s.dstack-pha1-use1.phala.network",
  defaultProxyUrl: "http://127.0.0.1:8787",
  defaultProxyToken: "timp-local",
  defaultModel: "Jaython/Qwen4-35B-A3B-FP8-Uncensored",
  defaultMeter: "0x9355166e067b85b745e66006Ec11B1FBE63e1b7D",
  defaultProvider: "0xABF213a288Db79dE020794aE4b56ce7A39E64dC9",
  defaultRates: [300000, 60000, 1200000, 1200000],
  pinnedMrtd:
    "83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97",
  // Filled in from the live enclave by protocol/scripts/apply_mainnet_pins.py.
  // An empty value never matches, so the page stays unverified until then.
  pinnedRtmr0:
    "",
  pinnedRtmr1:
    "",
  pinnedRtmr2:
    "",
  pinnedRtmr3:
    "16801d1875f2ee712b730f926fc43751a67222ebae2f68b1050021224661c25234392b0bde87ca6a3a1a806289ec60f4",
  pinnedTlsSpkiSha256:
    "0x636781c7e0f758048db932a0cd74b93761c85d134909338bfbcdba4303b77629",
  rateDenominator: 1_000_000,
  e2eePrefix: "TIMP-E2EE-v1:",
  deliveryFrame: "InferenceDeliveryV1/",
  jobCommitmentDomain: "TIMP/JobCommitment/v1\x00",
  fixedV2Magic: [0x54, 0x49, 0x4d, 0x50, 0x02], // "TIMP\x02"
};

const ERC20_ABI = [
  "function balanceOf(address owner) view returns (uint256)",
  "function allowance(address owner, address spender) view returns (uint256)",
  "function approve(address spender, uint256 value) returns (bool)",
];

const DELIVERY_CHANNEL_ABI = [
  "function open(bytes32 salt, tuple(address provider, address meter, bytes32 reader, uint64 deadline, uint32[4] rates, uint8 authMode) terms, uint128 deposit) returns (bytes32 channel)",
  "function state(bytes32 channel) view returns (tuple(tuple(address provider, address meter, bytes32 reader, uint64 deadline, uint32[4] rates, uint8 authMode) terms, address buyer, uint128 deposited, uint128 spent, bool closed))",
  "function credit(address account) view returns (uint256)",
  "function close(bytes32 channel)",
  "function withdraw()",
  "function channelFor(address buyer, bytes32 salt, tuple(address provider, address meter, bytes32 reader, uint64 deadline, uint32[4] rates, uint8 authMode) terms, uint128 deposit) view returns (bytes32)",
];

const STORAGE_KEYS = {
  x25519: "timp_web_x25519_keypair_v1",
  channelsPrefix: "timp_web_channels_v1_",
  chatHistory: "timp_web_chat_history_v1",
  mode: "timp_web_mode_v1",
  endpoint: "timp_web_endpoint_v1",
};

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------

let sodium = null;
const readProvider = new JsonRpcProvider(CONFIG.rpcUrl, CONFIG.chainId);
const readUsdc = new Contract(CONFIG.usdcAddress, ERC20_ABI, readProvider);
const readChannel = new Contract(CONFIG.contractAddress, DELIVERY_CHANNEL_ABI, readProvider);
const abiCoder = AbiCoder.defaultAbiCoder();

const state = {
  mode: localStorage.getItem(STORAGE_KEYS.mode) || "direct", // "direct" | "proxy"
  endpoint: localStorage.getItem(STORAGE_KEYS.endpoint) || CONFIG.defaultEnclaveUrl,
  proxyToken: CONFIG.defaultProxyToken,
  walletAddress: null,
  walletChainId: null,
  browserProvider: null,
  signer: null,
  ethBalance: 0n,
  usdcBalance: 0n,
  creditBalance: 0n,
  channels: [], // [{ id, deposited, spent, deadline, closed, reader, localSpentMicro }]
  activeChannelId: null,
  keypair: null, // { publicKey: Uint8Array, privateKey: Uint8Array, pubHex: string }
  quote: null,
  attestation: null,
  attestationStatus: "idle", // "idle" | "checking" | "verified" | "mismatch" | "blocked" | "error"
  attestationMessage: "",
  enclaveE2eePkHex: null,
  sending: false,
  messages: [], // [{ role, content, reasoning?, meta? }]
};

// ---------------------------------------------------------------------------
// Utility & Cryptographic Primitives (Byte-for-Byte Match with protocol/timp)
// ---------------------------------------------------------------------------

function bytesToHex(bytes, withPrefix = true) {
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return withPrefix ? "0x" + out : out;
}

function hexToBytes(hex) {
  const clean = String(hex || "").trim().replace(/^0x/i, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) {
    throw new Error("Invalid hex string");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function b64uEncode(bytes) {
  let bin = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    bin += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function b64uDecode(str) {
  const norm = String(str).trim().replace(/-/g, "+").replace(/_/g, "/");
  const pad = "=".repeat((4 - (norm.length % 4)) % 4);
  const bin = atob(norm + pad);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concatBytes(...arrays) {
  const total = arrays.reduce((acc, a) => acc + a.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const a of arrays) {
    out.set(a, offset);
    offset += a.length;
  }
  return out;
}

function shortHex(hex, head = 10, tail = 6) {
  if (!hex || hex.length <= head + tail + 2) return hex || "—";
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

function formatUsdc(microBigInt, decimals = 4) {
  const num = Number(formatUnits(microBigInt, 6));
  if (!Number.isFinite(num)) return "0.0000";
  return num.toFixed(decimals);
}

function formatDuration(seconds) {
  if (seconds <= 0) return "Expired";
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = seconds % 60;
  if (h > 0) return `${h}h ${m}m left`;
  if (m > 0) return `${m}m ${s}s left`;
  return `${s}s left`;
}

/**
 * Canonical compact JSON serializer matching Python's
 * `json.dumps(obj, sort_keys=True, separators=(",", ":"))`,
 * with explicit float formatting for keys where Python emits `0.0` instead of `0`.
 */
function canonicalJson(value, floatKeys = null) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return String(value);
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) {
    return "[" + value.map((item) => canonicalJson(item, floatKeys)).join(",") + "]";
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    const parts = keys.map((k) => {
      const v = value[k];
      let rendered;
      if (floatKeys && floatKeys.has(k) && typeof v === "number") {
        rendered = Number.isInteger(v) ? `${v}.0` : String(v);
      } else {
        rendered = canonicalJson(v, floatKeys);
      }
      return `${JSON.stringify(k)}:${rendered}`;
    });
    return "{" + parts.join(",") + "}";
  }
  throw new Error(`Unsupported JSON value type: ${typeof value}`);
}

async function sha256Bytes(bytes) {
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return new Uint8Array(digest);
}

function ensureLocalKeypair() {
  if (state.keypair) return state.keypair;
  const saved = localStorage.getItem(STORAGE_KEYS.x25519);
  if (saved) {
    try {
      const parsed = JSON.parse(saved);
      const pk = hexToBytes(parsed.pk);
      const sk = hexToBytes(parsed.sk);
      if (pk.length === 32 && sk.length === 32) {
        state.keypair = { publicKey: pk, privateKey: sk, pubHex: bytesToHex(pk, true) };
        return state.keypair;
      }
    } catch {
      // regenerate below
    }
  }
  const kp = sodium.crypto_box_keypair();
  const pubHex = bytesToHex(kp.publicKey, true);
  localStorage.setItem(
    STORAGE_KEYS.x25519,
    JSON.stringify({ pk: pubHex, sk: bytesToHex(kp.privateKey, true) })
  );
  state.keypair = { publicKey: kp.publicKey, privateKey: kp.privateKey, pubHex };
  return state.keypair;
}

// ---------------------------------------------------------------------------
// TIMP-E2EE-v1 (matches protocol/timp/e2ee.py)
// ---------------------------------------------------------------------------

function sealE2EERequest({ enclavePubHex, clientKeypair, messages, temperature, maxTokens }) {
  const encPub = hexToBytes(enclavePubHex);
  if (encPub.length !== 32) throw new Error("Enclave E2EE X25519 public key must be 32 bytes");

  const ridBytes = sodium.randombytes_buf(16);
  const rid = bytesToHex(ridBytes, false);
  const inner = {
    v: 1,
    rid,
    messages: messages.map((m) => ({ role: m.role, content: m.content })),
  };
  if (temperature !== undefined && temperature !== null) inner.temperature = Number(temperature);
  if (maxTokens !== undefined && maxTokens !== null) inner.max_tokens = Number(maxTokens);

  const plaintext = toUtf8Bytes(canonicalJson(inner, new Set(["temperature"])));
  const nonce = sodium.randombytes_buf(sodium.crypto_box_NONCEBYTES);
  const ciphertext = sodium.crypto_box_easy(plaintext, nonce, encPub, clientKeypair.privateKey);
  const sealed = concatBytes(nonce, ciphertext);

  const envelope = {
    v: 1,
    cpk: clientKeypair.pubHex,
    ct: b64uEncode(sealed),
  };
  const token = CONFIG.e2eePrefix + b64uEncode(toUtf8Bytes(JSON.stringify(envelope)));
  return {
    rid,
    wireMessages: [{ role: "user", content: token }],
  };
}

function openE2EEPayload({ clientKeypair, expectedEnclavePubHex, wireText, expectedRid }) {
  const trimmed = String(wireText || "").trim();
  if (!trimmed.startsWith(CONFIG.e2eePrefix)) {
    throw new Error("Response is not a TIMP-E2EE-v1 envelope");
  }
  const encoded = trimmed.slice(CONFIG.e2eePrefix.length);
  const envelope = JSON.parse(new TextDecoder().decode(b64uDecode(encoded)));
  if (envelope.v !== 1) throw new Error(`Unsupported TIMP-E2EE version: ${envelope.v}`);

  const expectedPub = hexToBytes(expectedEnclavePubHex);
  const senderPub = hexToBytes(envelope.epk);
  if (
    senderPub.length !== 32 ||
    bytesToHex(senderPub, false).toLowerCase() !== bytesToHex(expectedPub, false).toLowerCase()
  ) {
    throw new Error("TIMP-E2EE enclave public key mismatch");
  }

  const sealed = b64uDecode(envelope.ct);
  const nonceLen = sodium.crypto_box_NONCEBYTES;
  if (sealed.length <= nonceLen) throw new Error("TIMP-E2EE ciphertext truncated");
  const nonce = sealed.subarray(0, nonceLen);
  const ct = sealed.subarray(nonceLen);
  const plaintext = sodium.crypto_box_open_easy(ct, nonce, expectedPub, clientKeypair.privateKey);
  const opened = JSON.parse(new TextDecoder().decode(plaintext));
  if (expectedRid && opened.rid !== expectedRid) {
    throw new Error(`TIMP-E2EE request_id mismatch (expected ${expectedRid}, got ${opened.rid})`);
  }
  return opened;
}

// ---------------------------------------------------------------------------
// TIMP Delivery Decryption & Job Commitment (matches wire.py & execution_evidence.py)
// ---------------------------------------------------------------------------

function decryptDelivery({ encryptedHex, releaseKeyHex, channelHex, jobHex, clientKeypair }) {
  const encrypted = hexToBytes(encryptedHex);
  const releaseKey = hexToBytes(releaseKeyHex);
  const channelBytes = hexToBytes(channelHex);
  const jobBytes = hexToBytes(jobHex);

  const aad = concatBytes(
    toUtf8Bytes(CONFIG.deliveryFrame),
    channelBytes,
    jobBytes,
    clientKeypair.publicKey
  );
  const nonce = encrypted.subarray(0, 24);
  const ct = encrypted.subarray(24);
  const inner = sodium.crypto_aead_xchacha20poly1305_ietf_decrypt(null, ct, aad, nonce, releaseKey);
  const opened = sodium.crypto_box_seal_open(inner, clientKeypair.publicKey, clientKeypair.privateKey);

  // Verify AAD prefix
  if (opened.length < aad.length) throw new Error("Decrypted delivery shorter than AAD");
  for (let i = 0; i < aad.length; i++) {
    if (opened[i] !== aad[i]) throw new Error("Delivery AAD frame mismatch");
  }
  const payloadBytes = opened.subarray(aad.length);

  // Support both fixed v2 frame ("TIMP\x02" + 4-byte length) and v1 JSON
  let jsonBytes = payloadBytes;
  const isV2 =
    payloadBytes.length >= 9 &&
    CONFIG.fixedV2Magic.every((b, idx) => payloadBytes[idx] === b);
  if (isV2) {
    const view = new DataView(payloadBytes.buffer, payloadBytes.byteOffset + 5, 4);
    const stmtLen = view.getUint32(0, false);
    jsonBytes = payloadBytes.subarray(9, 9 + stmtLen);
  }

  const parsed = JSON.parse(new TextDecoder().decode(jsonBytes));
  if (parsed && parsed.format === "TIMPExecutionEvidenceV1" && parsed.statement?.result) {
    return {
      result: parsed.statement.result,
      statement: parsed.statement,
    };
  }
  return { result: parsed, statement: null };
}

async function computeBoundJobId({
  requestSaltHex,
  model,
  wireMessages,
  maxTokens,
  temperature,
  executionProfile,
}) {
  const policyObj = {
    cache_salt: null,
    max_tokens: Number(maxTokens),
    model: String(model),
    temperature: temperature !== null && temperature !== undefined ? Number(temperature) : null,
  };
  const policyBytes = toUtf8Bytes(canonicalJson(policyObj, new Set(["temperature"])));
  const promptBytes = toUtf8Bytes(canonicalJson(wireMessages));

  const encoded = abiCoder.encode(
    ["bytes32", "bytes", "bytes"],
    [requestSaltHex, policyBytes, promptBytes]
  );
  const requestJobHex = keccak256(encoded);

  if (!executionProfile) {
    return requestJobHex;
  }

  const normSettingsObj = {
    max_tokens: Number(maxTokens),
    parallel_tool_calls: false,
    temperature: Number(temperature),
    tool_choice: "none",
    tools: null,
  };
  const settingsJson = canonicalJson(normSettingsObj, new Set(["temperature"]));
  const settingsIdBytes = await sha256Bytes(toUtf8Bytes(settingsJson));

  const commitmentInput = concat([
    toUtf8Bytes(CONFIG.jobCommitmentDomain),
    getBytes(requestJobHex),
    getBytes(executionProfile.model_id),
    getBytes(executionProfile.runtime_id),
    settingsIdBytes,
    getBytes(executionProfile.policy_id),
  ]);
  return keccak256(commitmentInput);
}

function estimatePromptTokens(messages) {
  // Mirrors wire.estimate_prompt_tokens upper bound
  let total = 32;
  for (const m of messages) {
    const jsonBytes = toUtf8Bytes(JSON.stringify(m)).length;
    total += jsonBytes + 32;
  }
  return total;
}

function computeWorstCaseCeiling(messages, maxTokens, rates) {
  const promptEst = Math.max(1, estimatePromptTokens(messages)) + 32;
  const maxInRate = Math.max(rates[0], rates[1]);
  const maxOutRate = Math.max(rates[2], rates[3]);
  const numerator = promptEst * maxInRate + (maxTokens + 8) * maxOutRate;
  return Math.max(1, Math.ceil(numerator / CONFIG.rateDenominator));
}

// ---------------------------------------------------------------------------
// Intel TDX DCAP Quote Parser (matches protocol/timp/registry.py)
// ---------------------------------------------------------------------------

const REGISTERS = ["mrtd", "rtmr0", "rtmr1", "rtmr2", "rtmr3"];
const pinnedRegister = (r) => String(CONFIG[`pinned${r[0].toUpperCase()}${r.slice(1)}`] || "").toLowerCase();

/** Compare each register with its pin. `observed` maps a register to a hex string or list of them. */
function matchRegisters(observed) {
  return Object.fromEntries(
    REGISTERS.map((r) => {
      const values = [observed?.[r] ?? []].flat().map((v) => String(v).replace(/^0x/, "").toLowerCase());
      const pin = pinnedRegister(r);
      return [r, { value: values.join(", "), match: pin !== "" && values.length === 1 && values[0] === pin }];
    })
  );
}

/**
 * The E2EE key is not inside the TDX quote. The enclave's attested meter key signs the whole
 * /v1/quote body, so checking that signature stops a relay from swapping in its own key.
 */
function assertQuoteSignedByMeter(quote) {
  const { quote_digest, quote_sig, attestation, ...body } = quote;
  const digest = keccak256(concat([toUtf8Bytes("TIMPQuoteV1/"), toUtf8Bytes(canonicalJson(body))]));
  if (!quote_sig || recoverAddress(digest, quote_sig) !== getAddress(CONFIG.defaultMeter)) {
    throw new Error("Quote is not signed by the pinned enclave meter key");
  }
}

/**
 * Check that Intel hardware signed this quote: certificate chain to Intel's root, quoting enclave,
 * revocation and patch level. Without this, a relay could invent a quote with the right values.
 */
async function assertQuoteSignedByIntel(quoteBytes, nowSecs = Math.floor(Date.now() / 1000), collateral = null) {
  let qvl;
  try {
    const mod = await import("https://esm.sh/@phala/dcap-qvl@0.7.5");
    qvl = mod.default ?? mod;
    collateral ??= await qvl.getCollateral(qvl.PHALA_PCCS_URL, quoteBytes);
  } catch (err) {
    throw new Error(`Intel certificates are unavailable, try again (${err.message.replace(/failed to fetch/i, "no response")})`);
  }
  const { status } = await qvl.verify(quoteBytes, collateral, nowSecs);
  if (status !== "UpToDate") throw new Error(`Intel reports this hardware as ${status}`);
}

function parseTdxQuoteMeasurements(tdxQuoteHex) {
  const quote = hexToBytes(tdxQuoteHex);
  if (quote.length < 48) {
    throw new Error(`TDX quote too short (${quote.length} bytes)`);
  }
  const view = new DataView(quote.buffer, quote.byteOffset, quote.byteLength);
  const version = view.getUint16(0, true);
  const teeType = view.getUint32(4, true);
  if (version !== 4 && version !== 5) {
    throw new Error(`Unsupported TDX quote version ${version}`);
  }
  if (teeType !== 0x00000081) {
    throw new Error(`Unexpected TEE type 0x${teeType.toString(16)}`);
  }
  let bodyOffset = 48;
  let bodySize = 584;
  if (version === 5) {
    if (quote.length < 54) throw new Error("TDX v5 quote truncated");
    const bodyType = view.getUint16(48, true);
    bodySize = view.getUint32(50, true);
    if ((bodyType !== 2 && bodyType !== 3) || bodySize < 584) {
      throw new Error(`Unsupported TDX v5 body_type=${bodyType}`);
    }
    bodyOffset = 54;
  }
  if (quote.length < bodyOffset + bodySize) {
    throw new Error("TDX quote truncated before end of report body");
  }
  const body = quote.subarray(bodyOffset, bodyOffset + bodySize);
  return {
    version,
    mrtd: bytesToHex(body.subarray(136, 184), false),
    rtmr0: bytesToHex(body.subarray(328, 376), false),
    rtmr1: bytesToHex(body.subarray(376, 424), false),
    rtmr2: bytesToHex(body.subarray(424, 472), false),
    rtmr3: bytesToHex(body.subarray(472, 520), false),
    reportData32: bytesToHex(body.subarray(520, 552), false),
  };
}

// ---------------------------------------------------------------------------
// Local Storage Persistence
// ---------------------------------------------------------------------------

function loadStoredChannels(address) {
  if (!address) return [];
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.channelsPrefix + address.toLowerCase());
    const list = JSON.parse(raw || "[]");
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

function saveStoredChannels(address, channels) {
  if (!address) return;
  const compact = channels.map((c) => ({
    id: c.id,
    localSpentMicro: Number(c.localSpentMicro || 0),
  }));
  localStorage.setItem(STORAGE_KEYS.channelsPrefix + address.toLowerCase(), JSON.stringify(compact));
}

function loadChatHistory() {
  try {
    const raw = localStorage.getItem(STORAGE_KEYS.chatHistory);
    const list = JSON.parse(raw || "[]");
    return Array.isArray(list) ? list : [];
  } catch {
    return [];
  }
}

function saveChatHistory() {
  localStorage.setItem(STORAGE_KEYS.chatHistory, JSON.stringify(state.messages.slice(-40)));
}

// ---------------------------------------------------------------------------
// DOM Helpers & UI Rendering
// ---------------------------------------------------------------------------

const $ = (id) => document.getElementById(id);

function setTxStatus(html, tone = "info") {
  const el = $("w3-tx-status");
  if (!el) return;
  if (!html) {
    el.hidden = true;
    el.innerHTML = "";
    return;
  }
  el.hidden = false;
  el.className = `w3-status w3-status-${tone}`;
  el.innerHTML = html;
}

function renderAll() {
  renderModeControls();
  renderAttestation();
  renderWallet();
  renderMessages();
}

function renderModeControls() {
  const directBtn = $("w3-mode-direct");
  const proxyBtn = $("w3-mode-proxy");
  const urlInput = $("w3-endpoint-url");
  if (directBtn && proxyBtn) {
    directBtn.setAttribute("aria-pressed", String(state.mode === "direct"));
    proxyBtn.setAttribute("aria-pressed", String(state.mode === "proxy"));
  }
  if (urlInput && document.activeElement !== urlInput) {
    urlInput.value = state.endpoint;
  }
  const modelEl = $("w3-chat-model");
  if (modelEl) {
    modelEl.textContent = state.quote?.model_id || CONFIG.defaultModel;
  }
}

function renderAttestation() {
  const badge = $("w3-attest-badge");
  const note = $("w3-attest-note");
  const e2eeEl = $("w3-attest-e2ee");
  const gpuEl = $("w3-attest-gpu");
  const clientPkEl = $("w3-attest-client-pk");

  if (clientPkEl && state.keypair) {
    clientPkEl.textContent = state.keypair.pubHex;
  }

  const badgeMap = {
    idle: ["Not checked", "w3-badge-muted"],
    checking: ["Verifying hardware…", "w3-badge-warn"],
    verified: ["Verified · Intel TDX + H200 CC", "w3-badge-ok"],
    mismatch: ["Measurement mismatch", "w3-badge-err"],
    blocked: ["Browser blocked (TLS / CORS)", "w3-badge-warn"],
    error: ["Unreachable", "w3-badge-err"],
  };
  const [label, cls] = badgeMap[state.attestationStatus] || badgeMap.idle;
  if (badge) {
    badge.textContent = label;
    badge.className = `w3-badge ${cls}`;
  }

  if (note) {
    if (state.attestationStatus === "blocked") {
      const cleanUrl = state.endpoint.replace(/\/+$/, "");
      note.hidden = false;
      note.className = "w3-status w3-status-warn";
      note.innerHTML = `
        <strong>Direct browser fetch was blocked by TLS or CORS.</strong>
        The live Phala H200 enclave terminates TLS inside the TDX guest with an enclave-generated self-signed certificate (pinned via <code>tls_pubkey_sha256</code>), and older enclave builds may not send <code>Access-Control-Allow-Origin</code> headers.
        <div class="w3-inline-actions">
          <button type="button" class="w3-btn w3-btn-sm" id="w3-switch-proxy-btn">Switch to Local Proxy (127.0.0.1:8787)</button>
          <a class="w3-btn w3-btn-sm w3-btn-ghost" href="${cleanUrl}/healthz" target="_blank" rel="noreferrer">Open enclave /healthz &rarr;</a>
        </div>
        <div class="w3-micro">Run <code>~/.local/bin/timp-demo up</code> (see Setup below) to verify Intel TDX DCAP + SPKI locally and chat from this page with zero cert warnings.</div>
      `;
      const sw = $("w3-switch-proxy-btn");
      if (sw) {
        sw.addEventListener("click", () => {
          setMode("proxy");
          verifyEnclave();
        });
      }
    } else if (state.attestationMessage) {
      note.hidden = false;
      const tone =
        state.attestationStatus === "verified"
          ? "ok"
          : state.attestationStatus === "mismatch" || state.attestationStatus === "error"
          ? "err"
          : "info";
      note.className = `w3-status w3-status-${tone}`;
      note.textContent = state.attestationMessage;
    } else {
      note.hidden = true;
    }
  }

  const a = state.attestation;
  for (const r of REGISTERS) {
    const el = $(`w3-attest-${r}`);
    if (!el) continue;
    const seen = a?.registers?.[r];
    el.textContent = seen?.value
      ? `${seen.value} (${seen.match ? "MATCH" : "MISMATCH"})`
      : `Pinned: ${pinnedRegister(r) || "not set"}`;
  }
  if (e2eeEl) {
    e2eeEl.textContent = state.enclaveE2eePkHex || "Awaiting /v1/quote…";
  }
  if (gpuEl) {
    if (a?.gpuSummary) {
      gpuEl.textContent = a.gpuSummary;
    } else {
      gpuEl.textContent = "Awaiting /v1/attestation…";
    }
  }
}

function getActiveChannel() {
  const now = Math.floor(Date.now() / 1000);
  const valid = state.channels.find(
    (c) =>
      !c.closed &&
      c.deadline > now + 90 &&
      c.deposited > c.spent &&
      (!state.keypair || c.reader.toLowerCase() === state.keypair.pubHex.toLowerCase())
  );
  return valid || null;
}

function getExpiredOpenChannels() {
  const now = Math.floor(Date.now() / 1000);
  return state.channels.filter((c) => !c.closed && c.deadline <= now && c.deposited > c.spent);
}

function renderWallet() {
  const connectBtn = $("w3-connect-btn");
  const netBadge = $("w3-net-badge");
  const ethEl = $("w3-bal-eth");
  const usdcEl = $("w3-bal-usdc");
  const chanEl = $("w3-bal-chan");
  const chanMetaEl = $("w3-bal-chan-meta");
  const credEl = $("w3-bal-credit");
  const depositBtn = $("w3-deposit-btn");
  const withdrawBtn = $("w3-withdraw-btn");
  const dripBtn = $("w3-drip-btn");

  if (connectBtn) {
    connectBtn.textContent = state.walletAddress
      ? shortHex(state.walletAddress, 6, 4)
      : "Connect Wallet";
  }

  if (netBadge) {
    if (!state.walletAddress) {
      netBadge.textContent = "Not connected";
      netBadge.className = "w3-badge w3-badge-muted";
    } else if (state.walletChainId === CONFIG.chainId) {
      netBadge.textContent = "Base · 8453";
      netBadge.className = "w3-badge w3-badge-ok";
    } else {
      netBadge.textContent = `Wrong network (${state.walletChainId})`;
      netBadge.className = "w3-badge w3-badge-warn";
    }
  }

  if (ethEl) {
    ethEl.textContent = state.walletAddress
      ? `${Number(formatEther(state.ethBalance)).toFixed(5)} ETH`
      : "—";
  }
  if (usdcEl) {
    usdcEl.textContent = state.walletAddress ? `${formatUsdc(state.usdcBalance, 4)} USDC` : "—";
  }

  const active = getActiveChannel();
  state.activeChannelId = active ? active.id : null;
  if (chanEl && chanMetaEl) {
    if (active) {
      const effectiveSpent =
        active.spent > BigInt(active.localSpentMicro || 0)
          ? active.spent
          : BigInt(active.localSpentMicro || 0);
      const remaining = active.deposited > effectiveSpent ? active.deposited - effectiveSpent : 0n;
      const secs = active.deadline - Math.floor(Date.now() / 1000);
      chanEl.textContent = `${formatUsdc(remaining, 4)} USDC`;
      chanMetaEl.textContent = `of ${formatUsdc(active.deposited, 2)} · ${formatDuration(secs)}`;
    } else {
      chanEl.textContent = state.walletAddress ? "0.0000 USDC" : "—";
      chanMetaEl.textContent = state.walletAddress ? "No active channel" : "Connect wallet";
    }
  }

  const expired = getExpiredOpenChannels();
  const reclaimableTotal =
    state.creditBalance +
    expired.reduce((sum, c) => sum + (c.deposited > c.spent ? c.deposited - c.spent : 0n), 0n);

  if (credEl) {
    credEl.textContent = state.walletAddress ? `${formatUsdc(reclaimableTotal, 4)} USDC` : "—";
  }

  const onBaseMainnet = Boolean(state.walletAddress && state.walletChainId === CONFIG.chainId);
  if (depositBtn) depositBtn.disabled = !onBaseMainnet;
  if (withdrawBtn) {
    withdrawBtn.disabled = !onBaseMainnet || reclaimableTotal === 0n;
    withdrawBtn.textContent =
      expired.length > 0
        ? `Close ${expired.length} Expired & Withdraw`
        : "Withdraw Credit to Wallet";
  }
  if (dripBtn) {
    dripBtn.disabled = !state.walletAddress;
  }

  const sendBtn = $("w3-send-btn");
  if (sendBtn) {
    sendBtn.disabled = state.sending;
    sendBtn.textContent = state.sending ? "Encrypting & Waiting…" : "Encrypt & Send";
  }
}

function escapeHtml(str) {
  return String(str)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function renderMessages() {
  const list = $("w3-chat-log");
  if (!list) return;
  if (!state.messages.length) {
    list.innerHTML = `
      <div class="w3-empty">
        <strong>Zero-knowledge to the host &amp; proxy.</strong>
        <p>Prompts are encrypted in your browser with <code>TIMP-E2EE-v1</code> (NaCl Box X25519 + XSalsa20-Poly1305) to the enclave's attested public key. Chat history stays strictly in your browser.</p>
      </div>
    `;
    return;
  }

  list.innerHTML = state.messages
    .map((m) => {
      const roleClass = m.role === "user" ? "w3-msg-user" : "w3-msg-assistant";
      const roleLabel = m.role === "user" ? "You (encrypted client-side)" : "Qwen4-35B · H200 Enclave";
      let reasoningHtml = "";
      if (m.reasoning) {
        reasoningHtml = `
          <details class="w3-reasoning">
            <summary>Model reasoning (decrypted locally)</summary>
            <div class="w3-msg-body">${escapeHtml(m.reasoning)}</div>
          </details>
        `;
      }
      let metaHtml = "";
      if (m.meta) {
        const parts = [];
        if (m.meta.e2ee) parts.push("E2EE Verified");
        if (m.meta.tokens) parts.push(m.meta.tokens);
        if (m.meta.cost) parts.push(m.meta.cost);
        if (m.meta.job) parts.push(`job ${shortHex(m.meta.job, 8, 4)}`);
        if (parts.length) {
          metaHtml = `<div class="w3-msg-meta">${escapeHtml(parts.join(" · "))}</div>`;
        }
      }
      return `
        <article class="w3-msg ${roleClass}">
          <div class="w3-msg-head">${escapeHtml(roleLabel)}</div>
          ${reasoningHtml}
          <div class="w3-msg-body">${escapeHtml(m.content)}</div>
          ${metaHtml}
        </article>
      `;
    })
    .join("");
  list.scrollTop = list.scrollHeight;
}

// ---------------------------------------------------------------------------
// Enclave Verification (/v1/quote + /v1/attestation OR Local Proxy /timp/proof)
// ---------------------------------------------------------------------------

function setMode(mode) {
  state.mode = mode;
  state.endpoint = mode === "proxy" ? CONFIG.defaultProxyUrl : CONFIG.defaultEnclaveUrl;
  localStorage.setItem(STORAGE_KEYS.mode, state.mode);
  localStorage.setItem(STORAGE_KEYS.endpoint, state.endpoint);
  renderModeControls();
}

async function verifyEnclave() {
  state.attestationStatus = "checking";
  state.attestationMessage = "Fetching fresh hardware attestation quote…";
  renderAttestation();

  const baseUrl = state.endpoint.replace(/\/+$/, "");

  if (state.mode === "proxy") {
    try {
      const res = await fetch(`${baseUrl}/timp/proof`, {
        headers: { Authorization: `Bearer ${state.proxyToken}` },
      });
      if (!res.ok) throw new Error(`Proxy returned HTTP ${res.status}`);
      const proof = await res.json();
      // The proxy does the full Intel check itself. Confirm it enforces this page's pins, and
      // whether it has already verified this enclave (it does so on the first message).
      const registers = matchRegisters(proof.expected_measurements);
      const policyOk = REGISTERS.every((r) => registers[r].match);
      const enclaveUrl = CONFIG.directEnclaveUrl.replace(/\/+$/, "");
      const seen = (proof.pinned_providers || []).find((p) => p.url === enclaveUrl);
      const wrongTls =
        Boolean(seen) &&
        String(seen.tls_pubkey_sha256).toLowerCase() !== CONFIG.pinnedTlsSpkiSha256.toLowerCase();
      const checked = seen?.trust_level === "verified_dcap_v4";
      state.enclaveE2eePkHex = null;
      state.attestation = {
        registers,
        gpuSummary: "Checked by the local TIMP proxy",
      };
      state.attestationStatus = !policyOk || wrongTls ? "mismatch" : checked ? "verified" : "idle";
      state.attestationMessage = !policyOk
        ? "The local proxy is not enforcing the measurements pinned by this page. Re-run setup to update it."
        : wrongTls
        ? "The local proxy connected to an enclave whose TLS key does not match this page's pin."
        : checked
          ? "Local proxy verified the Intel TDX quote, all five measurements and the TLS key."
          : "Local proxy connected. It verifies the enclave before sending your first message.";
      renderAttestation();
      return policyOk && !wrongTls;
    } catch (err) {
      state.attestationStatus = "error";
      state.attestationMessage = `Could not reach local proxy at ${baseUrl}. Start it with "~/.local/bin/timp-demo up" (ensure latest CLI with CORS). (${err.message})`;
      renderAttestation();
      return false;
    }
  }

  // Direct Enclave Mode: /v1/quote + /v1/attestation?nonce=...
  try {
    const quoteRes = await fetch(`${baseUrl}/v1/quote`, { mode: "cors" });
    if (!quoteRes.ok) throw new Error(`/v1/quote returned HTTP ${quoteRes.status}`);
    const quote = await quoteRes.json();
    // Enforce pinned payment terms — never let an unverified relay redirect deposits.
    if (quote.provider && getAddress(quote.provider) !== getAddress(CONFIG.defaultProvider)) {
      throw new Error(`Quote provider (${quote.provider}) does not match pinned provider`);
    }
    if (quote.meter && getAddress(quote.meter) !== getAddress(CONFIG.defaultMeter)) {
      throw new Error(`Quote meter (${quote.meter}) does not match pinned meter`);
    }
    if (quote.contract && getAddress(quote.contract) !== getAddress(CONFIG.contractAddress)) {
      throw new Error(`Quote contract (${quote.contract}) does not match pinned DeliveryChannel`);
    }
    if (Array.isArray(quote.rates) && quote.rates.map(Number).join(",") !== CONFIG.defaultRates.join(",")) {
      throw new Error("Quote rates do not match pinned release rates");
    }
    assertQuoteSignedByMeter(quote);
    state.quote = quote;
    state.enclaveE2eePkHex = quote.e2ee_x25519_pubkey || null;

    const nonceBytes = sodium.randombytes_buf(32);
    const nonceHex = bytesToHex(nonceBytes, false);
    const attRes = await fetch(`${baseUrl}/v1/attestation?nonce=${nonceHex}`, { mode: "cors" });
    if (!attRes.ok) throw new Error(`/v1/attestation returned HTTP ${attRes.status}`);
    const att = await attRes.json();

    const parsed = parseTdxQuoteMeasurements(att.tdx_quote);
    await assertQuoteSignedByIntel(hexToBytes(att.tdx_quote));
    const registers = matchRegisters(parsed);

    // Independently compute expected report_data = sha256("timp.attest.v1\0" || pinnedMeter || pinnedSPKI || nonce)
    const domainBytes = new TextEncoder().encode("timp.attest.v1\x00");
    const meterBytes = getBytes(getAddress(CONFIG.defaultMeter));
    const spkiBytes = getBytes(CONFIG.pinnedTlsSpkiSha256);
    const preimage = new Uint8Array(domainBytes.length + meterBytes.length + spkiBytes.length + nonceBytes.length);
    preimage.set(domainBytes, 0);
    preimage.set(meterBytes, domainBytes.length);
    preimage.set(spkiBytes, domainBytes.length + meterBytes.length);
    preimage.set(nonceBytes, domainBytes.length + meterBytes.length + spkiBytes.length);
    const expectedReportDataHex = bytesToHex(
      new Uint8Array(await crypto.subtle.digest("SHA-256", preimage)),
      false
    ).toLowerCase();

    const reportDataMatch = parsed.reportData32.toLowerCase() === expectedReportDataHex;
    const gpuCollected = Boolean(att.gpu_evidence?.collected);
    const gpuNonce = String(att.gpu_evidence?.nonce || "").replace(/^0x/, "").toLowerCase();
    const gpuMatch = gpuCollected && gpuNonce === expectedReportDataHex;

    if (
      att.e2ee_x25519_pubkey &&
      state.enclaveE2eePkHex &&
      att.e2ee_x25519_pubkey.toLowerCase() !== state.enclaveE2eePkHex.toLowerCase()
    ) {
      throw new Error("Enclave E2EE key mismatch between /v1/quote and /v1/attestation");
    }

    state.attestation = {
      registers,
      reportDataMatch,
      gpuSummary: gpuCollected
        ? `Collected · TDX↔H200 nonce binding: ${gpuMatch ? "MATCH" : "MISMATCH"}`
        : "Not reported",
    };

    const allOk = REGISTERS.every((r) => registers[r].match) && reportDataMatch && gpuMatch;
    state.attestationStatus = allOk ? "verified" : "mismatch";
    state.attestationMessage = allOk
      ? "Intel's signature, all five measurements, the TLS key and the fresh H200 binding verified."
      : "Hardware quote measurements, nonce report_data binding, or H200 evidence did not match pinned values.";
    renderAttestation();
    renderModeControls();
    return allOk;
  } catch (err) {
    const isNetworkBlock =
      err instanceof TypeError || /failed to fetch|networkerror|load failed/i.test(err.message);
    state.attestationStatus = isNetworkBlock ? "blocked" : "error";
    state.attestationMessage = isNetworkBlock
      ? "Direct browser fetch blocked by self-signed enclave TLS or missing CORS headers."
      : `Attestation failed: ${err.message}`;
    renderAttestation();
    return false;
  }
}

// ---------------------------------------------------------------------------
// Web3 Wallet & Base Mainnet DeliveryChannel Operations
// ---------------------------------------------------------------------------

async function switchToBaseMainnet() {
  if (!window.ethereum) throw new Error("No browser wallet detected");
  try {
    await window.ethereum.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: CONFIG.chainIdHex }],
    });
  } catch (err) {
    if (err.code === 4902) {
      await window.ethereum.request({
        method: "wallet_addEthereumChain",
        params: [
          {
            chainId: CONFIG.chainIdHex,
            chainName: CONFIG.chainName,
            nativeCurrency: { name: "Ether", symbol: "ETH", decimals: 18 },
            rpcUrls: [CONFIG.rpcUrl],
            blockExplorerUrls: [CONFIG.explorerUrl],
          },
        ],
      });
    } else {
      throw err;
    }
  }
}

async function connectWallet() {
  if (!window.ethereum) {
    setTxStatus(
      'No EIP-1193 wallet found. Install <a href="https://metamask.io" target="_blank" rel="noreferrer">MetaMask</a>, <a href="https://rabby.io" target="_blank" rel="noreferrer">Rabby</a>, or <a href="https://www.coinbase.com/wallet" target="_blank" rel="noreferrer">Coinbase Wallet</a>.',
      "warn"
    );
    return;
  }
  try {
    setTxStatus("Connecting wallet…", "info");
    await window.ethereum.request({ method: "eth_requestAccounts" });
    state.browserProvider = new BrowserProvider(window.ethereum);
    let net = await state.browserProvider.getNetwork();
    if (Number(net.chainId) !== CONFIG.chainId) {
      setTxStatus("Switching wallet to Base Mainnet (8453)…", "info");
      await switchToBaseMainnet();
      state.browserProvider = new BrowserProvider(window.ethereum);
      net = await state.browserProvider.getNetwork();
    }
    state.signer = await state.browserProvider.getSigner();
    state.walletAddress = getAddress(await state.signer.getAddress());
    state.walletChainId = Number(net.chainId);
    setTxStatus(`Connected <code>${shortHex(state.walletAddress, 8, 6)}</code> on Base Mainnet.`, "ok");
    await refreshBalances();
  } catch (err) {
    setTxStatus(`Wallet connection cancelled or failed: ${escapeHtml(err.shortMessage || err.message)}`, "err");
  }
}

async function refreshBalances() {
  if (!state.walletAddress) {
    renderWallet();
    return;
  }
  try {
    const [ethBal, usdcBal, creditBal] = await Promise.all([
      readProvider.getBalance(state.walletAddress),
      readUsdc.balanceOf(state.walletAddress),
      readChannel.credit(state.walletAddress),
    ]);
    state.ethBalance = ethBal;
    state.usdcBalance = usdcBal;
    state.creditBalance = creditBal;

    const stored = loadStoredChannels(state.walletAddress);
    const updated = [];
    for (const item of stored) {
      try {
        const ch = await readChannel.state(item.id);
        if (ch.buyer && ch.buyer !== "0x0000000000000000000000000000000000000000") {
          updated.push({
            id: item.id,
            deposited: BigInt(ch.deposited),
            spent: BigInt(ch.spent),
            deadline: Number(ch.terms.deadline),
            closed: Boolean(ch.closed),
            reader: String(ch.terms.reader),
            localSpentMicro: Math.max(Number(ch.spent), Number(item.localSpentMicro || 0)),
          });
        } else {
          // The RPC node may not have seen the open yet. Keep the ID, or the deposit is lost.
          updated.push(item);
        }
      } catch {
        // Preserve stored channel on transient RPC failures so reclaim IDs are never lost.
        updated.push(item);
      }
    }
    state.channels = updated;
    saveStoredChannels(state.walletAddress, updated);
    renderWallet();
  } catch (err) {
    setTxStatus(`Failed to read Base balances: ${escapeHtml(err.message)}`, "warn");
  }
}

async function depositAndOpenChannel() {
  if (!state.signer || !state.walletAddress) {
    await connectWallet();
    if (!state.signer) return;
  }
  const amountStr = ($("w3-deposit-amount")?.value || "0.25").trim();
  const durationSec = Number($("w3-deposit-duration")?.value || "3600");
  let depositMicro;
  try {
    depositMicro = parseUnits(amountStr, 6);
    if (depositMicro <= 0n) throw new Error("Amount must be greater than 0");
  } catch {
    setTxStatus("Enter a valid positive USDC amount (e.g. 0.25).", "warn");
    return;
  }

  if (state.attestationStatus !== "verified") {
    setTxStatus("Verify hardware attestation first before depositing USDC.", "warn");
    return;
  }

  if (state.usdcBalance < depositMicro) {
    setTxStatus(
      `Insufficient Base Mainnet USDC (${formatUsdc(state.usdcBalance, 4)} USDC). Fund your wallet with Base USDC (<code>${CONFIG.usdcAddress}</code>) first.`,
      "warn"
    );
    return;
  }

  try {
    const kp = ensureLocalKeypair();
    const usdcWrite = new Contract(CONFIG.usdcAddress, ERC20_ABI, state.signer);
    const channelWrite = new Contract(CONFIG.contractAddress, DELIVERY_CHANNEL_ABI, state.signer);

    const currentAllowance = await readUsdc.allowance(state.walletAddress, CONFIG.contractAddress);
    if (currentAllowance < depositMicro) {
      setTxStatus(`Step 1/2: Approve ${amountStr} USDC for DeliveryChannel in your wallet…`, "info");
      const approveTx = await usdcWrite.approve(CONFIG.contractAddress, depositMicro);
      setTxStatus(
        `Approval submitted: <a href="${CONFIG.explorerUrl}/tx/${approveTx.hash}" target="_blank" rel="noreferrer">${shortHex(approveTx.hash, 10, 6)}</a>. Waiting for confirmation…`,
        "info"
      );
      await approveTx.wait();
    }

    const saltHex = bytesToHex(sodium.randombytes_buf(32), true);
    const deadline = Math.floor(Date.now() / 1000) + durationSec;
    // Always open channels to the pinned mainnet provider, meter, and rates.
    const providerAddr = getAddress(CONFIG.defaultProvider);
    const meterAddr = getAddress(CONFIG.defaultMeter);
    const rates = CONFIG.defaultRates.map(Number);

    const terms = {
      provider: providerAddr,
      meter: meterAddr,
      reader: kp.pubHex,
      deadline: BigInt(deadline),
      rates,
      authMode: 0, // AUTH_EOA_ONLY
    };

    const channelId = await readChannel.channelFor(state.walletAddress, saltHex, terms, depositMicro);

    setTxStatus(`Step 2/2: Confirm openChannel (${amountStr} USDC) in your wallet…`, "info");
    const openTx = await channelWrite.open(saltHex, terms, depositMicro);
    // Save before waiting: the channel ID is the only way to use or reclaim this deposit.
    state.channels.unshift({
      id: channelId,
      deposited: depositMicro,
      spent: 0n,
      deadline,
      closed: false,
      reader: kp.pubHex,
      localSpentMicro: 0,
    });
    saveStoredChannels(state.walletAddress, state.channels);
    setTxStatus(
      `Opening channel: <a href="${CONFIG.explorerUrl}/tx/${openTx.hash}" target="_blank" rel="noreferrer">${shortHex(openTx.hash, 10, 6)}</a>. Waiting for confirmation…`,
      "info"
    );
    try {
      await openTx.wait();
    } catch (err) {
      if (err.receipt?.status === 0) {
        state.channels = state.channels.filter((c) => c.id !== channelId);
        saveStoredChannels(state.walletAddress, state.channels);
      }
      throw err;
    }
    await refreshBalances();

    setTxStatus(
      `Channel opened (<code>${shortHex(channelId, 10, 6)}</code>) with ${amountStr} USDC! Wait ~30s (15 Base confirmations) before your first prompt. <a href="${CONFIG.explorerUrl}/tx/${openTx.hash}" target="_blank" rel="noreferrer">View on BaseScan &rarr;</a>`,
      "ok"
    );
  } catch (err) {
    setTxStatus(`Deposit failed: ${escapeHtml(err.shortMessage || err.message)}`, "err");
  }
}

async function withdrawAndReclaim() {
  if (!state.signer || !state.walletAddress) return;
  try {
    const channelWrite = new Contract(CONFIG.contractAddress, DELIVERY_CHANNEL_ABI, state.signer);
    const expired = getExpiredOpenChannels();
    for (const ch of expired) {
      setTxStatus(`Closing expired channel <code>${shortHex(ch.id, 10, 6)}</code>…`, "info");
      const closeTx = await channelWrite.close(ch.id);
      await closeTx.wait();
    }
    await refreshBalances();

    if (state.creditBalance > 0n) {
      setTxStatus(`Withdrawing ${formatUsdc(state.creditBalance, 4)} USDC to your wallet…`, "info");
      const wTx = await channelWrite.withdraw();
      setTxStatus(
        `Withdrawal submitted: <a href="${CONFIG.explorerUrl}/tx/${wTx.hash}" target="_blank" rel="noreferrer">${shortHex(wTx.hash, 10, 6)}</a>…`,
        "info"
      );
      await wTx.wait();
      await refreshBalances();
      setTxStatus(
        `Withdrawn to wallet! <a href="${CONFIG.explorerUrl}/tx/${wTx.hash}" target="_blank" rel="noreferrer">View on BaseScan &rarr;</a>`,
        "ok"
      );
    } else {
      setTxStatus("No withdrawable credit yet. Active channels can be closed once their deadline passes.", "warn");
    }
  } catch (err) {
    setTxStatus(`Withdraw failed: ${escapeHtml(err.shortMessage || err.message)}`, "err");
  }
}

// ---------------------------------------------------------------------------
// Private Encrypted Chat Send Flow
// ---------------------------------------------------------------------------

async function sendChatMessage(promptText) {
  const cleanPrompt = promptText.trim();
  if (!cleanPrompt || state.sending) return;

  const maxTokens = Number($("w3-max-tokens")?.value || "512");
  const temperature = 0.7;
  const kp = ensureLocalKeypair();
  const baseUrl = state.endpoint.replace(/\/+$/, "");

  // Ensure attestation/quote is loaded first
  if (state.attestationStatus !== "verified") {
    const ok = await verifyEnclave();
    if (!ok) return;
  }

  state.sending = true;
  state.messages.push({ role: "user", content: cleanPrompt });
  saveChatHistory();
  renderMessages();
  renderWallet();

  const historyForModel = state.messages
    .filter((m) => m.role === "user" || m.role === "assistant")
    .slice(-12)
    .map((m) => ({ role: m.role, content: m.content }));

  try {
    if (state.mode === "proxy") {
      // Local verifying proxy mode (OpenAI-compatible + optional TIMP-E2EE-v1)
      let outboundMessages = historyForModel;
      let e2eeRid = null;
      if (state.enclaveE2eePkHex) {
        const sealed = sealE2EERequest({
          enclavePubHex: state.enclaveE2eePkHex,
          clientKeypair: kp,
          messages: historyForModel,
          temperature,
          maxTokens,
        });
        outboundMessages = sealed.wireMessages;
        e2eeRid = sealed.rid;
      }

      setTxStatus("Sending encrypted turn via local verifying TIMP proxy…", "info");
      const res = await fetch(`${baseUrl}/v1/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${state.proxyToken}`,
        },
        body: JSON.stringify({
          model: state.quote?.model_id || CONFIG.defaultModel,
          messages: outboundMessages,
          max_tokens: maxTokens,
          temperature,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error?.message || data.message || `HTTP ${res.status}`);

      let content = data.choices?.[0]?.message?.content || "";
      let reasoning = data.choices?.[0]?.message?.reasoning_content || null;
      let e2eeVerified = false;
      if (state.enclaveE2eePkHex && content.startsWith(CONFIG.e2eePrefix)) {
        const opened = openE2EEPayload({
          clientKeypair: kp,
          expectedEnclavePubHex: state.enclaveE2eePkHex,
          wireText: content,
          expectedRid: e2eeRid,
        });
        content = opened.content || "";
        reasoning = opened.reasoning_content || null;
        e2eeVerified = true;
      }

      const chargeMicro = Number(res.headers.get("x-timp-charge") || 0);
      const jobHeader = res.headers.get("x-timp-job") || null;
      const usage = data.usage || {};
      state.messages.push({
        role: "assistant",
        content,
        reasoning,
        meta: {
          e2ee: e2eeVerified,
          tokens: usage.total_tokens
            ? `${usage.prompt_tokens || 0} in / ${usage.completion_tokens || 0} out`
            : null,
          cost: chargeMicro ? `$${(chargeMicro / 1e6).toFixed(6)} (${chargeMicro} µUSDC)` : null,
          job: jobHeader,
        },
      });
      saveChatHistory();
      setTxStatus("Reply received & verified via local TIMP proxy.", "ok");
      return;
    }

    // Direct Enclave Mode: TIMP-E2EE-v1 + EIP-712 JobVoucher + /v1/infer + local decryptDelivery
    if (state.attestationStatus !== "verified") {
      throw new Error("Verify hardware attestation first before sending a prompt.");
    }
    if (!state.signer || !state.walletAddress) {
      throw new Error("Connect your Base Mainnet wallet first.");
    }
    const activeChannel = getActiveChannel();
    if (!activeChannel) {
      throw new Error("Open a Base Mainnet USDC channel first (Deposit & Open Channel).");
    }
    if (!state.enclaveE2eePkHex) {
      throw new Error("Enclave did not advertise e2ee_x25519_pubkey in /v1/quote.");
    }

    const model = CONFIG.defaultModel;
    const rates = CONFIG.defaultRates.map(Number);
    const minMargin = Number(state.quote?.min_margin_seconds || 90);

    setTxStatus("1/3 Encrypting prompt with TIMP-E2EE-v1 (NaCl Box X25519)…", "info");
    const { rid, wireMessages } = sealE2EERequest({
      enclavePubHex: state.enclaveE2eePkHex,
      clientKeypair: kp,
      messages: historyForModel,
      temperature,
      maxTokens,
    });

    const requestSaltHex = bytesToHex(sodium.randombytes_buf(32), true);
    const jobIdHex = await computeBoundJobId({
      requestSaltHex,
      model,
      wireMessages,
      maxTokens,
      temperature,
      executionProfile: state.quote?.execution_profile || null,
    });

    const ceiling = computeWorstCaseCeiling(wireMessages, maxTokens, rates);
    const effectiveSpent = Math.max(Number(activeChannel.spent), Number(activeChannel.localSpentMicro || 0));
    const remaining = Number(activeChannel.deposited) - effectiveSpent;
    if (remaining < ceiling) {
      throw new Error(
        `Channel balance (${(remaining / 1e6).toFixed(4)} USDC) is below worst-case job ceiling (${(ceiling / 1e6).toFixed(4)} USDC). Open a new channel.`
      );
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const validUntil = Math.min(activeChannel.deadline, nowSec + 600);
    if (validUntil <= nowSec + minMargin + 10) {
      throw new Error("Active channel is about to expire. Open a fresh channel.");
    }

    setTxStatus("2/3 Sign off-chain EIP-712 JobVoucher in your wallet (0 gas)…", "info");
    const domain = {
      name: "BilateralChannel",
      version: "1",
      chainId: CONFIG.chainId,
      verifyingContract: getAddress(CONFIG.contractAddress),
    };
    const types = {
      JobVoucher: [
        { name: "channel", type: "bytes32" },
        { name: "job", type: "bytes32" },
        { name: "ceiling", type: "uint128" },
        { name: "validUntil", type: "uint64" },
      ],
    };
    const voucherVal = {
      channel: activeChannel.id,
      job: jobIdHex,
      ceiling: BigInt(ceiling),
      validUntil: BigInt(validUntil),
    };
    const voucherSig = await state.signer.signTypedData(domain, types, voucherVal);

    setTxStatus("3/3 Running confidential inference inside Intel TDX + H200 enclave…", "info");
    const inferRes = await fetch(`${baseUrl}/v1/infer`, {
      method: "POST",
      mode: "cors",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        channel: activeChannel.id,
        voucher: {
          channel: activeChannel.id,
          job: jobIdHex,
          ceiling,
          valid_until: validUntil,
        },
        voucher_sig: voucherSig,
        reader_pk: kp.pubHex,
        request_salt: requestSaltHex,
        model,
        messages: wireMessages,
        max_tokens: maxTokens,
        temperature,
      }),
    });
    const inferData = await inferRes.json();
    if (!inferRes.ok) {
      throw new Error(inferData.message || inferData.error || `Enclave HTTP ${inferRes.status}`);
    }

    const { result } = decryptDelivery({
      encryptedHex: inferData.encrypted,
      releaseKeyHex: inferData.release_key,
      channelHex: activeChannel.id,
      jobHex: jobIdHex,
      clientKeypair: kp,
    });

    let content = result.content || "";
    let reasoning = result.reasoning_content || null;
    // Throws unless the enclave sealed the reply, so a relay cannot substitute its own text.
    const opened = openE2EEPayload({
      clientKeypair: kp,
      expectedEnclavePubHex: state.enclaveE2eePkHex,
      wireText: content,
      expectedRid: rid,
    });
    content = opened.content || "";
    reasoning = opened.reasoning_content || null;
    const e2eeVerified = true;

    const chargeMicro = Number(inferData.charge || 0);
    const u = inferData.usage || result.usage || {};
    activeChannel.localSpentMicro = Number(activeChannel.localSpentMicro || 0) + chargeMicro;
    saveStoredChannels(state.walletAddress, state.channels);

    state.messages.push({
      role: "assistant",
      content,
      reasoning,
      meta: {
        e2ee: e2eeVerified,
        tokens: `${u.uncached || 0} in (${u.cached || 0} cached) · ${u.visible || 0} out${
          u.reasoning ? ` + ${u.reasoning} think` : ""
        }`,
        cost: `$${(chargeMicro / 1e6).toFixed(6)} (${chargeMicro} µUSDC)`,
        job: jobIdHex,
      },
    });
    saveChatHistory();
    setTxStatus(
      `Decrypted locally · charged ${chargeMicro} µUSDC ($${(chargeMicro / 1e6).toFixed(6)}).`,
      "ok"
    );
    refreshBalances();
  } catch (err) {
    // Roll back the pending user message on pre-flight error so user can retry cleanly
    state.messages.pop();
    saveChatHistory();
    setTxStatus(`Send failed: ${escapeHtml(err.shortMessage || err.message)}`, "err");
  } finally {
    state.sending = false;
    renderMessages();
    renderWallet();
  }
}

// ---------------------------------------------------------------------------
// Initialization & Event Wiring
// ---------------------------------------------------------------------------

async function init() {
  const root = $("web3-chat");
  if (!root) return;

  const lib = _sodium?.default || _sodium;
  await lib.ready;
  sodium = lib;

  ensureLocalKeypair();
  state.messages = loadChatHistory();
  renderAll();

  $("w3-mode-direct")?.addEventListener("click", () => {
    setMode("direct");
    verifyEnclave();
  });
  $("w3-mode-proxy")?.addEventListener("click", () => {
    setMode("proxy");
    verifyEnclave();
  });
  $("w3-endpoint-url")?.addEventListener("change", (e) => {
    state.endpoint = e.target.value.trim() || CONFIG.defaultEnclaveUrl;
    localStorage.setItem(STORAGE_KEYS.endpoint, state.endpoint);
  });
  $("w3-verify-btn")?.addEventListener("click", () => {
    const inputVal = $("w3-endpoint-url")?.value.trim();
    if (inputVal) {
      state.endpoint = inputVal;
      localStorage.setItem(STORAGE_KEYS.endpoint, state.endpoint);
    }
    verifyEnclave();
  });

  $("w3-connect-btn")?.addEventListener("click", connectWallet);
  $("w3-refresh-btn")?.addEventListener("click", refreshBalances);
  $("w3-deposit-btn")?.addEventListener("click", depositAndOpenChannel);
  $("w3-withdraw-btn")?.addEventListener("click", withdrawAndReclaim);

  $("w3-clear-btn")?.addEventListener("click", () => {
    state.messages = [];
    saveChatHistory();
    renderMessages();
  });

  const form = $("w3-chat-form");
  const input = $("w3-chat-input");
  form?.addEventListener("submit", (e) => {
    e.preventDefault();
    if (!input) return;
    const text = input.value;
    if (!text.trim()) return;
    input.value = "";
    sendChatMessage(text);
  });
  input?.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      form?.requestSubmit();
    }
  });

  if (window.ethereum) {
    window.ethereum.on?.("accountsChanged", (accounts) => {
      if (!accounts || !accounts.length) {
        state.walletAddress = null;
        state.signer = null;
        state.channels = [];
        renderWallet();
      } else {
        connectWallet();
      }
    });
    window.ethereum.on?.("chainChanged", () => {
      if (state.walletAddress) connectWallet();
    });
  }

  // Kick off initial non-blocking attestation check
  verifyEnclave();
}

init().catch((err) => {
  console.error("TIMP Web3 Chat init failed:", err);
  setTxStatus(`Initialization error: ${escapeHtml(err.message)}`, "err");
});
