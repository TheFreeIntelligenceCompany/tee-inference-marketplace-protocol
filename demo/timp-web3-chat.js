import {
  AbiCoder,
  BrowserProvider,
  Contract,
  JsonRpcProvider,
  concat,
  formatEther,
  getAddress,
  getBytes,
  hexlify,
  keccak256,
  parseUnits,
  recoverAddress,
  toUtf8Bytes,
  verifyTypedData,
  sodium as sodiumLib,
  qvl,
} from "./vendor/timp-libs.js";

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
  defaultModel: "Jaython/Qwen4-35B-A3B-FP8-Uncensored",
  defaultProvider: "0xABF213a288Db79dE020794aE4b56ce7A39E64dC9",
  defaultRates: [300000, 60000, 1200000, 1200000],
  pinnedMrtd:
    "83baf004a06c83f6371d4d9e19c8bb1ead734ba7696e56d6b52271011394a6f24efecc27af3b5c1da41594dbfa706e97",
  // The meter, TLS key and E2EE key change at every enclave start. The page takes them from the
  // Intel-signed quote, so only the measurements, contract, provider, rates and model are pinned.
  // Filled in from the live enclave by protocol/scripts/apply_mainnet_pins.py.
  // An empty value never matches, so the page stays unverified until then.
  pinnedRtmr0:
    "",
  pinnedRtmr1:
    "",
  pinnedRtmr2:
    "",
  pinnedRtmr3:
    "",
  deployBlock: 73023835, // Funded events are searched from here.
  rateDenominator: 1_000_000,
  modelTimeLimitSec: 120, // The longest that the model server works on one request.
  e2eePrefix: "TIMP-E2EE-v2:",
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
  "event Funded(bytes32 indexed channel, address indexed buyer, address indexed provider, uint128 deposited)",
  "function channelFor(address buyer, bytes32 salt, tuple(address provider, address meter, bytes32 reader, uint64 deadline, uint32[4] rates, uint8 authMode) terms, uint128 deposit) view returns (bytes32)",
];

const STORAGE_KEYS = {
  x25519: "timp_web_x25519_keypair_v1",
  channelsPrefix: "timp_web_channels_v1_",
  pendingPrefix: "timp_web_pending_v1_",
  scannedPrefix: "timp_web_scanned_v1_",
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
  proxyToken: "", // Typed by the user. Kept in memory only: other pages share this origin.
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
  verified: null, // { meter, tls, e2ee } from the Intel-signed quote (direct mode only)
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
  // Exact from the integer, with at least `decimals` places: a small amount never shows as zero.
  const micro = BigInt(microBigInt);
  const fraction = (micro % 1000000n).toString().padStart(6, "0").replace(/0+$/, "").padEnd(decimals, "0");
  return `${micro / 1000000n}.${fraction}`;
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
// TIMP-E2EE-v2 (matches protocol/timp/e2ee.py)
// ---------------------------------------------------------------------------

function sealE2EERequest({ enclavePubHex, clientKeypair, messages, temperature, maxTokens }) {
  const encPub = hexToBytes(enclavePubHex);
  if (encPub.length !== 32) throw new Error("Enclave E2EE X25519 public key must be 32 bytes");

  const ridBytes = sodium.randombytes_buf(16);
  const rid = bytesToHex(ridBytes, false);
  const inner = {
    v: 2,
    type: "request",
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
    v: 2,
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
    throw new Error("Response is not a TIMP-E2EE-v2 envelope");
  }
  const encoded = trimmed.slice(CONFIG.e2eePrefix.length);
  const envelope = JSON.parse(new TextDecoder().decode(b64uDecode(encoded)));
  if (envelope.v !== 2) throw new Error(`Unsupported TIMP-E2EE version: ${envelope.v}`);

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
  // The box uses one key for both directions, so the sealed type says which way it travelled.
  if (opened.type !== "response") throw new Error("TIMP-E2EE message is not a response");
  if (!expectedRid || opened.rid !== expectedRid) {
    throw new Error(`TIMP-E2EE request_id mismatch (expected ${expectedRid}, got ${opened.rid})`);
  }
  return opened;
}

/** Throws unless the verified meter signed this receipt for this job and these delivery bytes. */
function checkReceipt(envelope, { channelHex, jobHex, meter, rates, ceiling }) {
  const r = envelope?.receipt || {};
  const c = r.counters || {};
  if (String(r.job).toLowerCase() !== jobHex.toLowerCase()) throw new Error("Receipt is for another job");
  if (keccak256(envelope.encrypted) !== r.package_hash || keccak256(envelope.release_key) !== r.release_hash) {
    throw new Error("Receipt does not match the delivered bytes");
  }
  const counts = [c.uncached, c.cached, c.visible, c.reasoning];
  const signer = verifyTypedData(
    { name: "BilateralChannel", version: "1", chainId: CONFIG.chainId, verifyingContract: getAddress(CONFIG.contractAddress) },
    {
      FinalReceipt: [
        { name: "channel", type: "bytes32" },
        { name: "job", type: "bytes32" },
        { name: "uncached", type: "uint32" },
        { name: "cached", type: "uint32" },
        { name: "visible", type: "uint32" },
        { name: "reasoning", type: "uint32" },
        { name: "packageHash", type: "bytes32" },
        { name: "releaseHash", type: "bytes32" },
      ],
    },
    {
      channel: channelHex,
      job: jobHex,
      uncached: c.uncached,
      cached: c.cached,
      visible: c.visible,
      reasoning: c.reasoning,
      packageHash: r.package_hash,
      releaseHash: r.release_hash,
    },
    envelope.witness_sig
  );
  if (signer !== getAddress(meter)) throw new Error("Receipt is not signed by the verified enclave meter");
  const charge = Number(counts.reduce((sum, n, i) => sum + BigInt(n) * BigInt(rates[i]), 0n) / BigInt(CONFIG.rateDenominator));
  if (charge > ceiling) throw new Error("Receipt charges more than the signed ceiling");
  return { charge, usage: c };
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

/** Every value in /v1/quote must equal what the hardware quote and this page's pins say. */
function checkQuote(quote, verified) {
  const same = (a, b) => typeof a === "string" && a.toLowerCase() === b.toLowerCase();
  for (const [name, value, expected] of [
    ["meter", quote.meter, verified.meter],
    ["TLS key", quote.tls_pubkey_sha256, verified.tls],
    ["E2EE key", quote.e2ee_x25519_pubkey, verified.e2ee],
    ["provider", quote.provider, CONFIG.defaultProvider],
    ["contract", quote.contract, CONFIG.contractAddress],
    ["model", quote.model_id, CONFIG.defaultModel],
  ]) {
    if (!same(value, expected)) throw new Error(`Quote ${name} does not match the verified enclave`);
  }
  if (quote.chain_id !== CONFIG.chainId) throw new Error("Quote is for another chain");
  if (!Array.isArray(quote.rates) || quote.rates.map(Number).join(",") !== CONFIG.defaultRates.join(",")) {
    throw new Error("Quote rates do not match pinned release rates");
  }
  const { quote_digest, quote_sig, attestation, ...body } = quote;
  const digest = keccak256(concat([toUtf8Bytes("TIMPQuoteV1/"), toUtf8Bytes(canonicalJson(body))]));
  if (!quote_sig || recoverAddress(digest, quote_sig) !== getAddress(verified.meter)) {
    throw new Error("Quote is not signed by the attested meter key");
  }
}

/** `timp.attest.v2`: the hash that binds the meter, TLS key and E2EE key into the hardware quote. */
export async function computeReportData(meter, tlsHex, e2eeHex, nonceBytes) {
  const parts = [getBytes(getAddress(meter)), hexToBytes(tlsHex), hexToBytes(e2eeHex), nonceBytes];
  if (parts[1].length !== 32 || parts[2].length !== 32) throw new Error("TLS and E2EE keys must be 32 bytes");
  return bytesToHex(await sha256Bytes(concatBytes(toUtf8Bytes("timp.attest.v2\x00"), ...parts)), false);
}

/**
 * Check that Intel hardware signed this quote: certificate chain to Intel's root, quoting enclave,
 * revocation and patch level. Without this, a relay could invent a quote with the right values.
 */
async function assertQuoteSignedByIntel(quoteBytes, nowSecs = Math.floor(Date.now() / 1000), collateral = null) {
  try {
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
    reportData: bytesToHex(body.subarray(520, 584), false),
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

/** Another tab may have saved channels since this one loaded, so merge by ID and never drop one. */
function saveStoredChannels(address, channels, removeId = null) {
  if (!address) return;
  const byId = new Map(loadStoredChannels(address).map((c) => [c.id, c]));
  for (const c of channels) {
    const spent = Math.max(Number(c.localSpentMicro || 0), Number(byId.get(c.id)?.localSpentMicro || 0));
    byId.set(c.id, { id: c.id, localSpentMicro: spent });
  }
  byId.delete(removeId);
  localStorage.setItem(STORAGE_KEYS.channelsPrefix + address.toLowerCase(), JSON.stringify([...byId.values()]));
}

// A paid job is saved before it is sent. Until it is answered or its voucher expires, the provider
// can still claim it. One key per job, so that tabs do not overwrite each other.
const pendingKey = (channel, job) => `${STORAGE_KEYS.pendingPrefix}${channel}_${job}`;

function pendingMicro(channel) {
  const prefix = pendingKey(channel, "");
  const now = Math.floor(Date.now() / 1000);
  let total = 0;
  for (let i = localStorage.length - 1; i >= 0; i--) {
    const key = localStorage.key(i);
    if (!key.startsWith(prefix)) continue;
    const job = JSON.parse(localStorage.getItem(key));
    if (job.validUntil < now) localStorage.removeItem(key);
    else total += job.ceiling;
  }
  return total;
}

/** What may no longer be spent: claimed on chain or charged here, plus unanswered jobs. */
function committedMicro(c) {
  const spent = Number(c.spent || 0);
  return Math.max(spent, Number(c.localSpentMicro || 0)) + pendingMicro(c.id);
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
    modelEl.textContent = CONFIG.defaultModel;
  }
  const tokenRow = $("w3-proxy-token-row");
  if (tokenRow) tokenRow.hidden = state.mode !== "proxy";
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
    verified: ["Verified · Intel TDX", "w3-badge-ok"],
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
        The live Phala H200 enclave terminates TLS inside the TDX guest with an enclave-generated self-signed certificate (bound to the hardware quote), and older enclave builds may not send <code>Access-Control-Allow-Origin</code> headers.
        <div class="w3-inline-actions">
          <button type="button" class="w3-btn w3-btn-sm" id="w3-switch-proxy-btn">Switch to Local Proxy (127.0.0.1:8787)</button>
          <a class="w3-btn w3-btn-sm w3-btn-ghost" href="${cleanUrl}/healthz" target="_blank" rel="noreferrer">Open enclave /healthz &rarr;</a>
        </div>
        <div class="w3-micro">Run <code>~/.local/bin/timp-demo up</code> (see Setup below) to verify the Intel TDX quote and TLS key locally and chat from this page with zero cert warnings.</div>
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
    e2eeEl.textContent = state.verified?.e2ee || "Awaiting a verified quote…";
  }
  if (gpuEl) {
    gpuEl.textContent = "GPU checked at boot by the measured dstack image (not by this page)";
  }
}

/** After an enclave restart the meter is new, and an older channel can only be reclaimed. */
function usableWithEnclave(c) {
  return !state.verified || String(c.meter).toLowerCase() === state.verified.meter.toLowerCase();
}

/** A voucher must be valid for longer than this: the enclave needs its margin and the time of the model. */
function neededSeconds() {
  return Number(state.quote?.min_margin_seconds || 300) + CONFIG.modelTimeLimitSec + 10;
}

function openChannels() {
  return state.channels.filter(
    (c) =>
      !c.closed &&
      c.deposited > c.spent &&
      usableWithEnclave(c) &&
      (!state.keypair || c.reader.toLowerCase() === state.keypair.pubHex.toLowerCase())
  );
}

/** The channel with the most left: if any channel can pay for the next request, this one can. */
function getActiveChannel() {
  const end = Math.floor(Date.now() / 1000) + neededSeconds();
  const left = (c) => Number(c.deposited) - committedMicro(c);
  const usable = openChannels().filter((c) => c.deadline > end);
  return usable.sort((a, b) => left(b) - left(a))[0] || null;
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
      const effectiveSpent = BigInt(committedMicro(active));
      const remaining = active.deposited > effectiveSpent ? active.deposited - effectiveSpent : 0n;
      const secs = active.deadline - Math.floor(Date.now() / 1000);
      chanEl.textContent = `${formatUsdc(remaining, 4)} USDC`;
      chanMetaEl.textContent = `of ${formatUsdc(active.deposited, 2)} · ${formatDuration(secs)}`;
    } else {
      chanEl.textContent = state.walletAddress ? "0.0000 USDC" : "—";
      const now = Math.floor(Date.now() / 1000);
      const orphaned = state.channels.some((c) => !c.closed && c.deadline > now && !usableWithEnclave(c));
      chanMetaEl.textContent = !state.walletAddress
        ? "Connect wallet"
        : orphaned
          ? "The enclave restarted. Reclaim the old channel after its deadline."
          : "No active channel";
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
        <p>Prompts are encrypted in your browser with <code>TIMP-E2EE-v2</code> (NaCl Box X25519 + XSalsa20-Poly1305) to the enclave's attested public key. Chat history stays strictly in your browser.</p>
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

function resetVerification() {
  state.verified = null;
  state.quote = null;
  state.attestation = null;
  state.attestationStatus = "idle";
  state.attestationMessage = "";
}

function setMode(mode) {
  resetVerification();
  state.mode = mode;
  state.endpoint = mode === "proxy" ? CONFIG.defaultProxyUrl : CONFIG.defaultEnclaveUrl;
  localStorage.setItem(STORAGE_KEYS.mode, state.mode);
  localStorage.setItem(STORAGE_KEYS.endpoint, state.endpoint);
  renderModeControls();
}

async function fetchQuote(baseUrl) {
  const res = await fetch(`${baseUrl}/v1/quote`, { mode: "cors" });
  if (!res.ok) throw new Error(`/v1/quote returned HTTP ${res.status}`);
  return res.json();
}

/** Run before money or a prompt leaves: the enclave may have restarted since the last check. */
async function ensureVerified() {
  if (state.mode === "direct" && state.verified) {
    try {
      const quote = await fetchQuote(state.endpoint.replace(/\/+$/, ""));
      checkQuote(quote, state.verified);
      state.quote = quote;
      return true;
    } catch {
      // verified again below, from a new hardware quote
    }
  }
  return verifyEnclave();
}

async function verifyEnclave() {
  resetVerification();
  state.attestationStatus = "checking";
  state.attestationMessage = "Fetching fresh hardware attestation quote…";
  renderAttestation();

  const baseUrl = state.endpoint.replace(/\/+$/, "");

  if (state.mode === "proxy") {
    try {
      if (!state.proxyToken) throw new Error("Paste the proxy token first: run \"~/.local/bin/timp-demo token\"");
      const res = await fetch(`${baseUrl}/timp/proof`, {
        headers: { Authorization: `Bearer ${state.proxyToken}` },
      });
      if (!res.ok) throw new Error(`Proxy returned HTTP ${res.status}`);
      const proof = await res.json();
      // The proxy does the full Intel check itself. Confirm it enforces this page's measurements,
      // and whether it has verified this enclave under them (it does so on the first message).
      const registers = matchRegisters(proof.expected_measurements);
      const policyOk = REGISTERS.every((r) => registers[r].match);
      const enclaveUrl = CONFIG.directEnclaveUrl.replace(/\/+$/, "");
      const checked = (proof.pinned_providers || []).some(
        (p) => p.url === enclaveUrl && p.trust_level === "verified_dcap_v4" && p.policy_current === true
      );
      state.attestation = { registers };
      state.attestationStatus = !policyOk ? "mismatch" : checked ? "verified" : "idle";
      state.attestationMessage = !policyOk
        ? "The local proxy is not enforcing the measurements pinned by this page. Re-run setup to update it."
        : checked
          ? "Local proxy verified the Intel TDX quote and all five measurements."
          : "Local proxy connected. It verifies the enclave before sending your first message.";
      renderAttestation();
      return policyOk;
    } catch (err) {
      state.attestationStatus = "error";
      state.attestationMessage = `Local proxy at ${baseUrl} was not usable. Start it with "~/.local/bin/timp-demo up". (${err.message})`;
      renderAttestation();
      return false;
    }
  }

  // Direct mode: the meter, TLS key and E2EE key come from the report, and count only once the
  // Intel-signed quote carries their hash together with our own nonce.
  try {
    const nonceBytes = sodium.randombytes_buf(32);
    const nonceHex = bytesToHex(nonceBytes, false);
    const attRes = await fetch(`${baseUrl}/v1/attestation?nonce=${nonceHex}`, { mode: "cors" });
    if (!attRes.ok) throw new Error(`/v1/attestation returned HTTP ${attRes.status}`);
    const att = await attRes.json();
    if (att.report_data_scheme !== "timp.attest.v2") {
      throw new Error(`Enclave uses the report binding "${att.report_data_scheme}", not timp.attest.v2`);
    }
    const verified = {
      meter: getAddress(att.meter_address),
      tls: String(att.tls_pubkey_sha256),
      e2ee: String(att.e2ee_x25519_pubkey),
    };
    if (/^(0x)?0{64}$/.test(verified.tls)) throw new Error("Enclave reports no TLS key");

    const parsed = parseTdxQuoteMeasurements(att.tdx_quote);
    await assertQuoteSignedByIntel(hexToBytes(att.tdx_quote));
    const registers = matchRegisters(parsed);
    const expected = await computeReportData(verified.meter, verified.tls, verified.e2ee, nonceBytes);
    const allOk =
      REGISTERS.every((r) => registers[r].match) && parsed.reportData === expected + "0".repeat(64);
    state.attestation = { registers };
    if (!allOk) {
      state.attestationStatus = "mismatch";
      state.attestationMessage =
        "The hardware quote does not match the pinned measurements, or does not bind these keys and our nonce.";
      renderAttestation();
      return false;
    }

    const quote = await fetchQuote(baseUrl);
    checkQuote(quote, verified);
    state.verified = verified;
    state.quote = quote;
    state.attestationStatus = "verified";
    state.attestationMessage =
      "Intel's signature, all five measurements and this enclave's meter, TLS and E2EE keys verified.";
    renderAttestation();
    renderModeControls();
    renderWallet();
    return true;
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

    await refreshChannels();
    scanFundedChannels(); // in the background: finds deposits that this browser does not know
  } catch (err) {
    setTxStatus(`Failed to read Base balances: ${escapeHtml(err.message)}`, "warn");
  }
}

async function refreshChannels() {
  const address = state.walletAddress;
  const updated = [];
  for (const item of loadStoredChannels(address)) {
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
          meter: String(ch.terms.meter),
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
  if (address !== state.walletAddress) return;
  state.channels = updated;
  saveStoredChannels(address, updated);
  renderWallet();
}

let scanning = false;

/** Rebuild the channel list from the contract's `Funded` events for this buyer. */
async function scanFundedChannels() {
  const address = state.walletAddress;
  if (!address || scanning) return;
  scanning = true;
  const cursorKey = STORAGE_KEYS.scannedPrefix + address.toLowerCase();
  try {
    const head = await readProvider.getBlockNumber();
    const filter = readChannel.filters.Funded(null, address);
    const known = new Set(loadStoredChannels(address).map((c) => c.id));
    let found = false;
    let from = Math.max(CONFIG.deployBlock, Number(localStorage.getItem(cursorKey) || 0));
    for (; from <= head; from += 10_000) {
      const to = Math.min(from + 9_999, head);
      const events = await readChannel.queryFilter(filter, from, to);
      const added = events.map((e) => ({ id: e.args.channel })).filter((c) => !known.has(c.id));
      if (added.length) {
        saveStoredChannels(address, added);
        found = true;
      }
      // The newest blocks are read again next time: they can still be reorganised.
      localStorage.setItem(cursorKey, String(Math.min(to, head - 100)));
    }
    if (found) await refreshChannels();
  } catch (err) {
    console.warn("Channel search stopped; it resumes at the next refresh.", err);
  } finally {
    scanning = false;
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

  if (state.mode !== "direct") {
    setTxStatus("Switch to direct mode to deposit. The local proxy pays from its own wallet.", "warn");
    return;
  }
  if (!(await ensureVerified())) {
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
    // Pinned provider and rates; the meter is the one in the verified hardware quote.
    const providerAddr = getAddress(CONFIG.defaultProvider);
    const meterAddr = state.verified.meter;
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
      meter: meterAddr,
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
        saveStoredChannels(state.walletAddress, state.channels, channelId);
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

  if (!(await ensureVerified())) return;

  state.sending = true;
  state.messages.push({ role: "user", content: cleanPrompt });
  saveChatHistory();
  renderMessages();
  renderWallet();

  const historyForModel = state.messages
    .filter((m) => m.role === "user" || m.role === "assistant")
    .slice(-12)
    .map((m) => ({ role: m.role, content: m.content }));

  let held = 0; // ceiling of a job that was sent and not answered
  try {
    if (state.mode === "proxy") {
      // The local proxy verifies the enclave and encrypts to it itself.
      setTxStatus("Sending via the local verifying TIMP proxy…", "info");
      const res = await fetch(`${baseUrl}/v1/chat/completions`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${state.proxyToken}`,
        },
        body: JSON.stringify({
          model: CONFIG.defaultModel,
          messages: historyForModel,
          max_tokens: maxTokens,
          temperature,
        }),
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error?.message || data.message || `HTTP ${res.status}`);

      const content = data.choices?.[0]?.message?.content || "";
      const reasoning = data.choices?.[0]?.message?.reasoning_content || null;

      const chargeMicro = Number(res.headers.get("x-timp-charge") || 0);
      const jobHeader = res.headers.get("x-timp-job") || null;
      const usage = data.usage || {};
      state.messages.push({
        role: "assistant",
        content,
        reasoning,
        meta: {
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

    // Direct Enclave Mode: TIMP-E2EE-v2 + EIP-712 JobVoucher + /v1/infer + local decryptDelivery
    const verified = state.verified;
    if (!verified) {
      throw new Error("Verify hardware attestation first before sending a prompt.");
    }
    if (!state.signer || !state.walletAddress) {
      throw new Error("Connect your Base Mainnet wallet first.");
    }
    const activeChannel = getActiveChannel();
    if (!activeChannel) {
      if (openChannels().some((c) => c.deadline > Math.floor(Date.now() / 1000))) {
        throw new Error("Active channel is about to expire. Open a fresh channel.");
      }
      throw new Error("Open a Base Mainnet USDC channel first (Deposit & Open Channel).");
    }
    const model = CONFIG.defaultModel;
    const rates = CONFIG.defaultRates.map(Number);

    setTxStatus("1/3 Encrypting prompt with TIMP-E2EE-v2 (NaCl Box X25519)…", "info");
    const { rid, wireMessages } = sealE2EERequest({
      enclavePubHex: verified.e2ee,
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
    const remaining = Number(activeChannel.deposited) - committedMicro(activeChannel);
    if (remaining < ceiling) {
      throw new Error(
        `Channel balance (${formatUsdc(Math.max(0, remaining))} USDC) is below worst-case job ceiling (${formatUsdc(ceiling)} USDC). Open a new channel.`
      );
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const validUntil = Math.min(activeChannel.deadline, nowSec + 600);
    if (validUntil <= nowSec + neededSeconds()) {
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

    // Saved before sending: from here on the provider holds a voucher it can claim.
    localStorage.setItem(pendingKey(activeChannel.id, jobIdHex), JSON.stringify({ ceiling, validUntil }));
    held = ceiling;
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

    const envelope = inferData.envelope;
    const { charge: chargeMicro, usage: u } = checkReceipt(envelope, {
      channelHex: activeChannel.id,
      jobHex: jobIdHex,
      meter: verified.meter,
      rates,
      ceiling,
    });
    const { result } = decryptDelivery({
      encryptedHex: envelope.encrypted,
      releaseKeyHex: envelope.release_key,
      channelHex: activeChannel.id,
      jobHex: jobIdHex,
      clientKeypair: kp,
    });

    // Throws unless the enclave sealed the reply, so a relay cannot substitute its own text.
    const opened = openE2EEPayload({
      clientKeypair: kp,
      expectedEnclavePubHex: verified.e2ee,
      wireText: result.content,
      expectedRid: rid,
    });
    const content = opened.content || "";
    const reasoning = opened.reasoning_content || null;

    const stored = loadStoredChannels(state.walletAddress).find((c) => c.id === activeChannel.id);
    activeChannel.localSpentMicro =
      Math.max(Number(activeChannel.localSpentMicro || 0), Number(stored?.localSpentMicro || 0)) + chargeMicro;
    saveStoredChannels(state.walletAddress, state.channels);
    localStorage.removeItem(pendingKey(activeChannel.id, jobIdHex));

    state.messages.push({
      role: "assistant",
      content,
      reasoning,
      meta: {
        e2ee: true,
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
    const note = held
      ? ` Up to ${held} µUSDC stays reserved until the voucher expires, because the enclave may have done the work.`
      : "";
    setTxStatus(`Send failed: ${escapeHtml(err.shortMessage || err.message)}${note}`, "err");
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

  await sodiumLib.ready;
  sodium = sodiumLib;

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
  $("w3-proxy-token")?.addEventListener("change", (e) => {
    state.proxyToken = e.target.value.trim();
    verifyEnclave();
  });
  $("w3-endpoint-url")?.addEventListener("change", (e) => {
    resetVerification();
    state.endpoint = e.target.value.trim() || CONFIG.defaultEnclaveUrl;
    localStorage.setItem(STORAGE_KEYS.endpoint, state.endpoint);
  });
  $("w3-verify-btn")?.addEventListener("click", () => {
    const inputVal = $("w3-endpoint-url")?.value.trim();
    if (inputVal) {
      if (inputVal !== state.endpoint) resetVerification();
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
