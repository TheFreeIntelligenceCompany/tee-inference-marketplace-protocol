import { createPublicClient, createWalletClient, formatEther, formatUnits, getAddress, http, isAddress } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";

const RPC_URL = process.env.TIMP_RPC_URL || "https://sepolia.base.org";
const USDC_ADDRESS = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const DRIP_ETH_WEI = 500_000_000_000_000n; // 0.0005 ETH
const DRIP_USDC_MICRO = 500_000n; // 0.50 USDC
const MIN_ALREADY_ETH_WEI = 300_000_000_000_000n; // 0.0003 ETH
const MIN_ALREADY_USDC_MICRO = 150_000n; // 0.15 USDC
const WINDOW_MS = 24 * 60 * 60 * 1000;
const MAX_IP_PER_DAY = 3;

const ERC20_ABI = [
  {
    name: "balanceOf",
    type: "function",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
  {
    name: "transfer",
    type: "function",
    stateMutability: "nonpayable",
    inputs: [
      { name: "to", type: "address" },
      { name: "amount", type: "uint256" },
    ],
    outputs: [{ name: "", type: "bool" }],
  },
];

const ipLog = new Map();
const addrLog = new Map();

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "Content-Type");
  if (req.method === "OPTIONS") return res.status(204).end();
  if (req.method !== "POST") return res.status(405).json({ error: "method_not_allowed" });

  try {
    const raw = (process.env.TIMP_FAUCET_PRIVATE_KEY || "").trim();
    if (!raw) return res.status(500).json({ error: "faucet_not_configured" });
    const hex = raw.replace(/^0x/i, "").replace(/[^0-9a-fA-F]/g, "").padStart(64, "0");
    if (hex.length !== 64) return res.status(500).json({ error: "faucet_bad_key" });
    const pk = `0x${hex}`;

    const body = typeof req.body === "string" ? JSON.parse(req.body || "{}") : (req.body || {});
    const rawAddr = String(body.address || "").trim();
    if (!isAddress(rawAddr)) {
      return res.status(400).json({ error: "invalid_address", message: "Provide a valid 0x Ethereum address." });
    }
    const dest = getAddress(rawAddr);
    const destLower = dest.toLowerCase();
    const now = Date.now();

    const lastAddr = addrLog.get(destLower);
    if (lastAddr && now - lastAddr < WINDOW_MS) {
      return res.status(429).json({ error: "already_dripped_recently", message: "This wallet was already funded recently." });
    }

    const xff = String(req.headers["x-forwarded-for"] || "");
    const ip = (xff.split(",")[0] || "").trim() || req.socket?.remoteAddress || "unknown";
    const recentIp = (ipLog.get(ip) || []).filter((ts) => now - ts < WINDOW_MS);
    if (recentIp.length >= MAX_IP_PER_DAY) {
      return res.status(429).json({
        error: "ip_rate_limited",
        message: "Daily drip limit reached for this IP. Use the Circle & Coinbase Base Sepolia faucets instead.",
      });
    }

    const account = privateKeyToAccount(pk.startsWith("0x") ? pk : `0x${pk}`);
    const publicClient = createPublicClient({ chain: baseSepolia, transport: http(RPC_URL) });
    const walletClient = createWalletClient({ account, chain: baseSepolia, transport: http(RPC_URL) });

    const [userEth, userUsdc, faucetEth, faucetUsdc] = await Promise.all([
      publicClient.getBalance({ address: dest }),
      publicClient.readContract({ address: USDC_ADDRESS, abi: ERC20_ABI, functionName: "balanceOf", args: [dest] }),
      publicClient.getBalance({ address: account.address }),
      publicClient.readContract({ address: USDC_ADDRESS, abi: ERC20_ABI, functionName: "balanceOf", args: [account.address] }),
    ]);

    if (userEth >= MIN_ALREADY_ETH_WEI && userUsdc >= MIN_ALREADY_USDC_MICRO) {
      return res.status(200).json({
        status: "already_funded",
        address: dest,
        eth_balance: Number(formatEther(userEth)).toFixed(6),
        usdc_balance: Number(formatUnits(userUsdc, 6)).toFixed(6),
      });
    }

    const needEth = userEth < MIN_ALREADY_ETH_WEI ? DRIP_ETH_WEI : 0n;
    const needUsdc = userUsdc < MIN_ALREADY_USDC_MICRO ? DRIP_USDC_MICRO : 0n;
    if (faucetEth < needEth + 500_000_000_000_000n || faucetUsdc < needUsdc) {
      return res.status(503).json({
        error: "faucet_empty",
        message: "Demo faucet is temporarily empty. Use the Circle & Coinbase Base Sepolia faucets.",
      });
    }

    let nonce = await publicClient.getTransactionCount({ address: account.address, blockTag: "pending" });
    let ethTx = null;
    let usdcTx = null;

    if (needEth > 0n) {
      ethTx = await walletClient.sendTransaction({ to: dest, value: needEth, nonce });
      nonce += 1;
    }
    if (needUsdc > 0n) {
      usdcTx = await walletClient.writeContract({
        address: USDC_ADDRESS,
        abi: ERC20_ABI,
        functionName: "transfer",
        args: [dest, needUsdc],
        nonce,
      });
    }

    const lastHash = usdcTx || ethTx;
    if (lastHash) {
      await publicClient.waitForTransactionReceipt({ hash: lastHash, timeout: 45_000 });
    }

    addrLog.set(destLower, now);
    ipLog.set(ip, [...recentIp, now]);

    return res.status(200).json({
      status: "funded",
      address: dest,
      eth_amount: Number(formatEther(needEth)).toFixed(6),
      usdc_amount: Number(formatUnits(needUsdc, 6)).toFixed(6),
      eth_tx: ethTx,
      usdc_tx: usdcTx,
    });
  } catch (err) {
    return res.status(500).json({ error: "drip_failed", message: String(err?.message || err) });
  }
}
