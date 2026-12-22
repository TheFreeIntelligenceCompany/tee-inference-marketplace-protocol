import { createPublicClient, formatEther, formatUnits, http } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { baseSepolia } from "viem/chains";

const RPC_URL = process.env.TIMP_RPC_URL || "https://sepolia.base.org";
const USDC_ADDRESS = "0x036CbD53842c5426634e7929541eC2318f3dCF7e";
const DRIP_ETH_WEI = 500_000_000_000_000n; // 0.0005 ETH
const DRIP_USDC_MICRO = 500_000n; // 0.50 USDC

const ERC20_ABI = [
  {
    name: "balanceOf",
    type: "function",
    stateMutability: "view",
    inputs: [{ name: "account", type: "address" }],
    outputs: [{ name: "", type: "uint256" }],
  },
];

export default async function handler(req, res) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  if (req.method === "OPTIONS") return res.status(204).end();
  try {
    const raw = (process.env.TIMP_FAUCET_PRIVATE_KEY || "").trim();
    if (!raw) return res.status(500).json({ status: "error", message: "faucet key not configured" });
    const hex = raw.replace(/^0x/i, "").replace(/[^0-9a-fA-F]/g, "").padStart(64, "0");
    if (hex.length !== 64) return res.status(500).json({ status: "error", message: `bad key len ${hex.length}` });
    const account = privateKeyToAccount(`0x${hex}`);
    const publicClient = createPublicClient({ chain: baseSepolia, transport: http(RPC_URL) });
    const [ethWei, usdcMicro] = await Promise.all([
      publicClient.getBalance({ address: account.address }),
      publicClient.readContract({
        address: USDC_ADDRESS,
        abi: ERC20_ABI,
        functionName: "balanceOf",
        args: [account.address],
      }),
    ]);
    const ethLeft = ethWei > 500_000_000_000_000n ? (ethWei - 500_000_000_000_000n) / DRIP_ETH_WEI : 0n;
    const usdcLeft = usdcMicro / DRIP_USDC_MICRO;
    const dripsRemaining = Number(ethLeft < usdcLeft ? ethLeft : usdcLeft);
    return res.status(200).json({
      status: "ok",
      chain_id: 84532,
      faucet_address: account.address,
      eth_balance: Number(formatEther(ethWei)).toFixed(6),
      usdc_balance: Number(formatUnits(usdcMicro, 6)).toFixed(6),
      drip_eth: "0.000500",
      drip_usdc: "0.500000",
      drips_remaining: dripsRemaining,
    });
  } catch (err) {
    return res.status(500).json({ status: "error", message: String(err?.message || err) });
  }
}
