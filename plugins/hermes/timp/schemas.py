"""OpenAI-compatible JSON schemas for the TIMP Hermes plugin tools."""

from __future__ import annotations

TIMP_STATUS_SCHEMA = {
    "name": "timp_status",
    "description": (
        "Inspect TIMP Base mainnet wallet address, live ETH/USDC balances, "
        "local verifier (`timp` + `nvattest`) installation status, and local proxy health. "
        "Read-only; never exposes private keys."
    ),
    "parameters": {
        "type": "object",
        "properties": {},
        "required": [],
    },
}

TIMP_PROOF_SCHEMA = {
    "name": "timp_proof",
    "description": (
        "Fetch the live cryptographic attestation and settlement receipt from the local "
        "TIMP verifying proxy (`/timp/proof`), including Intel TDX + NVIDIA GPU verification, "
        "pinned TLS SPKI, active payment channel, and latest EIP-712 signed receipt."
    ),
    "parameters": {
        "type": "object",
        "properties": {},
        "required": [],
    },
}

TIMP_VERIFY_PROVIDER_SCHEMA = {
    "name": "timp_verify_provider",
    "description": (
        "Verify a TIMP confidential GPU provider's Intel TDX quote, NVIDIA H200 attestation, "
        "pinned model manifest, and software policy without spending any USDC. If `provider_url` "
        "is omitted, lists active verified listings on the Base mainnet ProviderMarket."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "provider_url": {
                "type": "string",
                "description": "Optional HTTPS URL of a specific TIMP provider enclave to verify.",
            }
        },
        "required": [],
    },
}

TIMP_PRIVATE_INFERENCE_SCHEMA = {
    "name": "timp_private_inference",
    "description": (
        "Run a confidential prompt inside a hardware-attested Intel TDX + NVIDIA H200 enclave "
        "through the local verifying TIMP proxy, settled in USDC on Base mainnet. Use this when "
        "the user wants private, enclave-verified inference and cryptographic delivery receipts."
    ),
    "parameters": {
        "type": "object",
        "properties": {
            "prompt": {
                "type": "string",
                "description": "The user prompt to send privately to the hardware-attested enclave.",
            },
            "system": {
                "type": "string",
                "description": "Optional system instruction for the private inference call.",
            },
            "model": {
                "type": "string",
                "description": "Optional TIMP model ID (defaults to Jaython/Qwen4-35B-A3B-FP8-Uncensored).",
            },
            "max_tokens": {
                "type": "integer",
                "description": "Maximum completion tokens (default 1024, max 4096).",
            },
        },
        "required": ["prompt"],
    },
}
