# SPDX-License-Identifier: MIT
"""ERC-4337 & EIP-7702 Paymaster Post-Quantum Sponsorship Simulator.

Zero-dependency Python 3 stdlib library and CLI mirroring `paymaster_pq_sim.mjs`
with exact deterministic JSON parity (`diff = 0`).

Models EntryPoint v0.7/v0.8/v0.9 rules (`PAYMASTER_SIG_MAGIC`, 10% unused-gas
penalty — pooled with 0 threshold on v0.7, per-field at > 40,000 gas on v0.8/v0.9,
AA31/EREP-010 burst depositTo() sizing, SREP-010 and STO-033/040/041 staking rules),
EIP-7623 vs EIP-7976+EIP-2780 calldata floors,
EIP-7825 16,777,216 gas/tx cap, Geth 128 KiB txMaxSize, L2 sequencer caps
(Arbitrum 95 KB, Linea 60 KB), ERC-7562 LIM-010/LIM-060, EIP-8141 100k verify,
10 calibrated PQ workloads, and 6 paymaster provider profiles.

Unaudited research & simulation tooling — never use with real funds.
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from typing import Any

# ---------------------------------------------------------------------------
# Protocol & EntryPoint Constants
# ---------------------------------------------------------------------------

PAYMASTER_SIG_MAGIC = "0x22e325a297439656"
CANDIDE_SIGNING_PHASES = ("commit", "finalize")
ENTRYPOINT_VERSIONS = ("v0.7", "v0.8", "v0.9")
CALLDATA_REGIMES = ("eip7623", "eip7976")
PAYMENT_MODES = ("verifying", "erc20")
SIGNING_PHASE_OPTIONS = ("auto", "commit", "finalize")

UNUSED_GAS_PENALTY_PERCENT = 10
UNUSED_GAS_PENALTY_THRESHOLD = 40_000

TX_BASE_GAS = 21_000
EIP_7623_BASE_GAS = 21_000
EIP_7623_FLOOR_PER_TOKEN = 10  # 10 gas/zero byte, 40 gas/nonzero byte
EIP_7976_BASE_GAS = 15_000  # EIP-7976 + EIP-2780
EIP_7976_FLOOR_PER_TOKEN = 16  # 16 gas/zero byte, 64 gas/nonzero byte

STD_ZERO_BYTE_GAS = 4
STD_NONZERO_BYTE_GAS = 16

EIP_7825_TX_GAS_CAP = 16_777_216  # 2^24 Final/Fusaka per-tx cap
GETH_TX_MAX_SIZE_BYTES = 131_072  # 128 KiB public mempool txMaxSize
ARBITRUM_TX_SIZE_CAP_BYTES = 95_000  # Arbitrum Nitro default
LINEA_TX_SIZE_CAP_BYTES = 60_000  # Linea sequencer default

ERC_7562_MAX_USEROP_SIZE_BYTES = 8_192  # LIM-010
ERC_7562_MAX_VERIFICATION_GAS = 500_000  # LIM-060
EIP_8141_PUBLIC_MAX_VERIFY_GAS = 100_000

USEROP_WRAPPER_OVERHEAD_BYTES = 512
HANDLE_OPS_OVERHEAD_GAS = 250_000  # EntryPoint handleOps + innerHandleOp + ABI framing
EIP_150_DIVISOR = 63

VERIFYING_PM_VERIFICATION_GAS = 75_000
VERIFYING_PM_POST_OP_GAS = 0
ERC20_PM_VERIFICATION_GAS = 110_000
ERC20_PM_POST_OP_GAS = 95_000

WEI_PER_ETH = 10**18
WEI_PER_GWEI = 10**9
WEI_PER_MICRO_ETH = 10**12
BPS_DENOM = 10_000
MAX_CONCURRENT_OPS = 100_000
MAX_SAFETY_HEADROOM_BPS = 100_000
MAX_UNUSED_GAS = 30_000_000
MAX_SAFE_USD_CENTS = 9_007_199_254_740_991  # 2**53 - 1 (IEEE-754 exact integer parity bound)

ROUTES = (
    "NATIVE_EIP1559_RELAY",
    "VERIFYING_PAYMASTER_V09",
    "ERC20_PAYMASTER",
    "PRIVATE_BUNDLER_REQUIRED",
    "SPLIT_OR_DIRECT_TX",
)

# ---------------------------------------------------------------------------
# Network Profiles
# ---------------------------------------------------------------------------

NETWORKS: dict[str, dict[str, Any]] = {
    "ethereum_l1": {
        "id": "ethereum_l1",
        "label": "Ethereum L1",
        "tx_gas_cap": EIP_7825_TX_GAS_CAP,
        "tx_size_cap_bytes": GETH_TX_MAX_SIZE_BYTES,
        "default_gwei": "10",
        "is_l2": False,
    },
    "base": {
        "id": "base",
        "label": "Base (OP Stack)",
        "tx_gas_cap": EIP_7825_TX_GAS_CAP,
        "tx_size_cap_bytes": GETH_TX_MAX_SIZE_BYTES,
        "default_gwei": "0.01",
        "is_l2": True,
    },
    "op_mainnet": {
        "id": "op_mainnet",
        "label": "OP Mainnet (OP Stack)",
        "tx_gas_cap": EIP_7825_TX_GAS_CAP,
        "tx_size_cap_bytes": GETH_TX_MAX_SIZE_BYTES,
        "default_gwei": "0.01",
        "is_l2": True,
    },
    "arbitrum": {
        "id": "arbitrum",
        "label": "Arbitrum One (Nitro 95 KB cap)",
        "tx_gas_cap": EIP_7825_TX_GAS_CAP,
        "tx_size_cap_bytes": ARBITRUM_TX_SIZE_CAP_BYTES,
        "default_gwei": "0.02",
        "is_l2": True,
    },
    "linea": {
        "id": "linea",
        "label": "Linea (60 KB sequencer cap)",
        "tx_gas_cap": EIP_7825_TX_GAS_CAP,
        "tx_size_cap_bytes": LINEA_TX_SIZE_CAP_BYTES,
        "default_gwei": "0.05",
        "is_l2": True,
    },
}

# ---------------------------------------------------------------------------
# Verified Glaux / pq-stark-prover Workloads
# ---------------------------------------------------------------------------

WORKLOADS: dict[str, dict[str, Any]] = {
    "slh_dsa_single": {
        "id": "slh_dsa_single",
        "label": "SLH-DSA-SHA2-128s Single Signature (GlauxSlhVerifier)",
        "category": "direct_pq",
        "sig_bytes": 7_856,
        "tx_wire_bytes": 8_112,
        "userop_bytes": 7_856 + USEROP_WRAPPER_OVERHEAD_BYTES,
        "frame_gas": 826_900,
        "median_verify_gas": 831_665,
        "raw_tx_gas": 982_500,
        "eip7976_ref_tx_gas": 982_500,
        "verifications": 1,
        "native_relay_eligible": False,
        "erc8569_batch": False,
        "experimental": False,
    },
    "leansphincs_160": {
        "id": "leansphincs_160",
        "label": "leanSPHINCS-160 Compact Direct Signature",
        "category": "direct_pq",
        "sig_bytes": 6_772,
        "tx_wire_bytes": 7_028,
        "userop_bytes": 6_772 + USEROP_WRAPPER_OVERHEAD_BYTES,
        "frame_gas": 93_140,
        "median_verify_gas": 93_140,
        "raw_tx_gas": 226_588,
        "eip7976_ref_tx_gas": 464_792,
        "verifications": 1,
        "native_relay_eligible": False,
        "erc8569_batch": False,
        "experimental": False,
    },
    "calendar_shrincs_fast": {
        "id": "calendar_shrincs_fast",
        "label": "Calendar-SHRINCS Fast (Experimental Compact PQ)",
        "category": "direct_pq",
        "sig_bytes": 926,
        "tx_wire_bytes": 1_182,
        "userop_bytes": 926 + USEROP_WRAPPER_OVERHEAD_BYTES,
        "frame_gas": 22_300,
        "median_verify_gas": 22_300,
        "raw_tx_gas": 172_076,
        "eip7976_ref_tx_gas": 172_076,
        "verifications": 1,
        "native_relay_eligible": False,
        "erc8569_batch": False,
        "experimental": True,
    },
    "migra_0_0": {
        "id": "migra_0_0",
        "label": "Glaux MIGRA Plain (0,0) 2-of-m PqPair",
        "category": "migra",
        "sig_bytes": 15_778,
        "tx_wire_bytes": 16_034,
        "userop_bytes": 15_778 + USEROP_WRAPPER_OVERHEAD_BYTES,
        "frame_gas": 1_770_000,
        "median_verify_gas": 1_770_000,
        "raw_tx_gas": 2_043_765,
        "eip7976_ref_tx_gas": 2_043_765,
        "verifications": 2,
        "native_relay_eligible": True,
        "erc8569_batch": False,
        "experimental": False,
    },
    "migra_deferred_2_8": {
        "id": "migra_deferred_2_8",
        "label": "Glaux MIGRA Deferred-Cert (2,8) - 14 Verifications",
        "category": "migra",
        "sig_bytes": 110_446,
        "tx_wire_bytes": 110_702,
        "userop_bytes": 110_446 + USEROP_WRAPPER_OVERHEAD_BYTES,
        "frame_gas": 11_600_000,
        "median_verify_gas": 11_600_000,
        "raw_tx_gas": 13_870_000,
        "eip7976_ref_tx_gas": 13_870_000,
        "verifications": 14,
        "native_relay_eligible": True,
        "erc8569_batch": False,
        "experimental": False,
    },
    "migra_deferred_3_8": {
        "id": "migra_deferred_3_8",
        "label": "Glaux MIGRA Deferred-Cert (3,8) - 16 Verifications",
        "category": "migra",
        "sig_bytes": 126_224,
        "tx_wire_bytes": 126_480,
        "userop_bytes": 126_224 + USEROP_WRAPPER_OVERHEAD_BYTES,
        "frame_gas": 13_250_000,
        "median_verify_gas": 13_250_000,
        "raw_tx_gas": 15_840_000,
        "eip7976_ref_tx_gas": 15_840_000,
        "verifications": 16,
        "native_relay_eligible": True,
        "erc8569_batch": False,
        "experimental": False,
    },
    "stark_v031_l1": {
        "id": "stark_v031_l1",
        "label": "pq-stark-prover v0.3.1 Mainnet L1 STARK Batch (ERC-8569)",
        "category": "stark_batch",
        "sig_bytes": 105_800,
        "tx_wire_bytes": 105_800,
        "userop_bytes": 105_800 + USEROP_WRAPPER_OVERHEAD_BYTES,
        "frame_gas": 3_180_000,
        "median_verify_gas": 3_180_000,
        "raw_tx_gas": 4_900_000,
        "eip7976_ref_tx_gas": 6_790_000,
        "verifications": 1,
        "native_relay_eligible": False,
        "erc8569_batch": True,
        "experimental": False,
    },
    "stark_v090_l2": {
        "id": "stark_v090_l2",
        "label": "pq-stark-prover v0.9.0 L2 STARK Batch (ERC-8569)",
        "category": "stark_batch",
        "sig_bytes": 168_000,
        "tx_wire_bytes": 168_000,
        "userop_bytes": 168_000 + USEROP_WRAPPER_OVERHEAD_BYTES,
        "frame_gas": 5_650_000,
        "median_verify_gas": 5_650_000,
        "raw_tx_gas": 8_350_000,
        "eip7976_ref_tx_gas": 10_980_000,
        "verifications": 1,
        "native_relay_eligible": False,
        "erc8569_batch": True,
        "experimental": False,
    },
    "fp4_compact128_v2_c64": {
        "id": "fp4_compact128_v2_c64",
        "label": "Fp4Compact128V2 C64 STARK Batch (Sepolia)",
        "category": "stark_batch",
        "sig_bytes": 121_113,
        "tx_wire_bytes": 121_113,
        "userop_bytes": 121_113 + USEROP_WRAPPER_OVERHEAD_BYTES,
        "frame_gas": 14_200_000,
        "median_verify_gas": 14_200_000,
        "raw_tx_gas": 16_232_380,
        "eip7976_ref_tx_gas": 16_232_380,
        "verifications": 1,
        "native_relay_eligible": False,
        "erc8569_batch": True,
        "experimental": False,
    },
    "fp4_compact128_v2_c128": {
        "id": "fp4_compact128_v2_c128",
        "label": "Fp4Compact128V2 C128 STARK Batch (Sepolia)",
        "category": "stark_batch",
        "sig_bytes": 120_729,
        "tx_wire_bytes": 120_729,
        "userop_bytes": 120_729 + USEROP_WRAPPER_OVERHEAD_BYTES,
        "frame_gas": 14_350_000,
        "median_verify_gas": 14_350_000,
        "raw_tx_gas": 16_381_483,
        "eip7976_ref_tx_gas": 16_381_483,
        "verifications": 1,
        "native_relay_eligible": False,
        "erc8569_batch": True,
        "experimental": False,
    },
}

# ---------------------------------------------------------------------------
# Six Paymaster Provider Profiles (with honest [NEEDS_VERIFY] tags)
# ---------------------------------------------------------------------------

PROVIDERS: dict[str, dict[str, Any]] = {
    "pimlico": {
        "id": "pimlico",
        "label": "Pimlico (Singleton + ERC-20 PM / alto)",
        "bundler": "alto",
        "supported_ep_versions": ["v0.6", "v0.7", "v0.8", "v0.9"],
        "erc7677_supported": True,
        "eip7702_supported": True,
        "eip7702_opt_in": False,
        "max_verification_gas": 10_000_000,
        "max_op_bundle_gas": 16_000_000,
        "max_bundle_calldata_bytes": 90_000,
        "max_spend_per_uo_usd_cents": None,
        "max_spend_per_sender_usd_cents": None,
        "max_spend_global_usd_cents": None,
        "erc20_supported": True,
        "erc20_enterprise_only": False,
        "erc20_markup_bps": 1_000,
        "verifying_admin_fee_bps": 0,
        "supports_signing_phase": False,
        "needs_verify_fields": [
            "hosted_sim_vgl_cap",
            "hosted_op_gas_cap_8m_15m",
            "hosted_single_op_calldata_cap",
        ],
        "notes": (
            "singleton-paymaster (VERIFYING_MODE=0, ERC20_MODE=1); erc20-paymaster "
            "Modes 0-3 (Mode 1 cap); 10% (1.1x) markup; postOp refund; no FoT; "
            "hosted overrides [NEEDS_VERIFY]."
        ),
    },
    "alchemy": {
        "id": "alchemy",
        "label": "Alchemy (Gas Manager / rundler)",
        "bundler": "rundler",
        "supported_ep_versions": ["v0.6", "v0.7", "v0.8", "v0.9"],
        "erc7677_supported": True,
        "eip7702_supported": True,
        "eip7702_opt_in": False,
        "max_verification_gas": 5_000_000,
        "max_op_bundle_gas": 15_100_000,
        "max_bundle_calldata_bytes": ERC_7562_MAX_USEROP_SIZE_BYTES,
        "max_spend_per_uo_usd_cents": 2_000,
        "max_spend_per_sender_usd_cents": 10_000,
        "max_spend_global_usd_cents": 500_000,
        "erc20_supported": True,
        "erc20_enterprise_only": True,
        "erc20_markup_bps": 800,
        "verifying_admin_fee_bps": 800,
        "supports_signing_phase": False,
        "needs_verify_fields": [
            "hosted_vgl_cap",
            "hosted_calldata_cap",
            "enterprise_erc20_markup",
        ],
        "notes": (
            "OSS rundler 5M VGL / ~15.1M bundle; defaults $20 per-UO, $100 per-sender, "
            "$5,000 global; 8% PAYG mainnet admin fee; mainnet ERC-20 Enterprise-gated "
            "(custom markup [NEEDS_VERIFY])."
        ),
    },
    "coinbase_cdp": {
        "id": "coinbase_cdp",
        "label": "Coinbase CDP Paymaster",
        "bundler": "cdp",
        "supported_ep_versions": ["v0.6", "v0.7"],
        "erc7677_supported": True,
        "eip7702_supported": True,
        "eip7702_opt_in": False,
        "max_verification_gas": ERC_7562_MAX_VERIFICATION_GAS,
        "max_op_bundle_gas": EIP_7825_TX_GAS_CAP,
        "max_bundle_calldata_bytes": ERC_7562_MAX_USEROP_SIZE_BYTES,
        "max_spend_per_uo_usd_cents": None,
        "max_spend_per_sender_usd_cents": None,
        "max_spend_global_usd_cents": None,
        "erc20_supported": True,
        "erc20_enterprise_only": False,
        "erc20_markup_bps": 0,
        "verifying_admin_fee_bps": 0,
        "supports_signing_phase": False,
        "needs_verify_fields": [
            "ep_v08_v09_support",
            "hosted_vgl_op_cap",
            "hosted_calldata_cap",
            "usdc_erc20_markup",
        ],
        "notes": (
            "Base enforces EIP-7825 16.78M cap; ERC-7562 8 KiB canonical; USDC gas "
            "payments supported; v0.8/v0.9 and hosted caps [NEEDS_VERIFY]."
        ),
    },
    "biconomy": {
        "id": "biconomy",
        "label": "Biconomy (Gas Tank / MEE Supertransaction)",
        "bundler": "biconomy_mee",
        "supported_ep_versions": ["v0.7", "v0.8"],
        "erc7677_supported": True,
        "eip7702_supported": True,
        "eip7702_opt_in": False,
        "max_verification_gas": ERC_7562_MAX_VERIFICATION_GAS,
        "max_op_bundle_gas": 15_000_000,
        "max_bundle_calldata_bytes": ERC_7562_MAX_USEROP_SIZE_BYTES,
        "max_spend_per_uo_usd_cents": None,
        "max_spend_per_sender_usd_cents": None,
        "max_spend_global_usd_cents": None,
        "erc20_supported": True,
        "erc20_enterprise_only": False,
        "erc20_markup_bps": 0,
        "verifying_admin_fee_bps": 0,
        "supports_signing_phase": False,
        "needs_verify_fields": [
            "ep_v09_support",
            "hosted_vgl_op_cap",
            "hosted_calldata_cap",
            "erc20_markup",
        ],
        "notes": (
            "v0.7+ / MEE supertransaction; 7702 via MEE; Unified Gas Tank; native "
            "USDC/DAI + cross-chain gas abstraction; hosted caps [NEEDS_VERIFY]."
        ),
    },
    "zerodev": {
        "id": "zerodev",
        "label": "ZeroDev (Kernel + Paymaster)",
        "bundler": "zerodev",
        "supported_ep_versions": ["v0.7", "v0.8"],
        "erc7677_supported": True,
        "eip7702_supported": True,
        "eip7702_opt_in": False,
        "max_verification_gas": ERC_7562_MAX_VERIFICATION_GAS,
        "max_op_bundle_gas": 15_000_000,
        "max_bundle_calldata_bytes": ERC_7562_MAX_USEROP_SIZE_BYTES,
        "max_spend_per_uo_usd_cents": None,
        "max_spend_per_sender_usd_cents": None,
        "max_spend_global_usd_cents": None,
        "erc20_supported": True,
        "erc20_enterprise_only": False,
        "erc20_markup_bps": 0,
        "verifying_admin_fee_bps": 0,
        "supports_signing_phase": False,
        "needs_verify_fields": [
            "ep_v09_support",
            "hosted_vgl_op_cap",
            "hosted_calldata_cap",
            "erc20_markup",
        ],
        "notes": (
            "Default-deny policies; estimateGasInERC20() USDC oracle quote; "
            "v0.7-v0.8 (v0.9 and hosted caps [NEEDS_VERIFY])."
        ),
    },
    "candide": {
        "id": "candide",
        "label": "Candide (API V3 / InstaGas / voltaire)",
        "bundler": "voltaire",
        "supported_ep_versions": ["v0.6", "v0.7", "v0.8", "v0.9"],
        "erc7677_supported": True,
        "eip7702_supported": True,
        "eip7702_opt_in": True,
        "max_verification_gas": 10_000_000,
        "max_op_bundle_gas": 15_000_000,
        "max_bundle_calldata_bytes": ERC_7562_MAX_USEROP_SIZE_BYTES,
        "max_spend_per_uo_usd_cents": None,
        "max_spend_per_sender_usd_cents": None,
        "max_spend_global_usd_cents": None,
        "erc20_supported": True,
        "erc20_enterprise_only": False,
        "erc20_markup_bps": 0,
        "verifying_admin_fee_bps": 0,
        "supports_signing_phase": True,
        "needs_verify_fields": [
            "hosted_vgl_cap",
            "hosted_op_gas_cap_8m_15m",
            "hosted_calldata_cap",
            "erc20_markup",
        ],
        "notes": (
            "OSS voltaire 10M VGL; signingPhase commit|finalize; v0.6-v0.9; "
            "7702 opt-in; hosted caps and markup [NEEDS_VERIFY]."
        ),
    },
}

# ---------------------------------------------------------------------------
# Exact Integer Decimal & Rounding Helpers (100% Python <-> Node Parity)
# ---------------------------------------------------------------------------

_DECIMAL_RE = re.compile(r"^\d+(?:\.\d+)?$")
_FLOAT_SCI_RE = re.compile(r"^(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$")


def _require_non_neg_int(name: str, value: Any, *, min_val: int = 0, max_val: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{name} must be an integer")
    if value < min_val:
        raise ValueError(f"{name} must be >= {min_val}")
    if max_val is not None and value > max_val:
        raise ValueError(f"{name} must be <= {max_val}")
    return value


def _float_to_plain_decimal(raw: float, name: str) -> str:
    if not math.isfinite(raw) or raw < 0 or math.copysign(1.0, raw) < 0.0:
        raise ValueError(f"{name} must be a finite non-negative number")
    m = _FLOAT_SCI_RE.match(repr(raw))
    if not m:
        raise ValueError(f"{name} has invalid float representation: {raw!r}")
    whole_part, frac_part, exp_part = m.group(1), m.group(2) or "", m.group(3)
    digits = whole_part + frac_part
    exp = (int(exp_part) if exp_part is not None else 0) - len(frac_part)
    if exp >= 0:
        plain = digits + ("0" * exp)
    else:
        split_idx = len(digits) + exp
        if split_idx > 0:
            plain = f"{digits[:split_idx]}.{digits[split_idx:]}"
        else:
            plain = f"0.{'0' * (-split_idx)}{digits}"
    if "." in plain:
        plain = plain.rstrip("0").rstrip(".")
    return plain or "0"


def parse_decimal_scaled(raw: float | str, scale_digits: int, name: str) -> int:
    """Parse a non-negative decimal into an exact integer scaled by 10**scale_digits."""
    _require_non_neg_int("scale_digits", scale_digits, min_val=0, max_val=36)
    if isinstance(raw, bool):
        raise TypeError(f"{name} must be a non-negative decimal number")
    if isinstance(raw, float):
        text = _float_to_plain_decimal(raw, name)
    elif isinstance(raw, int):
        if raw < 0:
            raise ValueError(f"{name} must be >= 0")
        text = str(raw)
    elif isinstance(raw, str):
        text = raw.strip()
    else:
        raise TypeError(f"{name} must be a non-negative decimal number")

    if not _DECIMAL_RE.match(text):
        raise ValueError(f"{name} has invalid decimal syntax: {raw!r}")

    if "." in text:
        whole, frac = text.split(".", 1)
    else:
        whole, frac = text, ""

    if len(frac) > scale_digits:
        raise ValueError(f"{name} exceeds {scale_digits} decimal places: {raw!r}")

    frac_padded = frac.ljust(scale_digits, "0")
    return int(whole) * (10**scale_digits) + (int(frac_padded) if frac_padded else 0)


def div_round_half_up(num: int, den: int) -> int:
    """Deterministic non-negative half-up integer division (identical in Py and JS)."""
    _require_non_neg_int("num", num, min_val=0)
    _require_non_neg_int("den", den, min_val=1)
    return (num * 2 + den) // (2 * den)


def div_ceil(num: int, den: int) -> int:
    _require_non_neg_int("num", num, min_val=0)
    _require_non_neg_int("den", den, min_val=1)
    return (num + den - 1) // den


def format_fixed(scaled_value: int, decimals: int) -> str:
    _require_non_neg_int("scaled_value", scaled_value, min_val=0)
    _require_non_neg_int("decimals", decimals, min_val=0, max_val=36)
    if decimals == 0:
        return str(scaled_value)
    factor = 10**decimals
    whole = scaled_value // factor
    frac = scaled_value % factor
    return f"{whole}.{str(frac).zfill(decimals)}"


def format_wei_as_eth(wei: int, decimals: int = 6) -> str:
    _require_non_neg_int("wei", wei, min_val=0)
    _require_non_neg_int("decimals", decimals, min_val=0, max_val=18)
    scale_div = 10 ** (18 - decimals)
    scaled = div_round_half_up(wei, scale_div)
    return format_fixed(scaled, decimals)


def wei_to_usd_cents(wei: int, eth_price_usd_cents: int) -> int:
    _require_non_neg_int("wei", wei, min_val=0)
    _require_non_neg_int("eth_price_usd_cents", eth_price_usd_cents, min_val=0)
    cents = div_round_half_up(wei * eth_price_usd_cents, WEI_PER_ETH)
    if cents > MAX_SAFE_USD_CENTS:
        raise ValueError("USD cents value exceeds IEEE-754 safe integer range")
    return cents


def compute_calldata_floors(total_bytes: int, zero_bytes: int | None = None) -> dict[str, int]:
    """Compute EIP-7623 and EIP-7976+EIP-2780 calldata floors + standard gas."""
    _require_non_neg_int("total_bytes", total_bytes)
    if zero_bytes is None:
        z_bytes = 0
    else:
        z_bytes = _require_non_neg_int("zero_bytes", zero_bytes, min_val=0, max_val=total_bytes)
    nz_bytes = total_bytes - z_bytes
    tokens = z_bytes + 4 * nz_bytes
    std_calldata_gas = STD_ZERO_BYTE_GAS * z_bytes + STD_NONZERO_BYTE_GAS * nz_bytes
    eip7623_floor_gas = EIP_7623_BASE_GAS + EIP_7623_FLOOR_PER_TOKEN * tokens
    eip7976_floor_gas = EIP_7976_BASE_GAS + EIP_7976_FLOOR_PER_TOKEN * tokens
    return {
        "total_bytes": total_bytes,
        "zero_bytes": z_bytes,
        "nonzero_bytes": nz_bytes,
        "calldata_tokens": tokens,
        "std_calldata_gas": std_calldata_gas,
        "eip7623_floor_gas": eip7623_floor_gas,
        "eip7976_floor_gas": eip7976_floor_gas,
    }


def compute_unused_gas_penalty(
    ep_version: str,
    unused_call_gas: int,
    unused_post_op_gas: int,
) -> dict[str, int | bool]:
    """Compute EntryPoint unused-gas penalty (10%).

    - EP v0.7: pools `callGasLimit + paymasterPostOpGasLimit` unused execution gas with
      zero threshold (`threshold_gas = 0`) before applying the 10% floor. For backward
      compatibility, `call_unused_penalty_gas = (u_cgl * 10) // 100` and
      `post_op_unused_penalty_gas = total_unused_penalty_gas - call_unused_penalty_gas`,
      preserving `call_unused_penalty_gas + post_op_unused_penalty_gas == total_unused_penalty_gas`.
    - EP v0.8 / v0.9: applies 10% per field when unused CGL or pPostOp > 40,000.
    """
    if ep_version not in ENTRYPOINT_VERSIONS:
        raise ValueError(f"Unsupported ep_version: {ep_version!r}")
    u_cgl = _require_non_neg_int("unused_call_gas", unused_call_gas, max_val=MAX_UNUSED_GAS)
    u_post = _require_non_neg_int("unused_post_op_gas", unused_post_op_gas, max_val=MAX_UNUSED_GAS)
    penalty_active = True
    if ep_version == "v0.7":
        threshold_gas = 0
        pooled_unused = u_cgl + u_post
        total_penalty = (pooled_unused * UNUSED_GAS_PENALTY_PERCENT) // 100
        call_penalty = (u_cgl * UNUSED_GAS_PENALTY_PERCENT) // 100
        post_op_penalty = total_penalty - call_penalty
    else:
        threshold_gas = UNUSED_GAS_PENALTY_THRESHOLD
        call_penalty = (
            (u_cgl * UNUSED_GAS_PENALTY_PERCENT) // 100
            if u_cgl > UNUSED_GAS_PENALTY_THRESHOLD
            else 0
        )
        post_op_penalty = (
            (u_post * UNUSED_GAS_PENALTY_PERCENT) // 100
            if u_post > UNUSED_GAS_PENALTY_THRESHOLD
            else 0
        )
        total_penalty = call_penalty + post_op_penalty
    return {
        "penalty_active": penalty_active,
        "threshold_gas": threshold_gas,
        "penalty_percent": UNUSED_GAS_PENALTY_PERCENT,
        "unused_call_gas": u_cgl,
        "unused_post_op_gas": u_post,
        "call_unused_penalty_gas": call_penalty,
        "post_op_unused_penalty_gas": post_op_penalty,
        "total_unused_penalty_gas": total_penalty,
    }


def plan_migration_funding(
    *,
    workload_id: str = "migra_0_0",
    provider_id: str = "pimlico",
    ep_version: str = "v0.9",
    network_id: str = "ethereum_l1",
    calldata_regime: str = "eip7623",
    gas_price_gwei: float | str = "10",
    eth_price_usd: float | str = "3000",
    payment_mode: str = "verifying",
    concurrent_ops: int = 10,
    safety_headroom_bps: int = 2_000,
    unused_call_gas: int = 0,
    unused_post_op_gas: int = 0,
    zero_bytes: int | None = None,
    staked_paymaster: bool = False,
    enterprise_tier: bool = False,
    prefer_native_relay: bool = True,
    signing_phase: str = "auto",
) -> dict[str, Any]:
    """Deterministic PQ sponsorship gas, cost, policy blocker, and route planner."""
    if not isinstance(workload_id, str) or workload_id not in WORKLOADS:
        raise ValueError(f"Unknown workload_id: {workload_id!r}")
    if not isinstance(provider_id, str) or provider_id not in PROVIDERS:
        raise ValueError(f"Unknown provider_id: {provider_id!r}")
    if not isinstance(ep_version, str) or ep_version not in ENTRYPOINT_VERSIONS:
        raise ValueError(f"Unknown ep_version: {ep_version!r}")
    if not isinstance(network_id, str) or network_id not in NETWORKS:
        raise ValueError(f"Unknown network_id: {network_id!r}")
    if not isinstance(calldata_regime, str) or calldata_regime not in CALLDATA_REGIMES:
        raise ValueError(f"Unknown calldata_regime: {calldata_regime!r}")
    if not isinstance(payment_mode, str) or payment_mode not in PAYMENT_MODES:
        raise ValueError(f"Unknown payment_mode: {payment_mode!r}")
    if not isinstance(signing_phase, str) or signing_phase not in SIGNING_PHASE_OPTIONS:
        raise ValueError(f"Unknown signing_phase: {signing_phase!r}")
    if not isinstance(staked_paymaster, bool):
        raise TypeError("staked_paymaster must be a boolean")
    if not isinstance(enterprise_tier, bool):
        raise TypeError("enterprise_tier must be a boolean")
    if not isinstance(prefer_native_relay, bool):
        raise TypeError("prefer_native_relay must be a boolean")

    n_ops = _require_non_neg_int("concurrent_ops", concurrent_ops, min_val=1, max_val=MAX_CONCURRENT_OPS)
    headroom_bps = _require_non_neg_int(
        "safety_headroom_bps", safety_headroom_bps, min_val=0, max_val=MAX_SAFETY_HEADROOM_BPS
    )
    gas_price_wei = parse_decimal_scaled(gas_price_gwei, 9, "gas_price_gwei")
    eth_price_usd_cents = parse_decimal_scaled(eth_price_usd, 2, "eth_price_usd")

    workload = WORKLOADS[workload_id]
    provider = PROVIDERS[provider_id]
    network = NETWORKS[network_id]

    # 1. Direct tx calldata floor & binding gas
    tx_floors = compute_calldata_floors(workload["tx_wire_bytes"], zero_bytes=zero_bytes)
    baseline_std_calldata_gas = STD_NONZERO_BYTE_GAS * workload["tx_wire_bytes"]
    calldata_zero_discount = baseline_std_calldata_gas - tx_floors["std_calldata_gas"]
    active_floor_gas = (
        tx_floors["eip7623_floor_gas"] if calldata_regime == "eip7623" else tx_floors["eip7976_floor_gas"]
    )
    verification_gas_limit = workload["median_verify_gas"]
    adjusted_raw_tx_gas = max(
        TX_BASE_GAS + verification_gas_limit,
        workload["raw_tx_gas"] - calldata_zero_discount,
    )
    direct_tx_gas = max(adjusted_raw_tx_gas, active_floor_gas)
    calldata_floor_binding = active_floor_gas > adjusted_raw_tx_gas

    # 2. ERC-4337 UserOperation gas envelope
    u_penalty = compute_unused_gas_penalty(ep_version, unused_call_gas, unused_post_op_gas)
    raw_exec_after_verify = max(
        0,
        workload["raw_tx_gas"] - TX_BASE_GAS - baseline_std_calldata_gas - verification_gas_limit,
    )
    base_call_gas_limit = max(25_000, raw_exec_after_verify)
    call_gas_limit = base_call_gas_limit + u_penalty["unused_call_gas"]

    if payment_mode == "verifying":
        paymaster_verification_gas_limit = VERIFYING_PM_VERIFICATION_GAS
        base_post_op_gas = VERIFYING_PM_POST_OP_GAS
        empty_context = True
        requires_stake = False
        staking_rules: list[str] = []
        fee_bps = provider["verifying_admin_fee_bps"]
    else:
        paymaster_verification_gas_limit = ERC20_PM_VERIFICATION_GAS
        base_post_op_gas = ERC20_PM_POST_OP_GAS
        empty_context = False
        requires_stake = True
        staking_rules = ["SREP-010", "STO-033", "STO-040", "STO-041"]
        fee_bps = provider["erc20_markup_bps"]

    paymaster_post_op_gas_limit = base_post_op_gas + u_penalty["unused_post_op_gas"]

    # Pre-verification gas carries calldata + floor delta + EntryPoint/EIP-150 overhead
    eip150_holdback_gas = div_ceil(verification_gas_limit + base_call_gas_limit, EIP_150_DIVISOR)
    direct_non_exec_gas = max(TX_BASE_GAS, direct_tx_gas - verification_gas_limit - base_call_gas_limit)
    pre_verification_gas = direct_non_exec_gas + HANDLE_OPS_OVERHEAD_GAS + eip150_holdback_gas

    # Standard ERC-4337 worst-case maxCost gas envelope
    userop_max_gas = (
        pre_verification_gas
        + call_gas_limit
        + verification_gas_limit
        + paymaster_verification_gas_limit
        + paymaster_post_op_gas_limit
    )
    userop_base_gas = userop_max_gas - u_penalty["unused_call_gas"] - u_penalty["unused_post_op_gas"]
    userop_actual_billed_gas = userop_base_gas + u_penalty["total_unused_penalty_gas"]

    # 3. Exact Wei & USD Costs
    direct_cost_wei = direct_tx_gas * gas_price_wei
    direct_cost_usd_cents = wei_to_usd_cents(direct_cost_wei, eth_price_usd_cents)

    userop_max_cost_wei = userop_max_gas * gas_price_wei
    userop_max_cost_usd_cents = wei_to_usd_cents(userop_max_cost_wei, eth_price_usd_cents)

    userop_effective_max_cost_wei = div_round_half_up(userop_max_cost_wei * (BPS_DENOM + fee_bps), BPS_DENOM)
    userop_effective_max_cost_usd_cents = wei_to_usd_cents(userop_effective_max_cost_wei, eth_price_usd_cents)

    unused_penalty_wei = u_penalty["total_unused_penalty_gas"] * gas_price_wei
    unused_penalty_usd_cents = wei_to_usd_cents(unused_penalty_wei, eth_price_usd_cents)

    # 4. AA31 / EREP-010 Burst depositTo() Pre-Funding Sizing
    burst_base_wei = n_ops * userop_max_cost_wei
    burst_deposit_wei = div_ceil(burst_base_wei * (BPS_DENOM + headroom_bps), BPS_DENOM)
    burst_deposit_usd_cents = wei_to_usd_cents(burst_deposit_wei, eth_price_usd_cents)

    # 5. Parallel Signing & AA34 Risk Analysis
    parallel_signing_supported = ep_version == "v0.9"
    if signing_phase != "auto":
        if not provider["supports_signing_phase"]:
            raise ValueError(
                f"signing_phase {signing_phase!r} is not supported by provider {provider_id!r}"
            )
        if not parallel_signing_supported:
            raise ValueError(f"signing_phase {signing_phase!r} requires ep_version 'v0.9'")
        resolved_signing_phase = signing_phase
    elif provider["supports_signing_phase"] and parallel_signing_supported:
        resolved_signing_phase = "commit"
    else:
        resolved_signing_phase = "none"

    # 6. Policy & Protocol Blocker Flags
    erc7562_lim010_blocked = workload["userop_bytes"] > ERC_7562_MAX_USEROP_SIZE_BYTES
    erc7562_lim060_blocked = verification_gas_limit > ERC_7562_MAX_VERIFICATION_GAS
    canonical_mempool_blocked = erc7562_lim010_blocked or erc7562_lim060_blocked

    eip7825_direct_blocked = direct_tx_gas > network["tx_gas_cap"]
    eip7825_handleops_blocked = userop_max_gas > network["tx_gas_cap"]
    geth_128kib_blocked = workload["tx_wire_bytes"] > GETH_TX_MAX_SIZE_BYTES
    l2_sequencer_cap_blocked = workload["tx_wire_bytes"] > network["tx_size_cap_bytes"]
    eip8141_100k_verify_blocked = verification_gas_limit > EIP_8141_PUBLIC_MAX_VERIFY_GAS
    ep_serial_signing_aa34_risk = ep_version in ("v0.7", "v0.8")

    provider_ep_unsupported = ep_version not in provider["supported_ep_versions"]
    provider_vgl_blocked = verification_gas_limit > provider["max_verification_gas"]
    provider_bundle_gas_blocked = userop_max_gas > provider["max_op_bundle_gas"]
    provider_calldata_blocked = workload["userop_bytes"] > provider["max_bundle_calldata_bytes"]

    spend_cap_cents = provider["max_spend_per_uo_usd_cents"]
    alchemy_20usd_cap_blocked = (
        spend_cap_cents is not None and userop_effective_max_cost_usd_cents > spend_cap_cents
    )
    erc20_enterprise_gated = (
        payment_mode == "erc20" and provider["erc20_enterprise_only"] and not enterprise_tier
    )
    erc20_stake_required_unmet = payment_mode == "erc20" and not staked_paymaster

    flags: dict[str, bool] = {
        "alchemy_20usd_cap_blocked": alchemy_20usd_cap_blocked,
        "canonical_mempool_blocked": canonical_mempool_blocked,
        "eip7825_direct_blocked": eip7825_direct_blocked,
        "eip7825_handleops_blocked": eip7825_handleops_blocked,
        "eip8141_100k_verify_blocked": eip8141_100k_verify_blocked,
        "ep_serial_signing_aa34_risk": ep_serial_signing_aa34_risk,
        "erc20_enterprise_gated": erc20_enterprise_gated,
        "erc20_stake_required_unmet": erc20_stake_required_unmet,
        "erc7562_lim010_blocked": erc7562_lim010_blocked,
        "erc7562_lim060_blocked": erc7562_lim060_blocked,
        "geth_128kib_blocked": geth_128kib_blocked,
        "l2_sequencer_cap_blocked": l2_sequencer_cap_blocked,
        "provider_bundle_gas_blocked": provider_bundle_gas_blocked,
        "provider_calldata_blocked": provider_calldata_blocked,
        "provider_ep_unsupported": provider_ep_unsupported,
        "provider_vgl_blocked": provider_vgl_blocked,
    }

    blocker_pairs = [
        ("ALCHEMY_20USD_CAP", alchemy_20usd_cap_blocked),
        ("EIP-7825_DIRECT", eip7825_direct_blocked),
        ("EIP-7825_HANDLEOPS", eip7825_handleops_blocked),
        ("EIP-8141_100K_VERIFY", eip8141_100k_verify_blocked),
        ("EP_SERIAL_SIGNING_AA34", ep_serial_signing_aa34_risk),
        ("ERC-7562_LIM-010", erc7562_lim010_blocked),
        ("ERC-7562_LIM-060", erc7562_lim060_blocked),
        ("ERC20_ENTERPRISE_GATED", erc20_enterprise_gated),
        ("ERC20_STAKE_REQUIRED", erc20_stake_required_unmet),
        ("GETH_128KIB", geth_128kib_blocked),
        ("L2_SEQUENCER_CAP", l2_sequencer_cap_blocked),
        ("PROVIDER_BUNDLE_GAS_CAP", provider_bundle_gas_blocked),
        ("PROVIDER_CALLDATA_CAP", provider_calldata_blocked),
        ("PROVIDER_EP_UNSUPPORTED", provider_ep_unsupported),
        ("PROVIDER_VGL_CAP", provider_vgl_blocked),
    ]
    active_blockers = [code for code, is_active in blocker_pairs if is_active]

    provider_policy_pass = not (
        provider_ep_unsupported
        or provider_vgl_blocked
        or provider_bundle_gas_blocked
        or provider_calldata_blocked
        or alchemy_20usd_cap_blocked
    )

    # 7. Deterministic Route Selection
    requires_private_bundler = False
    if geth_128kib_blocked or l2_sequencer_cap_blocked or eip7825_direct_blocked:
        primary_route = "SPLIT_OR_DIRECT_TX"
        route_rationale = (
            "Exceeds Geth 128 KiB txMaxSize, L2 sequencer calldata cap, or direct "
            "EIP-7825 16,777,216 gas cap; split proof/certs or submit via private builder."
        )
    elif workload["native_relay_eligible"] and prefer_native_relay:
        primary_route = "NATIVE_EIP1559_RELAY"
        route_rationale = (
            "Permissionless native EIP-1559 relay bypasses ERC-4337 LIM-010/LIM-060, "
            "handleOps overhead, and AA34 serial signing risk."
        )
    elif eip7825_handleops_blocked:
        primary_route = "SPLIT_OR_DIRECT_TX"
        route_rationale = (
            "Fits EIP-7825 (16,777,216) as a direct tx but overflows under ERC-4337 "
            "handleOps overhead; submit as direct EIP-1559 tx or split verification."
        )
    elif payment_mode == "erc20":
        if (
            provider["erc20_supported"]
            and not erc20_enterprise_gated
            and not erc20_stake_required_unmet
            and provider_policy_pass
            and not canonical_mempool_blocked
        ):
            primary_route = "ERC20_PAYMASTER"
            route_rationale = (
                "Staked ERC-20 paymaster within canonical ERC-7562 and provider policy "
                "caps; postOp settlement active."
            )
        else:
            primary_route = "PRIVATE_BUNDLER_REQUIRED"
            requires_private_bundler = True
            route_rationale = (
                "ERC-20 sponsorship blocked by canonical ERC-7562 limits, provider caps, "
                "Enterprise gating, or unstaked paymaster (SREP-010/STO-033); use private "
                "bundler or pure verifying paymaster."
            )
    else:
        # payment_mode == "verifying"
        if provider_policy_pass and ep_version == "v0.9":
            primary_route = "VERIFYING_PAYMASTER_V09"
            requires_private_bundler = canonical_mempool_blocked
            route_rationale = (
                "Pure verifying paymaster on EP v0.9 using PAYMASTER_SIG_MAGIC "
                "(0x22e325a297439656) for parallel PQ signing with empty context and "
                "zero postOp staking friction."
            )
        else:
            primary_route = "PRIVATE_BUNDLER_REQUIRED"
            requires_private_bundler = True
            route_rationale = (
                "Canonical ERC-7562, EP v0.7/v0.8 serial AA34 risk, or selected provider "
                "caps/EP support block sponsorship; route via self-hosted alto/voltaire "
                "bundler (10M VGL) on EP v0.9."
            )

    return {
        "inputs": {
            "calldata_regime": calldata_regime,
            "concurrent_ops": n_ops,
            "enterprise_tier": enterprise_tier,
            "ep_version": ep_version,
            "eth_price_usd": format_fixed(eth_price_usd_cents, 2),
            "gas_price_gwei": format_fixed(gas_price_wei, 9).rstrip("0").rstrip(".") or "0",
            "network_id": network_id,
            "payment_mode": payment_mode,
            "prefer_native_relay": prefer_native_relay,
            "provider_id": provider_id,
            "safety_headroom_bps": headroom_bps,
            "signing_phase": signing_phase,
            "staked_paymaster": staked_paymaster,
            "unused_call_gas": u_penalty["unused_call_gas"],
            "unused_post_op_gas": u_penalty["unused_post_op_gas"],
            "workload_id": workload_id,
            "zero_bytes": tx_floors["zero_bytes"],
        },
        "workload": {
            "category": workload["category"],
            "erc8569_batch": workload["erc8569_batch"],
            "experimental": workload["experimental"],
            "id": workload["id"],
            "label": workload["label"],
            "native_relay_eligible": workload["native_relay_eligible"],
            "sig_bytes": workload["sig_bytes"],
            "tx_wire_bytes": workload["tx_wire_bytes"],
            "userop_bytes": workload["userop_bytes"],
            "verifications": workload["verifications"],
        },
        "provider": {
            "bundler": provider["bundler"],
            "eip7702_opt_in": provider["eip7702_opt_in"],
            "eip7702_supported": provider["eip7702_supported"],
            "erc7677_supported": provider["erc7677_supported"],
            "fee_or_markup_bps": fee_bps,
            "id": provider["id"],
            "label": provider["label"],
            "needs_verify_fields": list(provider["needs_verify_fields"]),
            "supported_ep_versions": list(provider["supported_ep_versions"]),
        },
        "gas": {
            "active_floor_gas": active_floor_gas,
            "base_call_gas_limit": base_call_gas_limit,
            "call_gas_limit": call_gas_limit,
            "calldata_floor_binding": calldata_floor_binding,
            "calldata_tokens": tx_floors["calldata_tokens"],
            "direct_tx_gas": direct_tx_gas,
            "eip150_holdback_gas": eip150_holdback_gas,
            "eip7623_floor_gas": tx_floors["eip7623_floor_gas"],
            "eip7976_floor_gas": tx_floors["eip7976_floor_gas"],
            "eip7976_ref_tx_gas": workload["eip7976_ref_tx_gas"],
            "frame_gas": workload["frame_gas"],
            "handle_ops_overhead_gas": HANDLE_OPS_OVERHEAD_GAS,
            "nonzero_bytes": tx_floors["nonzero_bytes"],
            "paymaster_post_op_gas_limit": paymaster_post_op_gas_limit,
            "paymaster_verification_gas_limit": paymaster_verification_gas_limit,
            "pre_verification_gas": pre_verification_gas,
            "raw_tx_gas": workload["raw_tx_gas"],
            "std_calldata_gas": tx_floors["std_calldata_gas"],
            "userop_actual_billed_gas": userop_actual_billed_gas,
            "userop_base_gas": userop_base_gas,
            "userop_max_gas": userop_max_gas,
            "verification_gas_limit": verification_gas_limit,
            "zero_bytes": tx_floors["zero_bytes"],
        },
        "unused_gas_penalty": {
            "call_unused_penalty_gas": u_penalty["call_unused_penalty_gas"],
            "penalty_active": u_penalty["penalty_active"],
            "penalty_percent": u_penalty["penalty_percent"],
            "penalty_usd": format_fixed(unused_penalty_usd_cents, 2),
            "penalty_usd_cents": unused_penalty_usd_cents,
            "penalty_wei": str(unused_penalty_wei),
            "post_op_unused_penalty_gas": u_penalty["post_op_unused_penalty_gas"],
            "threshold_gas": u_penalty["threshold_gas"],
            "total_unused_penalty_gas": u_penalty["total_unused_penalty_gas"],
        },
        "economics": {
            "direct_tx_cost_eth": format_wei_as_eth(direct_cost_wei),
            "direct_tx_cost_usd": format_fixed(direct_cost_usd_cents, 2),
            "direct_tx_cost_usd_cents": direct_cost_usd_cents,
            "direct_tx_cost_wei": str(direct_cost_wei),
            "fee_or_markup_bps": fee_bps,
            "userop_effective_max_cost_eth": format_wei_as_eth(userop_effective_max_cost_wei),
            "userop_effective_max_cost_usd": format_fixed(userop_effective_max_cost_usd_cents, 2),
            "userop_effective_max_cost_usd_cents": userop_effective_max_cost_usd_cents,
            "userop_effective_max_cost_wei": str(userop_effective_max_cost_wei),
            "userop_max_cost_eth": format_wei_as_eth(userop_max_cost_wei),
            "userop_max_cost_usd": format_fixed(userop_max_cost_usd_cents, 2),
            "userop_max_cost_usd_cents": userop_max_cost_usd_cents,
            "userop_max_cost_wei": str(userop_max_cost_wei),
        },
        "paymaster_deposit_sizing": {
            "burst_base_eth": format_wei_as_eth(burst_base_wei),
            "burst_base_wei": str(burst_base_wei),
            "burst_deposit_eth": format_wei_as_eth(burst_deposit_wei),
            "burst_deposit_usd": format_fixed(burst_deposit_usd_cents, 2),
            "burst_deposit_usd_cents": burst_deposit_usd_cents,
            "burst_deposit_wei": str(burst_deposit_wei),
            "concurrent_ops": n_ops,
            "empty_context": empty_context,
            "requires_stake": requires_stake,
            "rule_ref": "AA31/EREP-010",
            "safety_headroom_bps": headroom_bps,
            "staking_rules": staking_rules,
        },
        "signing": {
            "candide_signing_phase": resolved_signing_phase,
            "ep_version": ep_version,
            "parallel_signing_supported": parallel_signing_supported,
            "paymaster_sig_magic": PAYMASTER_SIG_MAGIC if parallel_signing_supported else None,
            "serial_signing_aa34_risk": ep_serial_signing_aa34_risk,
        },
        "policy": {
            "active_blockers": active_blockers,
            "flags": flags,
            "provider_policy_pass": provider_policy_pass,
        },
        "routing": {
            "primary_route": primary_route,
            "rationale": route_rationale,
            "requires_private_bundler": requires_private_bundler,
        },
    }


def list_presets() -> dict[str, Any]:
    return {
        "constants": {
            "ARBITRUM_TX_SIZE_CAP_BYTES": ARBITRUM_TX_SIZE_CAP_BYTES,
            "CANDIDE_SIGNING_PHASES": list(CANDIDE_SIGNING_PHASES),
            "EIP_7623_BASE_GAS": EIP_7623_BASE_GAS,
            "EIP_7623_FLOOR_PER_TOKEN": EIP_7623_FLOOR_PER_TOKEN,
            "EIP_7825_TX_GAS_CAP": EIP_7825_TX_GAS_CAP,
            "EIP_7976_BASE_GAS": EIP_7976_BASE_GAS,
            "EIP_7976_FLOOR_PER_TOKEN": EIP_7976_FLOOR_PER_TOKEN,
            "EIP_8141_PUBLIC_MAX_VERIFY_GAS": EIP_8141_PUBLIC_MAX_VERIFY_GAS,
            "ERC_7562_MAX_USEROP_SIZE_BYTES": ERC_7562_MAX_USEROP_SIZE_BYTES,
            "ERC_7562_MAX_VERIFICATION_GAS": ERC_7562_MAX_VERIFICATION_GAS,
            "GETH_TX_MAX_SIZE_BYTES": GETH_TX_MAX_SIZE_BYTES,
            "LINEA_TX_SIZE_CAP_BYTES": LINEA_TX_SIZE_CAP_BYTES,
            "PAYMASTER_SIG_MAGIC": PAYMASTER_SIG_MAGIC,
            "ROUTES": list(ROUTES),
            "UNUSED_GAS_PENALTY_PERCENT": UNUSED_GAS_PENALTY_PERCENT,
            "UNUSED_GAS_PENALTY_THRESHOLD": UNUSED_GAS_PENALTY_THRESHOLD,
        },
        "networks": list(NETWORKS.keys()),
        "providers": list(PROVIDERS.keys()),
        "workloads": list(WORKLOADS.keys()),
    }


VECTOR_GAS_REGIMES: tuple[dict[str, str], ...] = (
    {
        "id": "l1_eip7623_1gwei",
        "network_id": "ethereum_l1",
        "calldata_regime": "eip7623",
        "gas_price_gwei": "1",
        "eth_price_usd": "3000",
    },
    {
        "id": "l1_eip7623_10gwei",
        "network_id": "ethereum_l1",
        "calldata_regime": "eip7623",
        "gas_price_gwei": "10",
        "eth_price_usd": "3000",
    },
    {
        "id": "l1_eip7976_10gwei",
        "network_id": "ethereum_l1",
        "calldata_regime": "eip7976",
        "gas_price_gwei": "10",
        "eth_price_usd": "3000",
    },
    {
        "id": "arbitrum_eip7976_0_02gwei",
        "network_id": "arbitrum",
        "calldata_regime": "eip7976",
        "gas_price_gwei": "0.02",
        "eth_price_usd": "3000",
    },
    {
        "id": "linea_eip7623_0_05gwei",
        "network_id": "linea",
        "calldata_regime": "eip7623",
        "gas_price_gwei": "0.05",
        "eth_price_usd": "3000",
    },
)


def generate_vectors() -> dict[str, Any]:
    """Generate canonical deterministic vectors across the full matrix + edge cases."""
    matrix_vectors: list[dict[str, Any]] = []
    for workload_id in WORKLOADS:
        for provider_id in PROVIDERS:
            for ep_version in ENTRYPOINT_VERSIONS:
                for regime in VECTOR_GAS_REGIMES:
                    res = plan_migration_funding(
                        workload_id=workload_id,
                        provider_id=provider_id,
                        ep_version=ep_version,
                        network_id=regime["network_id"],
                        calldata_regime=regime["calldata_regime"],
                        gas_price_gwei=regime["gas_price_gwei"],
                        eth_price_usd=regime["eth_price_usd"],
                    )
                    matrix_vectors.append(
                        {
                            "active_blockers": res["policy"]["active_blockers"],
                            "burst_deposit_eth": res["paymaster_deposit_sizing"]["burst_deposit_eth"],
                            "burst_deposit_wei": res["paymaster_deposit_sizing"]["burst_deposit_wei"],
                            "calldata_floor_binding": res["gas"]["calldata_floor_binding"],
                            "direct_tx_cost_usd": res["economics"]["direct_tx_cost_usd"],
                            "direct_tx_gas": res["gas"]["direct_tx_gas"],
                            "ep_version": ep_version,
                            "parallel_signing_supported": res["signing"]["parallel_signing_supported"],
                            "primary_route": res["routing"]["primary_route"],
                            "provider_id": provider_id,
                            "provider_policy_pass": res["policy"]["provider_policy_pass"],
                            "regime_id": regime["id"],
                            "requires_private_bundler": res["routing"]["requires_private_bundler"],
                            "userop_effective_max_cost_usd": res["economics"]["userop_effective_max_cost_usd"],
                            "userop_max_gas": res["gas"]["userop_max_gas"],
                            "workload_id": workload_id,
                        }
                    )

    edge_cases_spec: list[tuple[str, dict[str, Any]]] = [
        (
            "penalty_v07_pooled_no_threshold",
            {"workload_id": "slh_dsa_single", "provider_id": "pimlico", "ep_version": "v0.7",
             "unused_call_gas": 25_000, "unused_post_op_gas": 25_000},
        ),
        (
            "penalty_v08_boundary_40000",
            {"workload_id": "slh_dsa_single", "provider_id": "pimlico", "ep_version": "v0.8",
             "unused_call_gas": 40_000},
        ),
        (
            "penalty_v08_boundary_40001",
            {"workload_id": "slh_dsa_single", "provider_id": "pimlico", "ep_version": "v0.8",
             "unused_call_gas": 40_001},
        ),
        (
            "penalty_v09_1m_padding_and_postop",
            {"workload_id": "leansphincs_160", "provider_id": "pimlico", "ep_version": "v0.9",
             "payment_mode": "erc20", "staked_paymaster": True, "unused_call_gas": 1_000_000,
             "unused_post_op_gas": 50_000},
        ),
        (
            "erc20_pimlico_staked_leansphincs",
            {"workload_id": "leansphincs_160", "provider_id": "pimlico", "ep_version": "v0.9",
             "payment_mode": "erc20", "staked_paymaster": True},
        ),
        (
            "erc20_pimlico_unstaked_blocked",
            {"workload_id": "leansphincs_160", "provider_id": "pimlico", "ep_version": "v0.9",
             "payment_mode": "erc20", "staked_paymaster": False},
        ),
        (
            "erc20_alchemy_non_enterprise_blocked",
            {"workload_id": "calendar_shrincs_fast", "provider_id": "alchemy", "ep_version": "v0.9",
             "payment_mode": "erc20", "staked_paymaster": True, "enterprise_tier": False,
             "gas_price_gwei": "5"},
        ),
        (
            "erc20_alchemy_enterprise_allowed",
            {"workload_id": "calendar_shrincs_fast", "provider_id": "alchemy", "ep_version": "v0.9",
             "payment_mode": "erc20", "staked_paymaster": True, "enterprise_tier": True,
             "gas_price_gwei": "5"},
        ),
        (
            "migra_forced_4337_comparison",
            {"workload_id": "migra_0_0", "provider_id": "pimlico", "ep_version": "v0.9",
             "prefer_native_relay": False},
        ),
        (
            "candide_finalize_phase_v09",
            {"workload_id": "calendar_shrincs_fast", "provider_id": "candide", "ep_version": "v0.9",
             "signing_phase": "finalize"},
        ),
        (
            "zero_bytes_split_stark_v031_eip7976",
            {"workload_id": "stark_v031_l1", "provider_id": "pimlico", "ep_version": "v0.9",
             "calldata_regime": "eip7976", "zero_bytes": 25_000},
        ),
        (
            "burst_deposit_zero_headroom_10_ops",
            {"workload_id": "migra_deferred_2_8", "provider_id": "pimlico", "ep_version": "v0.9",
             "concurrent_ops": 10, "safety_headroom_bps": 0, "gas_price_gwei": "10"},
        ),
    ]
    edge_vectors = [
        {"case_id": case_id, "result": plan_migration_funding(**kwargs)}
        for case_id, kwargs in edge_cases_spec
    ]

    return {
        "edge_count": len(edge_vectors),
        "edge_vectors": edge_vectors,
        "matrix_count": len(matrix_vectors),
        "matrix_vectors": matrix_vectors,
        "schema_version": "kit-l-paymaster-pq-sim-v1",
    }


def run_self_test() -> dict[str, Any]:
    """Run built-in deterministic assertions."""
    checks: list[tuple[str, bool, str]] = []

    def check(name: str, cond: bool, detail: str = "") -> None:
        checks.append((name, bool(cond), detail))

    r_migra = plan_migration_funding(workload_id="migra_0_0", provider_id="pimlico", ep_version="v0.9")
    check("migra_0_0_native_relay", r_migra["routing"]["primary_route"] == "NATIVE_EIP1559_RELAY")
    check("migra_0_0_direct_usd_61_31", r_migra["economics"]["direct_tx_cost_usd"] == "61.31")

    r_slh_pim = plan_migration_funding(workload_id="slh_dsa_single", provider_id="pimlico", ep_version="v0.9")
    check("slh_pimlico_v09_verifying", r_slh_pim["routing"]["primary_route"] == "VERIFYING_PAYMASTER_V09")
    check("slh_pimlico_v09_magic", r_slh_pim["signing"]["paymaster_sig_magic"] == PAYMASTER_SIG_MAGIC)
    check("slh_pimlico_lim010_and_lim060", (
        r_slh_pim["policy"]["flags"]["erc7562_lim010_blocked"]
        and r_slh_pim["policy"]["flags"]["erc7562_lim060_blocked"]
    ))

    r_slh_alc = plan_migration_funding(workload_id="slh_dsa_single", provider_id="alchemy", ep_version="v0.9")
    check("slh_alchemy_20usd_blocked", r_slh_alc["policy"]["flags"]["alchemy_20usd_cap_blocked"])
    check("slh_alchemy_private_bundler", r_slh_alc["routing"]["primary_route"] == "PRIVATE_BUNDLER_REQUIRED")

    r_cal = plan_migration_funding(workload_id="calendar_shrincs_fast", provider_id="pimlico", ep_version="v0.9")
    check("cal_fits_eip8141_100k", not r_cal["policy"]["flags"]["eip8141_100k_verify_blocked"])
    check("cal_fits_erc7562", not r_cal["policy"]["flags"]["canonical_mempool_blocked"])

    r_erc20 = plan_migration_funding(
        workload_id="leansphincs_160",
        provider_id="pimlico",
        ep_version="v0.9",
        payment_mode="erc20",
        staked_paymaster=True,
    )
    check("erc20_staked_route", r_erc20["routing"]["primary_route"] == "ERC20_PAYMASTER")
    check("erc20_10pct_markup", r_erc20["economics"]["fee_or_markup_bps"] == 1_000)

    r_c64 = plan_migration_funding(workload_id="fp4_compact128_v2_c64", provider_id="pimlico", ep_version="v0.9")
    check("c64_direct_fits_7825", not r_c64["policy"]["flags"]["eip7825_direct_blocked"])
    check("c64_handleops_overflows_7825", r_c64["policy"]["flags"]["eip7825_handleops_blocked"])
    check("c64_split_or_direct", r_c64["routing"]["primary_route"] == "SPLIT_OR_DIRECT_TX")

    r_v090 = plan_migration_funding(workload_id="stark_v090_l2", provider_id="pimlico", ep_version="v0.9")
    check("v090_geth_128kib_blocked", r_v090["policy"]["flags"]["geth_128kib_blocked"])
    check("v090_split_or_direct", r_v090["routing"]["primary_route"] == "SPLIT_OR_DIRECT_TX")

    p_v07_30k = compute_unused_gas_penalty("v0.7", 30_000, 0)
    p_v07_pool = compute_unused_gas_penalty("v0.7", 25_000, 25_000)
    p_v07_1m = compute_unused_gas_penalty("v0.7", 1_000_000, 0)
    p_v08 = compute_unused_gas_penalty("v0.8", 1_000_000, 50_000)
    p_bdr = compute_unused_gas_penalty("v0.9", 40_000, 40_001)
    check(
        "penalty_v07_30k_no_threshold",
        p_v07_30k["penalty_active"]
        and p_v07_30k["threshold_gas"] == 0
        and p_v07_30k["total_unused_penalty_gas"] == 3_000,
    )
    check("penalty_v07_pooled_25k_25k", p_v07_pool["total_unused_penalty_gas"] == 5_000)
    check("penalty_v07_1m_padding", p_v07_1m["total_unused_penalty_gas"] == 100_000)
    check("penalty_v08_105000", p_v08["total_unused_penalty_gas"] == 105_000)
    check(
        "penalty_v09_threshold",
        p_bdr["call_unused_penalty_gas"] == 0 and p_bdr["post_op_unused_penalty_gas"] == 4_000,
    )

    r_arb = plan_migration_funding(
        workload_id="stark_v031_l1", provider_id="pimlico", ep_version="v0.9", network_id="arbitrum"
    )
    check("arb_95kb_blocked", r_arb["policy"]["flags"]["l2_sequencer_cap_blocked"])
    check("arb_split_or_direct", r_arb["routing"]["primary_route"] == "SPLIT_OR_DIRECT_TX")

    passed = sum(1 for _, ok, _ in checks if ok)
    failed = [{"name": name, "detail": detail} for name, ok, detail in checks if not ok]
    return {
        "failed": failed,
        "ok": len(failed) == 0,
        "passed": passed,
        "total": len(checks),
    }


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, indent=2, sort_keys=True, ensure_ascii=True)


_MAX_SAFE_JS_INT = (1 << 53) - 1
_MAX_CLI_INT_LEN = 32


def _ascii_int(raw: str) -> int:
    if not (raw and len(raw) <= _MAX_CLI_INT_LEN and raw.isascii() and raw.isdigit()):
        raise argparse.ArgumentTypeError(f"invalid ASCII integer value: {raw!r}")
    val = int(raw)
    if val > _MAX_SAFE_JS_INT:
        raise argparse.ArgumentTypeError(f"integer out of safe range: {raw!r}")
    return val


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="ERC-4337 & EIP-7702 Paymaster PQ Sponsorship Simulator",
        allow_abbrev=False,
    )
    parser.add_argument("--workload", default="migra_0_0", help="Workload preset ID")
    parser.add_argument("--provider", default="pimlico", help="Paymaster provider preset ID")
    parser.add_argument("--ep-version", default="v0.9", help="EntryPoint version (v0.7|v0.8|v0.9)")
    parser.add_argument("--network", default="ethereum_l1", help="Network preset ID")
    parser.add_argument("--calldata-regime", default="eip7623", help="Calldata floor regime (eip7623|eip7976)")
    parser.add_argument("--gas-price-gwei", default="10", help="Gas price in gwei (decimal)")
    parser.add_argument("--eth-price-usd", default="3000", help="ETH price in USD (decimal)")
    parser.add_argument("--payment-mode", default="verifying", help="Paymaster mode (verifying|erc20)")
    parser.add_argument(
        "--concurrent-ops", type=_ascii_int, default=10, help="Concurrent pending ops for AA31/EREP-010"
    )
    parser.add_argument("--safety-headroom-bps", type=_ascii_int, default=2_000, help="Burst deposit headroom in bps")
    parser.add_argument("--unused-call-gas", type=_ascii_int, default=0, help="Unused callGasLimit padding")
    parser.add_argument(
        "--unused-post-op-gas", type=_ascii_int, default=0, help="Unused paymasterPostOpGasLimit padding"
    )
    parser.add_argument("--zero-bytes", type=_ascii_int, default=None, help="Explicit zero-byte count in tx calldata")
    parser.add_argument("--staked-paymaster", action="store_true", help="Mark paymaster as staked (ERC-20)")
    parser.add_argument("--enterprise-tier", action="store_true", help="Enable provider Enterprise tier")
    parser.add_argument("--no-native-relay", action="store_true", help="Disable native EIP-1559 relay preference")
    parser.add_argument("--signing-phase", default="auto", help="Signing phase (auto|commit|finalize)")
    parser.add_argument("--list-presets", action="store_true", help="Print preset catalog as canonical JSON")
    parser.add_argument("--vectors", action="store_true", help="Emit full deterministic parity vectors JSON")
    parser.add_argument("--self-test", action="store_true", help="Run built-in self-test suite")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        if args.self_test:
            res = run_self_test()
            print(_canonical_json(res))
            return 0 if res["ok"] else 1
        if args.list_presets:
            print(_canonical_json(list_presets()))
            return 0
        if args.vectors:
            print(_canonical_json(generate_vectors()))
            return 0
        result = plan_migration_funding(
            workload_id=args.workload,
            provider_id=args.provider,
            ep_version=args.ep_version,
            network_id=args.network,
            calldata_regime=args.calldata_regime,
            gas_price_gwei=args.gas_price_gwei,
            eth_price_usd=args.eth_price_usd,
            payment_mode=args.payment_mode,
            concurrent_ops=args.concurrent_ops,
            safety_headroom_bps=args.safety_headroom_bps,
            unused_call_gas=args.unused_call_gas,
            unused_post_op_gas=args.unused_post_op_gas,
            zero_bytes=args.zero_bytes,
            staked_paymaster=args.staked_paymaster,
            enterprise_tier=args.enterprise_tier,
            prefer_native_relay=not args.no_native_relay,
            signing_phase=args.signing_phase,
        )
        print(_canonical_json(result))
        return 0
    except (TypeError, ValueError) as exc:
        print(_canonical_json({"error": str(exc), "ok": False}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
