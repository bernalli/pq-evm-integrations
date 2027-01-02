"""L2 Security Council Post-Quantum Shadow Simulator (Zero-Dependency Stdlib).

Models real Ethereum L2 Security Council topologies, L2BEAT Stage-2 dual
external-weight / external-seat invariants, Quorum-Atlas pause-only covering
designs, and four post-quantum execution rails under EIP-7976 (64 gas/B),
EIP-7825 (16,777,216 per-tx gas cap), EIP-150 (63/64 holdback), and L2
sequencer transaction-size caps (Arbitrum 95,000 B, Linea 60,000 B,
Geth public pool 131,072 B).

Unaudited research/shadow-mode simulation tool. Not for production signing.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass
from typing import Any

# ---------------------------------------------------------------------------
# Protocol & Execution Constants (Reconciled Benchmarks)
# ---------------------------------------------------------------------------

MAX_COUNCIL_SEATS = 128  # Max quorum/roster capacity of C128 and v2.0.0 Single-L2 circuits
MAX_PROFILE_ID_LEN = 128

EIP_7825_TX_GAS_CAP = 16_777_216  # 2^24 per-transaction gas cap (Fusaka, Final)
TX_BASE_GAS = 21_000
EIP_7623_FLOOR_GAS_PER_BYTE = 40  # Prague/Fusaka calldata floor
EIP_7976_FLOOR_GAS_PER_BYTE = 64  # EIP-7976 calldata floor (64 gas/byte)
EIP_150_DIVISOR = 63  # 63/64 rule holdback G / 63
EIP_7934_BLOCK_RLP_CAP = 10_485_760  # ~10 MiB L1 block RLP cap (private builders)

GETH_POOL_TX_SIZE_CAP = 131_072  # 128 KiB public mempool policy (L1/OP/Base)
ARBITRUM_TX_SIZE_CAP = 95_000  # Arbitrum Nitro MaxTxDataSize default
LINEA_TX_SIZE_CAP = 60_000  # Linea max-tx-calldata-size default

NETWORK_PROFILES: dict[str, dict[str, Any]] = {
    "l1_op_base": {
        "id": "l1_op_base",
        "label": "Ethereum L1 / OP Mainnet / Base",
        "tx_gas_cap": EIP_7825_TX_GAS_CAP,
        "tx_size_cap": GETH_POOL_TX_SIZE_CAP,
        "supports_private_builder_eip7934": True,
    },
    "arbitrum": {
        "id": "arbitrum",
        "label": "Arbitrum One (Nitro 95 KB cap / L1 16.78M bridge)",
        "tx_gas_cap": EIP_7825_TX_GAS_CAP,
        "l2_native_tx_gas_cap": 32_000_000,
        "tx_size_cap": ARBITRUM_TX_SIZE_CAP,
        "supports_private_builder_eip7934": False,
    },
    "linea": {
        "id": "linea",
        "label": "Linea (60 KB sequencer cap / L1 16.78M bridge)",
        "tx_gas_cap": EIP_7825_TX_GAS_CAP,
        "l2_native_tx_gas_cap": 24_000_000,
        "tx_size_cap": LINEA_TX_SIZE_CAP,
        "supports_private_builder_eip7934": False,
    },
}

# Direct SLH-DSA-SHA2-128s (GlauxSlhVerifier, 2,058 B, FIPS 205)
SLH_DSA_SIG_BYTES = 7_856
SLH_DSA_FRAMING_BASE_BYTES = 256
SLH_DSA_FRAME_EXEC_GAS_PER_SIG = 826_860
SLH_DSA_TX_GAS_PER_SIG = 982_500  # ~982k-984k total tx gas per sig

# Direct leanSPHINCS-160 (LeanSphincs160Verifier, 5,692 B; direct-mode only)
LEANSPHINCS_SIG_ABI_BYTES = 7_142
LEANSPHINCS_FRAMING_BASE_BYTES = 128
LEANSPHINCS_EXEC_GAS_PER_SIG = 93_140
LEANSPHINCS_CALLDATA_STD_GAS_PER_BYTE = 16

# Fp4Compact128V2 + Fp4Compact128V2Erc8569Adapter (SLH-DSA-SHA2-128s only)
# Provable finite Johnson m=4, B=2048, g=28, q=19, K320 Merkle / K384 grind
# (129.16 classical Johnson bits; K320 caps quantum BHT at 106.7 bits).
# - Live Sepolia receipts (v1.0.0 deployed direct, t=1 fixtures):
#     C64 16,232,380 gas (121,113 B) · C128 16,381,483 gas (120,729 B)
# - Local Prague == Osaka --isolate with v2.0.0 QuorumFp4WindowEval (22,464 B):
#     Direct:   C64 15,837,613 · C128 15,986,137 (PASS < 16,777,216)
#     Adapter:  C64 15,895,440 · C128 16,043,730 (PASS < 16,777,216)
#     ERC-1271: C64 15,951,939 · C128 16,100,107 (PASS < 16,777,216)
#     Safe 1.5: C64 16,507,888 · C128 16,654,254 used (FAILS EIP-150 4-hop gasLimit > 16,777,216)
COMPACT128_VARIANTS: dict[str, dict[str, int]] = {
    "C64": {
        "max_seats": 64,
        "rlp_bytes": 121_113,
        "sepolia_live_gas_used": 16_232_380,
        "local_direct_gas_used": 15_837_613,
        "adapter_gas_used": 15_895_440,
        "erc1271_gas_used": 15_951_939,
        "safe_v15_gas_used": 16_507_888,
    },
    "C128": {
        "max_seats": 128,
        "rlp_bytes": 120_729,
        "sepolia_live_gas_used": 16_381_483,
        "local_direct_gas_used": 15_986_137,
        "adapter_gas_used": 16_043_730,
        "erc1271_gas_used": 16_100_107,
        "safe_v15_gas_used": 16_654_254,
    },
}

# v2.0.0 128-bit Fp4 Single-L2 (SLH-DSA-SHA2-128s / Falcon-512 / leanXMSS only;
# benchmark baseline carried from v0.8.0/v0.9.0 into pq-stark-prover v2.0.0)
# Provable finite Johnson m=4, B=1024, g=28, q=21, K320 (129.20 b) /
# leanXMSS B=512, g=22, q=25, K320 (129.82 b)
V090_FP4_SINGLE_L2_WIRE_BYTES = 171_800  # 171.5-172.1 KB (> 128 KiB)
V090_FP4_SINGLE_L2_EXEC_GAS = 8_365_000  # 8.35M-8.38M under EIP-7623
V090_FP4_CROSSOVER_T = 12  # Wins vs Direct SLH-DSA from t >= 12 post-EIP-7976

RAIL_IDS = (
    "direct_slh_dsa_128s",
    "direct_leansphincs_160",
    "fp4_compact128_v2_adapter",
    "v090_fp4_single_l2",
)

RETIRED_FP3_PROFILES = frozenset(
    {
        "fp3_101bit",
        "blinded_fp3",
        "v031_fp3",
        "v030_fp3",
        "v0_3_0",
        "v0_3_1",
        "v030",
        "v031",
        "v090_fp3_leansphincs",
        "v090_fp3_mldsa65",
        "v090_fp3_calendar_shrincs",
    }
)

ACTIVE_COUNCIL_PROFILES = frozenset(
    {
        "direct_slh_dsa_128s",
        "direct_leansphincs_160",
        "fp4_compact128_v2_adapter",
        "v090_fp4_single_l2",
        "v200_fp4_single_l2",
        "v2_0_0_fp4_single_l2",
        "direct_ml_dsa_65",
        "direct_mldsa65",
        "direct_mldsa_65",
        "direct_falcon_512",
        "direct_falcon512",
        "direct_leanxmss",
        "v090_fp4_slh_dsa_128s",
        "v0_9_0_fp4_slh_dsa_128s",
        "v200_fp4_slh_dsa_128s",
        "v2_0_0_fp4_slh_dsa_128s",
        "fp4_128bit_slh_dsa_128s",
        "v090_fp4_falcon_512",
        "v0_9_0_fp4_falcon_512",
        "v090_fp4_falcon512",
        "v200_fp4_falcon_512",
        "v2_0_0_fp4_falcon_512",
        "v200_fp4_falcon512",
        "fp4_128bit_falcon_512",
        "v090_fp4_leanxmss",
        "v0_9_0_fp4_leanxmss",
        "v200_fp4_leanxmss",
        "v2_0_0_fp4_leanxmss",
        "fp4_128bit_leanxmss",
        "fp4_compact128_v2_c64",
        "fp4_compact128_v2_c128",
    }
)

ACTIVE_COUNCIL_SCHEMES = (
    "SLH-DSA-SHA2-128s",
    "leanSPHINCS-160",
    "Falcon-512",
    "ML-DSA-65",
    "leanXMSS",
)
FP4_128BIT_ALLOWED_SCHEMES = ("SLH-DSA-SHA2-128s", "Falcon-512", "leanXMSS")
DIRECT_ONLY_COUNCIL_SCHEMES = ("leanSPHINCS-160", "ML-DSA-65")
RETIRED_SCHEMES = ("Calendar-SHRINCS",)  # Retired in pq-stark-prover v2.0.0 (scheme ID 0x05 reserved)
EXACT_SCHOENHEIM_COVERINGS = frozenset({(12, 3, 2), (10, 3, 2), (13, 3, 2), (11, 3, 2)})


class RetiredSecurityTierError(ValueError):
    """Raised when a retired 101-bit Fp3 STARK profile is requested on council rails."""

    code = "RETIRED_SECURITY_TIER"


class RetiredSchemeError(ValueError):
    """Raised when a retired signature scheme (Calendar-SHRINCS, 0x05 reserved) is requested."""

    code = "RETIRED_SCHEME"


class UnknownSecurityProfileError(ValueError):
    """Raised when an empty, oversized, or unrecognized rail/profile ID is requested."""

    code = "UNKNOWN_PROFILE"


@dataclass(frozen=True)
class CouncilPreset:
    id: str
    name: str
    total_seats: int
    threshold: int
    external_seats: int
    network: str
    l2beat_stage: str
    governance_summary: str
    pq_roadmap: str
    nested_note: str | None = None
    core_veto_present: bool = False
    optional_preset: bool = False


COUNCIL_PRESETS: dict[str, CouncilPreset] = {
    "arbitrum-emergency-9of12": CouncilPreset(
        id="arbitrum-emergency-9of12",
        name="Arbitrum One Emergency Council (9-of-12)",
        total_seats=12,
        threshold=9,
        external_seats=12,
        network="arbitrum",
        l2beat_stage="Stage 1",
        governance_summary=(
            "12 DAO-elected independent members in staggered cohorts; "
            "9/12 (75.0%) emergency threshold."
        ),
        pq_roadmap="2027 PQAI roadmap (leans leanSPHINCS; Nitro 95,000 B cap).",
    ),
    "arbitrum-non-emergency-7of12": CouncilPreset(
        id="arbitrum-non-emergency-7of12",
        name="Arbitrum One Non-Emergency Council (7-of-12)",
        total_seats=12,
        threshold=7,
        external_seats=12,
        network="arbitrum",
        l2beat_stage="Stage 1 (delayed path — <75% threshold)",
        governance_summary=(
            "Historical 7/12 (58.3%) non-emergency delayed path; targeted for "
            "9/12 alignment under Constitutional AIP."
        ),
        pq_roadmap="2027 PQAI roadmap (Nitro 95,000 B sequencer cap).",
    ),
    "base-nested-council": CouncilPreset(
        id="base-nested-council",
        name="Base Nested Council (2-of-2: CB 3/6 + SC 8/11)",
        total_seats=12,
        threshold=9,
        external_seats=11,
        network="l1_op_base",
        l2beat_stage="Stage 1",
        governance_summary=(
            "2-of-2 nested Safe: Coinbase Signers (3/6, 1 core entity) + "
            "independent SC (8/11); 9/12 effective entities."
        ),
        pq_roadmap="Q1-H1 2027 PQ roadmap; 33-member PQ Working Group.",
        nested_note=(
            "Standalone SC 8/11 (72.7%) sits below 75%; nested thresholds "
            "(3/6 AND 8/11 = 11 raw sigs) do not add linearly and core leg retains veto."
        ),
        core_veto_present=True,
    ),
    "optimism-bicameral-2of2": CouncilPreset(
        id="optimism-bicameral-2of2",
        name="Optimism Bicameral Council (2-of-2: SC 10/13 + Foundation 5/7)",
        total_seats=13,
        threshold=10,
        external_seats=13,
        network="l1_op_base",
        l2beat_stage="Stage 1",
        governance_summary=(
            "10/13 (76.9%) voting SC + 1 non-voting Lead (Lead-nomination with "
            "Foundation screening & 20% Token House veto), 2-of-2 with Foundation 5/7."
        ),
        pq_roadmap="2027 protocol/sequencer hash-based PQ roadmap (leans leanSPHINCS).",
        nested_note=(
            "Shared across OP Mainnet, Unichain, Ink; full bicameral PQ execution "
            "adds 5/7 Foundation leg (15 raw sigs total)."
        ),
        core_veto_present=True,
    ),
    "zksync-zip21-council": CouncilPreset(
        id="zksync-zip21-council",
        name="ZKsync Era Council (ZIP-21, 8 seats)",
        total_seats=8,
        threshold=2,
        external_seats=6,
        network="l1_op_base",
        l2beat_stage="Stage 0",
        governance_summary=(
            "ZIP-21 (Dec 2026): 8-seat council; >=2/8 (25.0%) initiate with 1d delay, "
            "5d 630M ZK (3%) token veto, and Foundation veto."
        ),
        pq_roadmap=(
            "Airbender Prime (v0.34.2) ships hash-based GKR+WHIR settlement proofs "
            "alongside Boojum; SC signing keys remain classical."
        ),
        core_veto_present=True,
    ),
    "polygon-pip93-council": CouncilPreset(
        id="polygon-pip93-council",
        name="Polygon Unified Council (PIP-93 Draft, 8-of-11)",
        total_seats=11,
        threshold=8,
        external_seats=9,
        network="l1_op_base",
        l2beat_stage="Draft / Proposed (zkEVM Beta sunset Jul 3, 2026)",
        governance_summary=(
            "PIP-93 (Proposed/Draft): 8/11 (72.7%) across 10 orgs (9 external, "
            "2 Polygon Labs seats), 7d timelock + veto; below 75% Stage-1/2 cliff."
        ),
        pq_roadmap=(
            "ML-DSA-65 devnet verification (direct-mode only on council rails); "
            "master PQ roadmap due Q1 2027."
        ),
    ),
    "starknet-council": CouncilPreset(
        id="starknet-council",
        name="Starknet Security Council (9-of-12 + 3/12 fallback)",
        total_seats=12,
        threshold=9,
        external_seats=10,
        network="l1_op_base",
        l2beat_stage="Stage 1",
        governance_summary=(
            "9/12 (75.0%) emergency council with 50%+75% vetted path and "
            "scrutinized 3/12 minority liveness/censorship fallback."
        ),
        pq_roadmap="Hash-based STARK core; optional Falcon-512 AA.",
        optional_preset=True,
    ),
}

PRIMARY_SIX_COUNCIL_IDS = (
    "arbitrum-emergency-9of12",
    "arbitrum-non-emergency-7of12",
    "base-nested-council",
    "optimism-bicameral-2of2",
    "zksync-zip21-council",
    "polygon-pip93-council",
)


# ---------------------------------------------------------------------------
# Pure Deterministic Calculations (Exact Parity with index.html JS Engine)
# ---------------------------------------------------------------------------


def ceil_div(num: int, den: int) -> int:
    return (num + den - 1) // den


def eip150_outer_gas_limit(gas_used: int, hops: int) -> int:
    """Compute required outer gasLimit across `hops` nested calls under EIP-150 (63/64)."""
    limit = gas_used
    for _ in range(hops):
        limit += ceil_div(limit, EIP_150_DIVISOR)
    return limit


def fmt_commas(n: int) -> str:
    return f"{n:,}"


def round_ratio_6(num: int, den: int) -> float:
    """Deterministic integer-arithmetic round-half-to-even to 6 decimal places."""
    scaled = num * 1_000_000
    q = scaled // den
    two_r = (scaled % den) * 2
    if two_r > den or (two_r == den and (q % 2) == 1):
        q += 1
    return q / 1_000_000


def _require_int(val: Any, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise TypeError(f"{name} must be an integer")
    return val


def validate_council_geometry(total_seats: int, threshold: int) -> None:
    """Validate bounded integer council geometry (1 <= threshold <= total_seats <= 128)."""
    _require_int(total_seats, "total_seats")
    _require_int(threshold, "threshold")
    if total_seats < 1 or total_seats > MAX_COUNCIL_SEATS:
        raise ValueError(
            f"Invalid total_seats: require 1 <= total_seats <= {MAX_COUNCIL_SEATS}"
        )
    if threshold < 1 or threshold > total_seats:
        raise ValueError("Invalid council geometry: require 1 <= threshold <= total_seats")


def schoenheim_bound(v: int, k: int, r: int) -> int:
    """Compute Schoenheim covering lower bound L(v, k, r) for C(v, k, r).

    Exact for C(12, 3, 2) = 24, C(10, 3, 2) = 17, C(13, 3, 2) = 26, C(11, 3, 2) = 19.
    """
    if v <= 0 or k <= 0 or r <= 0 or k > v or r > k:
        return 0
    if r == 1:
        return ceil_div(v, k)
    prev = schoenheim_bound(v - 1, k - 1, r - 1)
    return ceil_div(v * prev, k)


def validate_security_tier(rail_or_profile_id: str) -> dict[str, Any]:
    """Fail-closed guard: hard-reject retired 101-bit Fp3 / direct-only STARKs and unknown IDs."""
    if not isinstance(rail_or_profile_id, str):
        raise UnknownSecurityProfileError("UNKNOWN_PROFILE: profile ID must be a string.")
    raw = rail_or_profile_id.strip()
    if not raw or len(raw) > MAX_PROFILE_ID_LEN:
        raise UnknownSecurityProfileError(
            f"UNKNOWN_PROFILE: profile ID must be 1..{MAX_PROFILE_ID_LEN} non-whitespace chars."
        )
    normalized = raw.lower()
    compact = re.sub(r"[^a-z0-9]+", "_", normalized).strip("_")

    has_retired_fp3_token = (
        normalized in RETIRED_FP3_PROFILES
        or compact in RETIRED_FP3_PROFILES
        or "fp3" in compact
        or "101" in compact
        or "blinded" in compact
        or "v0_3_0" in compact
        or "v0_3_1" in compact
        or "v030" in compact
        or "v031" in compact
    )
    has_direct_only_scheme = (
        "leansphincs" in compact
        or "lean_sphincs" in compact
        or "mldsa" in compact
        or "ml_dsa" in compact
        or "shrincs" in compact
    )
    has_stark_agg_token = (
        "stark" in compact
        or "fp4" in compact
        or "v090" in compact
        or "v0_9_0" in compact
        or "v200" in compact
        or "v2_0_0" in compact
        or "single_l2" in compact
        or "compact128" in compact
        or "batch" in compact
        or "quorum" in compact
    )

    if has_retired_fp3_token or (has_direct_only_scheme and has_stark_agg_token):
        raise RetiredSecurityTierError(
            "RETIRED_SECURITY_TIER: 101-bit Fp3 STARK profiles (including historical v0.3.x "
            "and STARK profiles for leanSPHINCS-160 / ML-DSA-65 / retired Calendar-SHRINCS) "
            "are retired on L2 Security Council rails (fail 128-bit finite-Johnson soundness "
            "and EIP-7976 economics). Use Direct mode or v2.0.0 128-bit Fp4 "
            "(SLH-DSA-SHA2-128s / Falcon-512 / leanXMSS only)."
        )

    if "shrincs" in compact:
        raise RetiredSchemeError(
            "RETIRED_SCHEME: Calendar-SHRINCS is retired in pq-stark-prover v2.0.0 "
            "(scheme ID 0x05 reserved). Active council schemes (5): "
            "SLH-DSA-SHA2-128s, leanSPHINCS-160, Falcon-512, ML-DSA-65, leanXMSS."
        )

    if compact not in ACTIVE_COUNCIL_PROFILES:
        raise UnknownSecurityProfileError(
            f"UNKNOWN_PROFILE: '{raw}' is not an active council execution rail or profile."
        )

    return {"profile_id": rail_or_profile_id, "allowed": True, "status": "ACTIVE_TIER"}


def evaluate_l2beat_stage2(
    total_seats: int,
    threshold: int,
    external_seats: int,
    external_weight_bps: int | None = None,
    core_veto_present: bool = False,
) -> dict[str, Any]:
    """Evaluate L2BEAT Stage-2 dual check, seat/threshold, and nested-veto invariants.

    Dual external check:
      - external_blocking_weight > 0.25 (strictly greater than 25%)
      - external_seat_share >= 0.50 (at least 50% unaffiliated seats)
    Plus Stage-2 council baseline:
      - total_seats >= 8
      - threshold / total_seats >= 0.75
      - core seats cannot unilaterally meet threshold
      - no nested/bicameral core veto leg (`core_veto_present == False`)
    """
    validate_council_geometry(total_seats, threshold)
    _require_int(external_seats, "external_seats")
    if external_seats < 0 or external_seats > total_seats:
        raise ValueError("Invalid external_seats: require 0 <= external_seats <= total_seats")
    if not isinstance(core_veto_present, bool):
        raise TypeError("core_veto_present must be a boolean")

    core_seats = total_seats - external_seats
    min_seats_ok = total_seats >= 8
    threshold_ok = (threshold * 4) >= (total_seats * 3)
    external_seat_share_ok = (external_seats * 2) >= total_seats

    if external_weight_bps is None:
        external_blocking_ok = (external_seats * 4) > total_seats
        external_blocking_weight = round_ratio_6(external_seats, total_seats)
        core_cannot_force = core_seats < threshold
    else:
        _require_int(external_weight_bps, "external_weight_bps")
        if external_weight_bps < 0 or external_weight_bps > 10_000:
            raise ValueError("external_weight_bps must be in [0, 10000]")
        external_blocking_ok = external_weight_bps > 2_500
        external_blocking_weight = round_ratio_6(external_weight_bps, 10_000)
        threshold_bps = ceil_div(threshold * 10_000, total_seats)
        core_cannot_force = (10_000 - external_weight_bps) < threshold_bps

    dual_external_ok = external_blocking_ok and external_seat_share_ok
    no_nested_core_veto = not core_veto_present
    stage2_pass = (
        min_seats_ok
        and threshold_ok
        and dual_external_ok
        and core_cannot_force
        and no_nested_core_veto
    )

    failures: list[str] = []
    if not min_seats_ok:
        failures.append("MIN_SEATS_LT_8")
    if not threshold_ok:
        failures.append("THRESHOLD_LT_75_PCT")
    if not external_blocking_ok:
        failures.append("EXTERNAL_BLOCKING_WEIGHT_LE_25_PCT")
    if not external_seat_share_ok:
        failures.append("EXTERNAL_SEAT_SHARE_LT_50_PCT")
    if not core_cannot_force:
        failures.append("CORE_CAN_FORCE_QUORUM")
    if core_veto_present:
        failures.append("NESTED_CORE_VETO_PRESENT")

    return {
        "total_seats": total_seats,
        "threshold": threshold,
        "external_seats": external_seats,
        "core_seats": core_seats,
        "threshold_ratio": round_ratio_6(threshold, total_seats),
        "external_seat_share": round_ratio_6(external_seats, total_seats),
        "external_blocking_weight": external_blocking_weight,
        "min_seats_ok": min_seats_ok,
        "threshold_ok": threshold_ok,
        "external_blocking_ok": external_blocking_ok,
        "external_seat_share_ok": external_seat_share_ok,
        "core_cannot_force": core_cannot_force,
        "core_veto_present": core_veto_present,
        "no_nested_core_veto": no_nested_core_veto,
        "dual_external_ok": dual_external_ok,
        "stage2_pass": stage2_pass,
        "failures": failures,
    }


def evaluate_quorum_atlas(total_seats: int, threshold: int) -> dict[str, Any]:
    """Compute Quorum-Atlas pause-only covering design bounds and offline gap."""
    validate_council_geometry(total_seats, threshold)
    base_offline = total_seats - threshold
    if base_offline >= 3:
        atlas_offline = 2
        proof_count = schoenheim_bound(total_seats, base_offline, atlas_offline)
    elif base_offline == 2:
        atlas_offline = 1
        proof_count = schoenheim_bound(total_seats, 2, 1)
    elif base_offline == 1:
        atlas_offline = 1
        proof_count = total_seats
    else:
        atlas_offline = 0
        proof_count = 1

    is_exact_bound = (
        atlas_offline <= 1
        or (total_seats, base_offline, atlas_offline) in EXACT_SCHOENHEIM_COVERINGS
    )
    bound_op = "=" if is_exact_bound else ">="
    notation = f"C({total_seats},{base_offline},{atlas_offline}){bound_op}{proof_count}"
    tolerance_flag = (
        f"Pause-only Atlas tolerates {atlas_offline} offline seats vs "
        f"{base_offline} offline seats for live {threshold}-of-{total_seats}"
    )

    return {
        "design_notation": notation,
        "is_exact_bound": is_exact_bound,
        "proof_count": proof_count,
        "base_offline_tolerance": base_offline,
        "atlas_offline_tolerance": atlas_offline,
        "offline_tolerance_gap": base_offline - atlas_offline,
        "pause_only": True,
        "requires_expiry_and_epoch_nonce": True,
        "bypasses_reveal_accountability": True,
        "tolerance_flag": tolerance_flag,
    }


def evaluate_sequencer_caps(payload_bytes: int) -> dict[str, dict[str, Any]]:
    """Check payload size against Geth 128 KiB, Arbitrum 95 KB, and Linea 60 KB."""
    out: dict[str, dict[str, Any]] = {}
    for net_id, cap in (
        ("l1_op_base", GETH_POOL_TX_SIZE_CAP),
        ("arbitrum", ARBITRUM_TX_SIZE_CAP),
        ("linea", LINEA_TX_SIZE_CAP),
    ):
        fits = payload_bytes <= cap
        out[net_id] = {
            "cap_bytes": cap,
            "fits": fits,
            "margin_bytes": cap - payload_bytes,
            "dcfs_chunks_required": 1 if fits else ceil_div(payload_bytes, cap - 1_024),
        }
    return out


def _evaluate_compact128_variant(
    variant_name: str,
    network: str,
    eip7976: bool,
) -> dict[str, Any]:
    spec = COMPACT128_VARIANTS[variant_name]
    rlp_bytes = spec["rlp_bytes"]
    sepolia_live_gas_used = spec["sepolia_live_gas_used"]
    local_direct_gas_used = spec["local_direct_gas_used"]
    adapter_gas_used = spec["adapter_gas_used"]
    erc1271_gas_used = spec["erc1271_gas_used"]
    safe_v15_gas_used = spec["safe_v15_gas_used"]

    eip150_holdback = ceil_div(adapter_gas_used, EIP_150_DIVISOR)
    outer_gas_limit = adapter_gas_used + eip150_holdback
    erc1271_outer_gas_limit = eip150_outer_gas_limit(erc1271_gas_used, 2)
    safe_v15_outer_gas_limit = eip150_outer_gas_limit(safe_v15_gas_used, 4)

    floor_per_byte = EIP_7976_FLOOR_GAS_PER_BYTE if eip7976 else EIP_7623_FLOOR_GAS_PER_BYTE
    calldata_floor_gas = TX_BASE_GAS + rlp_bytes * floor_per_byte
    gas_used = max(adapter_gas_used, calldata_floor_gas)
    gas_regime = "FLOOR_BOUND" if calldata_floor_gas > adapter_gas_used else "EXEC_BOUND"

    eip7825_pass = outer_gas_limit <= EIP_7825_TX_GAS_CAP
    erc1271_eip7825_pass = erc1271_outer_gas_limit <= EIP_7825_TX_GAS_CAP
    safe_v15_eip7825_pass = safe_v15_outer_gas_limit <= EIP_7825_TX_GAS_CAP
    seq_fit = evaluate_sequencer_caps(rlp_bytes)
    active_size_pass = seq_fit[network]["fits"]

    if not eip7825_pass:
        verdict = "REJECTED_EIP7825_PUBLIC_MEMPOOL"
        fallback = (
            "Adapter outer gasLimit exceeds EIP-7825; use 2-tx DCFS or v2.0.0 Single-L2."
        )
    elif not active_size_pass:
        chunks = seq_fit[network]["dcfs_chunks_required"]
        verdict = "SIZE_FAIL_USE_2TX_DCFS" if chunks == 2 else "SIZE_FAIL_USE_MULTI_TX_DCFS"
        fallback = f"Split proof via {chunks}-tx DCFS for {NETWORK_PROFILES[network]['label']}."
    else:
        verdict = "PASS_ADAPTER_PENDING_SEPOLIA_REDEPLOY"
        fallback = (
            f"v2.0.0 QuorumFp4WindowEval {variant_name} adapter ({fmt_commas(adapter_gas_used)} used / "
            f"{fmt_commas(outer_gas_limit)} outer) and standalone ERC-1271 ({fmt_commas(erc1271_gas_used)}) "
            "PASS EIP-7825 <16.78M locally (Prague=Osaka; pending v2.0.0 Sepolia redeploy & "
            f"distinct-key receipt; v1.0.0 live Sepolia t=1 direct: {fmt_commas(sepolia_live_gas_used)}). "
            f"Safe 1.5.0 execTransaction ({fmt_commas(safe_v15_gas_used)} used) FAILS EIP-150 4-hop cap."
        )

    return {
        "variant": variant_name,
        "max_seats": spec["max_seats"],
        "rlp_bytes": rlp_bytes,
        "sepolia_live_gas_used": sepolia_live_gas_used,
        "local_direct_gas_used": local_direct_gas_used,
        "adapter_gas_used": adapter_gas_used,
        "erc1271_gas_used": erc1271_gas_used,
        "erc1271_outer_gas_limit": erc1271_outer_gas_limit,
        "erc1271_eip7825_pass": erc1271_eip7825_pass,
        "safe_v15_gas_used": safe_v15_gas_used,
        "safe_v15_outer_gas_limit": safe_v15_outer_gas_limit,
        "safe_v15_eip7825_pass": safe_v15_eip7825_pass,
        "safe_v15_verdict": (
            "PASS_SAFE_V15" if safe_v15_eip7825_pass else "REJECTED_SAFE_V15_EIP150_4HOP"
        ),
        "eip150_holdback_gas": eip150_holdback,
        "outer_gas_limit": outer_gas_limit,
        "calldata_floor_gas": calldata_floor_gas,
        "gas_used": gas_used,
        "gas_regime": gas_regime,
        "eip7825_pass": eip7825_pass,
        "eip7825_margin_gas": EIP_7825_TX_GAS_CAP - outer_gas_limit,
        "sequencer_fit": seq_fit,
        "active_network_size_pass": active_size_pass,
        "public_mempool_1tx_fit": eip7825_pass and active_size_pass and seq_fit["l1_op_base"]["fits"],
        "verdict": verdict,
        "fallback": fallback,
    }


def evaluate_rail(
    rail_id: str,
    total_seats: int,
    threshold: int,
    network: str = "l1_op_base",
    eip7976: bool = True,
) -> dict[str, Any]:
    """Evaluate a single PQ execution rail for (total_seats, threshold, network, eip7976)."""
    validate_security_tier(rail_id)
    validate_council_geometry(total_seats, threshold)
    if network not in NETWORK_PROFILES:
        raise ValueError(f"Unknown network profile: {network}")

    floor_per_byte = EIP_7976_FLOOR_GAS_PER_BYTE if eip7976 else EIP_7623_FLOOR_GAS_PER_BYTE

    if rail_id == "direct_slh_dsa_128s":
        calldata_bytes = threshold * SLH_DSA_SIG_BYTES + SLH_DSA_FRAMING_BASE_BYTES
        frame_exec_gas = threshold * SLH_DSA_FRAME_EXEC_GAS_PER_SIG
        exec_gas = TX_BASE_GAS + threshold * SLH_DSA_TX_GAS_PER_SIG
        calldata_floor_gas = TX_BASE_GAS + calldata_bytes * floor_per_byte
        gas_used = max(exec_gas, calldata_floor_gas)
        outer_gas_limit = gas_used
        gas_regime = "FLOOR_BOUND" if calldata_floor_gas > exec_gas else "EXEC_BOUND"
        eip7825_pass = outer_gas_limit <= EIP_7825_TX_GAS_CAP
        seq_fit = evaluate_sequencer_caps(calldata_bytes)
        active_size_pass = seq_fit[network]["fits"]
        if not eip7825_pass:
            verdict = "GAS_FAIL_EIP7825"
        elif not active_size_pass:
            verdict = "SIZE_FAIL_SEQUENCER_CAP"
        else:
            verdict = "PASS_PUBLIC_MEMPOOL"
        single_l2_gas = max(
            V090_FP4_SINGLE_L2_EXEC_GAS,
            TX_BASE_GAS + V090_FP4_SINGLE_L2_WIRE_BYTES * floor_per_byte,
        )
        dynamic_crossover_t = ((single_l2_gas - TX_BASE_GAS) // SLH_DSA_TX_GAS_PER_SIG) + 1
        regime_label = "EIP-7976" if eip7976 else "EIP-7623"
        return {
            "rail_id": rail_id,
            "name": "Direct SLH-DSA-SHA2-128s (GlauxSlhVerifier)",
            "scheme_scope": ["SLH-DSA-SHA2-128s"],
            "security_tier": "NIST-Cat1-Stateless-FIPS205",
            "calldata_or_rlp_bytes": calldata_bytes,
            "frame_exec_gas": frame_exec_gas,
            "exec_gas_used": exec_gas,
            "calldata_floor_gas": calldata_floor_gas,
            "gas_used": gas_used,
            "eip150_holdback_gas": 0,
            "outer_gas_limit": outer_gas_limit,
            "gas_regime": gas_regime,
            "eip7825_pass": eip7825_pass,
            "eip7825_margin_gas": EIP_7825_TX_GAS_CAP - outer_gas_limit,
            "sequencer_fit": seq_fit,
            "active_network_size_pass": active_size_pass,
            "public_mempool_1tx_fit": (
                eip7825_pass and active_size_pass and seq_fit["l1_op_base"]["fits"]
            ),
            "verdict": verdict,
            "notes": (
                "Prover-free stateless fallback (2,058 B runtime, 0 storage); "
                f"beats v2.0.0 Fp4 Single-L2 for t < {dynamic_crossover_t} under {regime_label}."
            ),
        }

    if rail_id == "direct_leansphincs_160":
        calldata_bytes = threshold * LEANSPHINCS_SIG_ABI_BYTES + LEANSPHINCS_FRAMING_BASE_BYTES
        exec_gas = (
            TX_BASE_GAS
            + threshold * LEANSPHINCS_EXEC_GAS_PER_SIG
            + calldata_bytes * LEANSPHINCS_CALLDATA_STD_GAS_PER_BYTE
        )
        calldata_floor_gas = TX_BASE_GAS + calldata_bytes * floor_per_byte
        gas_used = max(exec_gas, calldata_floor_gas)
        outer_gas_limit = gas_used
        gas_regime = "FLOOR_BOUND" if calldata_floor_gas > exec_gas else "EXEC_BOUND"
        eip7825_pass = outer_gas_limit <= EIP_7825_TX_GAS_CAP
        seq_fit = evaluate_sequencer_caps(calldata_bytes)
        active_size_pass = seq_fit[network]["fits"]
        if not eip7825_pass:
            verdict = "GAS_FAIL_EIP7825"
        elif not active_size_pass:
            verdict = "SIZE_FAIL_SEQUENCER_CAP"
        else:
            verdict = "PASS_PUBLIC_MEMPOOL"
        return {
            "rail_id": rail_id,
            "name": "Direct leanSPHINCS-160 (Direct-Mode Only)",
            "scheme_scope": ["leanSPHINCS-160"],
            "security_tier": "Direct-Hash-160 (STARK Fp3 Retired)",
            "calldata_or_rlp_bytes": calldata_bytes,
            "exec_gas_used": exec_gas,
            "calldata_floor_gas": calldata_floor_gas,
            "gas_used": gas_used,
            "eip150_holdback_gas": 0,
            "outer_gas_limit": outer_gas_limit,
            "gas_regime": gas_regime,
            "eip7825_pass": eip7825_pass,
            "eip7825_margin_gas": EIP_7825_TX_GAS_CAP - outer_gas_limit,
            "sequencer_fit": seq_fit,
            "active_network_size_pass": active_size_pass,
            "public_mempool_1tx_fit": (
                eip7825_pass and active_size_pass and seq_fit["l1_op_base"]["fits"]
            ),
            "verdict": verdict,
            "max_t_l1_128kib": (GETH_POOL_TX_SIZE_CAP - LEANSPHINCS_FRAMING_BASE_BYTES)
            // LEANSPHINCS_SIG_ABI_BYTES,
            "max_t_arbitrum_95kb": (ARBITRUM_TX_SIZE_CAP - LEANSPHINCS_FRAMING_BASE_BYTES)
            // LEANSPHINCS_SIG_ABI_BYTES,
            "max_t_linea_60kb": (LINEA_TX_SIZE_CAP - LEANSPHINCS_FRAMING_BASE_BYTES)
            // LEANSPHINCS_SIG_ABI_BYTES,
            "notes": (
                "Floor-bound under EIP-7976 (>=4.11M at t=9); max t <= 18 under "
                "128 KiB Geth pool, t <= 13 on Arbitrum 95 KB, t <= 8 on Linea 60 KB. "
                "Direct-mode only (historical Fp3 STARK retired in v2.0.0)."
            ),
        }

    if rail_id == "fp4_compact128_v2_adapter":
        c64 = _evaluate_compact128_variant("C64", network, eip7976)
        c128 = _evaluate_compact128_variant("C128", network, eip7976)
        selected_key = "C64" if total_seats <= 64 else "C128"
        selected = c64 if selected_key == "C64" else c128
        return {
            "rail_id": rail_id,
            "name": "Fp4Compact128V2Erc8569Adapter (SLH-DSA 128-bit Fp4)",
            "scheme_scope": ["SLH-DSA-SHA2-128s"],
            "security_tier": "128-bit-Fp4-Johnson-m4 (B=2048,g=28,q=19,K320; 129.16b / 106.7b BHT)",
            "selected_variant": selected_key,
            "calldata_or_rlp_bytes": selected["rlp_bytes"],
            "exec_gas_used": selected["adapter_gas_used"],
            "calldata_floor_gas": selected["calldata_floor_gas"],
            "gas_used": selected["gas_used"],
            "eip150_holdback_gas": selected["eip150_holdback_gas"],
            "outer_gas_limit": selected["outer_gas_limit"],
            "gas_regime": selected["gas_regime"],
            "eip7825_pass": selected["eip7825_pass"],
            "eip7825_margin_gas": selected["eip7825_margin_gas"],
            "sequencer_fit": selected["sequencer_fit"],
            "active_network_size_pass": selected["active_network_size_pass"],
            "public_mempool_1tx_fit": selected["public_mempool_1tx_fit"],
            "verdict": selected["verdict"],
            "fallback": selected["fallback"],
            "variants": {"C64": c64, "C128": c128},
            "notes": (
                "v2.0.0 QuorumFp4WindowEval (Prague=Osaka): C64 (15,895,440) and C128 (16,043,730) "
                "ERC-8569 adapters plus standalone ERC-1271 (15,951,939 / 16,100,107) PASS <16.78M "
                "(live v1.0.0 Sepolia t=1 direct: 16,232,380 / 16,381,483; pending v2.0.0 Sepolia "
                "redeploy & distinct-key receipt). Safe 1.5.0 execTransaction (16,507,888 / "
                "16,654,254 used) FAILS EIP-150 4-hop cap; 121 KB fails Arbitrum 95 KB & Linea 60 KB."
            ),
        }

    if rail_id == "v090_fp4_single_l2":
        wire_bytes = V090_FP4_SINGLE_L2_WIRE_BYTES
        exec_gas = V090_FP4_SINGLE_L2_EXEC_GAS
        floor_excl_base = wire_bytes * floor_per_byte
        calldata_floor_gas = TX_BASE_GAS + floor_excl_base
        gas_used = max(exec_gas, calldata_floor_gas)
        outer_gas_limit = gas_used
        gas_regime = "FLOOR_BOUND" if calldata_floor_gas > exec_gas else "EXEC_BOUND"
        eip7825_pass = outer_gas_limit <= EIP_7825_TX_GAS_CAP
        seq_fit = evaluate_sequencer_caps(wire_bytes)
        active_size_pass = seq_fit[network]["fits"]
        direct_slh_gas = TX_BASE_GAS + threshold * SLH_DSA_TX_GAS_PER_SIG
        crossover_t = ((gas_used - TX_BASE_GAS) // SLH_DSA_TX_GAS_PER_SIG) + 1
        beats_direct_slh = gas_used < direct_slh_gas

        if NETWORK_PROFILES[network]["supports_private_builder_eip7934"]:
            verdict = "SIZE_FAIL_PRIVATE_BUILDER_EIP7934"
            fallback = (
                "Wire (>128 KiB) fails Geth public mempool policy; route via "
                "L1 private builder + EIP-7934 (~10 MiB block RLP)."
            )
        else:
            verdict = "SIZE_FAIL_SEQUENCER_CAP"
            fallback = (
                f"Wire ({wire_bytes} B) exceeds {NETWORK_PROFILES[network]['label']} "
                "sequencer cap; settle on L1 private builder + EIP-7934 or use 2-tx+ DCFS."
            )

        regime_gas_note = (
            "10.98M-11.01M excl. 21k post-EIP-7976 floor"
            if eip7976
            else "8.35M-8.38M exec-bound under EIP-7623"
        )
        return {
            "rail_id": rail_id,
            "name": "v2.0.0 128-bit Fp4 Single-L2 (SLH-DSA / Falcon-512 / leanXMSS)",
            "scheme_scope": list(FP4_128BIT_ALLOWED_SCHEMES),
            "security_tier": "128-bit-Fp4-Johnson-m4 (B=1024,g=28,q=21,K320; 129.20b / 106.7b BHT)",
            "calldata_or_rlp_bytes": wire_bytes,
            "exec_gas_used": exec_gas,
            "calldata_floor_gas": calldata_floor_gas,
            "calldata_floor_excl_base_gas": floor_excl_base,
            "gas_used": gas_used,
            "eip150_holdback_gas": 0,
            "outer_gas_limit": outer_gas_limit,
            "gas_regime": gas_regime,
            "eip7825_pass": eip7825_pass,
            "eip7825_margin_gas": EIP_7825_TX_GAS_CAP - outer_gas_limit,
            "sequencer_fit": seq_fit,
            "active_network_size_pass": active_size_pass,
            "public_mempool_1tx_fit": False,
            "crossover_vs_direct_slh_t": crossover_t,
            "beats_direct_slh_dsa": beats_direct_slh,
            "verdict": verdict,
            "fallback": fallback,
            "notes": (
                f"{regime_gas_note} (v0.8.0/v0.9.0 benchmark carried in v2.0.0); "
                f"beats Direct SLH-DSA from t >= {crossover_t}. Excludes leanSPHINCS-160 / "
                "ML-DSA-65 (direct-only; Fp3 retired) and Calendar-SHRINCS (retired in v2.0.0, "
                "ID 0x05 reserved). leanXMSS requires NIST SP 800-208 state isolation."
            ),
        }

    raise ValueError(f"Unknown rail_id: {rail_id}")


def recommend_rail(rails: dict[str, dict[str, Any]], threshold: int, network: str) -> dict[str, Any]:
    """Select the honest recommended execution rail for the evaluated council."""
    slh = rails["direct_slh_dsa_128s"]
    lsph = rails["direct_leansphincs_160"]
    c128_adapter = rails["fp4_compact128_v2_adapter"]
    single_l2 = rails["v090_fp4_single_l2"]
    crossover_t = single_l2["crossover_vs_direct_slh_t"]

    if (
        lsph["public_mempool_1tx_fit"]
        and slh["public_mempool_1tx_fit"]
        and threshold < crossover_t
    ):
        return {
            "recommended_rail": "direct_leansphincs_160",
            "stateless_fips_fallback": "direct_slh_dsa_128s",
            "rationale": (
                f"For t={threshold} (<{crossover_t}) on {network}, direct verification clears "
                "EIP-7825 and sequencer size caps without prover overhead; "
                "leanSPHINCS-160 minimizes gas while SLH-DSA-SHA2-128s provides FIPS 205 parity."
            ),
        }
    if slh["public_mempool_1tx_fit"] and threshold < crossover_t:
        return {
            "recommended_rail": "direct_slh_dsa_128s",
            "stateless_fips_fallback": "direct_slh_dsa_128s",
            "rationale": (
                f"Direct SLH-DSA-SHA2-128s clears EIP-7825 and {network} size cap "
                f"for t={threshold} (<{crossover_t}) without a STARK prover."
            ),
        }
    if lsph["public_mempool_1tx_fit"]:
        fips_fallback = (
            "direct_slh_dsa_128s"
            if slh["public_mempool_1tx_fit"]
            else (
                "fp4_compact128_v2_adapter"
                if c128_adapter["public_mempool_1tx_fit"]
                else "v090_fp4_single_l2"
            )
        )
        return {
            "recommended_rail": "direct_leansphincs_160",
            "stateless_fips_fallback": fips_fallback,
            "rationale": (
                f"Direct leanSPHINCS-160 still fits 1-tx on {network} for t={threshold}; "
                "for FIPS 205 SLH-DSA use direct verification (if 1-tx fits), Single-L2 "
                "(L1 private builder + EIP-7934), or 2-tx DCFS."
            ),
        }
    if c128_adapter["public_mempool_1tx_fit"]:
        selected_variant = c128_adapter["selected_variant"]
        return {
            "recommended_rail": "fp4_compact128_v2_adapter",
            "stateless_fips_fallback": "v090_fp4_single_l2",
            "rationale": (
                f"v2.0.0 {selected_variant} ERC-8569 adapter ({fmt_commas(c128_adapter['exec_gas_used'])} "
                f"used / {fmt_commas(c128_adapter['outer_gas_limit'])} outer) fits <128 KiB public "
                "mempool and <16.78M EIP-7825 locally (pending v2.0.0 Sepolia redeploy & distinct-key "
                "receipt); Safe 1.5.0 execTransaction fails EIP-150 4-hop cap, so use v2.0.0 Single-L2 "
                "(L1 private builder + EIP-7934) or 2-tx DCFS for Safe 1.5.0."
            ),
        }
    if single_l2["eip7825_pass"] and NETWORK_PROFILES[network]["supports_private_builder_eip7934"]:
        single_l2_gas_note = (
            "~11.02M post-EIP-7976"
            if single_l2["gas_regime"] == "FLOOR_BOUND"
            else "~8.37M under EIP-7623"
        )
        fips_fallback = (
            "fp4_compact128_v2_adapter"
            if c128_adapter["eip7825_pass"]
            else ("direct_slh_dsa_128s" if slh["eip7825_pass"] else "v090_fp4_single_l2")
        )
        return {
            "recommended_rail": "v090_fp4_single_l2",
            "stateless_fips_fallback": fips_fallback,
            "rationale": (
                f"For t={threshold}, v2.0.0 128-bit Fp4 Single-L2 ({single_l2_gas_note}) "
                "clears EIP-7825 via L1 private builder + EIP-7934; use 2-tx DCFS for public pool."
            ),
        }
    if not c128_adapter["eip7825_pass"]:
        return {
            "recommended_rail": "v090_fp4_single_l2",
            "stateless_fips_fallback": (
                "direct_slh_dsa_128s" if slh["eip7825_pass"] else "v090_fp4_single_l2"
            ),
            "rationale": (
                f"All 1-tx rails exceed {NETWORK_PROFILES[network]['label']} sequencer byte cap "
                "and C128 adapter exceeds EIP-7825; use 2-tx+ DCFS split or settle via "
                "L1 private builder + EIP-7934."
            ),
        }
    return {
        "recommended_rail": "fp4_compact128_v2_adapter",
        "stateless_fips_fallback": "v090_fp4_single_l2",
        "rationale": (
            f"All 1-tx rails exceed {NETWORK_PROFILES[network]['label']} sequencer byte cap; "
            "use 2-tx+ DCFS split on L2 or settle via L1 private builder + EIP-7934."
        ),
    }


def evaluate_council(
    total_seats: int,
    threshold: int,
    external_seats: int,
    network: str = "l1_op_base",
    eip7976: bool = True,
    external_weight_bps: int | None = None,
    council_id: str = "custom",
    council_name: str = "Custom L2 Security Council",
    metadata: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Run full shadow evaluation across Stage-2, Quorum-Atlas, and 4 PQ rails."""
    meta = metadata or {}
    core_veto_present = bool(meta.get("core_veto_present", False))
    stage2 = evaluate_l2beat_stage2(
        total_seats=total_seats,
        threshold=threshold,
        external_seats=external_seats,
        external_weight_bps=external_weight_bps,
        core_veto_present=core_veto_present,
    )
    atlas = evaluate_quorum_atlas(total_seats=total_seats, threshold=threshold)
    rails = {
        rid: evaluate_rail(
            rail_id=rid,
            total_seats=total_seats,
            threshold=threshold,
            network=network,
            eip7976=eip7976,
        )
        for rid in RAIL_IDS
    }
    rec = recommend_rail(rails, threshold=threshold, network=network)

    return {
        "council_id": council_id,
        "council_name": council_name,
        "network": NETWORK_PROFILES[network],
        "eip7976_active": eip7976,
        "floor_gas_per_byte": (
            EIP_7976_FLOOR_GAS_PER_BYTE if eip7976 else EIP_7623_FLOOR_GAS_PER_BYTE
        ),
        "metadata": metadata or {},
        "l2beat_stage2": stage2,
        "quorum_atlas": atlas,
        "rails": rails,
        "retired_tier_guard": {
            "status": "RETIRED_SECURITY_TIER",
            "blocked_profiles": sorted(RETIRED_FP3_PROFILES),
            "active_council_schemes": list(ACTIVE_COUNCIL_SCHEMES),
            "fp4_128bit_allowed_schemes": list(FP4_128BIT_ALLOWED_SCHEMES),
            "direct_only_council_schemes": list(DIRECT_ONLY_COUNCIL_SCHEMES),
            "retired_schemes": list(RETIRED_SCHEMES),
        },
        "recommendation": rec,
    }


def evaluate_preset(
    preset_id: str,
    network_override: str | None = None,
    eip7976: bool = True,
) -> dict[str, Any]:
    """Evaluate a named L2 Security Council preset."""
    if preset_id not in COUNCIL_PRESETS:
        raise KeyError(f"Unknown council preset: {preset_id}")
    p = COUNCIL_PRESETS[preset_id]
    net = network_override if network_override is not None else p.network
    meta = {
        "l2beat_stage": p.l2beat_stage,
        "governance_summary": p.governance_summary,
        "pq_roadmap": p.pq_roadmap,
        "nested_note": p.nested_note,
        "core_veto_present": p.core_veto_present,
        "optional_preset": p.optional_preset,
    }
    return evaluate_council(
        total_seats=p.total_seats,
        threshold=p.threshold,
        external_seats=p.external_seats,
        network=net,
        eip7976=eip7976,
        council_id=p.id,
        council_name=p.name,
        metadata=meta,
    )


def evaluate_all_presets(
    include_optional: bool = True,
    network_override: str | None = None,
    eip7976: bool = True,
) -> list[dict[str, Any]]:
    ids = list(COUNCIL_PRESETS.keys()) if include_optional else list(PRIMARY_SIX_COUNCIL_IDS)
    return [evaluate_preset(cid, network_override=network_override, eip7976=eip7976) for cid in ids]


# ---------------------------------------------------------------------------
# Markdown & CLI Formatters
# ---------------------------------------------------------------------------


def format_markdown(results: list[dict[str, Any]]) -> str:
    lines: list[str] = [
        "# L2 Security Council Post-Quantum Shadow Simulation Report",
        "",
        (
            "> Unaudited shadow-mode simulation (`pq-stark-prover v2.0.0`, 5 active schemes). "
            "Retired `101-bit Fp3` STARKs (`RETIRED_SECURITY_TIER`) and `Calendar-SHRINCS` "
            "(`RETIRED_SCHEME`, ID `0x05` reserved) are hard-rejected. `128-bit Fp4` covers "
            "`SLH-DSA-SHA2-128s`, `Falcon-512`, and `leanXMSS` only (`leanSPHINCS-160` and "
            "`ML-DSA-65` are direct-mode only)."
        ),
        "",
    ]
    for r in results:
        s2 = r["l2beat_stage2"]
        qa = r["quorum_atlas"]
        net = r["network"]
        regime = "EIP-7976 (64 g/B)" if r["eip7976_active"] else "EIP-7623 (40 g/B)"
        lines.append(f"## {r['council_name']} (`{r['council_id']}`)")
        lines.append("")
        lines.append(
            f"- **Geometry:** `{s2['threshold']}-of-{s2['total_seats']}` "
            f"(`{s2['threshold_ratio'] * 100:.2f}%`), external `{s2['external_seats']}/{s2['total_seats']}` "
            f"(`{s2['external_seat_share'] * 100:.2f}%`), blocking weight `{s2['external_blocking_weight'] * 100:.2f}%`"
        )
        lines.append(
            f"- **L2BEAT Stage-2 Dual Check:** `{'PASS' if s2['stage2_pass'] else 'FAIL'}` "
            f"(failures: `{', '.join(s2['failures']) or 'none'}`)"
        )
        lines.append(
            f"- **Quorum-Atlas (Pause-Only):** `{qa['design_notation']}` — {qa['tolerance_flag']} "
            "(requires expiry + epoch nonce; bypasses reveal accountability)"
        )
        lines.append(f"- **Active Chain Cap & Floor:** `{net['label']}` (`{net['tx_size_cap']:,} B`) · `{regime}`")
        lines.append("")
        lines.append(
            "| Rail | Bytes | Gas Used | Outer GasLimit | Regime | L1 128 KiB | Arb 95 KB | Linea 60 KB | Verdict |"
        )
        lines.append("| --- | ---: | ---: | ---: | --- | :---: | :---: | :---: | --- |")
        for rid in RAIL_IDS:
            rail = r["rails"][rid]
            sf = rail["sequencer_fit"]
            lines.append(
                f"| {rail['name']} | {rail['calldata_or_rlp_bytes']:,} | "
                f"{rail['gas_used']:,} | {rail['outer_gas_limit']:,} | {rail['gas_regime']} | "
                f"{'PASS' if sf['l1_op_base']['fits'] else 'FAIL'} | "
                f"{'PASS' if sf['arbitrum']['fits'] else 'FAIL'} | "
                f"{'PASS' if sf['linea']['fits'] else 'FAIL'} | "
                f"`{rail['verdict']}` |"
            )
        c64 = r["rails"]["fp4_compact128_v2_adapter"]["variants"]["C64"]
        c128 = r["rails"]["fp4_compact128_v2_adapter"]["variants"]["C128"]
        lines.append("")
        lines.append(
            f"- **Compact128 V2 (`v2.0.0` `QuorumFp4WindowEval`):** `C64` adapter `{c64['adapter_gas_used']:,}` "
            f"(outer `{c64['outer_gas_limit']:,}`, ERC-1271 `{c64['erc1271_gas_used']:,}`, "
            f"live Sepolia `t=1` `{c64['sepolia_live_gas_used']:,}`, `{c64['verdict']}`) · "
            f"`C128` adapter `{c128['adapter_gas_used']:,}` (outer `{c128['outer_gas_limit']:,}`, "
            f"ERC-1271 `{c128['erc1271_gas_used']:,}`, live Sepolia `t=1` `{c128['sepolia_live_gas_used']:,}`, "
            f"`{c128['verdict']}`) · Safe `1.5.0` `execTransaction` `{c64['safe_v15_gas_used']:,}` / "
            f"`{c128['safe_v15_gas_used']:,}` used (`REJECTED_SAFE_V15_EIP150_4HOP` > `{EIP_7825_TX_GAS_CAP:,}`)"
        )
        lines.append(
            f"- **Recommendation:** `{r['recommendation']['recommended_rail']}` — "
            f"{r['recommendation']['rationale']}"
        )
        lines.append("")
    return "\n".join(lines)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="L2 Security Council Post-Quantum Shadow Simulator (stdlib only)."
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--council",
        choices=sorted(COUNCIL_PRESETS.keys()),
        help="Single L2 council preset to evaluate (defaults to all presets).",
    )
    mode_group.add_argument(
        "--primary-six",
        action="store_true",
        help="Evaluate only the 6 primary presets (exclude optional Starknet 7th).",
    )
    mode_group.add_argument(
        "--custom",
        nargs=3,
        type=int,
        metavar=("N", "T", "EXTERNAL"),
        help="Evaluate a custom council topology (total_seats threshold external_seats).",
    )
    mode_group.add_argument(
        "--check-profile",
        type=str,
        default=None,
        help="Validate a rail/STARK profile ID against the retired 101-bit Fp3 guard.",
    )
    parser.add_argument(
        "--external-weight-bps",
        type=int,
        default=None,
        help="Optional external blocking weight in basis points [0..10000] (requires --custom).",
    )
    parser.add_argument(
        "--network",
        choices=sorted(NETWORK_PROFILES.keys()),
        default=None,
        help="Override execution network sequencer cap (l1_op_base, arbitrum, linea).",
    )
    parser.add_argument(
        "--no-eip7976",
        action="store_true",
        help="Evaluate under EIP-7623 (40 gas/B) instead of EIP-7976 (64 gas/B).",
    )
    output_group = parser.add_mutually_exclusive_group()
    output_group.add_argument("--json", action="store_true", help="Emit JSON output.")
    output_group.add_argument("--markdown", action="store_true", help="Emit Markdown report.")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)

    if args.check_profile is not None:
        if args.external_weight_bps is not None:
            msg = "--external-weight-bps is only valid with --custom"
            if args.json:
                print(json.dumps({"error": "INVALID_INPUT", "reason": msg}, indent=2))
            else:
                print(f"Error: {msg}", file=sys.stderr)
            return 2
        try:
            res = validate_security_tier(args.check_profile)
        except (RetiredSecurityTierError, RetiredSchemeError, UnknownSecurityProfileError) as exc:
            payload = {
                "profile_id": args.check_profile,
                "allowed": False,
                "status": exc.code,
                "reason": str(exc),
            }
            print(json.dumps(payload, indent=2) if args.json else str(exc))
            return 2
        print(json.dumps(res, indent=2) if args.json else f"OK: {res['profile_id']} ({res['status']})")
        return 0

    if args.external_weight_bps is not None and args.custom is None:
        msg = "--external-weight-bps is only valid with --custom"
        if args.json:
            print(json.dumps({"error": "INVALID_INPUT", "reason": msg}, indent=2))
        else:
            print(f"Error: {msg}", file=sys.stderr)
        return 2

    eip7976 = not args.no_eip7976
    try:
        if args.custom is not None:
            n_seats, thresh, ext = args.custom
            net = args.network or "l1_op_base"
            results = [
                evaluate_council(
                    total_seats=n_seats,
                    threshold=thresh,
                    external_seats=ext,
                    network=net,
                    eip7976=eip7976,
                    external_weight_bps=args.external_weight_bps,
                    council_id=f"custom-{thresh}of{n_seats}",
                    council_name=f"Custom Council ({thresh}-of-{n_seats}, {ext} external)",
                )
            ]
        elif args.council is not None:
            results = [evaluate_preset(args.council, network_override=args.network, eip7976=eip7976)]
        else:
            results = evaluate_all_presets(
                include_optional=not args.primary_six,
                network_override=args.network,
                eip7976=eip7976,
            )
    except (ValueError, TypeError, KeyError) as exc:
        if args.json:
            print(json.dumps({"error": "INVALID_INPUT", "reason": str(exc)}, indent=2))
        else:
            print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(json.dumps(results, indent=2))
    else:
        print(format_markdown(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
