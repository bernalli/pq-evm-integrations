"""Cross-Chain Bridge & DVN Post-Quantum Verification + Cutoff Simulator (bridge-dvn-pq-cutoff).

Zero-dependency Python 3 stdlib reference simulator and CLI mirroring
`BridgePqDvnAdapter.sol`. Models five real cross-chain bridge/DVN committee
topologies (Wormhole 13-of-19, LayerZero v2 ULN302 DVN, Hyperlane Aggregation
ISM, Axelar Amplifier non-interactive weighted multisig, Circle CCTP v2 2/2
staggered per-chain migration) together with:

- Pure-Python Keccak-256 (Ethereum 0x01 padding, `len % 136 == 135` exact)
- 5-tuple domain-separated ERC-8569 (`0xcf61b5e4`) `actionDigest` isolation
- Pinned verifier codehashes & fail-closed rejection of empty / `0xef...` code
- Per-source-chain monotonic `dvnAnchoredRegistryCutoffBlock` tightening
- Irreversible `classicalRevokedByPq` (`revoked_by_pq`) one-way latch
- Optional `ICoaRotationGate` (`0x124b7e98`) organizational-independence check
- PQ wire-size & gas comparisons against EIP-7825 (`16,777,216` gas), Geth
  `128 KiB` (`131,072 B`), Arbitrum `95,000 B`, and Linea `60,000 B` caps.

Status: Unaudited offline research prototype for evaluation and testnets only.
`pq-stark-prover` is unaudited/testnet-only (no Lean 4 proofs), and
`dvnAnchoredRegistryCutoffBlock` is an informational per-chain anchor rather
than an L1 finality guarantee. Never use with real funds.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# Pure-Python Keccak-256 (Ethereum 0x01 Padding, Zero External Dependencies)
# ---------------------------------------------------------------------------

_KECCAK_RC = (
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808A,
    0x8000000080008000,
    0x000000000000808B,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008A,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000A,
    0x000000008000808B,
    0x800000000000008B,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800A,
    0x800000008000000A,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
)

_KECCAK_ROT = (
    (0, 36, 3, 41, 18),
    (1, 44, 10, 45, 2),
    (62, 6, 43, 15, 61),
    (28, 55, 25, 21, 56),
    (27, 20, 39, 8, 14),
)

_MASK64 = (1 << 64) - 1


def _rotl64(val: int, shift: int) -> int:
    return ((val << shift) | (val >> (64 - shift))) & _MASK64


def _keccak_f1600(state: list[int]) -> None:
    for rc in _KECCAK_RC:
        c = [state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rotl64(c[(x + 1) % 5], 1) for x in range(5)]
        for y in range(5):
            row = 5 * y
            for x in range(5):
                state[row + x] ^= d[x]
        b = [0] * 25
        for y in range(5):
            for x in range(5):
                b[5 * ((2 * x + 3 * y) % 5) + y] = _rotl64(state[5 * y + x], _KECCAK_ROT[x][y])
        for y in range(5):
            row = 5 * y
            for x in range(5):
                state[row + x] = b[row + x] ^ ((~b[row + ((x + 1) % 5)] & _MASK64) & b[row + ((x + 2) % 5)])
        state[0] ^= rc


def keccak256(data: bytes) -> bytes:
    """Compute Ethereum Keccak-256 (0x01 domain pad; handles `len % 136 == 135` cleanly)."""
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != 0:
        padded.append(0x00)
    padded[-1] |= 0x80

    state = [0] * 25
    for offset in range(0, len(padded), rate):
        block = padded[offset : offset + rate]
        for i in range(rate // 8):
            state[i] ^= int.from_bytes(block[8 * i : 8 * (i + 1)], "little")
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def selector4(signature: str) -> bytes:
    return keccak256(signature.encode("ascii"))[:4]


# ---------------------------------------------------------------------------
# Protocol, Interface & Benchmark Constants
# ---------------------------------------------------------------------------

ERC165_INTERFACE_ID = bytes.fromhex("01ffc9a7")
ERC1271_MAGIC_VALUE = bytes.fromhex("1626ba7e")
ERC1271_INVALID_VALUE = bytes.fromhex("ffffffff")
ERC8569_INTERFACE_ID = bytes.fromhex("cf61b5e4")
COA_ROTATION_GATE_INTERFACE_ID = bytes.fromhex("124b7e98")
BRIDGE_ADAPTER_INTERFACE_ID = bytes.fromhex("0abfd234")

ZERO_ADDR = "0x0000000000000000000000000000000000000000"
COA_POLICY_MIN_BYTES = 100
COA_POLICY_MAX_BYTES = 449
COA_MAX_DOMAINS = 12
COA_MAX_WORK = 1536
EIP170_MAX_RUNTIME_BYTES = 24_576

PURPOSE_LAYERZERO_DVN = keccak256(b"GLAUX_BRIDGE_DVN_LZ_V1")
PURPOSE_HYPERLANE_ISM = keccak256(b"GLAUX_BRIDGE_DVN_HL_ISM_V1")
PURPOSE_MESSAGE_ATTESTATION = keccak256(b"GLAUX_BRIDGE_DVN_MSG_V1")
PURPOSE_ANCHOR_CUTOFF = keccak256(b"GLAUX_BRIDGE_DVN_ANCHOR_CUTOFF_V1")
PURPOSE_ROTATE_COMMITTEE = keccak256(b"GLAUX_BRIDGE_DVN_ROTATE_COMMITTEE_V1")

# Gas, wire-size, and mempool/sequencer constraints (reconciled benchmarks)
EIP_7825_TX_GAS_CAP = 16_777_216
TX_BASE_GAS = 21_000
EIP_7623_FLOOR_GAS_PER_BYTE = 40
EIP_7976_FLOOR_GAS_PER_BYTE = 64
EIP_150_DIVISOR = 63

GETH_MEMPOOL_TX_SIZE_CAP = 131_072  # 128 KiB
ARBITRUM_TX_SIZE_CAP = 95_000  # 95 KB Nitro default
LINEA_TX_SIZE_CAP = 60_000  # 60 KB sequencer default

SLH_DSA_128S_SIG_BYTES = 7_856
SLH_DSA_FRAMING_BASE_BYTES = 256
SLH_DSA_FRAME_EXEC_GAS_PER_SIG = 826_860
SLH_DSA_TX_GAS_PER_SIG_EIP7623 = 982_500

COMPACT128_ADAPTER_COPY_OVERHEAD = 60_000
COMPACT128_C64_BYTES = 121_113
COMPACT128_C64_RAW_GAS_USED = 16_230_000
COMPACT128_C64_EST_GAS = 16_360_000

COMPACT128_C128_BYTES = 120_729
COMPACT128_C128_RAW_GAS_USED = 16_380_000
COMPACT128_C128_EST_GAS = 16_510_000

V090_L2_WIRE_MIN_BYTES = 136_600
V090_L2_WIRE_NOMINAL_BYTES = 171_800
V090_L2_WIRE_MAX_BYTES = 198_800
V090_L2_EXEC_GAS_EIP7623 = 8_365_000

HONEST_DISCLOSURE = (
    "pq-stark-prover is unaudited and testnet-only (no Lean 4 formal proofs). "
    "v0.9.0 L2 STARK wire profiles (136.6-198.8 KB) exceed Geth's 128 KiB (131,072 B) "
    "public mempool cap, whereas Fp4Compact128V2 (~121 KB) fits Geth 128 KiB on L1/OP/Base "
    "but still exceeds Arbitrum (95 KB) and Linea (60 KB) caps (and C128 outer gas exceeds "
    "EIP-7825 16,777,216). dvnAnchoredRegistryCutoffBlock is an informational per-chain "
    "anchor, not an L1 finality guarantee."
)


# ---------------------------------------------------------------------------
# ABI Encoding & Exact Solidity Digest Mirrors
# ---------------------------------------------------------------------------


def norm_addr(addr: str) -> str:
    raw = addr.lower().removeprefix("0x")
    if len(raw) != 40:
        raise ValueError(f"invalid address: {addr}")
    int(raw, 16)
    return "0x" + raw


def abi_uint(value: int) -> bytes:
    if value < 0 or value >= (1 << 256):
        raise ValueError(f"uint256 out of range: {value}")
    return value.to_bytes(32, "big")


def abi_bool(value: bool) -> bytes:
    return abi_uint(1 if value else 0)


def abi_addr(addr: str) -> bytes:
    return bytes(12) + bytes.fromhex(norm_addr(addr)[2:])


def abi_bytes32(value: bytes) -> bytes:
    if len(value) != 32:
        raise ValueError(f"expected 32 bytes, got {len(value)}")
    return value


def abi_encode_single_bytes(data: bytes) -> bytes:
    """Canonical Solidity `abi.encode(bytes)` encoding."""
    pad = (-len(data)) % 32
    return abi_uint(32) + abi_uint(len(data)) + data + bytes(pad)


def abi_encode_coa_exec_config(
    roster_root: bytes,
    seat_count: int,
    seat_domains: bytes,
    program: bytes,
) -> bytes:
    """Canonical Solidity `abi.encode(bytes32, uint256, bytes, bytes)` for ICoaRotationGate."""
    seats_pad = (-len(seat_domains)) % 32
    seats_tail = abi_uint(len(seat_domains)) + seat_domains + bytes(seats_pad)
    prog_pad = (-len(program)) % 32
    prog_tail = abi_uint(len(program)) + program + bytes(prog_pad)
    head_size = 4 * 32
    return (
        abi_bytes32(roster_root)
        + abi_uint(seat_count)
        + abi_uint(head_size)
        + abi_uint(head_size + len(seats_tail))
        + seats_tail
        + prog_tail
    )


def abi_encode_three_bytes(a: bytes, b: bytes, c: bytes) -> bytes:
    """Canonical Solidity `abi.encode(bytes, bytes, bytes)` encoding."""
    parts = [a, b, c]
    head_size = 3 * 32
    offsets: list[int] = []
    tails: list[bytes] = []
    cursor = head_size
    for part in parts:
        offsets.append(cursor)
        pad = (-len(part)) % 32
        chunk = abi_uint(len(part)) + part + bytes(pad)
        tails.append(chunk)
        cursor += len(chunk)
    return b"".join(abi_uint(o) for o in offsets) + b"".join(tails)


def abi_decode_three_bytes(data: bytes) -> tuple[bytes, bytes, bytes]:
    """Decode canonical Solidity `abi.encode(bytes, bytes, bytes)`."""
    if len(data) < 96:
        raise ValueError("truncated 3-bytes tuple")
    offsets = [int.from_bytes(data[32 * i : 32 * (i + 1)], "big") for i in range(3)]
    out: list[bytes] = []
    for off in offsets:
        if off < 96 or off + 32 > len(data):
            raise ValueError("invalid dynamic offset")
        length = int.from_bytes(data[off : off + 32], "big")
        end = off + 32 + length
        if end > len(data):
            raise ValueError("truncated dynamic bytes")
        out.append(data[off + 32 : end])
    return out[0], out[1], out[2]


def compute_domain_tuple_hash(
    chain_id: int,
    adapter_addr: str,
    verifier_codehash: bytes,
    purpose_tag: bytes,
    nonce_or_epoch: int,
) -> bytes:
    return keccak256(
        abi_uint(chain_id)
        + abi_addr(adapter_addr)
        + abi_bytes32(verifier_codehash)
        + abi_bytes32(purpose_tag)
        + abi_uint(nonce_or_epoch)
    )


def compute_layerzero_action_digest(
    chain_id: int,
    adapter_addr: str,
    verifier_codehash: bytes,
    src_chain_id: int,
    src_block: int,
    payload_hash: bytes,
    roster_root: bytes,
    policy: int,
    epoch: int,
) -> bytes:
    domain_tuple = compute_domain_tuple_hash(
        chain_id, adapter_addr, verifier_codehash, PURPOSE_LAYERZERO_DVN, epoch
    )
    return keccak256(
        domain_tuple
        + abi_uint(src_chain_id)
        + abi_uint(src_block)
        + abi_bytes32(payload_hash)
        + abi_bytes32(roster_root)
        + abi_uint(policy)
    )


def compute_hyperlane_action_digest(
    chain_id: int,
    adapter_addr: str,
    verifier_codehash: bytes,
    src_chain_id: int,
    src_block: int,
    checkpoint_root: bytes,
    roster_root: bytes,
    policy: int,
    epoch: int,
) -> bytes:
    domain_tuple = compute_domain_tuple_hash(
        chain_id, adapter_addr, verifier_codehash, PURPOSE_HYPERLANE_ISM, epoch
    )
    return keccak256(
        domain_tuple
        + abi_uint(src_chain_id)
        + abi_uint(src_block)
        + abi_bytes32(checkpoint_root)
        + abi_bytes32(roster_root)
        + abi_uint(policy)
    )


def compute_message_action_digest(
    chain_id: int,
    adapter_addr: str,
    verifier_codehash: bytes,
    src_chain_id: int,
    src_block: int,
    message_hash: bytes,
    roster_root: bytes,
    policy: int,
    epoch: int,
) -> bytes:
    domain_tuple = compute_domain_tuple_hash(
        chain_id, adapter_addr, verifier_codehash, PURPOSE_MESSAGE_ATTESTATION, epoch
    )
    return keccak256(
        domain_tuple
        + abi_uint(src_chain_id)
        + abi_uint(src_block)
        + abi_bytes32(message_hash)
        + abi_bytes32(roster_root)
        + abi_uint(policy)
    )


def compute_anchor_cutoff_digest(
    chain_id: int,
    adapter_addr: str,
    verifier_codehash: bytes,
    src_chain_id: int,
    cutoff_block: int,
    revoke_classical: bool,
    nonce: int,
    deadline: int,
    epoch: int,
    roster_root: bytes,
    policy: int,
) -> bytes:
    domain_tuple = compute_domain_tuple_hash(
        chain_id, adapter_addr, verifier_codehash, PURPOSE_ANCHOR_CUTOFF, nonce
    )
    committee_hash = keccak256(abi_uint(epoch) + abi_bytes32(roster_root) + abi_uint(policy))
    return keccak256(
        domain_tuple
        + abi_uint(src_chain_id)
        + abi_uint(cutoff_block)
        + abi_bool(revoke_classical)
        + abi_uint(deadline)
        + committee_hash
    )


def compute_rotate_committee_digest(
    chain_id: int,
    adapter_addr: str,
    verifier_codehash: bytes,
    current_epoch: int,
    new_epoch: int,
    previous_roster_root: bytes,
    previous_policy: int,
    new_roster_root: bytes,
    new_policy: int,
    nonce: int,
    deadline: int,
    coa_gate_data: bytes,
) -> bytes:
    domain_tuple = compute_domain_tuple_hash(
        chain_id, adapter_addr, verifier_codehash, PURPOSE_ROTATE_COMMITTEE, nonce
    )
    transition_hash = keccak256(
        abi_uint(current_epoch)
        + abi_uint(new_epoch)
        + abi_bytes32(previous_roster_root)
        + abi_uint(previous_policy)
        + abi_bytes32(new_roster_root)
        + abi_uint(new_policy)
    )
    return keccak256(
        domain_tuple + transition_hash + abi_uint(deadline) + keccak256(coa_gate_data)
    )


# ---------------------------------------------------------------------------
# Conservation of Authority (CoA) Coalition / Bellman-DP Check
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class CoaVerdict:
    accepted: bool
    reason_code: int  # 0=OK, 1=SAFETY, 2=BLOCKING, 3=LOSS
    reason: str
    witness_mask: int
    old_min_winning_orgs: int
    new_min_winning_orgs: int
    new_min_blocking_orgs: int


def _min_orgs_to_reach_weight(weights: list[int], target: int) -> int:
    """Minimum number of distinct organizations whose weights sum to >= target."""
    if target <= 0:
        return 0
    if sum(weights) < target:
        return len(weights) + 1
    desc = sorted(weights, reverse=True)
    acc = 0
    for idx, w in enumerate(desc, start=1):
        acc += w
        if acc >= target:
            return idx
    return len(weights) + 1


def _min_blocking_orgs(weights: list[int], threshold: int) -> int:
    """Minimum number of distinct organizations whose removal drops remaining weight < threshold."""
    total = sum(weights)
    if total < threshold:
        return 0
    needed_removed = total - threshold + 1
    return _min_orgs_to_reach_weight(weights, needed_removed)


def evaluate_coa_rotation(
    old_org_weights: list[int],
    old_threshold: int,
    new_org_weights: list[int],
    new_threshold: int,
    *,
    min_blocking: int = 1,
    exact_mode: bool = False,
) -> CoaVerdict:
    """Check Conservation of Authority across a committee/guardian-set rotation.

    For `len <= 12` domains, runs exact `2^n` coalition enumeration matching
    `ICoaRotationGate` (`0x124b7e98`): Safety requires `W(new) <= W(old)`,
    Exact requires `W(new) == W(old)`, and Blocking requires every failure set
    smaller than `min_blocking` to leave a winning coalition.

    For larger committees (`n > 12`, e.g., Wormhole 19 Guardians or Axelar 75
    validators), uses Bellman/DP subset-sum concentration bounds over aligned
    domain weights plus minimum blocking-org floor.
    """
    if old_threshold <= 0 or new_threshold <= 0:
        raise ValueError("quorum thresholds must be >= 1")
    if min_blocking < 0:
        raise ValueError("min_blocking must be >= 0")
    if any(w < 0 for w in old_org_weights) or any(w < 0 for w in new_org_weights):
        raise ValueError("organization weights must be non-negative")

    n = max(len(old_org_weights), len(new_org_weights))
    old_w = list(old_org_weights) + [0] * (n - len(old_org_weights))
    new_w = list(new_org_weights) + [0] * (n - len(new_org_weights))

    old_min_win = _min_orgs_to_reach_weight([w for w in old_w if w > 0], old_threshold)
    new_min_win = _min_orgs_to_reach_weight([w for w in new_w if w > 0], new_threshold)
    new_min_blk = _min_blocking_orgs([w for w in new_w if w > 0], new_threshold)

    if n <= 12:
        safety_witnesses: list[int] = []
        loss_witnesses: list[int] = []
        blocking_witnesses: list[int] = []
        full_mask = (1 << n) - 1
        for mask in range(1 << n):
            w_old = sum(old_w[i] for i in range(n) if (mask >> i) & 1)
            w_new = sum(new_w[i] for i in range(n) if (mask >> i) & 1)
            old_wins = w_old >= old_threshold
            new_wins = w_new >= new_threshold
            if new_wins and not old_wins:
                safety_witnesses.append(mask)
            if exact_mode and old_wins and not new_wins:
                loss_witnesses.append(mask)
            fail_mask = full_mask ^ mask
            if not new_wins and fail_mask.bit_count() < min_blocking:
                blocking_witnesses.append(fail_mask)

        def _pick(cands: list[int]) -> int:
            return min(cands, key=lambda m: (m.bit_count(), [i for i in range(n) if (m >> i) & 1]))

        if safety_witnesses:
            return CoaVerdict(False, 1, "SAFETY", _pick(safety_witnesses), old_min_win, new_min_win, new_min_blk)
        if loss_witnesses:
            return CoaVerdict(False, 3, "LOSS", _pick(loss_witnesses), old_min_win, new_min_win, new_min_blk)
        if blocking_witnesses:
            return CoaVerdict(False, 2, "BLOCKING", _pick(blocking_witnesses), old_min_win, new_min_win, new_min_blk)
        return CoaVerdict(True, 0, "OK", 0, old_min_win, new_min_win, new_min_blk)

    # Large committee (n > 12): exact Bellman/DP max-new-weight for every old_weight < old_threshold.
    # dp[w_old] = (max_w_new, witness_mask) reachable among coalitions with old weight == w_old < old_threshold.
    dp: dict[int, tuple[int, int]] = {0: (0, 0)}
    for idx in range(n):
        ow, nw = old_w[idx], new_w[idx]
        if ow == 0 and nw == 0:
            continue
        next_dp = dict(dp)
        for cur_old, (cur_new, cur_mask) in dp.items():
            cand_old = cur_old + ow
            if cand_old >= old_threshold:
                continue
            cand_new = cur_new + nw
            cand_mask = cur_mask | (1 << idx)
            prev = next_dp.get(cand_old)
            if prev is None or (cand_new, -cand_mask.bit_count()) > (prev[0], -prev[1].bit_count()):
                next_dp[cand_old] = (cand_new, cand_mask)
        dp = next_dp

    safety_hits = [wmask for max_new, wmask in dp.values() if max_new >= new_threshold]
    if safety_hits:
        best_safety = min(safety_hits, key=lambda m: (m.bit_count(), [i for i in range(n) if (m >> i) & 1]))
        return CoaVerdict(False, 1, "SAFETY", best_safety, old_min_win, new_min_win, new_min_blk)

    if exact_mode:
        dp_loss: dict[int, tuple[int, int]] = {0: (0, 0)}
        for idx in range(n):
            ow, nw = old_w[idx], new_w[idx]
            if ow == 0 and nw == 0:
                continue
            next_loss = dict(dp_loss)
            for cur_new, (cur_old, cur_mask) in dp_loss.items():
                cand_new = cur_new + nw
                if cand_new >= new_threshold:
                    continue
                cand_old = cur_old + ow
                cand_mask = cur_mask | (1 << idx)
                prev = next_loss.get(cand_new)
                if prev is None or (cand_old, -cand_mask.bit_count()) > (prev[0], -prev[1].bit_count()):
                    next_loss[cand_new] = (cand_old, cand_mask)
            dp_loss = next_loss

        loss_hits = [wmask for max_old, wmask in dp_loss.values() if max_old >= old_threshold]
        if loss_hits:
            best_loss = min(loss_hits, key=lambda m: (m.bit_count(), [i for i in range(n) if (m >> i) & 1]))
            return CoaVerdict(False, 3, "LOSS", best_loss, old_min_win, new_min_win, new_min_blk)

    if new_min_blk < min_blocking:
        # Build minimum blocking failure witness from heaviest active domains
        indexed = sorted(((new_w[i], -i) for i in range(n) if new_w[i] > 0), reverse=True)
        total = sum(new_w)
        removed = 0
        fmask = 0
        for w, neg_idx in indexed:
            removed += w
            fmask |= 1 << (-neg_idx)
            if total - removed < new_threshold:
                break
        return CoaVerdict(False, 2, "BLOCKING", fmask, old_min_win, new_min_win, new_min_blk)

    return CoaVerdict(True, 0, "OK", 0, old_min_win, new_min_win, new_min_blk)


def build_coa_policy_bytes(
    roster_root: bytes,
    seat_domains: list[int],
    threshold: int,
) -> bytes:
    """Build a canonical `ICoaRotationGate` (`0x124b7e98`) policy payload (100..449 B)."""
    if len(roster_root) != 32 or roster_root == bytes(32):
        raise ValueError("roster_root must be 32 non-zero bytes")
    seat_count = len(seat_domains)
    if not (1 <= seat_count <= 255):
        raise ValueError("seat_count out of range")
    if not (1 <= threshold <= seat_count):
        raise ValueError("threshold out of range")
    if any(d < 0 or d >= 256 for d in seat_domains):
        raise ValueError("seat domain index out of uint8 range")
    domains_bytes = bytes(seat_domains)
    program = bytes([1, 3, threshold, seat_count])
    control_domains_root = keccak256(abi_encode_single_bytes(domains_bytes))
    execution_config_root = keccak256(
        abi_encode_coa_exec_config(roster_root, seat_count, domains_bytes, program)
    )
    policy = execution_config_root + control_domains_root + roster_root + bytes([seat_count]) + domains_bytes + program
    if not (COA_POLICY_MIN_BYTES <= len(policy) <= COA_POLICY_MAX_BYTES):
        raise ValueError(f"policy bytes out of bounds: {len(policy)}")
    return policy


# ---------------------------------------------------------------------------
# Reference EVM State Machine Mirroring BridgePqDvnAdapter.sol
# ---------------------------------------------------------------------------


class AdapterRevert(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class StaticCallResult:
    ok: bool
    returndata: bytes


def _is_banned_0xef(code: bytes) -> bool:
    return len(code) > 0 and code[0] == 0xEF


def make_pq_quorum_proof(quorum_secret: bytes, roster_root: bytes, action_digest: bytes, policy: int) -> bytes:
    """Deterministic reference ERC-8569 proof oracle for offline simulation."""
    tag = hashlib.sha256(
        b"ERC8569_REF_PROOF:" + quorum_secret + roster_root + action_digest + abi_uint(policy)
    ).digest()
    return b"\x85\x69" + tag + abi_bytes32(action_digest)


def make_classical_sig(classical_secret: bytes, src_chain_id: int, src_block: int, message_hash: bytes) -> bytes:
    return hashlib.sha256(
        b"CLASSICAL_ATT:" + classical_secret + abi_uint(src_chain_id) + abi_uint(src_block) + message_hash
    ).digest()


class MockQuorumVerifierTarget:
    def __init__(
        self,
        address: str,
        code: bytes,
        secrets_by_roster: dict[bytes, bytes],
        *,
        erc165_supported: bool = True,
        erc165_always_true: bool = False,
        erc165_missing_self: bool = False,
        override_result: StaticCallResult | None = None,
        custom_handler: Callable[[bytes, bytes, int, bytes], StaticCallResult] | None = None,
    ) -> None:
        self.address = norm_addr(address)
        self.code = code
        self.secrets_by_roster = dict(secrets_by_roster)
        self.erc165_supported = erc165_supported
        self.erc165_always_true = erc165_always_true
        self.erc165_missing_self = erc165_missing_self
        self.override_result = override_result
        self.custom_handler = custom_handler
        self.call_count = 0

    @property
    def codehash(self) -> bytes:
        return keccak256(self.code) if self.code else bytes(32)

    def supports_interface(self, interface_id: bytes) -> StaticCallResult:
        if self.erc165_always_true:
            return StaticCallResult(True, abi_uint(1))
        if self.erc165_missing_self and interface_id == ERC165_INTERFACE_ID:
            return StaticCallResult(True, abi_uint(0))
        ok = self.erc165_supported and interface_id in (ERC165_INTERFACE_ID, ERC8569_INTERFACE_ID)
        return StaticCallResult(True, abi_uint(1 if ok else 0))

    def verify_quorum(self, roster_root: bytes, action_digest: bytes, policy: int, proof: bytes) -> StaticCallResult:
        self.call_count += 1
        if self.custom_handler is not None:
            return self.custom_handler(roster_root, action_digest, policy, proof)
        if self.override_result is not None:
            return self.override_result
        secret = self.secrets_by_roster.get(roster_root)
        if secret is None:
            return StaticCallResult(True, abi_uint(0))
        expected = make_pq_quorum_proof(secret, roster_root, action_digest, policy)
        return StaticCallResult(True, abi_uint(1 if proof == expected else 0))


class MockClassicalVerifierTarget:
    def __init__(
        self,
        address: str,
        code: bytes,
        classical_secret: bytes,
        *,
        override_result: StaticCallResult | None = None,
    ) -> None:
        self.address = norm_addr(address)
        self.code = code
        self.classical_secret = classical_secret
        self.override_result = override_result
        self.call_count = 0

    @property
    def codehash(self) -> bytes:
        return keccak256(self.code) if self.code else bytes(32)

    def verify_classical(
        self, src_chain_id: int, src_block: int, message_hash: bytes, proof: bytes
    ) -> StaticCallResult:
        self.call_count += 1
        if self.override_result is not None:
            return self.override_result
        expected = make_classical_sig(self.classical_secret, src_chain_id, src_block, message_hash)
        return StaticCallResult(True, abi_uint(1 if proof == expected else 0))


class MockCoaRotationGateTarget:
    def __init__(
        self,
        address: str,
        code: bytes,
        initial_policy_bytes: bytes,
        *,
        account: str,
        domain_count: int,
        min_blocking: int = 1,
        exact_mode: bool = False,
        chain_id: int = 1,
        verifier_address: str = "0x5555555555555555555555555555555555555555",
        verifier_code: bytes = b"\x60\x80\x60\x40\x52_COA_POLICY_VERIFIER_V1",
        domain_universe_root: bytes | None = None,
        erc165_supported: bool = True,
        erc165_always_true: bool = False,
        erc165_missing_self: bool = False,
        tamper_skip_epoch_increment: bool = False,
        tamper_zero_migration_digest: bool = False,
        on_migrate_callback: Callable[[], None] | None = None,
    ) -> None:
        if not (1 <= domain_count <= COA_MAX_DOMAINS):
            raise AdapterRevert("InvalidDomainCount")
        resolved_universe = (
            keccak256(b"COA_DEFAULT_DOMAIN_UNIVERSE") if domain_universe_root is None else domain_universe_root
        )
        if len(resolved_universe) != 32 or resolved_universe == bytes(32):
            raise AdapterRevert("InvalidEncoding")
        self.address = norm_addr(address)
        self.account = norm_addr(account)
        self.verifier_address = norm_addr(verifier_address)
        self.verifier_code = verifier_code
        self.domain_universe_root = resolved_universe
        self.code = code
        self.domain_count = domain_count
        self.min_blocking = min_blocking
        self.exact_mode = exact_mode
        self.chain_id = chain_id
        self.erc165_supported = erc165_supported
        self.erc165_always_true = erc165_always_true
        self.erc165_missing_self = erc165_missing_self
        self.tamper_skip_epoch_increment = tamper_skip_epoch_increment
        self.tamper_zero_migration_digest = tamper_zero_migration_digest
        self.on_migrate_callback = on_migrate_callback
        init_w, init_t = self._extract_weights_and_threshold(initial_policy_bytes, self.domain_count)
        init_verdict = evaluate_coa_rotation(
            init_w,
            init_t,
            init_w,
            init_t,
            min_blocking=self.min_blocking,
            exact_mode=self.exact_mode,
        )
        if not init_verdict.accepted:
            raise AdapterRevert(
                f"AuthorityConcentrationDetected({init_verdict.reason_code},{init_verdict.witness_mask})"
            )
        self.epoch = 0
        self.active_policy_hash = keccak256(initial_policy_bytes)
        self.control_domains_root = initial_policy_bytes[32:64]
        self.call_count = 0

    @property
    def codehash(self) -> bytes:
        return keccak256(self.code) if self.code else bytes(32)

    @property
    def verifier_codehash(self) -> bytes:
        return keccak256(self.verifier_code) if self.verifier_code else bytes(32)

    def supports_interface(self, interface_id: bytes) -> StaticCallResult:
        if self.erc165_always_true:
            return StaticCallResult(True, abi_uint(1))
        if self.erc165_missing_self and interface_id == ERC165_INTERFACE_ID:
            return StaticCallResult(True, abi_uint(0))
        ok = self.erc165_supported and interface_id in (ERC165_INTERFACE_ID, COA_ROTATION_GATE_INTERFACE_ID)
        return StaticCallResult(True, abi_uint(1 if ok else 0))

    def migration_digest(self, proposed_hash: bytes, valid_until: int) -> bytes:
        if self.tamper_zero_migration_digest:
            return bytes(32)
        if len(proposed_hash) != 32:
            raise AdapterRevert("InvalidEncoding")
        return keccak256(
            keccak256(b"CoA.Static.Migration.v2")
            + abi_uint(self.chain_id)
            + abi_addr(self.address)
            + abi_addr(self.account)
            + abi_addr(self.verifier_address)
            + abi_uint(self.epoch)
            + abi_bytes32(self.active_policy_hash)
            + abi_bytes32(self.control_domains_root)
            + abi_bytes32(self.domain_universe_root)
            + abi_uint(self.domain_count)
            + abi_uint(self.min_blocking)
            + abi_bytes32(proposed_hash)
            + abi_uint(valid_until)
        )

    @staticmethod
    def _extract_weights_and_threshold(policy_bytes: bytes, domain_count: int) -> tuple[list[int], int]:
        if not (1 <= domain_count <= COA_MAX_DOMAINS):
            raise AdapterRevert("InvalidDomainCount")
        if not (COA_POLICY_MIN_BYTES <= len(policy_bytes) <= COA_POLICY_MAX_BYTES):
            raise AdapterRevert("InvalidPolicy")
        roster_root = policy_bytes[64:96]
        if roster_root == bytes(32):
            raise AdapterRevert("InvalidPolicy")
        seat_count = policy_bytes[96]
        if seat_count == 0 or len(policy_bytes) < 97 + seat_count + 4:
            raise AdapterRevert("InvalidPolicy")
        seats_raw = policy_bytes[97 : 97 + seat_count]
        program = policy_bytes[97 + seat_count :]
        if policy_bytes[32:64] != keccak256(abi_encode_single_bytes(seats_raw)):
            raise AdapterRevert("InvalidPolicy")
        if policy_bytes[0:32] != keccak256(
            abi_encode_coa_exec_config(roster_root, seat_count, seats_raw, program)
        ):
            raise AdapterRevert("InvalidPolicy")
        if len(program) != 4 or program[0] != 1 or program[1] != 3 or program[3] != seat_count:
            raise AdapterRevert("InvalidPolicy")
        threshold = program[2]
        if threshold == 0 or threshold > seat_count:
            raise AdapterRevert("InvalidPolicy")
        seat_domains = list(seats_raw)
        weights = [0] * domain_count
        distinct = 0
        for dom in seat_domains:
            if dom >= domain_count:
                raise AdapterRevert("InvalidPolicy")
            if weights[dom] == 0:
                distinct += 1
            weights[dom] += 1
        if threshold * distinct > COA_MAX_WORK:
            raise AdapterRevert("InvalidPolicy")
        return weights, threshold

    def migrate(
        self,
        old_policy: bytes,
        new_policy: bytes,
        auth_witness: bytes,
        *,
        current_timestamp: int = 0,
        account_erc1271: Callable[[bytes, bytes, str], bytes] | None = None,
    ) -> None:
        self.call_count += 1
        if keccak256(old_policy) != self.active_policy_hash:
            raise AdapterRevert("IncumbentMismatch")
        if len(auth_witness) < 8:
            raise AdapterRevert("Unauthorized")
        valid_until = int.from_bytes(auth_witness[:8], "big")
        if current_timestamp > valid_until:
            raise AdapterRevert("Expired")
        if account_erc1271 is not None:
            digest = self.migration_digest(keccak256(new_policy), valid_until)
            if account_erc1271(digest, auth_witness[8:], self.address) != ERC1271_MAGIC_VALUE:
                raise AdapterRevert("Unauthorized")
        if self.on_migrate_callback is not None:
            self.on_migrate_callback()
        old_w, old_t = self._extract_weights_and_threshold(old_policy, self.domain_count)
        new_w, new_t = self._extract_weights_and_threshold(new_policy, self.domain_count)
        verdict = evaluate_coa_rotation(
            old_w,
            old_t,
            new_w,
            new_t,
            min_blocking=self.min_blocking,
            exact_mode=self.exact_mode,
        )
        if not verdict.accepted:
            raise AdapterRevert(f"AuthorityConcentrationDetected({verdict.reason_code},{verdict.witness_mask})")
        self.active_policy_hash = keccak256(new_policy)
        self.control_domains_root = new_policy[32:64]
        if not self.tamper_skip_epoch_increment:
            self.epoch += 1


class BridgePqDvnAdapterModel:
    """Exact Python mirror of `BridgePqDvnAdapter.sol`."""

    def __init__(
        self,
        *,
        adapter_address: str,
        chain_id: int,
        timestamp: int,
        quorum_verifier: MockQuorumVerifierTarget,
        verifier_gas_cap: int = 16_500_000,
        coa_rotation_gate: MockCoaRotationGateTarget | None = None,
        coa_gate_gas_cap: int = 0,
        classical_verifier: MockClassicalVerifierTarget | None = None,
        initial_roster_root: bytes,
        initial_policy: int,
    ) -> None:
        if quorum_verifier.address == ZERO_ADDR or len(quorum_verifier.code) == 0:
            raise AdapterRevert("InvalidQuorumVerifier")
        if _is_banned_0xef(quorum_verifier.code):
            raise AdapterRevert("Banned0xefTarget")
        if verifier_gas_cap == 0:
            raise AdapterRevert("InvalidGasCap")
        if not self._supports_erc165(quorum_verifier, ERC8569_INTERFACE_ID):
            raise AdapterRevert("InvalidQuorumVerifier")

        if len(initial_roster_root) != 32 or initial_roster_root == bytes(32):
            raise AdapterRevert("InvalidRosterRoot")
        if initial_policy <= 0 or initial_policy >= (1 << 256):
            raise AdapterRevert("InvalidPolicy")

        self_addr = norm_addr(adapter_address)

        if coa_rotation_gate is not None:
            if coa_rotation_gate.address == ZERO_ADDR or coa_rotation_gate.address == self_addr:
                raise AdapterRevert("InvalidCoaRotationGate")
            if coa_gate_gas_cap == 0:
                raise AdapterRevert("InvalidGasCap")
        else:
            if coa_gate_gas_cap != 0:
                raise AdapterRevert("InvalidGasCap")

        classical_hash = bytes(32)
        if classical_verifier is not None:
            if classical_verifier.address == ZERO_ADDR or len(classical_verifier.code) == 0:
                raise AdapterRevert("InvalidClassicalVerifier")
            if _is_banned_0xef(classical_verifier.code):
                raise AdapterRevert("Banned0xefTarget")
            classical_hash = classical_verifier.codehash

        self.self_address = self_addr
        self.chain_id = chain_id
        self.timestamp = timestamp

        self.quorum_verifier = quorum_verifier
        self.quorum_verifier_codehash = quorum_verifier.codehash
        self.verifier_gas_cap = verifier_gas_cap

        self.coa_rotation_gate = coa_rotation_gate
        self.coa_rotation_gate_codehash = bytes(32)
        self.coa_policy_verifier_address = ZERO_ADDR
        self.coa_policy_verifier_codehash = bytes(32)
        self.coa_gate_gas_cap = coa_gate_gas_cap
        self.coa_gate_activated = coa_rotation_gate is None
        self._transient_coa_digest = bytes(32)

        self.classical_verifier = classical_verifier
        self.classical_verifier_codehash = classical_hash

        self.active_roster_root = initial_roster_root
        self.active_policy = initial_policy
        self.committee_epoch = 0
        self._reentrancy_lock = 1
        self.dvn_anchored_registry_cutoff_block: dict[int, int] = {}
        self.classical_revoked_by_pq: dict[int, bool] = {}
        self.used_nonces: set[int] = set()

    @staticmethod
    def _decode_bool32(res: StaticCallResult) -> bool:
        return res.ok and len(res.returndata) == 32 and int.from_bytes(res.returndata, "big") == 1

    @staticmethod
    def _decode_false32(res: StaticCallResult) -> bool:
        return res.ok and len(res.returndata) == 32 and int.from_bytes(res.returndata, "big") == 0

    @classmethod
    def _supports_erc165(cls, target: Any, interface_id: bytes) -> bool:
        return (
            cls._decode_bool32(target.supports_interface(ERC165_INTERFACE_ID))
            and cls._decode_false32(target.supports_interface(bytes.fromhex("ffffffff")))
            and cls._decode_bool32(target.supports_interface(interface_id))
        )

    def activate_coa_gate(self, initial_coa_policy: bytes, *, exec_ctx: str | None = None) -> None:
        self._check_no_delegatecall(exec_ctx)
        if self._reentrancy_lock != 1:
            raise AdapterRevert("ReentrancyForbidden")
        self._reentrancy_lock = 2
        try:
            gate = self.coa_rotation_gate
            if gate is None:
                raise AdapterRevert("InvalidCoaRotationGate")
            if self.coa_gate_activated:
                raise AdapterRevert("CoaGateAlreadyActivated")
            if len(gate.code) == 0:
                raise AdapterRevert("InvalidCoaRotationGate")
            if _is_banned_0xef(gate.code):
                raise AdapterRevert("Banned0xefTarget")
            if not self._supports_erc165(gate, COA_ROTATION_GATE_INTERFACE_ID):
                raise AdapterRevert("InvalidCoaRotationGate")

            expected_init_ctrl = self._validate_coa_policy_binding(
                initial_coa_policy, self.active_roster_root, self.active_policy
            )
            if (
                gate.account != self.self_address
                or gate.verifier_address == ZERO_ADDR
                or len(gate.verifier_code) == 0
                or gate.epoch != 0
            ):
                raise AdapterRevert("InvalidCoaRotationGate")
            if _is_banned_0xef(gate.verifier_code):
                raise AdapterRevert("Banned0xefTarget")
            if (
                gate.active_policy_hash != keccak256(initial_coa_policy)
                or gate.control_domains_root != expected_init_ctrl
            ):
                raise AdapterRevert("InvalidCoaRotationGate")

            self.coa_rotation_gate_codehash = gate.codehash
            self.coa_policy_verifier_address = gate.verifier_address
            self.coa_policy_verifier_codehash = gate.verifier_codehash
            self.coa_gate_activated = True
        finally:
            self._reentrancy_lock = 1

    def is_valid_signature(
        self,
        digest: bytes,
        signature: bytes = b"",
        *,
        caller: str,
        exec_ctx: str | None = None,
    ) -> bytes:
        _ = signature
        ctx = self.self_address if exec_ctx is None else norm_addr(exec_ctx)
        if (
            ctx == self.self_address
            and self._reentrancy_lock == 2
            and self.coa_gate_activated
            and self.coa_rotation_gate is not None
            and norm_addr(caller) == self.coa_rotation_gate.address
            and self._transient_coa_digest != bytes(32)
            and digest == self._transient_coa_digest
        ):
            return ERC1271_MAGIC_VALUE
        return ERC1271_INVALID_VALUE

    @staticmethod
    def _validate_coa_policy_binding(
        pol: bytes,
        expected_roster_root: bytes,
        expected_policy: int,
    ) -> bytes:
        if not (COA_POLICY_MIN_BYTES <= len(pol) <= COA_POLICY_MAX_BYTES):
            raise AdapterRevert("CoaPolicyInvalidLength")
        seat_count = pol[96]
        prog_offset = 97 + seat_count
        if seat_count == 0 or len(pol) != prog_offset + 4:
            raise AdapterRevert("CoaPolicyInvalidLength")
        op0, op1, threshold, prog_seats = pol[prog_offset : prog_offset + 4]
        if op0 != 1 or op1 != 3 or threshold == 0 or threshold > seat_count or prog_seats != seat_count:
            raise AdapterRevert("CoaPolicyConfigMismatch")
        if expected_policy != ((threshold << 16) | seat_count):
            raise AdapterRevert("CoaPolicyConfigMismatch")
        if pol[64:96] != expected_roster_root:
            raise AdapterRevert("CoaPolicyRosterMismatch")
        domains = pol[97:prog_offset]
        program = pol[prog_offset : prog_offset + 4]
        control_domains_root = pol[32:64]
        if control_domains_root != keccak256(abi_encode_single_bytes(domains)):
            raise AdapterRevert("CoaPolicyConfigMismatch")
        if pol[0:32] != keccak256(abi_encode_coa_exec_config(expected_roster_root, seat_count, domains, program)):
            raise AdapterRevert("CoaPolicyConfigMismatch")
        return control_domains_root

    @staticmethod
    def _is_uint64(val: int) -> bool:
        return 0 <= val < (1 << 64)

    @staticmethod
    def _is_uint256(val: int) -> bool:
        return 0 <= val < (1 << 256)

    def _check_no_delegatecall(self, exec_ctx: str | None) -> None:
        ctx = self.self_address if exec_ctx is None else norm_addr(exec_ctx)
        if ctx != self.self_address:
            raise AdapterRevert("DelegatedCallForbidden")

    def _verify_quorum_proof(self, roster_root: bytes, action_digest: bytes, policy: int, proof: bytes) -> bool:
        v = self.quorum_verifier
        if len(v.code) == 0 or _is_banned_0xef(v.code) or v.codehash != self.quorum_verifier_codehash:
            return False
        return self._decode_bool32(v.verify_quorum(roster_root, action_digest, policy, proof))

    def _verify_classical_proof(self, src_chain_id: int, src_block: int, message_hash: bytes, proof: bytes) -> bool:
        v = self.classical_verifier
        if v is None or len(v.code) == 0 or _is_banned_0xef(v.code) or v.codehash != self.classical_verifier_codehash:
            return False
        return self._decode_bool32(v.verify_classical(src_chain_id, src_block, message_hash, proof))

    def supports_interface(self, interface_id: bytes) -> bool:
        return interface_id in (ERC165_INTERFACE_ID, BRIDGE_ADAPTER_INTERFACE_ID)

    def verify_layerzero_dvn_attestation(
        self,
        src_chain_id: int,
        src_block: int,
        payload_hash: bytes,
        roster_root: bytes,
        policy: int,
        pq_proof: bytes,
        *,
        exec_ctx: str | None = None,
    ) -> bool:
        ctx = self.self_address if exec_ctx is None else norm_addr(exec_ctx)
        if ctx != self.self_address or self._reentrancy_lock != 1 or not self.coa_gate_activated:
            return False
        if not (self._is_uint64(src_chain_id) and self._is_uint64(src_block) and self._is_uint256(policy)):
            return False
        if len(payload_hash) != 32 or len(roster_root) != 32:
            return False
        if src_chain_id == 0 or src_block == 0 or payload_hash == bytes(32) or len(pq_proof) == 0:
            return False
        if roster_root == bytes(32) or roster_root != self.active_roster_root or policy != self.active_policy:
            return False
        digest = compute_layerzero_action_digest(
            self.chain_id,
            self.self_address,
            self.quorum_verifier_codehash,
            src_chain_id,
            src_block,
            payload_hash,
            roster_root,
            policy,
            self.committee_epoch,
        )
        return self._verify_quorum_proof(roster_root, digest, policy, pq_proof)

    def verify_hyperlane_ism_metadata(
        self,
        src_chain_id: int,
        src_block: int,
        checkpoint_root: bytes,
        pq_proof: bytes,
        *,
        exec_ctx: str | None = None,
    ) -> bool:
        ctx = self.self_address if exec_ctx is None else norm_addr(exec_ctx)
        if ctx != self.self_address or self._reentrancy_lock != 1 or not self.coa_gate_activated:
            return False
        if not (self._is_uint64(src_chain_id) and self._is_uint64(src_block)) or len(checkpoint_root) != 32:
            return False
        if src_chain_id == 0 or src_block == 0 or checkpoint_root == bytes(32) or len(pq_proof) == 0:
            return False
        digest = compute_hyperlane_action_digest(
            self.chain_id,
            self.self_address,
            self.quorum_verifier_codehash,
            src_chain_id,
            src_block,
            checkpoint_root,
            self.active_roster_root,
            self.active_policy,
            self.committee_epoch,
        )
        return self._verify_quorum_proof(self.active_roster_root, digest, self.active_policy, pq_proof)

    def verify_message_attestation(
        self,
        src_chain_id: int,
        src_block: int,
        message_hash: bytes,
        is_classical: bool,
        proof: bytes,
        *,
        exec_ctx: str | None = None,
    ) -> bool:
        ctx = self.self_address if exec_ctx is None else norm_addr(exec_ctx)
        if ctx != self.self_address or self._reentrancy_lock != 1 or not self.coa_gate_activated:
            return False
        if not (self._is_uint64(src_chain_id) and self._is_uint64(src_block)) or len(message_hash) != 32:
            return False
        if src_chain_id == 0 or src_block == 0 or message_hash == bytes(32) or len(proof) == 0:
            return False
        if is_classical:
            if self.classical_revoked_by_pq.get(src_chain_id, False):
                return False
            cutoff = self.dvn_anchored_registry_cutoff_block.get(src_chain_id, 0)
            if cutoff == 0 or src_block > cutoff:
                return False
            return self._verify_classical_proof(src_chain_id, src_block, message_hash, proof)
        digest = compute_message_action_digest(
            self.chain_id,
            self.self_address,
            self.quorum_verifier_codehash,
            src_chain_id,
            src_block,
            message_hash,
            self.active_roster_root,
            self.active_policy,
            self.committee_epoch,
        )
        return self._verify_quorum_proof(self.active_roster_root, digest, self.active_policy, proof)

    def anchor_dvn_cutoff_and_revoke_classical(
        self,
        src_chain_id: int,
        cutoff_block: int,
        revoke_classical: bool,
        nonce: int,
        deadline: int,
        pq_quorum_proof: bytes,
        *,
        exec_ctx: str | None = None,
    ) -> None:
        self._check_no_delegatecall(exec_ctx)
        if self._reentrancy_lock != 1:
            raise AdapterRevert("ReentrancyForbidden")
        self._reentrancy_lock = 2
        try:
            if not self.coa_gate_activated:
                raise AdapterRevert("CoaGateNotActivated")
            if not (
                self._is_uint64(src_chain_id)
                and self._is_uint64(cutoff_block)
                and self._is_uint64(nonce)
                and self._is_uint64(deadline)
            ):
                raise AdapterRevert("Uint64Overflow")
            if src_chain_id == 0:
                raise AdapterRevert("InvalidSourceChain")
            if cutoff_block == 0:
                raise AdapterRevert("InvalidCutoffBlock")
            if self.timestamp > deadline:
                raise AdapterRevert("ProofExpired")
            if nonce in self.used_nonces:
                raise AdapterRevert("NonceAlreadyUsed")
            if len(pq_quorum_proof) == 0:
                raise AdapterRevert("InvalidQuorumProof")

            existing_cutoff = self.dvn_anchored_registry_cutoff_block.get(src_chain_id, 0)
            already_revoked = self.classical_revoked_by_pq.get(src_chain_id, False)
            if existing_cutoff != 0:
                if cutoff_block > existing_cutoff:
                    raise AdapterRevert("CutoffLooseningForbidden")
                if cutoff_block == existing_cutoff and (not revoke_classical or already_revoked):
                    raise AdapterRevert("NoCutoffStateChange")

            digest = compute_anchor_cutoff_digest(
                self.chain_id,
                self.self_address,
                self.quorum_verifier_codehash,
                src_chain_id,
                cutoff_block,
                revoke_classical,
                nonce,
                deadline,
                self.committee_epoch,
                self.active_roster_root,
                self.active_policy,
            )
            if not self._verify_quorum_proof(self.active_roster_root, digest, self.active_policy, pq_quorum_proof):
                raise AdapterRevert("InvalidQuorumProof")

            self.used_nonces.add(nonce)
            if existing_cutoff == 0 or cutoff_block < existing_cutoff:
                self.dvn_anchored_registry_cutoff_block[src_chain_id] = cutoff_block
            if revoke_classical and not already_revoked:
                self.classical_revoked_by_pq[src_chain_id] = True
        finally:
            self._reentrancy_lock = 1

    def rotate_committee_roster(
        self,
        new_roster_root: bytes,
        new_policy: int,
        new_epoch: int,
        nonce: int,
        deadline: int,
        pq_quorum_proof: bytes,
        coa_gate_data: bytes = b"",
        *,
        exec_ctx: str | None = None,
    ) -> None:
        self._check_no_delegatecall(exec_ctx)
        if self._reentrancy_lock != 1:
            raise AdapterRevert("ReentrancyForbidden")
        self._reentrancy_lock = 2
        try:
            if not self.coa_gate_activated:
                raise AdapterRevert("CoaGateNotActivated")
            if not (
                self._is_uint64(new_epoch)
                and self._is_uint64(nonce)
                and self._is_uint64(deadline)
                and self._is_uint256(new_policy)
            ):
                raise AdapterRevert("UintOverflow")
            if len(new_roster_root) != 32 or new_roster_root == bytes(32):
                raise AdapterRevert("InvalidRosterRoot")
            if new_policy == 0:
                raise AdapterRevert("InvalidPolicy")
            if self.committee_epoch >= (1 << 64) - 1:
                raise AdapterRevert("EpochOverflow")
            prev_epoch = self.committee_epoch
            if new_epoch != prev_epoch + 1:
                raise AdapterRevert("InvalidEpoch")
            if self.timestamp > deadline:
                raise AdapterRevert("ProofExpired")
            if nonce in self.used_nonces:
                raise AdapterRevert("NonceAlreadyUsed")
            if len(pq_quorum_proof) == 0:
                raise AdapterRevert("InvalidQuorumProof")

            gate = self.coa_rotation_gate
            if gate is None:
                if len(coa_gate_data) != 0:
                    raise AdapterRevert("UnexpectedCoaGateData")
            else:
                if not self.coa_gate_activated:
                    raise AdapterRevert("CoaGateNotActivated")
                if len(coa_gate_data) == 0:
                    raise AdapterRevert("MissingCoaGateData")
                if (
                    len(gate.code) == 0
                    or _is_banned_0xef(gate.code)
                    or gate.codehash != self.coa_rotation_gate_codehash
                    or len(gate.verifier_code) == 0
                    or _is_banned_0xef(gate.verifier_code)
                    or gate.verifier_codehash != self.coa_policy_verifier_codehash
                ):
                    raise AdapterRevert("CoaGateCodehashMismatch")

            digest = compute_rotate_committee_digest(
                self.chain_id,
                self.self_address,
                self.quorum_verifier_codehash,
                prev_epoch,
                new_epoch,
                self.active_roster_root,
                self.active_policy,
                new_roster_root,
                new_policy,
                nonce,
                deadline,
                coa_gate_data,
            )
            if not self._verify_quorum_proof(self.active_roster_root, digest, self.active_policy, pq_quorum_proof):
                raise AdapterRevert("InvalidQuorumProof")

            prev_roster = self.active_roster_root
            self.used_nonces.add(nonce)

            if gate is not None:
                try:
                    try:
                        old_pol, new_pol, auth_witness = abi_decode_three_bytes(coa_gate_data)
                    except ValueError as exc:
                        raise AdapterRevert("InvalidCoaGateEncoding") from exc
                    self._validate_coa_policy_binding(old_pol, prev_roster, self.active_policy)
                    new_ctrl_root = self._validate_coa_policy_binding(new_pol, new_roster_root, new_policy)
                    if len(auth_witness) < 8:
                        raise AdapterRevert("CoaGateMigrationCheckFailed")
                    valid_until = int.from_bytes(auth_witness[:8], "big")
                    if gate.epoch != prev_epoch:
                        raise AdapterRevert("CoaGateMigrationCheckFailed")
                    mig_digest = gate.migration_digest(keccak256(new_pol), valid_until)
                    if len(mig_digest) != 32 or mig_digest == bytes(32):
                        raise AdapterRevert("CoaGateMigrationCheckFailed")
                    self._transient_coa_digest = mig_digest
                    try:
                        gate.migrate(
                            old_pol,
                            new_pol,
                            auth_witness,
                            current_timestamp=self.timestamp,
                            account_erc1271=lambda d, s, c: self.is_valid_signature(d, s, caller=c),
                        )
                    finally:
                        self._transient_coa_digest = bytes(32)
                    if (
                        len(gate.code) == 0
                        or _is_banned_0xef(gate.code)
                        or gate.codehash != self.coa_rotation_gate_codehash
                        or len(gate.verifier_code) == 0
                        or _is_banned_0xef(gate.verifier_code)
                        or gate.verifier_codehash != self.coa_policy_verifier_codehash
                    ):
                        raise AdapterRevert("CoaGateCodehashMismatch")
                    if (
                        gate.verifier_address != self.coa_policy_verifier_address
                        or gate.epoch != prev_epoch + 1
                        or gate.active_policy_hash != keccak256(new_pol)
                        or gate.control_domains_root != new_ctrl_root
                    ):
                        raise AdapterRevert("CoaGateMigrationCheckFailed")
                except Exception:
                    self.used_nonces.discard(nonce)
                    raise

            self.active_roster_root = new_roster_root
            self.active_policy = new_policy
            self.committee_epoch = new_epoch
        finally:
            self._reentrancy_lock = 1


# ---------------------------------------------------------------------------
# Gas & Wire-Size Rail Comparison
# ---------------------------------------------------------------------------


def _eip150_holdback(inner_gas_used: int) -> int:
    return (inner_gas_used + EIP_150_DIVISOR - 1) // EIP_150_DIVISOR


def compare_pq_rails(
    quorum_threshold: int,
    committee_size: int,
    *,
    use_eip7976: bool = True,
) -> dict[str, Any]:
    """Compare raw SLH-DSA-128s vs Fp4Compact128V2 C64/C128 vs v0.9.0 L2 STARK."""
    floor_rate = EIP_7976_FLOOR_GAS_PER_BYTE if use_eip7976 else EIP_7623_FLOOR_GAS_PER_BYTE

    raw_wire = SLH_DSA_FRAMING_BASE_BYTES + quorum_threshold * SLH_DSA_128S_SIG_BYTES
    raw_exec_gas = quorum_threshold * SLH_DSA_FRAME_EXEC_GAS_PER_SIG
    raw_floor_gas = TX_BASE_GAS + raw_wire * floor_rate
    raw_tx_gas = max(TX_BASE_GAS + quorum_threshold * SLH_DSA_TX_GAS_PER_SIG_EIP7623, raw_floor_gas)

    def _caps(wire_bytes: int, tx_gas: int, seats_ok: bool) -> dict[str, Any]:
        fits_geth = wire_bytes <= GETH_MEMPOOL_TX_SIZE_CAP
        fits_arb = wire_bytes <= ARBITRUM_TX_SIZE_CAP
        fits_linea = wire_bytes <= LINEA_TX_SIZE_CAP
        fits_gas = tx_gas <= EIP_7825_TX_GAS_CAP
        return {
            "seats_supported": seats_ok,
            "fits_eip7825_16777216_gas": fits_gas,
            "fits_geth_128kib_mempool": fits_geth,
            "fits_arbitrum_95kb": fits_arb,
            "fits_linea_60kb": fits_linea,
            "public_l1_viable": seats_ok and fits_gas and fits_geth,
        }

    c64_used = COMPACT128_C64_RAW_GAS_USED + COMPACT128_ADAPTER_COPY_OVERHEAD
    c64_outer = COMPACT128_C64_EST_GAS + COMPACT128_ADAPTER_COPY_OVERHEAD + _eip150_holdback(c64_used)
    c64_floor = TX_BASE_GAS + COMPACT128_C64_BYTES * floor_rate
    c64_gas = max(c64_outer, c64_floor)

    c128_used = COMPACT128_C128_RAW_GAS_USED + COMPACT128_ADAPTER_COPY_OVERHEAD
    c128_outer = COMPACT128_C128_EST_GAS + COMPACT128_ADAPTER_COPY_OVERHEAD + _eip150_holdback(c128_used)
    c128_floor = TX_BASE_GAS + COMPACT128_C128_BYTES * floor_rate
    c128_gas = max(c128_outer, c128_floor)

    v090_floor = TX_BASE_GAS + V090_L2_WIRE_NOMINAL_BYTES * floor_rate
    v090_gas = max(V090_L2_EXEC_GAS_EIP7623, v090_floor)

    return {
        "pricing_regime": "EIP-7976 (64 gas/B)" if use_eip7976 else "EIP-7623 (40 gas/B)",
        "raw_slh_dsa_128s": {
            "wire_bytes": raw_wire,
            "frame_exec_gas": raw_exec_gas,
            "estimated_tx_gas": raw_tx_gas,
            **_caps(raw_wire, raw_tx_gas, True),
        },
        "fp4_compact128_v2_c64": {
            "max_seats": 64,
            "wire_bytes": COMPACT128_C64_BYTES,
            "estimated_tx_gas": c64_gas,
            "note": "< 128 KiB Geth cap; tight under EIP-7825; exceeds Arbitrum 95 KB & Linea 60 KB",
            **_caps(COMPACT128_C64_BYTES, c64_gas, committee_size <= 64),
        },
        "fp4_compact128_v2_c128": {
            "max_seats": 128,
            "wire_bytes": COMPACT128_C128_BYTES,
            "estimated_tx_gas": c128_gas,
            "note": "< 128 KiB Geth cap, but outer gasLimit exceeds EIP-7825 16,777,216 on public mempool",
            **_caps(COMPACT128_C128_BYTES, c128_gas, committee_size <= 128),
        },
        "v090_fp4_single_l2": {
            "max_seats": 128,
            "wire_bytes_min": V090_L2_WIRE_MIN_BYTES,
            "wire_bytes_nominal": V090_L2_WIRE_NOMINAL_BYTES,
            "wire_bytes_max": V090_L2_WIRE_MAX_BYTES,
            "estimated_tx_gas": v090_gas,
            "note": (
                "Exceeds Geth 128 KiB public mempool cap (136.6-198.8 KB), Arbitrum 95 KB, and "
                "Linea 60 KB; requires private builder / EIP-7934 or multi-tx DCFS"
            ),
            **_caps(V090_L2_WIRE_NOMINAL_BYTES, v090_gas, committee_size <= 128),
        },
    }


# ---------------------------------------------------------------------------
# Five Real Cross-Chain Bridge / DVN Presets
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class BridgePreset:
    preset_id: str
    protocol: str
    committee_size: int
    quorum_threshold: int
    classical_scheme: str
    signing_model: str
    entrypoint_mode: str
    uses_coa_gate: bool
    coa_min_blocking: int
    staggered_chains: tuple[dict[str, Any], ...]
    pq_migration_notes: str
    factual_notes: list[str] = field(default_factory=list)


BRIDGE_PRESETS: dict[str, BridgePreset] = {
    "wormhole-13of19": BridgePreset(
        preset_id="wormhole-13of19",
        protocol="Wormhole Guardian VAA",
        committee_size=19,
        quorum_threshold=13,
        classical_scheme="ECDSA secp256k1 (13 x 65 B = 845 B over keccak256(keccak256(body)))",
        signing_model="19 independent Guardians, 13-of-19 supermajority VAA",
        entrypoint_mode="verifyMessageAttestation + rotateCommitteeRoster(ICoaRotationGate)",
        uses_coa_gate=True,
        coa_min_blocking=7,
        staggered_chains=(
            {"chain_id": 1, "name": "Ethereum L1", "cutoff_block": 24_500_000, "revoke_classical": True},
            {"chain_id": 42161, "name": "Arbitrum One", "cutoff_block": 390_000_000, "revoke_classical": False},
        ),
        pq_migration_notes=(
            "Swap linear 13x classical/PQ Guardian signatures for one zero-DKG ERC-8569 "
            "(0xcf61b5e4) proof; pair Guardian-set rotations with ICoaRotationGate (0x124b7e98) "
            "to stop silent organizational concentration."
        ),
        factual_notes=[
            "19 Guardians with 13-of-19 supermajority VAA over double keccak256 on EVM.",
            "No shipped PQ Guardian VAA migration; classical secp256k1 remains Shor-vulnerable.",
        ],
    ),
    "layerzero-v2-dvn": BridgePreset(
        preset_id="layerzero-v2-dvn",
        protocol="LayerZero v2 ULN302 Custom DVN",
        committee_size=5,
        quorum_threshold=4,
        classical_scheme="ECDSA secp256k1 DVN multisig (ULN302: 2 Mandatory + 2-of-3 Optional)",
        signing_model="ULN302 two-tier DVN quorum + custom ILayerZeroDVN wrapping ERC-8569",
        entrypoint_mode="verifyLayerZeroDvnAttestation + anchorDvnCutoffAndRevokeClassical",
        uses_coa_gate=True,
        coa_min_blocking=2,
        staggered_chains=(
            {"chain_id": 1, "name": "Ethereum L1", "cutoff_block": 24_500_000, "revoke_classical": True},
            {"chain_id": 8453, "name": "Base", "cutoff_block": 31_200_000, "revoke_classical": True},
        ),
        pq_migration_notes=(
            "Lowest-friction integration: plug ERC-8569 (0xcf61b5e4) into a custom ILayerZeroDVN "
            "without forking EndpointV2 or ULN302; anchor per-chain dvnAnchoredRegistryCutoffBlock "
            "and latch revoked_by_pq to freeze legacy ECDSA DVNs."
        ),
        factual_notes=[
            "EndpointV2 and ULN302 are immutable; custom DVNs implement ILayerZeroDVN.",
            "Polyhedra zkBridge DVN wraps deVirgo in Groth16/BN254 (~220k gas, Shor-vulnerable).",
            (
                "Aerie lattice-SNARK (Akita Module-SIS PCS, 65-80 KB, 32,768 Falcon-512 sigs in 0.65 s) "
                "mainnet EVM DVN rollout remains unverified."
            ),
        ],
    ),
    "hyperlane-agg-ism": BridgePreset(
        preset_id="hyperlane-agg-ism",
        protocol="Hyperlane Aggregation ISM (MultisigISM + PQ ISM)",
        committee_size=8,
        quorum_threshold=5,
        classical_scheme="ECDSA secp256k1 MultisigISM (5-of-8 over origin Merkle checkpoint)",
        signing_model="Composable Aggregation ISM pairing legacy MultisigISM with ERC-8569 PQ ISM",
        entrypoint_mode="verifyHyperlaneIsmMetadata + anchorDvnCutoffAndRevokeClassical",
        uses_coa_gate=True,
        coa_min_blocking=3,
        staggered_chains=(
            {"chain_id": 1, "name": "Ethereum L1", "cutoff_block": 24_500_000, "revoke_classical": True},
            {"chain_id": 10, "name": "OP Mainnet", "cutoff_block": 141_000_000, "revoke_classical": False},
        ),
        pq_migration_notes=(
            "Run ERC-8569 custom ISM alongside MultisigISM inside an Aggregation ISM during hybrid "
            "rollout, enforce operator independence via ICoaRotationGate, then permanently revoke "
            "legacy ECDSA ISMs per source chain via revoked_by_pq."
        ),
        factual_notes=[
            "Modular ISM architecture allows per-application swaps without modifying Mailbox.",
            (
                "Existing ZKISMs (e.g., Celestia x/zkism CIP-46 Hibiscus V7) use SP1 + Groth16/BN254 "
                "(~260 B), which remains Shor-vulnerable at the pairing wrapper."
            ),
        ],
    ),
    "axelar-amplifier": BridgePreset(
        preset_id="axelar-amplifier",
        protocol="Axelar Amplifier (ampd + tofnd Weighted Multisig)",
        committee_size=100,
        quorum_threshold=64,
        classical_scheme="Non-interactive weighted multisig (ECDSA secp256k1 on EVM; Ed25519 on Solana/Sui/Aptos)",
        signing_model=(
            "Non-interactive weighted multisig (~75 CometBFT validators / 64-of-100 Amplifier benchmark; "
            "legacy GG20 threshold-ECDSA MPC removed in 2022-2023)"
        ),
        entrypoint_mode="verifyMessageAttestation (ERC-8569 compression) + rotateCommitteeRoster",
        uses_coa_gate=True,
        coa_min_blocking=34,
        staggered_chains=(
            {"chain_id": 1, "name": "Ethereum L1", "cutoff_block": 24_500_000, "revoke_classical": True},
            {"chain_id": 137, "name": "Polygon PoS", "cutoff_block": 72_500_000, "revoke_classical": False},
        ),
        pq_migration_notes=(
            "Axelar Amplifier already operates non-interactively (no MPC/DKG to replace). Raw "
            "64-of-100 SLH-DSA exceeds 52M frame exec gas (>62M tx gas, far over EIP-7825 16.78M); "
            "ERC-8569 compresses O(t) PQ signature bloat into a single STARK proof while preserving "
            "independent ampd/tofnd signers."
        ),
        factual_notes=[
            (
                "Axelar removed GG20 threshold-ECDSA MPC in 2022-2023; Amplifier ampd + tofnd already "
                "uses non-interactive weighted multisig."
            ),
            "64-of-100 raw SLH-DSA-128s requires >52M frame exec gas (52,919,040 gas; 503,040 B wire).",
        ],
    ),
    "circle-cctp-v2": BridgePreset(
        preset_id="circle-cctp-v2",
        protocol="Circle CCTP v2 (MessageTransmitterV2 2/2 Iris Attesters)",
        committee_size=2,
        quorum_threshold=2,
        classical_scheme="ECDSA secp256k1 2/2 on-chain signatureThreshold (130 B = 2 x 65 B, both Circle-operated)",
        signing_model="Single-entity operator (Circle Iris) running 2/2 on-chain secp256k1 attesters",
        entrypoint_mode="verifyMessageAttestation + per-chain dvnAnchoredRegistryCutoffBlock + revoked_by_pq",
        uses_coa_gate=False,
        coa_min_blocking=1,
        staggered_chains=(
            {"chain_id": 1, "name": "Ethereum L1 (upgraded)", "cutoff_block": 24_500_000, "revoke_classical": True},
            {"chain_id": 5042, "name": "Arc (upgraded)", "cutoff_block": 12_000_000, "revoke_classical": True},
            {"chain_id": 42161, "name": "Lagging Chain B", "cutoff_block": 390_000_000, "revoke_classical": False},
        ),
        pq_migration_notes=(
            "Circle's Dec 14, 2026 roadmap targets March 31, 2027 with staggered per-chain CCTP "
            "migration. Because both 2/2 attester keys are Circle-operated secp256k1 keys, a Shor "
            "break allows forging attestations on any lagging chain; per-chain cutoffBlock + "
            "irreversible revoked_by_pq blocks cross-chain replay immediately."
        ),
        factual_notes=[
            "MessageTransmitterV2 (Attestable) enforces M-of-N signatureThreshold = 2/2 on mainnet (130 B).",
            "Both attester keys are Circle-operated secp256k1 keys (single-operator Shor blast radius).",
            "Staggered per-chain hardening targets March 31, 2027 across CCTP, USDC, EURC, and Arc.",
        ],
    ),
}


# ---------------------------------------------------------------------------
# End-to-End Preset Simulation Runner
# ---------------------------------------------------------------------------


def simulate_preset(preset_id: str, *, use_eip7976: bool = True) -> dict[str, Any]:
    if preset_id not in BRIDGE_PRESETS:
        raise ValueError(f"unknown preset: {preset_id!r} (valid: {', '.join(BRIDGE_PRESETS)})")
    preset = BRIDGE_PRESETS[preset_id]

    adapter_addr = "0x1111111111111111111111111111111111111111"
    qv_addr = "0x2222222222222222222222222222222222222222"
    cv_addr = "0x3333333333333333333333333333333333333333"
    coa_addr = "0x4444444444444444444444444444444444444444"

    roster_v0 = keccak256(f"ROSTER_V0:{preset_id}".encode())
    roster_v1 = keccak256(f"ROSTER_V1:{preset_id}".encode())
    secret_v0 = keccak256(f"SECRET_V0:{preset_id}".encode())
    secret_v1 = keccak256(f"SECRET_V1:{preset_id}".encode())
    classical_secret = keccak256(f"CLASSICAL_SECRET:{preset_id}".encode())
    policy_v0 = (preset.quorum_threshold << 16) | preset.committee_size

    qv = MockQuorumVerifierTarget(
        qv_addr,
        b"\x60\x80\x60\x40\x52_ERC8569",
        {roster_v0: secret_v0, roster_v1: secret_v1},
    )
    cv = MockClassicalVerifierTarget(cv_addr, b"\x60\x80\x60\x40\x52_CLASSICAL", classical_secret)

    # Configure CoA gate for presets with organizational diversity (exact committee_size seats over <= 12 domains)
    coa_gate: MockCoaRotationGateTarget | None = None
    init_policy_bytes = b""
    coa_domain_count = min(preset.committee_size, COA_MAX_DOMAINS)
    coa_seat_domains = [i % coa_domain_count for i in range(preset.committee_size)]
    if preset.uses_coa_gate:
        init_policy_bytes = build_coa_policy_bytes(roster_v0, coa_seat_domains, preset.quorum_threshold)
        domain_weights = [0] * coa_domain_count
        for dom in coa_seat_domains:
            domain_weights[dom] += 1
        actual_min_blk = _min_blocking_orgs(domain_weights, preset.quorum_threshold)
        coa_min_blk = min(preset.coa_min_blocking, actual_min_blk)
        coa_gate = MockCoaRotationGateTarget(
            coa_addr,
            b"\x60\x80\x60\x40\x52_COA_GATE",
            init_policy_bytes,
            account=adapter_addr,
            domain_count=coa_domain_count,
            min_blocking=max(1, coa_min_blk),
        )

    adapter = BridgePqDvnAdapterModel(
        adapter_address=adapter_addr,
        chain_id=1,
        timestamp=1_800_000_000,
        quorum_verifier=qv,
        verifier_gas_cap=16_500_000,
        coa_rotation_gate=coa_gate,
        coa_gate_gas_cap=500_000 if coa_gate is not None else 0,
        classical_verifier=cv,
        initial_roster_root=roster_v0,
        initial_policy=policy_v0,
    )
    if coa_gate is not None:
        adapter.activate_coa_gate(init_policy_bytes)

    # 1. Anchor per-source-chain cutoffs & test classical cutoff + revoked_by_pq
    chain_results: list[dict[str, Any]] = []
    nonce = 1
    for ch in preset.staggered_chains:
        cid = int(ch["chain_id"])
        cutoff = int(ch["cutoff_block"])
        revoke = bool(ch["revoke_classical"])
        deadline = adapter.timestamp + 3600

        # Before anchoring, classical messages fail closed
        msg_hash = keccak256(f"MSG:{preset_id}:{cid}".encode())
        pre_anchor_sig = make_classical_sig(classical_secret, cid, cutoff - 10, msg_hash)
        pre_anchor_accepted = adapter.verify_message_attestation(cid, cutoff - 10, msg_hash, True, pre_anchor_sig)

        anchor_digest = compute_anchor_cutoff_digest(
            adapter.chain_id,
            adapter.self_address,
            adapter.quorum_verifier_codehash,
            cid,
            cutoff,
            revoke,
            nonce,
            deadline,
            adapter.committee_epoch,
            adapter.active_roster_root,
            adapter.active_policy,
        )
        anchor_proof = make_pq_quorum_proof(secret_v0, roster_v0, anchor_digest, policy_v0)
        adapter.anchor_dvn_cutoff_and_revoke_classical(cid, cutoff, revoke, nonce, deadline, anchor_proof)
        nonce += 1

        # Test classical before cutoff, classical after cutoff, and PQ after cutoff
        sig_pre = make_classical_sig(classical_secret, cid, cutoff - 10, msg_hash)
        sig_post = make_classical_sig(classical_secret, cid, cutoff + 5, msg_hash)
        classical_pre_ok = adapter.verify_message_attestation(cid, cutoff - 10, msg_hash, True, sig_pre)
        classical_post_ok = adapter.verify_message_attestation(cid, cutoff + 5, msg_hash, True, sig_post)

        pq_digest = compute_message_action_digest(
            adapter.chain_id,
            adapter.self_address,
            adapter.quorum_verifier_codehash,
            cid,
            cutoff + 5,
            msg_hash,
            roster_v0,
            policy_v0,
            adapter.committee_epoch,
        )
        pq_proof = make_pq_quorum_proof(secret_v0, roster_v0, pq_digest, policy_v0)
        pq_post_ok = adapter.verify_message_attestation(cid, cutoff + 5, msg_hash, False, pq_proof)

        chain_results.append(
            {
                "src_chain_id": cid,
                "name": ch["name"],
                "anchored_cutoff_block": cutoff,
                "classical_revoked_by_pq": revoke,
                "classical_before_anchor_accepted": pre_anchor_accepted,
                "classical_at_pre_cutoff_accepted": classical_pre_ok,
                "classical_at_post_cutoff_accepted": classical_post_ok,
                "pq_at_post_cutoff_accepted": pq_post_ok,
            }
        )

    # 2. Test protocol-specific entrypoint (LZ DVN or Hyperlane ISM)
    primary_cid = int(preset.staggered_chains[0]["chain_id"])
    primary_blk = int(preset.staggered_chains[0]["cutoff_block"]) + 100
    payload_h = keccak256(f"PAYLOAD:{preset_id}".encode())
    lz_digest = compute_layerzero_action_digest(
        adapter.chain_id,
        adapter.self_address,
        adapter.quorum_verifier_codehash,
        primary_cid,
        primary_blk,
        payload_h,
        roster_v0,
        policy_v0,
        adapter.committee_epoch,
    )
    lz_ok = adapter.verify_layerzero_dvn_attestation(
        primary_cid,
        primary_blk,
        payload_h,
        roster_v0,
        policy_v0,
        make_pq_quorum_proof(secret_v0, roster_v0, lz_digest, policy_v0),
    )

    hl_digest = compute_hyperlane_action_digest(
        adapter.chain_id,
        adapter.self_address,
        adapter.quorum_verifier_codehash,
        primary_cid,
        primary_blk,
        payload_h,
        roster_v0,
        policy_v0,
        adapter.committee_epoch,
    )
    hl_ok = adapter.verify_hyperlane_ism_metadata(
        primary_cid,
        primary_blk,
        payload_h,
        make_pq_quorum_proof(secret_v0, roster_v0, hl_digest, policy_v0),
    )

    # 3. Test committee rotation (and CoA concentration rejection when gate is active)
    coa_consolidation_rejected = False
    rotation_succeeded = False
    if coa_gate is not None:
        witness_bytes = (adapter.timestamp + 3600).to_bytes(8, "big")
        # Attempt concentrated rotation (collapse all seats onto domain 0 -> MUST reject!)
        bad_policy = build_coa_policy_bytes(roster_v1, [0] * preset.committee_size, preset.quorum_threshold)
        bad_gate_data = abi_encode_three_bytes(init_policy_bytes, bad_policy, witness_bytes)
        bad_rot_digest = compute_rotate_committee_digest(
            adapter.chain_id,
            adapter.self_address,
            adapter.quorum_verifier_codehash,
            0,
            1,
            roster_v0,
            policy_v0,
            roster_v1,
            policy_v0,
            nonce,
            adapter.timestamp + 3600,
            bad_gate_data,
        )
        try:
            adapter.rotate_committee_roster(
                roster_v1,
                policy_v0,
                1,
                nonce,
                adapter.timestamp + 3600,
                make_pq_quorum_proof(secret_v0, roster_v0, bad_rot_digest, policy_v0),
                bad_gate_data,
            )
        except AdapterRevert as exc:
            coa_consolidation_rejected = exc.reason.startswith("AuthorityConcentrationDetected")

        # Now execute valid CoA-preserving rotation (same domain diversity, fresh PQ keys)
        good_policy = build_coa_policy_bytes(roster_v1, coa_seat_domains, preset.quorum_threshold)
        good_gate_data = abi_encode_three_bytes(init_policy_bytes, good_policy, witness_bytes)
        good_rot_digest = compute_rotate_committee_digest(
            adapter.chain_id,
            adapter.self_address,
            adapter.quorum_verifier_codehash,
            0,
            1,
            roster_v0,
            policy_v0,
            roster_v1,
            policy_v0,
            nonce,
            adapter.timestamp + 3600,
            good_gate_data,
        )
        adapter.rotate_committee_roster(
            roster_v1,
            policy_v0,
            1,
            nonce,
            adapter.timestamp + 3600,
            make_pq_quorum_proof(secret_v0, roster_v0, good_rot_digest, policy_v0),
            good_gate_data,
        )
        rotation_succeeded = adapter.committee_epoch == 1 and adapter.active_roster_root == roster_v1
    else:
        rot_digest = compute_rotate_committee_digest(
            adapter.chain_id,
            adapter.self_address,
            adapter.quorum_verifier_codehash,
            0,
            1,
            roster_v0,
            policy_v0,
            roster_v1,
            policy_v0,
            nonce,
            adapter.timestamp + 3600,
            b"",
        )
        adapter.rotate_committee_roster(
            roster_v1,
            policy_v0,
            1,
            nonce,
            adapter.timestamp + 3600,
            make_pq_quorum_proof(secret_v0, roster_v0, rot_digest, policy_v0),
            b"",
        )
        rotation_succeeded = adapter.committee_epoch == 1 and adapter.active_roster_root == roster_v1

    rails = compare_pq_rails(preset.quorum_threshold, preset.committee_size, use_eip7976=use_eip7976)

    return {
        "preset_id": preset.preset_id,
        "protocol": preset.protocol,
        "committee_size": preset.committee_size,
        "quorum_threshold": preset.quorum_threshold,
        "classical_scheme": preset.classical_scheme,
        "signing_model": preset.signing_model,
        "entrypoint_mode": preset.entrypoint_mode,
        "uses_coa_gate": preset.uses_coa_gate,
        "erc165_ids": {
            "ERC165": "0x" + ERC165_INTERFACE_ID.hex(),
            "IQuorumVerifier_ERC8569": "0x" + ERC8569_INTERFACE_ID.hex(),
            "ICoaRotationGate": "0x" + COA_ROTATION_GATE_INTERFACE_ID.hex(),
            "IBridgePqDvnAdapter": "0x" + BRIDGE_ADAPTER_INTERFACE_ID.hex(),
        },
        "simulation_checks": {
            "layerzero_dvn_pq_verified": lz_ok,
            "hyperlane_ism_pq_verified": hl_ok,
            "coa_consolidation_rejected": coa_consolidation_rejected if preset.uses_coa_gate else None,
            "committee_rotation_succeeded": rotation_succeeded,
            "chains": chain_results,
        },
        "pq_rails": rails,
        "pq_migration_notes": preset.pq_migration_notes,
        "factual_notes": preset.factual_notes,
        "disclosure": HONEST_DISCLOSURE,
    }


def run_self_test() -> dict[str, Any]:
    """Run built-in cryptographic and invariant self-tests."""
    # 1. Known Ethereum Keccak-256 vectors including len % 136 == 135 edge case
    empty_h = keccak256(b"").hex()
    assert empty_h == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470", empty_h
    sel_erc8569 = selector4("verifyQuorum(bytes32,bytes32,uint256,bytes)")
    assert sel_erc8569 == ERC8569_INTERFACE_ID, sel_erc8569.hex()
    sel_erc1271 = selector4("isValidSignature(bytes32,bytes)")
    assert sel_erc1271 == ERC1271_MAGIC_VALUE, sel_erc1271.hex()
    # Edge case len == 135 (135 % 136 == 135: single pad byte 0x81 = 0x01 | 0x80)
    h135 = keccak256(b"a" * 135)
    assert h135.hex() == "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446", h135.hex()

    # 2. Simulate all 5 presets and assert every check passes
    preset_summaries = {}
    for pid in BRIDGE_PRESETS:
        res = simulate_preset(pid)
        chk = res["simulation_checks"]
        assert chk["layerzero_dvn_pq_verified"] is True, pid
        assert chk["hyperlane_ism_pq_verified"] is True, pid
        assert chk["committee_rotation_succeeded"] is True, pid
        if res["uses_coa_gate"]:
            assert chk["coa_consolidation_rejected"] is True, pid
        for ch in chk["chains"]:
            assert ch["classical_before_anchor_accepted"] is False
            assert ch["classical_at_post_cutoff_accepted"] is False
            assert ch["pq_at_post_cutoff_accepted"] is True
            expected_pre = not ch["classical_revoked_by_pq"]
            assert ch["classical_at_pre_cutoff_accepted"] is expected_pre
        preset_summaries[pid] = "PASS"

    # 3. Verify Axelar 64-of-100 raw SLH-DSA gas exceeds 52M
    ax = compare_pq_rails(64, 100)
    assert ax["raw_slh_dsa_128s"]["frame_exec_gas"] > 52_000_000
    assert ax["v090_fp4_single_l2"]["fits_geth_128kib_mempool"] is False
    assert ax["fp4_compact128_v2_c64"]["fits_geth_128kib_mempool"] is True
    assert ax["fp4_compact128_v2_c64"]["fits_arbitrum_95kb"] is False
    assert ax["fp4_compact128_v2_c64"]["fits_linea_60kb"] is False

    return {
        "self_test": "PASS",
        "presets_verified": preset_summaries,
        "keccak_135_byte_hex": h135.hex(),
        "erc8569_selector": "0x" + sel_erc8569.hex(),
    }


def _format_text_report(results: list[dict[str, Any]]) -> str:
    lines: list[str] = [
        "Cross-Chain Bridge & DVN Post-Quantum Verification + Cutoff Simulator",
        "=" * 78,
        f"Disclosure: {HONEST_DISCLOSURE}",
        "",
    ]
    for r in results:
        lines.append(f"[{r['preset_id']}] {r['protocol']} ({r['quorum_threshold']}-of-{r['committee_size']})")
        lines.append(f"  Model:      {r['signing_model']}")
        lines.append(f"  Classical:  {r['classical_scheme']}")
        lines.append(f"  Entrypoint: {r['entrypoint_mode']}")
        raw = r["pq_rails"]["raw_slh_dsa_128s"]
        c64 = r["pq_rails"]["fp4_compact128_v2_c64"]
        v090 = r["pq_rails"]["v090_fp4_single_l2"]
        lines.append(
            f"  Raw SLH-DSA:       {raw['wire_bytes']:,} B | frame_exec={raw['frame_exec_gas']:,} "
            f"| tx_gas={raw['estimated_tx_gas']:,} | L1_public={raw['public_l1_viable']}"
        )
        lines.append(
            f"  Fp4Compact128 C64: {c64['wire_bytes']:,} B | tx_gas={c64['estimated_tx_gas']:,} "
            f"| Geth128KiB={c64['fits_geth_128kib_mempool']} | Arb95KB={c64['fits_arbitrum_95kb']} "
            f"| Linea60KB={c64['fits_linea_60kb']} | seats_ok={c64['seats_supported']}"
        )
        lines.append(
            f"  v0.9.0 Fp4 L2:     {v090['wire_bytes_min']:,}-{v090['wire_bytes_max']:,} B "
            f"(nom {v090['wire_bytes_nominal']:,} B) | tx_gas={v090['estimated_tx_gas']:,} "
            f"| Geth128KiB={v090['fits_geth_128kib_mempool']}"
        )
        chk = r["simulation_checks"]
        lines.append(
            f"  Checks: LZ_DVN={chk['layerzero_dvn_pq_verified']} HL_ISM={chk['hyperlane_ism_pq_verified']} "
            f"CoA_reject={chk['coa_consolidation_rejected']} Rotate={chk['committee_rotation_succeeded']}"
        )
        for ch in chk["chains"]:
            lines.append(
                f"    Chain {ch['src_chain_id']} ({ch['name']}): cutoff={ch['anchored_cutoff_block']} "
                f"revoked_by_pq={ch['classical_revoked_by_pq']} "
                f"cl_pre={ch['classical_at_pre_cutoff_accepted']} "
                f"cl_post={ch['classical_at_post_cutoff_accepted']} "
                f"pq_post={ch['pq_at_post_cutoff_accepted']}"
            )
        lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Bridge/DVN Post-Quantum Verification, Cutoff & CoA Simulator"
    )
    parser.add_argument(
        "--preset",
        choices=sorted(BRIDGE_PRESETS.keys()),
        help="Simulate a single real-world bridge/DVN committee preset",
    )
    parser.add_argument(
        "--all",
        action="store_true",
        help="Simulate all 5 bridge/DVN presets",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emit machine-readable JSON output",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run built-in Keccak-256 and 5-preset invariant self-tests",
    )
    parser.add_argument(
        "--no-eip7976",
        action="store_true",
        help="Use EIP-7623 (40 gas/B) floor instead of EIP-7976 (64 gas/B)",
    )
    args = parser.parse_args(argv)
    use_eip7976 = not args.no_eip7976

    if args.self_test:
        out = run_self_test()
        if args.json:
            print(json.dumps(out, indent=2))
        else:
            print(f"SELF-TEST: {out['self_test']} ({len(out['presets_verified'])}/5 presets verified)")
        return 0

    if args.preset:
        results = [simulate_preset(args.preset, use_eip7976=use_eip7976)]
    elif args.all:
        results = [simulate_preset(pid, use_eip7976=use_eip7976) for pid in BRIDGE_PRESETS]
    else:
        results = [simulate_preset(pid, use_eip7976=use_eip7976) for pid in BRIDGE_PRESETS]

    if args.json:
        payload: Any = results[0] if args.preset else {"presets": results, "disclosure": HONEST_DISCLOSURE}
        print(json.dumps(payload, indent=2))
    else:
        print(_format_text_report(results))
    return 0


if __name__ == "__main__":
    sys.exit(main())
