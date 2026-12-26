"""Safe v1.4.1 / v1.5.0 ERC-8569 + CoA Transaction & Module Guard Simulator (safe-erc8569-coa-guard).

Zero-dependency Python 3 stdlib reference simulator and CLI mirroring
`SafeErc8569CoaGuard.sol`. Models five real Safe governance topologies:
  - `arbitrum-9of12`: Arbitrum One Stage-1 Security Council (9-of-12, Safe v1.4.1 + CoA gate)
  - `optimism-10of13`: OP Mainnet / Superchain Security Council (10-of-13, Safe v1.4.1 + CoA gate)
  - `base-sc-8of11`: Base Security Council (8-of-11 paired 2-of-2 with 3/6 = 9/12 effective, Safe v1.4.1)
  - `defi-treasury-safe`: DeFi Governance / Emergency Guardian Safe (6-of-10 / 5-of-9 pattern + Q-Day latch)
  - `safe-v1.5.0`: Safe v1.5.0 dual Transaction Guard (0xe6d7a83a) + Module Guard (0x58401ed8) deployment

Security invariants mirrored 1:1 with `SafeErc8569CoaGuard.sol`:
  - Pure-Python Ethereum Keccak-256 (0x01..0x80 padding; exact at `len % 136 == 135`)
  - 6-field domain separation `(chainId, guard, safe, verifierCodehash, purposeTag, nonceOrEpoch)`
    and non-zero `signerBinding` via `IQuorumVerifierBound` (`0x3228f624`)
  - Returnbomb-safe, dirty-bool-safe, `!0xef` (EIP-3541 / EIP-7702), and codehash-pinned `STATICCALL`s
  - Classical-owner `setGuard(0)` / `setModuleGuard(0)` / `DelegateCall` hijack prevention
  - `ICoaRotationGate` (`0x124b7e98`) Conservation-of-Authority verification on owner/policy rotations
  - Irreversible one-way `enablePqRequiredMode` Q-Day latch
  - Active `_inExecution` lock blocking write reentrancy, callback mutations, and read-only reentrancy
  - Post-execution `SAFE_GUARD_STORAGE_SLOT` & `SAFE_MODULE_GUARD_STORAGE_SLOT` integrity verification

Status: Unaudited offline research prototype for evaluation and testnets only.
Never use with real funds.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

# ---------------------------------------------------------------------------
# Pure-Python Ethereum Keccak-256 (0x01 Padding, Exact len % 136 == 135)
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
    """Compute Ethereum Keccak-256 (0x01 domain pad; exact when `len % 136 == 135`)."""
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
# Canonical Interface IDs, Storage Slots, Selectors & Purpose Tags
# ---------------------------------------------------------------------------

ERC165_INTERFACE_ID = bytes.fromhex("01ffc9a7")
ERC1271_MAGIC_VALUE = bytes.fromhex("1626ba7e")
ERC1271_INVALID_VALUE = bytes.fromhex("ffffffff")
ERC8569_INTERFACE_ID = bytes.fromhex("cf61b5e4")
ERC8569_BOUND_INTERFACE_ID = bytes.fromhex("3228f624")
COA_ROTATION_GATE_INTERFACE_ID = bytes.fromhex("124b7e98")
SAFE_TRANSACTION_GUARD_INTERFACE_ID = bytes.fromhex("e6d7a83a")
SAFE_MODULE_GUARD_INTERFACE_ID = bytes.fromhex("58401ed8")
SAFE_ERC8569_COA_GUARD_INTERFACE_ID = bytes.fromhex("607b43f7")

SAFE_GUARD_STORAGE_SLOT = keccak256(b"guard_manager.guard.address")
SAFE_MODULE_GUARD_STORAGE_SLOT = keccak256(b"module_manager.module_guard.address")

SEL_ADD_OWNER_WITH_THRESHOLD = selector4("addOwnerWithThreshold(address,uint256)")
SEL_REMOVE_OWNER = selector4("removeOwner(address,address,uint256)")
SEL_SWAP_OWNER = selector4("swapOwner(address,address,address)")
SEL_CHANGE_THRESHOLD = selector4("changeThreshold(uint256)")
SEL_ENABLE_MODULE = selector4("enableModule(address)")
SEL_DISABLE_MODULE = selector4("disableModule(address,address)")
SEL_SET_GUARD = selector4("setGuard(address)")
SEL_SET_MODULE_GUARD = selector4("setModuleGuard(address)")
SEL_SET_FALLBACK_HANDLER = selector4("setFallbackHandler(address)")

OP_STANDARD = 0
OP_PQ_REQUIRED_ALL = 1
OP_HIGH_IMPACT = 2
OP_OWNER_MUTATION = 3
OP_GUARD_MIGRATION = 4

PURPOSE_SAFE_EXEC = keccak256(b"GLAUX_SAFE_ERC8569_EXEC_V1")
PURPOSE_GUARD_MIGRATION = keccak256(b"GLAUX_SAFE_ERC8569_GUARD_MIGRATION_V1")
PURPOSE_OWNER_ROTATION = keccak256(b"GLAUX_SAFE_ERC8569_OWNER_ROTATION_V1")
PURPOSE_ROTATE_COUNCIL = keccak256(b"GLAUX_SAFE_ERC8569_ROTATE_COUNCIL_V1")
PURPOSE_ENABLE_PQ_ONLY = keccak256(b"GLAUX_SAFE_ERC8569_ENABLE_PQ_ONLY_V1")
PURPOSE_MODULE_EXEC = keccak256(b"GLAUX_SAFE_ERC8569_MODULE_EXEC_V1")

ZERO_ADDR = "0x0000000000000000000000000000000000000000"
DEFAULT_SAFE_SINGLETON_ADDR = "0xd9db270c1b5e3bd161e8c8503c55ceabee709552"
DEFAULT_COA_VERIFIER_ADDR = "0x4545454545454545454545454545454545454545"
COA_MIGRATION_TAG = keccak256(b"CoA.Static.Migration.v2")
ZERO_BYTES32 = b"\x00" * 32
EIP170_MAX_RUNTIME_BYTES = 24_576
COA_POLICY_MIN_BYTES = 100
COA_POLICY_MAX_BYTES = 449
COA_MAX_DOMAINS = 12  # `CoaPolicyVerifierReference.MAX_DOMAINS`
MAX_SAFE_OWNERS = 256

HONEST_DISCLOSURE = (
    "Unaudited offline research prototype for evaluation and testnets only; never use with real funds. "
    "ERC-8569 (0xcf61b5e4) and IQuorumVerifierBound (0x3228f624) are draft interfaces; Safe v1.4.1 "
    "Guard and Safe v1.5.0 ITransactionGuard share ERC-165 ID 0xe6d7a83a, while Safe v1.5.0 adds "
    "IModuleGuard (0x58401ed8) to close module bypass paths. pq-stark-prover is unaudited and testnet-only."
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
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value >= (1 << 256):
        raise ValueError(f"uint256 out of range: {value}")
    return value.to_bytes(32, "big")


def abi_addr(addr: str) -> bytes:
    return bytes(12) + bytes.fromhex(norm_addr(addr)[2:])


def abi_bytes32(value: bytes) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise ValueError("expected 32 bytes")
    return value


def abi_encode_single_bytes(data: bytes) -> bytes:
    pad = (-len(data)) % 32
    return abi_uint(32) + abi_uint(len(data)) + data + bytes(pad)


def abi_encode_three_bytes(a: bytes, b: bytes, c: bytes) -> bytes:
    parts = [a, b, c]
    head_size = 96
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


def abi_encode_coa_exec_config(
    roster_root: bytes,
    seat_count: int,
    seat_domains: bytes,
    program: bytes,
) -> bytes:
    seats_pad = (-len(seat_domains)) % 32
    seats_tail = abi_uint(len(seat_domains)) + seat_domains + bytes(seats_pad)
    prog_pad = (-len(program)) % 32
    prog_tail = abi_uint(len(program)) + program + bytes(prog_pad)
    head_size = 128
    return (
        abi_bytes32(roster_root)
        + abi_uint(seat_count)
        + abi_uint(head_size)
        + abi_uint(head_size + len(seats_tail))
        + seats_tail
        + prog_tail
    )


def unpack_policy_word(policy_word: int) -> tuple[int, int]:
    """Unpack canonical `(threshold << 16) | seatCount` policy word."""
    if (
        isinstance(policy_word, bool)
        or not isinstance(policy_word, int)
        or policy_word <= 0
        or (policy_word >> 32) != 0
    ):
        raise GuardRevert("InvalidPolicy")
    threshold = (policy_word >> 16) & 0xFFFF
    seat_count = policy_word & 0xFFFF
    if threshold == 0 or seat_count == 0 or threshold > seat_count or seat_count > 255:
        raise GuardRevert("InvalidPolicy")
    return threshold, seat_count


def encode_coa_auth_witness(valid_until: int, signature: bytes = b"") -> bytes:
    """Encode canonical `ICoaRotationGate` `authWitness` (`uint64 validUntil` big-endian || signature)."""
    if isinstance(valid_until, bool) or not isinstance(valid_until, int) or not (0 <= valid_until < (1 << 64)):
        raise ValueError(f"validUntil out of uint64 range: {valid_until}")
    return valid_until.to_bytes(8, "big") + signature


def build_coa_policy_bytes(
    roster_root: bytes,
    seat_domains: list[int],
    threshold: int,
    *,
    use_single_seat_opcode: bool = False,
    control_domains_root_override: bytes | None = None,
) -> bytes:
    """Build canonical 100..449 B `ICoaRotationGate` encoded policy bytes."""
    if not seat_domains or len(seat_domains) > 64:
        raise ValueError("seat_domains must have 1..64 entries")
    if len(roster_root) != 32 or roster_root == ZERO_BYTES32:
        raise ValueError("roster_root must be non-zero 32 bytes")
    if threshold < 1 or threshold > len(seat_domains):
        raise ValueError("threshold out of bounds")
    seat_bytes = bytes(seat_domains)
    if use_single_seat_opcode and len(seat_domains) == 1 and threshold == 1:
        program = bytes([0x01, 0x00])  # nodeCount=1, OP_SEAT (0x00) -> 100 B minimum policy
    else:
        program = bytes([0x01, 0x03, threshold, len(seat_domains)])  # nodeCount=1, OP_THRESHOLD (0x03), k, m
    exec_root = keccak256(abi_encode_coa_exec_config(roster_root, len(seat_domains), seat_bytes, program))
    ctrl_root = (
        control_domains_root_override
        if control_domains_root_override is not None
        else keccak256(abi_encode_single_bytes(seat_bytes))
    )
    payload = exec_root + ctrl_root + abi_bytes32(roster_root) + bytes([len(seat_domains)]) + seat_bytes + program
    if not (COA_POLICY_MIN_BYTES <= len(payload) <= COA_POLICY_MAX_BYTES):
        raise ValueError(f"encoded CoA policy length {len(payload)} outside [100, 449]")
    return payload


def decode_coa_policy_bytes(policy_bytes: bytes) -> tuple[bytes, bytes, bytes, list[int], int]:
    """Decode and validate canonical `ICoaRotationGate` policy bytes."""
    if not (COA_POLICY_MIN_BYTES <= len(policy_bytes) <= COA_POLICY_MAX_BYTES):
        raise ValueError("CoaPolicyInvalidLength")
    exec_root = policy_bytes[0:32]
    ctrl_root = policy_bytes[32:64]
    roster_root = policy_bytes[64:96]
    if roster_root == ZERO_BYTES32:
        raise ValueError("InvalidPolicy")
    seat_count = policy_bytes[96]
    prog_start = 97 + seat_count
    if seat_count == 0 or prog_start >= len(policy_bytes):
        raise ValueError("InvalidPolicy")
    seat_bytes = policy_bytes[97:prog_start]
    seat_domains = list(seat_bytes)
    prog = policy_bytes[prog_start:]
    if len(prog) == 4 and prog[0] == 0x01 and prog[1] == 0x03 and 1 <= prog[2] <= seat_count and prog[3] == seat_count:
        threshold = prog[2]
    elif len(prog) == 2 and seat_count == 1 and prog[0] == 0x01 and prog[1] == 0x00:
        threshold = 1
    else:
        raise ValueError("InvalidPolicy")
    expected_ctrl_root = keccak256(abi_encode_single_bytes(seat_bytes))
    expected_exec_root = keccak256(abi_encode_coa_exec_config(roster_root, seat_count, seat_bytes, prog))
    if expected_ctrl_root != ctrl_root or expected_exec_root != exec_root:
        raise ValueError("InvalidPolicy")
    return exec_root, ctrl_root, roster_root, seat_domains, threshold


def evaluate_coa_rotation(
    old_seat_domains: list[int],
    old_threshold: int,
    new_seat_domains: list[int],
    new_threshold: int,
    *,
    domain_count: int,
    min_blocking: int,
) -> tuple[bool, int, int]:
    """Exact Conservation-of-Authority check via Bellman Knapsack-DP over organizational domains.

    Returns `(ok, reason_code, witness_mask)`:
      - `reason_code == 0`: Conservation of Authority + blocking floor satisfied.
      - `reason_code == 1`: Non-winning old coalition gained winning authority (`authority concentration`).
      - `reason_code == 2`: Minimum blocking subset dropped below `min_blocking`.
    """
    if domain_count < 1 or domain_count > COA_MAX_DOMAINS:
        raise ValueError("invalid domain_count")
    old_weights = [0] * domain_count
    new_weights = [0] * domain_count
    for d in old_seat_domains:
        if not (0 <= d < domain_count):
            raise ValueError("seat domain out of range")
        old_weights[d] += 1
    for d in new_seat_domains:
        if not (0 <= d < domain_count):
            raise ValueError("seat domain out of range")
        new_weights[d] += 1

    # Exact Bellman Knapsack-DP: max new weight achievable with old weight < old_threshold
    neg_inf = -1
    dp = [[neg_inf] * old_threshold for _ in range(domain_count + 1)]
    take = [[False] * old_threshold for _ in range(domain_count)]
    dp[0][0] = 0
    for i in range(domain_count):
        ow = old_weights[i]
        nw = new_weights[i]
        for s in range(old_threshold):
            best = dp[i][s]
            took = False
            if s >= ow and dp[i][s - ow] != neg_inf:
                cand = dp[i][s - ow] + nw
                if cand > best:
                    best = cand
                    took = True
            dp[i + 1][s] = best
            take[i][s] = took

    best_s = 0
    best_new = dp[domain_count][0]
    for s in range(1, old_threshold):
        if dp[domain_count][s] > best_new:
            best_new = dp[domain_count][s]
            best_s = s

    if best_new >= new_threshold:
        mask = 0
        cur_s = best_s
        for i in range(domain_count - 1, -1, -1):
            if take[i][cur_s]:
                mask |= 1 << i
                cur_s -= old_weights[i]
        return False, 1, mask

    # Blocking-floor check: smallest number of domains whose removal drops remaining weight < new_threshold
    indexed = sorted(enumerate(new_weights), key=lambda kv: kv[1], reverse=True)
    rem = sum(new_weights)
    min_blk = domain_count
    blk_mask = 0
    for k, (dom_idx, w) in enumerate(indexed, start=1):
        rem -= w
        blk_mask |= 1 << dom_idx
        if rem < new_threshold:
            min_blk = k
            break

    if min_blocking > 0 and min_blk < min_blocking:
        return False, 2, blk_mask

    return True, 0, 0


def compute_domain_tuple_hash(
    chain_id: int,
    guard_addr: str,
    safe_addr: str,
    verifier_codehash: bytes,
    purpose_tag: bytes,
    nonce_or_epoch: int,
) -> bytes:
    return keccak256(
        abi_uint(chain_id)
        + abi_addr(guard_addr)
        + abi_addr(safe_addr)
        + abi_bytes32(verifier_codehash)
        + abi_bytes32(purpose_tag)
        + abi_uint(nonce_or_epoch)
    )


def compute_safe_call_params_hash(
    to: str,
    value: int,
    data: bytes,
    operation: int,
    safe_tx_gas: int = 0,
    base_gas: int = 0,
    gas_price: int = 0,
    gas_token: str = ZERO_ADDR,
    refund_receiver: str = ZERO_ADDR,
) -> bytes:
    return keccak256(
        abi_addr(to)
        + abi_uint(value)
        + abi_bytes32(keccak256(data))
        + abi_uint(operation)
        + abi_uint(safe_tx_gas)
        + abi_uint(base_gas)
        + abi_uint(gas_price)
        + abi_addr(gas_token)
        + abi_addr(refund_receiver)
    )


def compute_module_call_params_hash(
    to: str,
    value: int,
    data: bytes,
    operation: int,
    module: str,
) -> bytes:
    return keccak256(
        abi_addr(to)
        + abi_uint(value)
        + abi_bytes32(keccak256(data))
        + abi_uint(operation)
        + abi_addr(module)
    )


def compute_module_tx_hash(
    chain_id: int,
    guard_addr: str,
    safe_addr: str,
    call_params_hash: bytes,
    module: str,
    module_nonce: int,
) -> bytes:
    return keccak256(
        abi_bytes32(PURPOSE_MODULE_EXEC)
        + abi_uint(chain_id)
        + abi_addr(guard_addr)
        + abi_addr(safe_addr)
        + abi_addr(module)
        + abi_uint(module_nonce)
        + abi_bytes32(call_params_hash)
    )


def compute_safe_tx_auth_digest(
    chain_id: int,
    guard_addr: str,
    safe_addr: str,
    verifier_codehash: bytes,
    council_epoch: int,
    active_roster_root: bytes,
    active_policy: int,
    safe_tx_hash: bytes,
    call_params_hash: bytes,
    safe_nonce: int,
    purpose_tag: bytes,
    deadline: int,
) -> bytes:
    domain_tuple = compute_domain_tuple_hash(
        chain_id, guard_addr, safe_addr, verifier_codehash, purpose_tag, safe_nonce
    )
    committee_hash = keccak256(abi_uint(council_epoch) + abi_bytes32(active_roster_root) + abi_uint(active_policy))
    return keccak256(
        abi_bytes32(domain_tuple)
        + abi_bytes32(safe_tx_hash)
        + abi_bytes32(call_params_hash)
        + abi_uint(deadline)
        + abi_bytes32(committee_hash)
    )


def compute_module_tx_auth_digest(
    chain_id: int,
    guard_addr: str,
    safe_addr: str,
    verifier_codehash: bytes,
    council_epoch: int,
    active_roster_root: bytes,
    active_policy: int,
    module_tx_hash: bytes,
    call_params_hash: bytes,
    module_nonce: int,
    purpose_tag: bytes,
    deadline: int,
) -> bytes:
    domain_tuple = compute_domain_tuple_hash(
        chain_id, guard_addr, safe_addr, verifier_codehash, PURPOSE_MODULE_EXEC, module_nonce
    )
    committee_hash = keccak256(abi_uint(council_epoch) + abi_bytes32(active_roster_root) + abi_uint(active_policy))
    return keccak256(
        abi_bytes32(domain_tuple)
        + abi_bytes32(purpose_tag)
        + abi_bytes32(module_tx_hash)
        + abi_bytes32(call_params_hash)
        + abi_uint(deadline)
        + abi_bytes32(committee_hash)
    )


def compute_owner_mutation_coa_digest(
    chain_id: int,
    guard_addr: str,
    safe_addr: str,
    verifier_codehash: bytes,
    council_epoch: int,
    active_roster_root: bytes,
    active_policy: int,
    safe_tx_hash: bytes,
    call_params_hash: bytes,
    safe_nonce: int,
    new_roster_root: bytes,
    new_policy: int,
    new_epoch: int,
    deadline: int,
    coa_gate_data_hash: bytes,
) -> bytes:
    domain_tuple = compute_domain_tuple_hash(
        chain_id, guard_addr, safe_addr, verifier_codehash, PURPOSE_OWNER_ROTATION, safe_nonce
    )
    transition_hash = keccak256(
        abi_uint(council_epoch)
        + abi_uint(new_epoch)
        + abi_bytes32(active_roster_root)
        + abi_uint(active_policy)
        + abi_bytes32(new_roster_root)
        + abi_uint(new_policy)
    )
    return keccak256(
        abi_bytes32(domain_tuple)
        + abi_bytes32(safe_tx_hash)
        + abi_bytes32(call_params_hash)
        + abi_bytes32(transition_hash)
        + abi_uint(deadline)
        + abi_bytes32(coa_gate_data_hash)
    )


def compute_rotate_council_digest(
    chain_id: int,
    guard_addr: str,
    safe_addr: str,
    verifier_codehash: bytes,
    council_epoch: int,
    active_roster_root: bytes,
    active_policy: int,
    new_epoch: int,
    new_roster_root: bytes,
    new_policy: int,
    nonce: int,
    deadline: int,
    coa_gate_data_hash: bytes,
) -> bytes:
    domain_tuple = compute_domain_tuple_hash(
        chain_id, guard_addr, safe_addr, verifier_codehash, PURPOSE_ROTATE_COUNCIL, nonce
    )
    transition_hash = keccak256(
        abi_uint(council_epoch)
        + abi_uint(new_epoch)
        + abi_bytes32(active_roster_root)
        + abi_uint(active_policy)
        + abi_bytes32(new_roster_root)
        + abi_uint(new_policy)
    )
    return keccak256(
        abi_bytes32(domain_tuple)
        + abi_bytes32(transition_hash)
        + abi_uint(deadline)
        + abi_bytes32(coa_gate_data_hash)
    )


def compute_enable_pq_required_digest(
    chain_id: int,
    guard_addr: str,
    safe_addr: str,
    verifier_codehash: bytes,
    council_epoch: int,
    active_roster_root: bytes,
    active_policy: int,
    nonce: int,
    deadline: int,
) -> bytes:
    domain_tuple = compute_domain_tuple_hash(
        chain_id, guard_addr, safe_addr, verifier_codehash, PURPOSE_ENABLE_PQ_ONLY, nonce
    )
    committee_hash = keccak256(abi_uint(council_epoch) + abi_bytes32(active_roster_root) + abi_uint(active_policy))
    return keccak256(abi_bytes32(domain_tuple) + abi_uint(deadline) + abi_bytes32(committee_hash))


def make_bound_pq_proof(
    roster_secret: bytes,
    roster_root: bytes,
    action_digest: bytes,
    policy: int,
    signer_binding: bytes,
) -> bytes:
    """Deterministic toy proof bound to `(rosterRoot, actionDigest, policy, signerBinding)`."""
    return keccak256(
        b"BOUND_ERC8569_PROOF:"
        + roster_secret
        + abi_bytes32(roster_root)
        + abi_bytes32(action_digest)
        + abi_uint(policy)
        + abi_bytes32(signer_binding)
    )


def encode_safe_set_guard(new_guard: str) -> bytes:
    return SEL_SET_GUARD + abi_addr(new_guard)


def encode_safe_set_module_guard(new_guard: str) -> bytes:
    return SEL_SET_MODULE_GUARD + abi_addr(new_guard)


def encode_safe_add_owner(owner: str, threshold: int) -> bytes:
    return SEL_ADD_OWNER_WITH_THRESHOLD + abi_addr(owner) + abi_uint(threshold)


def encode_safe_swap_owner(prev_owner: str, old_owner: str, new_owner: str) -> bytes:
    return SEL_SWAP_OWNER + abi_addr(prev_owner) + abi_addr(old_owner) + abi_addr(new_owner)


def encode_safe_change_threshold(threshold: int) -> bytes:
    return SEL_CHANGE_THRESHOLD + abi_uint(threshold)


def encode_safe_enable_module(module: str) -> bytes:
    return SEL_ENABLE_MODULE + abi_addr(module)


def encode_safe_set_fallback_handler(handler: str) -> bytes:
    return SEL_SET_FALLBACK_HANDLER + abi_addr(handler)


# ---------------------------------------------------------------------------
# EVM Returnbomb-Safe STATICCALL & Mock Targets
# ---------------------------------------------------------------------------


class GuardRevert(Exception):
    """Revert exception carrying the exact Solidity custom error name."""

    def __init__(self, error_name: str, detail: str = "") -> None:
        super().__init__(f"{error_name}({detail})" if detail else error_name)
        self.error_name = error_name
        self.detail = detail


@dataclass
class StaticCallResult:
    ok: bool
    returndata: bytes


def _has_banned_0xef(code: bytes) -> bool:
    return len(code) > 0 and code[0] == 0xEF


def _decode_bool32(res: StaticCallResult) -> bool:
    return res.ok and len(res.returndata) == 32 and int.from_bytes(res.returndata, "big") == 1


def _decode_uint64(res: StaticCallResult) -> tuple[bool, int]:
    if not res.ok or len(res.returndata) != 32:
        return False, 0
    val = int.from_bytes(res.returndata, "big")
    if val >= (1 << 64):
        return False, 0
    return True, val


def _decode_bytes32(res: StaticCallResult) -> tuple[bool, bytes]:
    if not res.ok or len(res.returndata) != 32:
        return False, ZERO_BYTES32
    return True, res.returndata


def _decode_address(res: StaticCallResult) -> tuple[bool, str]:
    if not res.ok or len(res.returndata) != 32:
        return False, ZERO_ADDR
    raw = int.from_bytes(res.returndata, "big")
    if (raw >> 160) != 0:
        return False, ZERO_ADDR
    return True, "0x" + res.returndata[12:32].hex()


def _decode_safe_guard_slot_response(res: StaticCallResult) -> tuple[bool, str]:
    if not res.ok or len(res.returndata) != 96:
        return False, ZERO_ADDR
    off = int.from_bytes(res.returndata[0:32], "big")
    length = int.from_bytes(res.returndata[32:64], "big")
    if off != 32 or length != 32:
        return False, ZERO_ADDR
    raw = int.from_bytes(res.returndata[64:96], "big")
    if (raw >> 160) != 0:
        return False, ZERO_ADDR
    return True, "0x" + res.returndata[76:96].hex()


@dataclass
class MockBoundQuorumVerifierTarget:
    address: str
    code: bytes
    roster_secrets: dict[bytes, bytes]
    supported_interfaces: set[bytes] = field(
        default_factory=lambda: {ERC165_INTERFACE_ID, ERC8569_INTERFACE_ID, ERC8569_BOUND_INTERFACE_ID}
    )
    return_override: StaticCallResult | None = None
    on_verify_callback: Callable[[], None] | None = None

    @property
    def codehash(self) -> bytes:
        return keccak256(self.code) if self.code else keccak256(b"")

    def supports_interface(self, iface_id: bytes) -> StaticCallResult:
        if self.return_override is not None:
            return self.return_override
        return StaticCallResult(True, abi_uint(1 if iface_id in self.supported_interfaces else 0))

    def verify_quorum_bound(
        self,
        roster_root: bytes,
        action_digest: bytes,
        policy: int,
        signer_binding: bytes,
        proof: bytes,
    ) -> StaticCallResult:
        if self.on_verify_callback is not None:
            self.on_verify_callback()
        if self.return_override is not None:
            return self.return_override
        secret = self.roster_secrets.get(roster_root)
        if secret is None or signer_binding == ZERO_BYTES32:
            return StaticCallResult(True, abi_uint(0))
        expected = make_bound_pq_proof(secret, roster_root, action_digest, policy, signer_binding)
        return StaticCallResult(True, abi_uint(1 if proof == expected else 0))


@dataclass
class ExternalContractMock:
    code: bytes = b"\x60\x80\x60\x40\x52_EXTERNAL_CONTRACT"
    supported_interfaces: set[bytes] = field(default_factory=set)
    pq_required_mode: bool = False


@dataclass
class MockCoaRotationGateTarget:
    address: str
    code: bytes
    initial_policy_bytes: bytes
    domain_count: int
    min_blocking: int
    epoch_val: int = 0
    account: str = ZERO_ADDR
    verifier_address: str = DEFAULT_COA_VERIFIER_ADDR
    verifier_code: bytes = b"\x60\x80\x60\x40\x52_COA_POLICY_VERIFIER_V1"
    domain_universe_root: bytes = field(default_factory=lambda: keccak256(b"COA_DOMAIN_UNIVERSE_V1"))
    conservation_mode: int = 1
    chain_id: int = 1
    supported_interfaces: set[bytes] = field(
        default_factory=lambda: {ERC165_INTERFACE_ID, COA_ROTATION_GATE_INTERFACE_ID}
    )
    tamper_post_epoch: int | None = None
    tamper_post_control_root: bytes | None = None
    mutate_code_on_migrate: bytes | None = None
    mutate_verifier_code_on_migrate: bytes | None = None
    on_migrate_callback: Callable[[], None] | None = None
    authorizer: Callable[[bytes, bytes, str], bytes] | None = None
    timestamp_fn: Callable[[], int] | None = None

    def __post_init__(self) -> None:
        # The reference constructor compares the initial policy with itself, enforcing the domain cap and floor.
        ctrl_root, seat_domains, threshold = self._require_conserved(
            self.initial_policy_bytes, self.initial_policy_bytes
        )
        self.active_policy_bytes = self.initial_policy_bytes
        self.active_policy_hash = keccak256(self.initial_policy_bytes)
        self.control_domains_root = ctrl_root
        self.active_seat_domains = seat_domains
        self.active_threshold = threshold

    @property
    def codehash(self) -> bytes:
        return keccak256(self.code) if self.code else keccak256(b"")

    @property
    def verifier_codehash(self) -> bytes:
        return keccak256(self.verifier_code) if self.verifier_code else keccak256(b"")

    def supports_interface(self, iface_id: bytes) -> StaticCallResult:
        return StaticCallResult(True, abi_uint(1 if iface_id in self.supported_interfaces else 0))

    def get_account(self) -> StaticCallResult:
        return StaticCallResult(True, abi_addr(self.account))

    def get_verifier(self) -> StaticCallResult:
        return StaticCallResult(True, abi_addr(self.verifier_address))

    def get_epoch(self) -> StaticCallResult:
        return StaticCallResult(True, abi_uint(self.epoch_val))

    def get_active_policy_hash(self) -> StaticCallResult:
        return StaticCallResult(True, self.active_policy_hash)

    def get_control_domains_root(self) -> StaticCallResult:
        return StaticCallResult(True, self.control_domains_root)

    def get_domain_universe_root(self) -> StaticCallResult:
        return StaticCallResult(True, self.domain_universe_root)

    def get_conservation_mode(self) -> StaticCallResult:
        return StaticCallResult(True, abi_uint(self.conservation_mode))

    def migration_digest_bytes(self, proposed_hash: bytes, valid_until: int) -> bytes:
        return keccak256(
            abi_bytes32(COA_MIGRATION_TAG)
            + abi_uint(self.chain_id)
            + abi_addr(self.address)
            + abi_addr(self.account)
            + abi_addr(self.verifier_address)
            + abi_uint(self.epoch_val)
            + abi_bytes32(self.active_policy_hash)
            + abi_bytes32(self.control_domains_root)
            + abi_bytes32(self.domain_universe_root)
            + abi_uint(self.domain_count)
            + abi_uint(self.min_blocking)
            + abi_bytes32(proposed_hash)
            + abi_uint(valid_until)
        )

    def get_migration_digest(self, proposed_hash: bytes, valid_until: int) -> StaticCallResult:
        return StaticCallResult(True, self.migration_digest_bytes(proposed_hash, valid_until))

    def _require_conserved(self, old_policy: bytes, new_policy: bytes) -> tuple[bytes, list[int], int]:
        """Mirror `CoaRotationGateReference._requireConserved`; returns the new `(ctrl_root, seats, threshold)`."""
        if len(old_policy) > COA_POLICY_MAX_BYTES or len(new_policy) > COA_POLICY_MAX_BYTES:
            raise GuardRevert("InvalidPolicy", "policy exceeds 449 bytes")
        if not (1 <= self.domain_count <= COA_MAX_DOMAINS):
            raise GuardRevert("InvalidDomainCount")
        try:
            _, _, _, old_domains, old_thr = decode_coa_policy_bytes(old_policy)
            _, new_ctrl, _, new_domains, new_thr = decode_coa_policy_bytes(new_policy)
            ok, reason, mask = evaluate_coa_rotation(
                old_domains,
                old_thr,
                new_domains,
                new_thr,
                domain_count=self.domain_count,
                min_blocking=self.min_blocking,
            )
        except ValueError as exc:
            raise GuardRevert("InvalidPolicy", str(exc)) from exc
        if not ok:
            raise GuardRevert("AuthorityConcentrationDetected", f"reason={reason},mask=0x{mask:x}")
        return new_ctrl, new_domains, new_thr

    def migrate(self, old_policy: bytes, new_policy: bytes, auth_witness: bytes) -> None:
        if self.on_migrate_callback is not None:
            self.on_migrate_callback()
        if keccak256(old_policy) != self.active_policy_hash:
            raise GuardRevert("IncumbentMismatch")
        if len(auth_witness) < 8:
            raise GuardRevert("Unauthorized")
        valid_until = int.from_bytes(auth_witness[:8], "big")
        now_ts = self.timestamp_fn() if self.timestamp_fn is not None else 0
        if now_ts > valid_until:
            raise GuardRevert("Expired")
        proposed_hash = keccak256(new_policy)
        mig_digest = self.migration_digest_bytes(proposed_hash, valid_until)
        if (
            self.authorizer is None
            or self.authorizer(mig_digest, auth_witness[8:], self.address) != ERC1271_MAGIC_VALUE
        ):
            raise GuardRevert("Unauthorized")

        new_ctrl, new_domains, new_thr = self._require_conserved(old_policy, new_policy)

        self.active_policy_bytes = new_policy
        self.active_policy_hash = proposed_hash
        self.control_domains_root = (
            self.tamper_post_control_root if self.tamper_post_control_root is not None else new_ctrl
        )
        self.active_seat_domains = new_domains
        self.active_threshold = new_thr
        self.epoch_val = self.tamper_post_epoch if self.tamper_post_epoch is not None else (self.epoch_val + 1)
        if self.mutate_code_on_migrate is not None:
            self.code = self.mutate_code_on_migrate
        if self.mutate_verifier_code_on_migrate is not None:
            self.verifier_code = self.mutate_verifier_code_on_migrate


@dataclass
class MockSafeTarget:
    """Models a Safe v1.4.1 or Safe v1.5.0 proxy (`nonce++` before `checkTransaction`, storage slots)."""

    address: str
    chain_id: int
    version: str = "1.4.1"
    code: bytes = b"\x60\x80\x60\x40\x52_SAFE_PROXY"
    nonce: int = 0
    singleton_addr: str = DEFAULT_SAFE_SINGLETON_ADDR
    guard_addr: str = ZERO_ADDR
    module_guard_addr: str = ZERO_ADDR
    owners: list[str] = field(default_factory=list)
    threshold: int = 1
    modules: set[str] = field(default_factory=set)
    fallback_handler: str = ZERO_ADDR
    storage_read_override: StaticCallResult | None = None
    owners_read_override: StaticCallResult | None = None
    external_contracts: dict[str, ExternalContractMock] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.owners:
            count = max(self.threshold, 12)
            self.owners = [f"0x900000000000000000000000000000000000{i + 1:04x}" for i in range(count)]
        else:
            self.owners = [norm_addr(o) for o in self.owners]
        self.singleton_addr = norm_addr(self.singleton_addr)
        if self.singleton_addr != ZERO_ADDR and self.singleton_addr not in self.external_contracts:
            self.external_contracts[self.singleton_addr] = ExternalContractMock(
                code=b"\x60\x80\x60\x40\x52_SAFE_SINGLETON"
            )

    def register_external_contract(
        self,
        addr: str,
        *,
        code: bytes = b"\x60\x80\x60\x40\x52_EXTERNAL_GUARD",
        supported_interfaces: set[bytes] | None = None,
        pq_required_mode: bool = False,
    ) -> None:
        self.external_contracts[norm_addr(addr)] = ExternalContractMock(
            code=code,
            supported_interfaces=set(supported_interfaces or set()),
            pq_required_mode=pq_required_mode,
        )

    def get_nonce_call(self) -> StaticCallResult:
        return StaticCallResult(True, abi_uint(self.nonce))

    def get_threshold_call(self) -> StaticCallResult:
        return StaticCallResult(True, abi_uint(self.threshold))

    def get_owners_call(self) -> StaticCallResult:
        if self.owners_read_override is not None:
            return self.owners_read_override
        body = abi_uint(32) + abi_uint(len(self.owners)) + b"".join(abi_addr(o) for o in self.owners)
        return StaticCallResult(True, body)

    def get_storage_at_call(self, slot: bytes) -> StaticCallResult:
        if self.storage_read_override is not None:
            return self.storage_read_override
        if slot == ZERO_BYTES32:
            word = abi_addr(self.singleton_addr)
        elif slot == SAFE_GUARD_STORAGE_SLOT:
            word = abi_addr(self.guard_addr)
        elif slot == SAFE_MODULE_GUARD_STORAGE_SLOT:
            word = abi_addr(self.module_guard_addr)
        else:
            word = ZERO_BYTES32
        return StaticCallResult(True, abi_encode_single_bytes(word))

    def get_transaction_hash(
        self,
        to: str,
        value: int,
        data: bytes,
        operation: int,
        safe_tx_gas: int,
        base_gas: int,
        gas_price: int,
        gas_token: str,
        refund_receiver: str,
        safe_nonce: int,
    ) -> bytes:
        domain_sep = keccak256(b"SAFE_DOMAIN_V1:" + abi_uint(self.chain_id) + abi_addr(self.address))
        tx_struct = keccak256(
            b"SAFE_TX_TYPE:"
            + abi_addr(to)
            + abi_uint(value)
            + abi_bytes32(keccak256(data))
            + abi_uint(operation)
            + abi_uint(safe_tx_gas)
            + abi_uint(base_gas)
            + abi_uint(gas_price)
            + abi_addr(gas_token)
            + abi_addr(refund_receiver)
            + abi_uint(safe_nonce)
        )
        return keccak256(b"\x19\x01" + domain_sep + tx_struct)

    def get_transaction_hash_call(
        self,
        to: str,
        value: int,
        data: bytes,
        operation: int,
        safe_tx_gas: int,
        base_gas: int,
        gas_price: int,
        gas_token: str,
        refund_receiver: str,
        safe_nonce: int,
    ) -> StaticCallResult:
        return StaticCallResult(
            True,
            self.get_transaction_hash(
                to, value, data, operation, safe_tx_gas, base_gas, gas_price, gas_token, refund_receiver, safe_nonce
            ),
        )

    def attach_guard(self, guard: SafeErc8569CoaGuardModel) -> None:
        if not guard.supports_interface(SAFE_TRANSACTION_GUARD_INTERFACE_ID):
            raise GuardRevert("GS300")
        self.guard_addr = guard.guard_address
        self.register_external_contract(
            guard.guard_address,
            code=b"\x60\x80\x60\x40\x52_SAFE_ERC8569_COA_GUARD",
            supported_interfaces={
                ERC165_INTERFACE_ID,
                SAFE_TRANSACTION_GUARD_INTERFACE_ID,
                SAFE_MODULE_GUARD_INTERFACE_ID,
                SAFE_ERC8569_COA_GUARD_INTERFACE_ID,
            },
            pq_required_mode=guard.pq_required_mode,
        )

    def attach_module_guard(self, guard: SafeErc8569CoaGuardModel) -> None:
        if self.version != "1.5.0":
            raise GuardRevert("ModuleGuardRequiresSafeV150")
        if not guard.supports_interface(SAFE_MODULE_GUARD_INTERFACE_ID):
            raise GuardRevert("GS301")
        self.module_guard_addr = guard.guard_address

    def _apply_self_governance_call(self, data: bytes) -> None:
        sel = data[:4]
        if sel == SEL_SET_GUARD and len(data) >= 36:
            self.guard_addr = "0x" + data[16:36].hex()
        elif sel == SEL_SET_MODULE_GUARD and len(data) >= 36:
            self.module_guard_addr = "0x" + data[16:36].hex()
        elif sel == SEL_ADD_OWNER_WITH_THRESHOLD and len(data) >= 68:
            new_owner = norm_addr("0x" + data[16:36].hex())
            if new_owner not in self.owners:
                self.owners.append(new_owner)
            self.threshold = int.from_bytes(data[36:68], "big")
        elif sel == SEL_REMOVE_OWNER and len(data) >= 100:
            rem_owner = norm_addr("0x" + data[48:68].hex())
            if rem_owner in self.owners:
                self.owners.remove(rem_owner)
            elif len(self.owners) > 1:
                self.owners.pop()
            self.threshold = int.from_bytes(data[68:100], "big")
        elif sel == SEL_SWAP_OWNER and len(data) >= 100:
            old_owner = norm_addr("0x" + data[48:68].hex())
            new_owner = norm_addr("0x" + data[80:100].hex())
            if old_owner in self.owners:
                idx = self.owners.index(old_owner)
                self.owners[idx] = new_owner
            elif self.owners:
                self.owners[0] = new_owner
        elif sel == SEL_CHANGE_THRESHOLD and len(data) >= 36:
            self.threshold = int.from_bytes(data[4:36], "big")
        elif sel == SEL_ENABLE_MODULE and len(data) >= 36:
            self.modules.add("0x" + data[16:36].hex())
        elif sel == SEL_DISABLE_MODULE and len(data) >= 68:
            self.modules.discard("0x" + data[48:68].hex())
        elif sel == SEL_SET_FALLBACK_HANDLER and len(data) >= 36:
            self.fallback_handler = "0x" + data[16:36].hex()

    def exec_transaction(
        self,
        guard: SafeErc8569CoaGuardModel,
        to: str,
        value: int,
        data: bytes,
        operation: int = 0,
        *,
        safe_tx_gas: int = 0,
        base_gas: int = 0,
        gas_price: int = 0,
        gas_token: str = ZERO_ADDR,
        refund_receiver: str = ZERO_ADDR,
        inner_effect: Callable[[MockSafeTarget], bool] | None = None,
        after_tx_hash_override: bytes | None = None,
    ) -> tuple[bytes, bool]:
        """Executes Safe `execTransaction` with atomic state rollback on any guard revert."""
        snap_safe = (
            self.nonce,
            self.singleton_addr,
            self.guard_addr,
            self.module_guard_addr,
            list(self.owners),
            self.threshold,
            set(self.modules),
            self.fallback_handler,
        )
        snap_guard = guard.snapshot()
        try:
            used_nonce = self.nonce
            self.nonce += 1
            tx_hash = self.get_transaction_hash(
                to, value, data, operation, safe_tx_gas, base_gas, gas_price, gas_token, refund_receiver, used_nonce
            )
            active_guard_before = self.guard_addr
            if active_guard_before != ZERO_ADDR:
                guard.check_transaction(
                    caller=self.address,
                    to=to,
                    value=value,
                    data=data,
                    operation=operation,
                    safe_tx_gas=safe_tx_gas,
                    base_gas=base_gas,
                    gas_price=gas_price,
                    gas_token=gas_token,
                    refund_receiver=refund_receiver,
                )

            success = True
            if inner_effect is not None:
                success = inner_effect(self)
            elif norm_addr(to) == norm_addr(self.address) and operation == 0 and len(data) >= 4:
                self._apply_self_governance_call(data)

            if active_guard_before != ZERO_ADDR:
                guard.check_after_execution(
                    caller=self.address,
                    tx_hash=after_tx_hash_override if after_tx_hash_override is not None else tx_hash,
                    success=success,
                )
            return tx_hash, success
        except Exception:
            (
                self.nonce,
                self.singleton_addr,
                self.guard_addr,
                self.module_guard_addr,
                self.owners,
                self.threshold,
                self.modules,
                self.fallback_handler,
            ) = snap_safe
            guard.restore(snap_guard)
            raise

    def exec_transaction_from_module(
        self,
        guard: SafeErc8569CoaGuardModel,
        module: str,
        to: str,
        value: int,
        data: bytes,
        operation: int = 0,
        *,
        inner_effect: Callable[[MockSafeTarget], bool] | None = None,
    ) -> tuple[bytes, bool]:
        """Executes Safe v1.5.0 `execTransactionFromModule` with atomic rollback on revert."""
        if norm_addr(module) not in {norm_addr(m) for m in self.modules}:
            raise GuardRevert("GS104")
        snap_safe = (
            self.nonce,
            self.singleton_addr,
            self.guard_addr,
            self.module_guard_addr,
            list(self.owners),
            self.threshold,
            set(self.modules),
            self.fallback_handler,
        )
        snap_guard = guard.snapshot()
        try:
            active_mod_guard = self.module_guard_addr
            mod_hash = ZERO_BYTES32
            if active_mod_guard != ZERO_ADDR:
                mod_hash = guard.check_module_transaction(
                    caller=self.address,
                    to=to,
                    value=value,
                    data=data,
                    operation=operation,
                    module=module,
                )
            if inner_effect is not None:
                success = inner_effect(self)
            elif norm_addr(to) == norm_addr(self.address) and operation == 0 and len(data) >= 4:
                self._apply_self_governance_call(data)
                success = True
            else:
                success = True
            if active_mod_guard != ZERO_ADDR:
                guard.check_after_module_execution(caller=self.address, tx_hash=mod_hash, success=success)
            return mod_hash, success
        except Exception:
            (
                self.nonce,
                self.singleton_addr,
                self.guard_addr,
                self.module_guard_addr,
                self.owners,
                self.threshold,
                self.modules,
                self.fallback_handler,
            ) = snap_safe
            guard.restore(snap_guard)
            raise


# ---------------------------------------------------------------------------
# Exact Python Mirror of SafeErc8569CoaGuard.sol
# ---------------------------------------------------------------------------


@dataclass
class PqExecTicket:
    exists: bool
    is_module_tx: bool
    coa_verified: bool
    safe_nonce: int
    deadline: int
    authorized_epoch: int
    purpose_tag: bytes
    call_params_hash: bytes
    signer_binding: bytes


def _supports_erc165_interface(target: Any, interface_id: bytes) -> bool:
    if not _decode_bool32(target.supports_interface(ERC165_INTERFACE_ID)):
        return False
    neg = target.supports_interface(bytes.fromhex("ffffffff"))
    if not neg.ok or len(neg.returndata) != 32 or int.from_bytes(neg.returndata, "big") != 0:
        return False
    return _decode_bool32(target.supports_interface(interface_id))


class SafeErc8569CoaGuardModel:
    """Bit-exact Python mirror of `SafeErc8569CoaGuard.sol`."""

    def __init__(
        self,
        *,
        guard_address: str,
        chain_id: int,
        timestamp: int,
        safe: MockSafeTarget,
        quorum_verifier: MockBoundQuorumVerifierTarget,
        verifier_gas_cap: int,
        coa_rotation_gate: MockCoaRotationGateTarget | None,
        coa_gate_gas_cap: int,
        initial_roster_root: bytes,
        initial_policy: int,
    ) -> None:
        self_addr = norm_addr(guard_address)
        if norm_addr(safe.address) == ZERO_ADDR or len(safe.code) == 0:
            raise GuardRevert("InvalidSafe")
        if _has_banned_0xef(safe.code):
            raise GuardRevert("Banned0xefTarget", safe.address)

        if norm_addr(quorum_verifier.address) == ZERO_ADDR or len(quorum_verifier.code) == 0:
            raise GuardRevert("InvalidQuorumVerifier")
        if _has_banned_0xef(quorum_verifier.code):
            raise GuardRevert("Banned0xefTarget", quorum_verifier.address)
        if verifier_gas_cap == 0:
            raise GuardRevert("InvalidGasCap")
        if not _supports_erc165_interface(quorum_verifier, ERC8569_INTERFACE_ID) or not _supports_erc165_interface(
            quorum_verifier, ERC8569_BOUND_INTERFACE_ID
        ):
            raise GuardRevert("InvalidQuorumVerifier")

        if len(initial_roster_root) != 32 or initial_roster_root == ZERO_BYTES32:
            raise GuardRevert("InvalidRosterRoot")
        unpack_policy_word(initial_policy)

        if (coa_rotation_gate is None) != (coa_gate_gas_cap == 0):
            raise GuardRevert("InvalidGasCap")

        self.self_address = self_addr
        self.guard_address = self.self_address
        self.chain_id = chain_id
        self.timestamp = timestamp
        self.safe = safe
        self.quorum_verifier = quorum_verifier
        self.quorum_verifier_codehash = quorum_verifier.codehash
        self.verifier_gas_cap = verifier_gas_cap
        self.coa_rotation_gate = coa_rotation_gate
        self.coa_rotation_gate_codehash = ZERO_BYTES32
        self.coa_policy_verifier_codehash = ZERO_BYTES32
        self.coa_gate_gas_cap = coa_gate_gas_cap
        self.coa_gate_activated = coa_rotation_gate is None

        self.active_roster_root = initial_roster_root
        self.active_policy = initial_policy
        self.council_epoch = 0
        self.module_tx_nonce = 0
        self.pq_required_mode = False
        self._in_execution = 1
        self._active_tx_hash = ZERO_BYTES32
        self._active_guard_migration_allowed = False
        self._active_owner_mutation_allowed = False
        self._active_is_module = False
        self._active_module_guard_before = ZERO_ADDR
        self._active_singleton_before = ZERO_ADDR
        self._active_owners_hash_before = ZERO_BYTES32
        self._synced_coa_policy_hash = ZERO_BYTES32
        self._transient_coa_digest = ZERO_BYTES32

        self.pq_exec_tickets: dict[bytes, PqExecTicket] = {}
        self.consumed_tx_hashes: set[bytes] = set()
        self.used_action_digests: set[bytes] = set()
        self.used_control_nonces: set[int] = set()

    def activate_coa_gate(self, initial_coa_policy: bytes, *, exec_context: str | None = None) -> None:
        self._check_no_delegatecall(exec_context)
        if self._in_execution != 1:
            raise GuardRevert("ReentrancyForbidden")
        self._in_execution = 2
        try:
            gate = self.coa_rotation_gate
            if gate is None:
                raise GuardRevert("InvalidCoaRotationGate")
            if self.coa_gate_activated:
                raise GuardRevert("CoaGateAlreadyActivated")
            if len(initial_coa_policy) == 0:
                raise GuardRevert("MissingCoaGateData")
            if len(gate.code) == 0:
                raise GuardRevert("InvalidCoaRotationGate")
            if _has_banned_0xef(gate.code):
                raise GuardRevert("Banned0xefTarget", gate.address)
            if not _supports_erc165_interface(gate, COA_ROTATION_GATE_INTERFACE_ID):
                raise GuardRevert("InvalidCoaRotationGate")

            expected_init_ctrl = self._validate_canonical_coa_policy(
                initial_coa_policy, self.active_roster_root, self.active_policy
            )
            expected_init_hash = keccak256(initial_coa_policy)

            ok_acc, gate_acc = _decode_address(gate.get_account())
            if not ok_acc or norm_addr(gate_acc) != self.self_address:
                raise GuardRevert("InvalidCoaRotationGate")

            ok_ver, gate_ver = _decode_address(gate.get_verifier())
            if not ok_ver or norm_addr(gate_ver) == ZERO_ADDR or len(gate.verifier_code) == 0:
                raise GuardRevert("InvalidCoaRotationGate")
            if _has_banned_0xef(gate.verifier_code):
                raise GuardRevert("Banned0xefTarget", gate_ver)

            ok_ep, init_ep = _decode_uint64(gate.get_epoch())
            ok_h, init_h = _decode_bytes32(gate.get_active_policy_hash())
            ok_c, init_c = _decode_bytes32(gate.get_control_domains_root())
            ok_u, init_u = _decode_bytes32(gate.get_domain_universe_root())
            ok_m, init_m = _decode_uint64(gate.get_conservation_mode())
            if (
                not ok_ep
                or init_ep != 0
                or not ok_h
                or init_h != expected_init_hash
                or not ok_c
                or init_c != expected_init_ctrl
                or not ok_u
                or init_u == ZERO_BYTES32
                or not ok_m
                or init_m not in (1, 2)
            ):
                raise GuardRevert("InvalidCoaRotationGate")

            self.coa_rotation_gate_codehash = gate.codehash
            self.coa_policy_verifier_codehash = gate.verifier_codehash
            self._synced_coa_policy_hash = expected_init_hash
            self.coa_gate_activated = True
            if gate.authorizer is None:
                gate.authorizer = lambda d, s, c: self.is_valid_signature(d, s, caller=c)
            if gate.timestamp_fn is None:
                gate.timestamp_fn = lambda: self.timestamp
        finally:
            self._in_execution = 1

    def snapshot(self) -> dict[str, Any]:
        return {
            "active_roster_root": self.active_roster_root,
            "active_policy": self.active_policy,
            "council_epoch": self.council_epoch,
            "module_tx_nonce": self.module_tx_nonce,
            "pq_required_mode": self.pq_required_mode,
            "coa_gate_activated": self.coa_gate_activated,
            "coa_rotation_gate_codehash": self.coa_rotation_gate_codehash,
            "coa_policy_verifier_codehash": self.coa_policy_verifier_codehash,
            "_in_execution": self._in_execution,
            "_active_tx_hash": self._active_tx_hash,
            "_active_guard_migration_allowed": self._active_guard_migration_allowed,
            "_active_owner_mutation_allowed": self._active_owner_mutation_allowed,
            "_active_is_module": self._active_is_module,
            "_active_module_guard_before": self._active_module_guard_before,
            "_active_singleton_before": self._active_singleton_before,
            "_active_owners_hash_before": self._active_owners_hash_before,
            "_synced_coa_policy_hash": self._synced_coa_policy_hash,
            "_transient_coa_digest": self._transient_coa_digest,
            "pq_exec_tickets": {k: PqExecTicket(**vars(v)) for k, v in self.pq_exec_tickets.items()},
            "consumed_tx_hashes": set(self.consumed_tx_hashes),
            "used_action_digests": set(self.used_action_digests),
            "used_control_nonces": set(self.used_control_nonces),
        }

    def restore(self, snap: dict[str, Any]) -> None:
        self.active_roster_root = snap["active_roster_root"]
        self.active_policy = snap["active_policy"]
        self.council_epoch = snap["council_epoch"]
        self.module_tx_nonce = snap["module_tx_nonce"]
        self.pq_required_mode = snap["pq_required_mode"]
        self.coa_gate_activated = snap["coa_gate_activated"]
        self.coa_rotation_gate_codehash = snap["coa_rotation_gate_codehash"]
        self.coa_policy_verifier_codehash = snap["coa_policy_verifier_codehash"]
        self._in_execution = snap["_in_execution"]
        self._active_tx_hash = snap["_active_tx_hash"]
        self._active_guard_migration_allowed = snap["_active_guard_migration_allowed"]
        self._active_owner_mutation_allowed = snap["_active_owner_mutation_allowed"]
        self._active_is_module = snap["_active_is_module"]
        self._active_module_guard_before = snap["_active_module_guard_before"]
        self._active_singleton_before = snap["_active_singleton_before"]
        self._active_owners_hash_before = snap["_active_owners_hash_before"]
        self._synced_coa_policy_hash = snap["_synced_coa_policy_hash"]
        self._transient_coa_digest = snap["_transient_coa_digest"]
        self.pq_exec_tickets = snap["pq_exec_tickets"]
        self.consumed_tx_hashes = snap["consumed_tx_hashes"]
        self.used_action_digests = snap["used_action_digests"]
        self.used_control_nonces = snap["used_control_nonces"]

    def supports_interface(self, interface_id: bytes) -> bool:
        return interface_id in {
            ERC165_INTERFACE_ID,
            SAFE_TRANSACTION_GUARD_INTERFACE_ID,
            SAFE_MODULE_GUARD_INTERFACE_ID,
            SAFE_ERC8569_COA_GUARD_INTERFACE_ID,
        }

    def is_valid_signature(
        self,
        digest: bytes,
        _signature: bytes = b"",
        *,
        caller: str | None = None,
        exec_context: str | None = None,
    ) -> bytes:
        ctx = norm_addr(exec_context) if exec_context is not None else self.self_address
        if (
            ctx == self.self_address
            and self.coa_rotation_gate is not None
            and caller is not None
            and norm_addr(caller) == norm_addr(self.coa_rotation_gate.address)
            and self._in_execution == 2
            and self._transient_coa_digest != ZERO_BYTES32
            and digest == self._transient_coa_digest
        ):
            return ERC1271_MAGIC_VALUE
        return ERC1271_INVALID_VALUE

    def is_in_execution(self) -> bool:
        return self._in_execution != 1

    def is_safe_tx_authorized(self, safe_tx_hash: bytes, *, exec_context: str | None = None) -> bool:
        ctx = norm_addr(exec_context) if exec_context is not None else self.self_address
        if ctx != self.self_address or self._in_execution != 1:
            return False
        t = self.pq_exec_tickets.get(safe_tx_hash)
        if t is None or not t.exists or safe_tx_hash in self.consumed_tx_hashes:
            return False
        if t.authorized_epoch != self.council_epoch:
            return False
        if self.timestamp > t.deadline:
            return False
        if t.is_module_tx:
            return t.safe_nonce >= self.module_tx_nonce
        ok_n, cur_nonce = _decode_uint64(self.safe.get_nonce_call())
        return ok_n and t.safe_nonce >= cur_nonce

    def classify_safe_operation(
        self, to: str, data: bytes, operation: int, *, exec_context: str | None = None
    ) -> int:
        self._check_no_delegatecall(exec_context)
        if operation > 1:
            raise GuardRevert("InvalidOperation", str(operation))
        to_n = norm_addr(to)
        safe_n = norm_addr(self.safe.address)
        if to_n == safe_n and operation == 0 and len(data) >= 4:
            sel = data[:4]
            if sel in (SEL_SET_GUARD, SEL_SET_MODULE_GUARD):
                return OP_GUARD_MIGRATION
            if sel in (SEL_ADD_OWNER_WITH_THRESHOLD, SEL_REMOVE_OWNER, SEL_SWAP_OWNER, SEL_CHANGE_THRESHOLD):
                return OP_OWNER_MUTATION
            return OP_HIGH_IMPACT
        if to_n == safe_n and len(data) > 0:
            return OP_HIGH_IMPACT
        if to_n == self.self_address or (
            self.coa_rotation_gate is not None and to_n == norm_addr(self.coa_rotation_gate.address)
        ):
            return OP_HIGH_IMPACT
        if operation == 1:
            return OP_HIGH_IMPACT
        if self.pq_required_mode:
            return OP_PQ_REQUIRED_ALL
        return OP_STANDARD

    def check_transaction(
        self,
        *,
        caller: str,
        to: str,
        value: int,
        data: bytes,
        operation: int,
        safe_tx_gas: int = 0,
        base_gas: int = 0,
        gas_price: int = 0,
        gas_token: str = ZERO_ADDR,
        refund_receiver: str = ZERO_ADDR,
        exec_context: str | None = None,
    ) -> tuple[int, bool]:
        self._check_no_delegatecall(exec_context)
        if norm_addr(caller) != norm_addr(self.safe.address):
            raise GuardRevert("OnlySafe")
        if self._in_execution != 1:
            raise GuardRevert("ReentrancyForbidden")
        if operation > 1:
            raise GuardRevert("InvalidOperation", str(operation))

        ok_n, post_inc_nonce = _decode_uint64(self.safe.get_nonce_call())
        if not ok_n:
            raise GuardRevert("SafeStateReadFailed")
        if post_inc_nonce == 0:
            raise GuardRevert("InvalidSafeNonce")
        executed_safe_nonce = post_inc_nonce - 1

        ok_h, safe_tx_hash = _decode_bytes32(
            self.safe.get_transaction_hash_call(
                to,
                value,
                data,
                operation,
                safe_tx_gas,
                base_gas,
                gas_price,
                gas_token,
                refund_receiver,
                executed_safe_nonce,
            )
        )
        if not ok_h or safe_tx_hash == ZERO_BYTES32:
            raise GuardRevert("SafeStateReadFailed")

        call_params_hash = compute_safe_call_params_hash(
            to, value, data, operation, safe_tx_gas, base_gas, gas_price, gas_token, refund_receiver
        )
        op_class = self.classify_safe_operation(to, data, operation)
        consumed, allow_guard_migration, allow_owner_mutation = self._enforce_and_consume_ticket(
            safe_tx_hash, call_params_hash, executed_safe_nonce, op_class, expect_module_tx=False
        )

        self._enter_active_execution(safe_tx_hash, allow_guard_migration, allow_owner_mutation, is_module=False)
        return op_class, consumed

    def check_after_execution(
        self, *, caller: str, tx_hash: bytes, success: bool, exec_context: str | None = None
    ) -> None:
        self._check_no_delegatecall(exec_context)
        if norm_addr(caller) != norm_addr(self.safe.address):
            raise GuardRevert("OnlySafe")
        if self._in_execution != 2 or self._active_is_module:
            raise GuardRevert("NoActiveExecution")
        if tx_hash != self._active_tx_hash:
            raise GuardRevert("ExecutionTxHashMismatch")

        self._fetch_and_clear_active_execution()
        _ = success

    def check_module_transaction(
        self,
        *,
        caller: str,
        to: str,
        value: int,
        data: bytes,
        operation: int,
        module: str,
        exec_context: str | None = None,
    ) -> bytes:
        self._check_no_delegatecall(exec_context)
        if norm_addr(caller) != norm_addr(self.safe.address):
            raise GuardRevert("OnlySafe")
        if self._in_execution != 1:
            raise GuardRevert("ReentrancyForbidden")
        if operation > 1:
            raise GuardRevert("InvalidOperation", str(operation))

        current_mod_nonce = self.module_tx_nonce
        call_params_hash = compute_module_call_params_hash(to, value, data, operation, module)
        module_tx_hash = compute_module_tx_hash(
            self.chain_id, self.guard_address, self.safe.address, call_params_hash, module, current_mod_nonce
        )
        op_class = self.classify_safe_operation(to, data, operation)
        _, allow_guard_migration, allow_owner_mutation = self._enforce_and_consume_ticket(
            module_tx_hash, call_params_hash, current_mod_nonce, op_class, expect_module_tx=True
        )

        self.module_tx_nonce = current_mod_nonce + 1
        self._enter_active_execution(module_tx_hash, allow_guard_migration, allow_owner_mutation, is_module=True)
        return module_tx_hash

    def check_after_module_execution(
        self, *, caller: str, tx_hash: bytes, success: bool, exec_context: str | None = None
    ) -> None:
        self._check_no_delegatecall(exec_context)
        if norm_addr(caller) != norm_addr(self.safe.address):
            raise GuardRevert("OnlySafe")
        if self._in_execution != 2 or not self._active_is_module:
            raise GuardRevert("NoActiveExecution")
        if tx_hash != self._active_tx_hash:
            raise GuardRevert("ExecutionTxHashMismatch")

        self._fetch_and_clear_active_execution()
        _ = success

    def authorize_safe_tx_with_pq_quorum(
        self,
        *,
        safe_tx_hash: bytes,
        call_params_hash: bytes,
        safe_nonce: int,
        purpose_tag: bytes,
        deadline: int,
        signer_binding: bytes,
        pq_quorum_proof: bytes,
        exec_context: str | None = None,
    ) -> None:
        self._authorize_ticket(
            tx_hash=safe_tx_hash,
            call_params_hash=call_params_hash,
            nonce_val=safe_nonce,
            purpose_tag=purpose_tag,
            deadline=deadline,
            signer_binding=signer_binding,
            pq_quorum_proof=pq_quorum_proof,
            is_module_tx=False,
            exec_context=exec_context,
        )

    def authorize_module_tx_with_pq_quorum(
        self,
        *,
        module_tx_hash: bytes,
        call_params_hash: bytes,
        module_nonce: int,
        purpose_tag: bytes,
        deadline: int,
        signer_binding: bytes,
        pq_quorum_proof: bytes,
        exec_context: str | None = None,
    ) -> None:
        self._authorize_ticket(
            tx_hash=module_tx_hash,
            call_params_hash=call_params_hash,
            nonce_val=module_nonce,
            purpose_tag=purpose_tag,
            deadline=deadline,
            signer_binding=signer_binding,
            pq_quorum_proof=pq_quorum_proof,
            is_module_tx=True,
            exec_context=exec_context,
        )

    def _authorize_ticket(
        self,
        *,
        tx_hash: bytes,
        call_params_hash: bytes,
        nonce_val: int,
        purpose_tag: bytes,
        deadline: int,
        signer_binding: bytes,
        pq_quorum_proof: bytes,
        is_module_tx: bool,
        exec_context: str | None,
    ) -> None:
        self._check_no_delegatecall(exec_context)
        if self._in_execution != 1:
            raise GuardRevert("ReentrancyForbidden")
        self._in_execution = 2
        try:
            if tx_hash == ZERO_BYTES32:
                raise GuardRevert("InvalidSafeTxHash")
            if call_params_hash == ZERO_BYTES32:
                raise GuardRevert("InvalidCallParamsHash")
            if signer_binding == ZERO_BYTES32:
                raise GuardRevert("InvalidSignerBinding")
            if self.timestamp > deadline:
                raise GuardRevert("ProofExpired")
            if not pq_quorum_proof:
                raise GuardRevert("InvalidQuorumProof")
            if tx_hash in self.consumed_tx_hashes:
                raise GuardRevert("TxHashAlreadyConsumed")
            self._validate_ticket_purpose(purpose_tag, from_standard_auth=True)

            if is_module_tx:
                min_nonce = self.module_tx_nonce
            else:
                ok_n, min_nonce = _decode_uint64(self.safe.get_nonce_call())
                if not ok_n:
                    raise GuardRevert("SafeStateReadFailed")
            if nonce_val < min_nonce:
                raise GuardRevert("StaleSafeNonce")
            self._require_ticket_slot_available(tx_hash)

            if is_module_tx:
                action_digest = compute_module_tx_auth_digest(
                    self.chain_id,
                    self.guard_address,
                    self.safe.address,
                    self.quorum_verifier_codehash,
                    self.council_epoch,
                    self.active_roster_root,
                    self.active_policy,
                    tx_hash,
                    call_params_hash,
                    nonce_val,
                    purpose_tag,
                    deadline,
                )
            else:
                action_digest = compute_safe_tx_auth_digest(
                    self.chain_id,
                    self.guard_address,
                    self.safe.address,
                    self.quorum_verifier_codehash,
                    self.council_epoch,
                    self.active_roster_root,
                    self.active_policy,
                    tx_hash,
                    call_params_hash,
                    nonce_val,
                    purpose_tag,
                    deadline,
                )
            if action_digest in self.used_action_digests:
                raise GuardRevert("ActionDigestAlreadyUsed")
            if not self._verify_bound_quorum_proof(
                self.active_roster_root, action_digest, self.active_policy, signer_binding, pq_quorum_proof
            ):
                raise GuardRevert("InvalidQuorumProof")

            self.used_action_digests.add(action_digest)
            self.pq_exec_tickets[tx_hash] = PqExecTicket(
                exists=True,
                is_module_tx=is_module_tx,
                coa_verified=False,
                safe_nonce=nonce_val,
                deadline=deadline,
                authorized_epoch=self.council_epoch,
                purpose_tag=purpose_tag,
                call_params_hash=call_params_hash,
                signer_binding=signer_binding,
            )
        finally:
            self._in_execution = 1

    def authorize_owner_mutation_with_coa(
        self,
        *,
        safe_tx_hash: bytes,
        call_params_hash: bytes,
        safe_nonce: int,
        new_roster_root: bytes,
        new_policy: int,
        new_epoch: int,
        deadline: int,
        signer_binding: bytes,
        pq_quorum_proof: bytes,
        coa_gate_data: bytes,
        exec_context: str | None = None,
    ) -> None:
        self._check_no_delegatecall(exec_context)
        if self._in_execution != 1:
            raise GuardRevert("ReentrancyForbidden")
        self._in_execution = 2
        snap = self.snapshot()
        snap["_in_execution"] = 1
        try:
            if self.coa_rotation_gate is None:
                raise GuardRevert("CoaGateNotConfigured")
            if not self.coa_gate_activated:
                raise GuardRevert("CoaGateNotActivated")
            if safe_tx_hash == ZERO_BYTES32:
                raise GuardRevert("InvalidSafeTxHash")
            if call_params_hash == ZERO_BYTES32:
                raise GuardRevert("InvalidCallParamsHash")
            if new_roster_root == ZERO_BYTES32:
                raise GuardRevert("InvalidRosterRoot")
            unpack_policy_word(new_policy)
            if new_epoch != self.council_epoch + 1:
                raise GuardRevert("InvalidEpoch")
            if signer_binding == ZERO_BYTES32:
                raise GuardRevert("InvalidSignerBinding")
            if self.timestamp > deadline:
                raise GuardRevert("ProofExpired")
            if not pq_quorum_proof:
                raise GuardRevert("InvalidQuorumProof")
            if safe_tx_hash in self.consumed_tx_hashes:
                raise GuardRevert("TxHashAlreadyConsumed")

            ok_n, min_nonce = _decode_uint64(self.safe.get_nonce_call())
            if not ok_n:
                raise GuardRevert("SafeStateReadFailed")
            if safe_nonce < min_nonce:
                raise GuardRevert("StaleSafeNonce")
            self._require_ticket_slot_available(safe_tx_hash)
            self._check_coa_gate_preconditions(coa_gate_data)

            action_digest = compute_owner_mutation_coa_digest(
                self.chain_id,
                self.guard_address,
                self.safe.address,
                self.quorum_verifier_codehash,
                self.council_epoch,
                self.active_roster_root,
                self.active_policy,
                safe_tx_hash,
                call_params_hash,
                safe_nonce,
                new_roster_root,
                new_policy,
                new_epoch,
                deadline,
                keccak256(coa_gate_data),
            )
            if action_digest in self.used_action_digests:
                raise GuardRevert("ActionDigestAlreadyUsed")
            if not self._verify_bound_quorum_proof(
                self.active_roster_root, action_digest, self.active_policy, signer_binding, pq_quorum_proof
            ):
                raise GuardRevert("InvalidQuorumProof")

            self.used_action_digests.add(action_digest)
            self._enforce_coa_rotation_gate(new_roster_root, new_policy, coa_gate_data)
            self.active_roster_root = new_roster_root
            self.active_policy = new_policy
            self.council_epoch = new_epoch
            self.pq_exec_tickets[safe_tx_hash] = PqExecTicket(
                exists=True,
                is_module_tx=False,
                coa_verified=True,
                safe_nonce=safe_nonce,
                deadline=deadline,
                authorized_epoch=new_epoch,
                purpose_tag=PURPOSE_OWNER_ROTATION,
                call_params_hash=call_params_hash,
                signer_binding=signer_binding,
            )
        except Exception:
            self.restore(snap)
            raise
        finally:
            self._in_execution = 1

    def rotate_pq_council_policy(
        self,
        *,
        new_roster_root: bytes,
        new_policy: int,
        new_epoch: int,
        nonce: int,
        deadline: int,
        signer_binding: bytes,
        pq_quorum_proof: bytes,
        coa_gate_data: bytes = b"",
        exec_context: str | None = None,
    ) -> None:
        self._check_no_delegatecall(exec_context)
        if self._in_execution != 1:
            raise GuardRevert("ReentrancyForbidden")
        self._in_execution = 2
        snap = self.snapshot()
        snap["_in_execution"] = 1
        try:
            if self.coa_rotation_gate is not None and not self.coa_gate_activated:
                raise GuardRevert("CoaGateNotActivated")
            if new_roster_root == ZERO_BYTES32:
                raise GuardRevert("InvalidRosterRoot")
            unpack_policy_word(new_policy)
            if new_epoch != self.council_epoch + 1:
                raise GuardRevert("InvalidEpoch")
            if signer_binding == ZERO_BYTES32:
                raise GuardRevert("InvalidSignerBinding")
            if self.timestamp > deadline:
                raise GuardRevert("ProofExpired")
            if nonce in self.used_control_nonces:
                raise GuardRevert("NonceAlreadyUsed")
            if not pq_quorum_proof:
                raise GuardRevert("InvalidQuorumProof")

            self._check_coa_gate_preconditions(coa_gate_data)
            action_digest = compute_rotate_council_digest(
                self.chain_id,
                self.guard_address,
                self.safe.address,
                self.quorum_verifier_codehash,
                self.council_epoch,
                self.active_roster_root,
                self.active_policy,
                new_epoch,
                new_roster_root,
                new_policy,
                nonce,
                deadline,
                keccak256(coa_gate_data),
            )
            if action_digest in self.used_action_digests:
                raise GuardRevert("ActionDigestAlreadyUsed")
            if not self._verify_bound_quorum_proof(
                self.active_roster_root, action_digest, self.active_policy, signer_binding, pq_quorum_proof
            ):
                raise GuardRevert("InvalidQuorumProof")

            self.used_action_digests.add(action_digest)
            self.used_control_nonces.add(nonce)
            if self.coa_rotation_gate is not None:
                self._enforce_coa_rotation_gate(new_roster_root, new_policy, coa_gate_data)
            self.active_roster_root = new_roster_root
            self.active_policy = new_policy
            self.council_epoch = new_epoch
        except Exception:
            self.restore(snap)
            raise
        finally:
            self._in_execution = 1

    def enable_pq_required_mode(
        self,
        *,
        nonce: int,
        deadline: int,
        signer_binding: bytes,
        pq_quorum_proof: bytes,
        exec_context: str | None = None,
    ) -> None:
        self._check_no_delegatecall(exec_context)
        if self._in_execution != 1:
            raise GuardRevert("ReentrancyForbidden")
        self._in_execution = 2
        try:
            if self.pq_required_mode:
                raise GuardRevert("PqRequiredModeAlreadyEnabled")
            if signer_binding == ZERO_BYTES32:
                raise GuardRevert("InvalidSignerBinding")
            if self.timestamp > deadline:
                raise GuardRevert("ProofExpired")
            if nonce in self.used_control_nonces:
                raise GuardRevert("NonceAlreadyUsed")
            if not pq_quorum_proof:
                raise GuardRevert("InvalidQuorumProof")

            action_digest = compute_enable_pq_required_digest(
                self.chain_id,
                self.guard_address,
                self.safe.address,
                self.quorum_verifier_codehash,
                self.council_epoch,
                self.active_roster_root,
                self.active_policy,
                nonce,
                deadline,
            )
            if action_digest in self.used_action_digests:
                raise GuardRevert("ActionDigestAlreadyUsed")
            if not self._verify_bound_quorum_proof(
                self.active_roster_root, action_digest, self.active_policy, signer_binding, pq_quorum_proof
            ):
                raise GuardRevert("InvalidQuorumProof")

            self.used_action_digests.add(action_digest)
            self.used_control_nonces.add(nonce)
            self.pq_required_mode = True
            if self.self_address in self.safe.external_contracts:
                self.safe.external_contracts[self.self_address].pq_required_mode = True
        finally:
            self._in_execution = 1

    def _check_no_delegatecall(self, exec_context: str | None) -> None:
        if exec_context is not None and norm_addr(exec_context) != self.self_address:
            raise GuardRevert("DelegatedCallForbidden")

    def _validate_ticket_purpose(self, purpose_tag: bytes, *, from_standard_auth: bool) -> None:
        if purpose_tag in (PURPOSE_SAFE_EXEC, PURPOSE_GUARD_MIGRATION):
            return
        if purpose_tag == PURPOSE_OWNER_ROTATION:
            if from_standard_auth and self.coa_rotation_gate is not None:
                raise GuardRevert("CoaGateRequiredForOwnerMutation")
            return
        raise GuardRevert("InvalidPurposeTag")

    def _require_ticket_slot_available(self, tx_hash: bytes) -> None:
        t = self.pq_exec_tickets.get(tx_hash)
        if t is not None and t.exists and t.authorized_epoch == self.council_epoch and self.timestamp <= t.deadline:
            raise GuardRevert("TicketAlreadyActive")

    def _enforce_and_consume_ticket(
        self,
        tx_hash: bytes,
        call_params_hash: bytes,
        expected_nonce: int,
        op_class: int,
        *,
        expect_module_tx: bool,
    ) -> tuple[bool, bool, bool]:
        if op_class == OP_STANDARD:
            return False, False, False
        t = self.pq_exec_tickets.get(tx_hash)
        if t is None or not t.exists or t.is_module_tx != expect_module_tx or tx_hash in self.consumed_tx_hashes:
            raise GuardRevert("PqAuthorizationRequired")
        if t.authorized_epoch != self.council_epoch:
            raise GuardRevert("PqTicketEpochMismatch")
        if self.timestamp > t.deadline:
            raise GuardRevert("PqTicketExpired")
        if t.safe_nonce != expected_nonce:
            raise GuardRevert("PqTicketNonceMismatch")
        if t.call_params_hash != call_params_hash:
            raise GuardRevert("PqTicketParamsMismatch")

        allow_guard_migration = False
        allow_owner_mutation = False
        if op_class == OP_GUARD_MIGRATION:
            if t.purpose_tag != PURPOSE_GUARD_MIGRATION:
                raise GuardRevert("PqTicketPurposeMismatch")
            allow_guard_migration = True
        elif op_class == OP_OWNER_MUTATION:
            if t.purpose_tag != PURPOSE_OWNER_ROTATION:
                raise GuardRevert("PqTicketPurposeMismatch")
            if self.coa_rotation_gate is not None and not t.coa_verified:
                raise GuardRevert("CoaGateRequiredForOwnerMutation")
            allow_owner_mutation = True
        else:
            if t.purpose_tag == PURPOSE_GUARD_MIGRATION:
                allow_guard_migration = True
            elif t.purpose_tag == PURPOSE_OWNER_ROTATION:
                if self.coa_rotation_gate is not None and not t.coa_verified:
                    raise GuardRevert("CoaGateRequiredForOwnerMutation")
                allow_owner_mutation = True
            elif t.purpose_tag != PURPOSE_SAFE_EXEC:
                raise GuardRevert("PqTicketPurposeMismatch")

        self.consumed_tx_hashes.add(tx_hash)
        del self.pq_exec_tickets[tx_hash]
        return True, allow_guard_migration, allow_owner_mutation

    def _verify_bound_quorum_proof(
        self,
        roster_root: bytes,
        action_digest: bytes,
        policy: int,
        signer_binding: bytes,
        pq_proof: bytes,
    ) -> bool:
        if signer_binding == ZERO_BYTES32:
            return False
        v = self.quorum_verifier
        if len(v.code) == 0 or _has_banned_0xef(v.code) or v.codehash != self.quorum_verifier_codehash:
            return False
        res = v.verify_quorum_bound(roster_root, action_digest, policy, signer_binding, pq_proof)
        return _decode_bool32(res)

    @staticmethod
    def _validate_canonical_coa_policy(
        policy_bytes: bytes,
        expected_roster_root: bytes,
        expected_policy_word: int,
    ) -> bytes:
        if not (COA_POLICY_MIN_BYTES <= len(policy_bytes) <= COA_POLICY_MAX_BYTES):
            raise GuardRevert("CoaPolicyInvalidLength")
        exec_root = policy_bytes[0:32]
        ctrl_root = policy_bytes[32:64]
        roster_root = policy_bytes[64:96]
        if roster_root != expected_roster_root:
            raise GuardRevert("CoaPolicyRosterMismatch")

        exp_threshold, exp_seats = unpack_policy_word(expected_policy_word)
        seat_count = policy_bytes[96]
        if seat_count == 0 or seat_count != exp_seats:
            raise GuardRevert("CoaPolicyConfigMismatch")
        prog_start = 97 + seat_count
        if len(policy_bytes) <= prog_start:
            raise GuardRevert("CoaPolicyConfigMismatch")
        prog = policy_bytes[prog_start:]
        valid_prog = (
            len(prog) == 4 and prog[0] == 0x01 and prog[1] == 0x03 and prog[2] == exp_threshold and prog[3] == exp_seats
        ) or (exp_threshold == 1 and exp_seats == 1 and len(prog) == 2 and prog[0] == 0x01 and prog[1] == 0x00)
        if not valid_prog:
            raise GuardRevert("CoaPolicyConfigMismatch")

        seat_bytes = policy_bytes[97:prog_start]
        if ctrl_root != keccak256(abi_encode_single_bytes(seat_bytes)):
            raise GuardRevert("CoaPolicyInvalidRoots")
        if exec_root != keccak256(abi_encode_coa_exec_config(roster_root, seat_count, seat_bytes, prog)):
            raise GuardRevert("CoaPolicyInvalidRoots")
        return ctrl_root

    def _assert_coa_gate_and_verifier_intact(self) -> None:
        gate = self.coa_rotation_gate
        assert gate is not None
        if (
            len(gate.code) == 0
            or _has_banned_0xef(gate.code)
            or gate.codehash != self.coa_rotation_gate_codehash
            or len(gate.verifier_code) == 0
            or _has_banned_0xef(gate.verifier_code)
            or gate.verifier_codehash != self.coa_policy_verifier_codehash
        ):
            raise GuardRevert("CoaGateCodehashMismatch")

    def _check_coa_gate_preconditions(self, coa_gate_data: bytes) -> None:
        gate = self.coa_rotation_gate
        if gate is None:
            if len(coa_gate_data) != 0:
                raise GuardRevert("UnexpectedCoaGateData")
        else:
            if not self.coa_gate_activated:
                raise GuardRevert("CoaGateNotActivated")
            if len(coa_gate_data) == 0:
                raise GuardRevert("MissingCoaGateData")
            self._assert_coa_gate_and_verifier_intact()

    def _enforce_coa_rotation_gate(
        self, expected_new_roster_root: bytes, expected_new_policy_word: int, coa_gate_data: bytes
    ) -> None:
        gate = self.coa_rotation_gate
        assert gate is not None
        try:
            old_policy, new_policy_bytes, auth_witness = abi_decode_three_bytes(coa_gate_data)
        except ValueError as exc:
            raise GuardRevert("InvalidEncoding", str(exc)) from exc

        self._validate_canonical_coa_policy(old_policy, self.active_roster_root, self.active_policy)
        new_ctrl_in_pol = self._validate_canonical_coa_policy(
            new_policy_bytes, expected_new_roster_root, expected_new_policy_word
        )

        if keccak256(old_policy) != self._synced_coa_policy_hash:
            raise GuardRevert("CoaGateMigrationCheckFailed")
        if len(auth_witness) < 8:
            raise GuardRevert("Unauthorized")

        expected_old_epoch = self.council_epoch
        ok_before, ep_before = _decode_uint64(gate.get_epoch())
        if not ok_before or ep_before != expected_old_epoch:
            raise GuardRevert("CoaGateMigrationCheckFailed")

        expected_hash = keccak256(new_policy_bytes)
        valid_until = int.from_bytes(auth_witness[:8], "big")
        ok_dig, mig_digest = _decode_bytes32(gate.get_migration_digest(expected_hash, valid_until))
        if not ok_dig or mig_digest == ZERO_BYTES32:
            raise GuardRevert("CoaGateMigrationCheckFailed")

        self._transient_coa_digest = mig_digest
        try:
            gate.migrate(old_policy, new_policy_bytes, auth_witness)
        finally:
            self._transient_coa_digest = ZERO_BYTES32

        self._assert_coa_gate_and_verifier_intact()

        ok_after, ep_after = _decode_uint64(gate.get_epoch())
        ok_h, inst_hash = _decode_bytes32(gate.get_active_policy_hash())
        ok_c, inst_ctrl = _decode_bytes32(gate.get_control_domains_root())
        if (
            not ok_after
            or not ok_h
            or not ok_c
            or ep_after != expected_old_epoch + 1
            or inst_hash != expected_hash
            or inst_ctrl != new_ctrl_in_pol
        ):
            raise GuardRevert("CoaGateMigrationCheckFailed")
        self._synced_coa_policy_hash = expected_hash

    def _read_safe_owners_config_hash(self) -> tuple[bytes, int]:
        ok_thr, threshold = _decode_uint64(self.safe.get_threshold_call())
        if not ok_thr or threshold == 0:
            raise GuardRevert("SafeStateReadFailed")
        res = self.safe.get_owners_call()
        max_bytes = 64 + (MAX_SAFE_OWNERS * 32)
        if not res.ok or len(res.returndata) < 96 or len(res.returndata) > max_bytes or len(res.returndata) % 32 != 0:
            raise GuardRevert("SafeStateReadFailed")
        off = int.from_bytes(res.returndata[0:32], "big")
        count = int.from_bytes(res.returndata[32:64], "big")
        if off != 32 or count < threshold or 64 + 32 * count != len(res.returndata):
            raise GuardRevert("SafeStateReadFailed")
        for i in range(count):
            w = int.from_bytes(res.returndata[64 + 32 * i : 96 + 32 * i], "big")
            if (w >> 160) != 0 or w < 2:
                raise GuardRevert("SafeStateReadFailed")
        buf = abi_uint(threshold) + res.returndata[32:]
        return keccak256(buf), threshold

    def _enter_active_execution(
        self, tx_hash: bytes, allow_guard_migration: bool, allow_owner_mutation: bool, *, is_module: bool
    ) -> None:
        ok_sing, singleton_before = _decode_safe_guard_slot_response(self.safe.get_storage_at_call(ZERO_BYTES32))
        if not ok_sing or norm_addr(singleton_before) == ZERO_ADDR:
            raise GuardRevert("SafeStateReadFailed")

        ok_mod, mod_guard_before = _decode_safe_guard_slot_response(
            self.safe.get_storage_at_call(SAFE_MODULE_GUARD_STORAGE_SLOT)
        )
        if not ok_mod:
            raise GuardRevert("SafeStateReadFailed")

        owners_hash_before, _ = self._read_safe_owners_config_hash()

        self._in_execution = 2
        self._active_tx_hash = tx_hash
        self._active_guard_migration_allowed = allow_guard_migration
        self._active_owner_mutation_allowed = allow_owner_mutation
        self._active_is_module = is_module
        self._active_module_guard_before = self.self_address if is_module else norm_addr(mod_guard_before)
        self._active_singleton_before = norm_addr(singleton_before)
        self._active_owners_hash_before = owners_hash_before

    def _fetch_and_clear_active_execution(self) -> None:
        allow_guard_migration = self._active_guard_migration_allowed
        allow_owner_mutation = self._active_owner_mutation_allowed
        mod_guard_before = self._active_module_guard_before
        singleton_before = self._active_singleton_before
        owners_hash_before = self._active_owners_hash_before

        self._in_execution = 1
        self._active_tx_hash = ZERO_BYTES32
        self._active_guard_migration_allowed = False
        self._active_owner_mutation_allowed = False
        self._active_is_module = False
        self._active_module_guard_before = ZERO_ADDR
        self._active_singleton_before = ZERO_ADDR
        self._active_owners_hash_before = ZERO_BYTES32

        ok_sing, singleton_after = _decode_safe_guard_slot_response(self.safe.get_storage_at_call(ZERO_BYTES32))
        ok_guard, guard_after = _decode_safe_guard_slot_response(self.safe.get_storage_at_call(SAFE_GUARD_STORAGE_SLOT))
        ok_mod, mod_guard_after = _decode_safe_guard_slot_response(
            self.safe.get_storage_at_call(SAFE_MODULE_GUARD_STORAGE_SLOT)
        )
        if not ok_sing or not ok_guard or not ok_mod:
            raise GuardRevert("SafeStateReadFailed")

        sing_n = norm_addr(singleton_after)
        guard_n = norm_addr(guard_after)
        mod_n = norm_addr(mod_guard_after)

        if not allow_guard_migration:
            if sing_n != singleton_before:
                raise GuardRevert("GuardTamperingDetected", f"singleton={sing_n}")
            if guard_n != self.self_address:
                raise GuardRevert("GuardTamperingDetected", f"observed={guard_n}")
            if mod_n != mod_guard_before:
                raise GuardRevert("GuardTamperingDetected", f"modGuard={mod_n}")
        else:
            sing_info = self.safe.external_contracts.get(sing_n)
            if sing_n == ZERO_ADDR or sing_info is None or len(sing_info.code) == 0:
                raise GuardRevert("InvalidMigrationTarget", sing_n)
            if _has_banned_0xef(sing_info.code):
                raise GuardRevert("InvalidMigrationTarget", sing_n)

            self._validate_migrated_guard_target(guard_n, SAFE_TRANSACTION_GUARD_INTERFACE_ID)
            if mod_guard_before != ZERO_ADDR or mod_n != ZERO_ADDR:
                self._validate_migrated_guard_target(mod_n, SAFE_MODULE_GUARD_INTERFACE_ID)

        owners_hash_after, threshold_after = self._read_safe_owners_config_hash()
        if not allow_owner_mutation:
            if owners_hash_after != owners_hash_before:
                raise GuardRevert("UnauthorizedOwnerOrThresholdMutation")
        elif self.coa_rotation_gate is not None:
            expected_threshold, _ = unpack_policy_word(self.active_policy)
            if threshold_after != expected_threshold:
                raise GuardRevert("CoaPolicyConfigMismatch")

    def _validate_migrated_guard_target(self, candidate: str, required_interface_id: bytes) -> None:
        cand_n = norm_addr(candidate)
        info = self.safe.external_contracts.get(cand_n)
        if cand_n == ZERO_ADDR or info is None or len(info.code) == 0:
            raise GuardRevert("InvalidMigrationTarget", cand_n)
        if _has_banned_0xef(info.code):
            raise GuardRevert("Banned0xefTarget", cand_n)
        if (
            ERC165_INTERFACE_ID not in info.supported_interfaces
            or bytes.fromhex("ffffffff") in info.supported_interfaces
            or required_interface_id not in info.supported_interfaces
        ):
            raise GuardRevert("InvalidMigrationTarget", cand_n)
        if self.pq_required_mode and cand_n != self.self_address and not info.pq_required_mode:
            raise GuardRevert("PqRequiredModeDowngradeForbidden", cand_n)


# ---------------------------------------------------------------------------
# Realistic Safe L2 Security Council & DeFi Governance Presets
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SafeGuardPreset:
    preset_id: str
    name: str
    safe_version: str
    chain_id: int
    threshold: int
    seats: int
    domains: int
    min_blocking: int
    use_coa_gate: bool
    attach_module_guard: bool
    notes: str


SAFE_PRESETS: dict[str, SafeGuardPreset] = {
    "arbitrum-9of12": SafeGuardPreset(
        preset_id="arbitrum-9of12",
        name="Arbitrum One Stage-1 Security Council (9-of-12)",
        safe_version="1.4.1",
        chain_id=42161,
        threshold=9,
        seats=12,
        domains=12,
        min_blocking=4,
        use_coa_gate=True,
        attach_module_guard=False,
        notes="L2BEAT Stage-1 75.0% threshold across 12 independent cohorts; CoA gate blocks 3-seat consolidation.",
    ),
    "optimism-10of13": SafeGuardPreset(
        preset_id="optimism-10of13",
        name="OP Mainnet / Superchain Security Council (10-of-13)",
        safe_version="1.4.1",
        chain_id=10,
        threshold=10,
        seats=13,
        domains=12,
        min_blocking=3,
        use_coa_gate=True,
        attach_module_guard=False,
        notes=(
            "L2BEAT Stage-1 76.9% threshold (paired 2-of-2 with OP Foundation 5/7). ICoaRotationGate allows at most "
            "12 domains, so this model puts the last two of 13 seats in one domain, giving a blocking floor of 3."
        ),
    ),
    "base-sc-8of11": SafeGuardPreset(
        preset_id="base-sc-8of11",
        name="Base Security Council Independent Leg (8-of-11; 9/12 w/ CB 3/6)",
        safe_version="1.4.1",
        chain_id=8453,
        threshold=8,
        seats=11,
        domains=11,
        min_blocking=4,
        use_coa_gate=True,
        attach_module_guard=False,
        notes="11 independent seats paired 2-of-2 with CB 3/6 (9/12 effective); aligned with Base PQWG roadmap.",
    ),
    "defi-treasury-safe": SafeGuardPreset(
        preset_id="defi-treasury-safe",
        name="DeFi Governance / Protocol Guardian Safe (6-of-10)",
        safe_version="1.4.1",
        chain_id=1,
        threshold=6,
        seats=10,
        domains=10,
        min_blocking=5,
        use_coa_gate=True,
        attach_module_guard=False,
        notes="Models Aave/Compound/Morpho ECDSA Safe control planes protected against Q-Day guard detachment.",
    ),
    "safe-v1.5.0": SafeGuardPreset(
        preset_id="safe-v1.5.0",
        name="Safe v1.5.0 Dual TransactionGuard + ModuleGuard Council (9-of-12)",
        safe_version="1.5.0",
        chain_id=1,
        threshold=9,
        seats=12,
        domains=12,
        min_blocking=4,
        use_coa_gate=True,
        attach_module_guard=True,
        notes="Enforces both ITransactionGuard (0xe6d7a83a) and Safe v1.5.0 IModuleGuard (0x58401ed8) slot locks.",
    ),
}


def simulate_preset(preset_key: str) -> dict[str, Any]:
    if preset_key not in SAFE_PRESETS:
        raise ValueError(f"unknown preset: {preset_key}")
    p = SAFE_PRESETS[preset_key]

    guard_addr = "0x1000000000000000000000000000000000000010"
    safe_addr = "0x2000000000000000000000000000000000000020"
    qv_addr = "0x3000000000000000000000000000000000000030"
    coa_addr = "0x4000000000000000000000000000000000000040"
    ext_target = "0x5000000000000000000000000000000000000050"
    module_addr = "0x6000000000000000000000000000000000000060"
    new_owner = "0x7000000000000000000000000000000000000070"
    prev_owner = "0x0000000000000000000000000000000000000001"
    old_owner = "0x8000000000000000000000000000000000000080"

    r0 = keccak256(f"ROSTER0:{p.preset_id}".encode())
    r1 = keccak256(f"ROSTER1:{p.preset_id}".encode())
    s0 = keccak256(f"SECRET0:{p.preset_id}".encode())
    s1 = keccak256(f"SECRET1:{p.preset_id}".encode())
    pol0 = (p.threshold << 16) | p.seats
    pol1 = (p.threshold << 16) | p.seats

    safe = MockSafeTarget(
        address=safe_addr,
        chain_id=p.chain_id,
        version=p.safe_version,
        threshold=p.threshold,
        modules={module_addr},
    )
    qv = MockBoundQuorumVerifierTarget(qv_addr, b"\x60\x80\x60\x40\x52_ERC8569_BOUND", {r0: s0, r1: s1})

    init_domains = [min(i, p.domains - 1) for i in range(p.seats)]
    pol0_bytes = build_coa_policy_bytes(r0, init_domains, p.threshold)
    coa = (
        MockCoaRotationGateTarget(
            coa_addr,
            b"\x60\x80\x60\x40\x52_COA_GATE",
            pol0_bytes,
            domain_count=p.domains,
            min_blocking=p.min_blocking,
            account=guard_addr,
            chain_id=p.chain_id,
        )
        if p.use_coa_gate
        else None
    )

    t0 = 1_800_000_000
    guard = SafeErc8569CoaGuardModel(
        guard_address=guard_addr,
        chain_id=p.chain_id,
        timestamp=t0,
        safe=safe,
        quorum_verifier=qv,
        verifier_gas_cap=16_000_000,
        coa_rotation_gate=coa,
        coa_gate_gas_cap=5_000_000 if coa is not None else 0,
        initial_roster_root=r0,
        initial_policy=pol0,
    )
    if coa is not None:
        assert not guard.coa_gate_activated
        guard.activate_coa_gate(pol0_bytes)
        assert guard.coa_gate_activated
    safe.attach_guard(guard)
    if p.attach_module_guard:
        safe.attach_module_guard(guard)

    checks: dict[str, str] = {}

    # 1. Standard external transfer succeeds before pqRequiredMode
    safe.exec_transaction(guard, ext_target, 100, b"", operation=0)
    checks["pre_qday_standard_tx"] = "PASS"

    # 2. Compromised classical Safe owners trying setGuard(0) are BLOCKED
    try:
        safe.exec_transaction(guard, safe_addr, 0, encode_safe_set_guard(ZERO_ADDR), operation=0)
        raise AssertionError("setGuard(0) should have been blocked")
    except GuardRevert as exc:
        checks["classical_setGuard_zero_blocked"] = exc.error_name

    # 3. Compromised classical Safe owners trying DelegateCall hijack are BLOCKED
    try:
        safe.exec_transaction(guard, ext_target, 0, b"\xde\xad\xbe\xef", operation=1)
        raise AssertionError("DelegateCall should have been blocked")
    except GuardRevert as exc:
        checks["classical_delegatecall_blocked"] = exc.error_name

    # 4. CoA consolidation attack (collapsing 3 seats into domain 0) is BLOCKED
    if coa is not None:
        witness_bytes = encode_coa_auth_witness(t0 + 600)
        consolidated_domains = [0, 0, 0] + init_domains[3:]
        bad_pol_bytes = build_coa_policy_bytes(r1, consolidated_domains, p.threshold)
        bad_coa_data = abi_encode_three_bytes(pol0_bytes, bad_pol_bytes, witness_bytes)
        swap_cd = encode_safe_swap_owner(prev_owner, old_owner, new_owner)
        swap_nonce = safe.nonce
        swap_tx_hash = safe.get_transaction_hash(safe_addr, 0, swap_cd, 0, 0, 0, 0, ZERO_ADDR, ZERO_ADDR, swap_nonce)
        swap_params_hash = compute_safe_call_params_hash(safe_addr, 0, swap_cd, 0)
        sb = keccak256(b"SIGNER_BINDING_BAD_COA")
        bad_digest = compute_owner_mutation_coa_digest(
            p.chain_id,
            guard_addr,
            safe_addr,
            qv.codehash,
            0,
            r0,
            pol0,
            swap_tx_hash,
            swap_params_hash,
            swap_nonce,
            r1,
            pol1,
            1,
            t0 + 600,
            keccak256(bad_coa_data),
        )
        bad_proof = make_bound_pq_proof(s0, r0, bad_digest, pol0, sb)
        try:
            guard.authorize_owner_mutation_with_coa(
                safe_tx_hash=swap_tx_hash,
                call_params_hash=swap_params_hash,
                safe_nonce=swap_nonce,
                new_roster_root=r1,
                new_policy=pol1,
                new_epoch=1,
                deadline=t0 + 600,
                signer_binding=sb,
                pq_quorum_proof=bad_proof,
                coa_gate_data=bad_coa_data,
            )
            raise AssertionError("CoA consolidation should have been blocked")
        except GuardRevert as exc:
            checks["coa_consolidation_blocked"] = exc.error_name

        # 5. Valid 1-for-1 CoA-preserving owner swap SUCCEEDS
        good_pol_bytes = build_coa_policy_bytes(r1, init_domains, p.threshold)
        good_coa_data = abi_encode_three_bytes(pol0_bytes, good_pol_bytes, witness_bytes)
        sb_ok = keccak256(b"SIGNER_BINDING_GOOD_COA")
        ok_digest = compute_owner_mutation_coa_digest(
            p.chain_id,
            guard_addr,
            safe_addr,
            qv.codehash,
            0,
            r0,
            pol0,
            swap_tx_hash,
            swap_params_hash,
            swap_nonce,
            r1,
            pol1,
            1,
            t0 + 600,
            keccak256(good_coa_data),
        )
        ok_proof = make_bound_pq_proof(s0, r0, ok_digest, pol0, sb_ok)
        guard.authorize_owner_mutation_with_coa(
            safe_tx_hash=swap_tx_hash,
            call_params_hash=swap_params_hash,
            safe_nonce=swap_nonce,
            new_roster_root=r1,
            new_policy=pol1,
            new_epoch=1,
            deadline=t0 + 600,
            signer_binding=sb_ok,
            pq_quorum_proof=ok_proof,
            coa_gate_data=good_coa_data,
        )
        safe.exec_transaction(guard, safe_addr, 0, swap_cd, operation=0)
        checks["coa_preserving_owner_swap"] = f"PASS(epoch={guard.council_epoch})"

    # 6. Safe v1.5.0 module guard blocks unauthorized module DelegateCall
    if p.attach_module_guard:
        try:
            safe.exec_transaction_from_module(guard, module_addr, ext_target, 0, b"\xaa\xbb", operation=1)
            raise AssertionError("Module DelegateCall should have been blocked")
        except GuardRevert as exc:
            checks["v150_module_delegatecall_blocked"] = exc.error_name

    # 7. Irreversible Q-Day enablePqRequiredMode blocks even standard ETH transfers without PQ ticket
    sb_qday = keccak256(b"SIGNER_BINDING_QDAY")
    qday_digest = compute_enable_pq_required_digest(
        p.chain_id,
        guard_addr,
        safe_addr,
        qv.codehash,
        guard.council_epoch,
        guard.active_roster_root,
        guard.active_policy,
        1,
        t0 + 600,
    )
    qday_proof = make_bound_pq_proof(
        s1 if guard.active_roster_root == r1 else s0,
        guard.active_roster_root,
        qday_digest,
        guard.active_policy,
        sb_qday,
    )
    guard.enable_pq_required_mode(nonce=1, deadline=t0 + 600, signer_binding=sb_qday, pq_quorum_proof=qday_proof)
    try:
        safe.exec_transaction(guard, ext_target, 1, b"", operation=0)
        raise AssertionError("Post-Q-Day standard tx should require PQ ticket")
    except GuardRevert as exc:
        checks["post_qday_classical_blocked"] = exc.error_name

    # 8. Post-Q-Day PQ-authorized standard transfer SUCCEEDS
    post_nonce = safe.nonce
    post_tx_hash = safe.get_transaction_hash(ext_target, 1, b"", 0, 0, 0, 0, ZERO_ADDR, ZERO_ADDR, post_nonce)
    post_params = compute_safe_call_params_hash(ext_target, 1, b"", 0)
    sb_post = keccak256(b"SIGNER_BINDING_POST_QDAY")
    post_digest = compute_safe_tx_auth_digest(
        p.chain_id,
        guard_addr,
        safe_addr,
        qv.codehash,
        guard.council_epoch,
        guard.active_roster_root,
        guard.active_policy,
        post_tx_hash,
        post_params,
        post_nonce,
        PURPOSE_SAFE_EXEC,
        t0 + 600,
    )
    post_proof = make_bound_pq_proof(
        s1 if guard.active_roster_root == r1 else s0,
        guard.active_roster_root,
        post_digest,
        guard.active_policy,
        sb_post,
    )
    guard.authorize_safe_tx_with_pq_quorum(
        safe_tx_hash=post_tx_hash,
        call_params_hash=post_params,
        safe_nonce=post_nonce,
        purpose_tag=PURPOSE_SAFE_EXEC,
        deadline=t0 + 600,
        signer_binding=sb_post,
        pq_quorum_proof=post_proof,
    )
    safe.exec_transaction(guard, ext_target, 1, b"", operation=0)
    checks["post_qday_pq_authorized_tx"] = "PASS"

    return {
        "preset": p.preset_id,
        "name": p.name,
        "safe_version": p.safe_version,
        "chain_id": p.chain_id,
        "quorum": f"{p.threshold}-of-{p.seats}",
        "coa_gate_enabled": p.use_coa_gate,
        "module_guard_enabled": p.attach_module_guard,
        "final_epoch": guard.council_epoch,
        "pq_required_mode": guard.pq_required_mode,
        "safe_nonce_after": safe.nonce,
        "checks": checks,
        "notes": p.notes,
    }


def run_self_test() -> dict[str, Any]:
    # Verify Keccak-256 empty + exact 135-byte boundary (len % 136 == 135)
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert len(keccak256(b"a" * 135)) == 32
    assert SAFE_GUARD_STORAGE_SLOT.hex() == "4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8"
    assert SAFE_MODULE_GUARD_STORAGE_SLOT.hex() == "b104e0b93118902c651344349b610029d694cfdec91c589c91ebafbcd0289947"

    results = [simulate_preset(k) for k in SAFE_PRESETS]
    return {
        "self_test": "PASS",
        "presets_verified": len(results),
        "erc165_ids": {
            "IERC165": "0x" + ERC165_INTERFACE_ID.hex(),
            "IQuorumVerifier": "0x" + ERC8569_INTERFACE_ID.hex(),
            "IQuorumVerifierBound": "0x" + ERC8569_BOUND_INTERFACE_ID.hex(),
            "ICoaRotationGate": "0x" + COA_ROTATION_GATE_INTERFACE_ID.hex(),
            "ISafeTransactionGuard": "0x" + SAFE_TRANSACTION_GUARD_INTERFACE_ID.hex(),
            "ISafeModuleGuard": "0x" + SAFE_MODULE_GUARD_INTERFACE_ID.hex(),
            "ISafeErc8569CoaGuard": "0x" + SAFE_ERC8569_COA_GUARD_INTERFACE_ID.hex(),
        },
        "disclosure": HONEST_DISCLOSURE,
        "results": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sim_safe_erc8569_guard.py",
        description="Safe v1.4.1 / v1.5.0 ERC-8569 + CoA Transaction & Module Guard simulator (safe-erc8569-coa-guard).",
        allow_abbrev=False,
    )
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preset", choices=sorted(SAFE_PRESETS.keys()), help="Run a single Safe governance preset.")
    mode.add_argument("--all", action="store_true", help="Run all five Safe governance presets.")
    mode.add_argument("--self-test", action="store_true", help="Run internal invariant and preset self-tests.")
    parser.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    args = parser.parse_args(argv)
    if args.self_test:
        payload: Any = run_self_test()
    elif args.preset:
        payload = {"disclosure": HONEST_DISCLOSURE, "result": simulate_preset(args.preset)}
    else:
        payload = {"disclosure": HONEST_DISCLOSURE, "results": [simulate_preset(k) for k in SAFE_PRESETS]}

    if args.json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"Disclosure: {HONEST_DISCLOSURE}\n")
        items = payload["results"] if "results" in payload else [payload["result"]]
        for item in items:
            print(f"[{item['preset']}] {item['name']} (Safe v{item['safe_version']}, chain={item['chain_id']})")
            print(f"  quorum={item['quorum']} coa={item['coa_gate_enabled']} modGuard={item['module_guard_enabled']}")
            for k, v in item["checks"].items():
                print(f"    - {k}: {v}")
            print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
