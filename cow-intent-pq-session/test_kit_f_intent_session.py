"""Standalone compile, selector, EIP-712, ecrecover, and state-machine tests for cow-intent-pq-session.

Zero external Python dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import unittest
from collections.abc import Callable
from dataclasses import dataclass, replace
from pathlib import Path

KIT_DIR = Path(__file__).resolve().parent
CONTRACT_PATH = KIT_DIR / "GlauxIntent1271SessionAdapter.sol"

MAGIC_VALUE = bytes.fromhex("1626ba7e")
INVALID_SIGNATURE = bytes.fromhex("ffffffff")
ERC165_ID = bytes.fromhex("01ffc9a7")
ERC7913_ID = bytes.fromhex("024ad318")
AGENT_GUARD_HOOK_ID = bytes.fromhex("15666e5c")

SECP256K1_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
SECP256K1_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
SECP256K1_HALF_N = 0x7FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF5D576E7357A4501DDFE92F46681B20A0
SECP256K1_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
SECP256K1_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
SECP256K1_G = (SECP256K1_GX, SECP256K1_GY)

# -----------------------------------------------------------------------------
# Pure-Python Keccak-256 (Ethereum original padding 0x01, zero external deps)
# -----------------------------------------------------------------------------

_KECCAK_RC = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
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
            lane = int.from_bytes(block[8 * i : 8 * (i + 1)], "little")
            state[i] ^= lane
        _keccak_f1600(state)

    out = bytearray()
    for i in range(4):
        out.extend(state[i].to_bytes(8, "little"))
    return bytes(out)


def selector4(signature: str) -> bytes:
    return keccak256(signature.encode("ascii"))[:4]


# -----------------------------------------------------------------------------
# Pure-Python secp256k1 ECDSA Sign & ecrecover (strict EIP-2 low-s)
# -----------------------------------------------------------------------------


def _point_add(p1: tuple[int, int] | None, p2: tuple[int, int] | None) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % SECP256K1_P == 0:
            return None
        lam = (3 * x1 * x1 * pow(2 * y1, -1, SECP256K1_P)) % SECP256K1_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, -1, SECP256K1_P)) % SECP256K1_P
    x3 = (lam * lam - x1 - x2) % SECP256K1_P
    y3 = (lam * (x1 - x3) - y1) % SECP256K1_P
    return (x3, y3)


def _scalar_mul(k: int, point: tuple[int, int]) -> tuple[int, int] | None:
    k %= SECP256K1_N
    result: tuple[int, int] | None = None
    addend: tuple[int, int] | None = point
    while k:
        if k & 1:
            result = _point_add(result, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return result


def derive_address(priv_scalar: int) -> str:
    pub = _scalar_mul(priv_scalar, SECP256K1_G)
    assert pub is not None
    raw = pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")
    return "0x" + keccak256(raw)[12:].hex()


def sign_secp256k1(priv_scalar: int, digest: bytes) -> tuple[int, int, int]:
    assert len(digest) == 32
    e = int.from_bytes(digest, "big") % SECP256K1_N
    priv_bytes = priv_scalar.to_bytes(32, "big")
    nonce_counter = 0
    while True:
        k_bytes = keccak256(priv_bytes + digest + nonce_counter.to_bytes(4, "big"))
        nonce_counter += 1
        k = int.from_bytes(k_bytes, "big") % SECP256K1_N
        if k == 0:
            continue
        r_pt = _scalar_mul(k, SECP256K1_G)
        if r_pt is None:
            continue
        r = r_pt[0] % SECP256K1_N
        if r == 0:
            continue
        s = (pow(k, -1, SECP256K1_N) * (e + r * priv_scalar)) % SECP256K1_N
        if s == 0:
            continue
        v = 27 + (r_pt[1] & 1)
        if s > SECP256K1_HALF_N:
            s = SECP256K1_N - s
            v = 28 if v == 27 else 27
        return (r, s, v)


def ecrecover_strict(digest: bytes, v: int, r: int, s: int) -> str | None:
    if len(digest) != 32 or v not in (27, 28):
        return None
    if not (1 <= r < SECP256K1_N) or not (1 <= s <= SECP256K1_HALF_N):
        return None
    x = r
    if x >= SECP256K1_P:
        return None
    alpha = (pow(x, 3, SECP256K1_P) + 7) % SECP256K1_P
    beta = pow(alpha, (SECP256K1_P + 1) // 4, SECP256K1_P)
    if (beta * beta) % SECP256K1_P != alpha:
        return None
    y = beta if (beta & 1) == (v - 27) else (SECP256K1_P - beta)
    r_pt = (x, y)
    e = int.from_bytes(digest, "big") % SECP256K1_N
    r_inv = pow(r, -1, SECP256K1_N)
    u1 = (-e * r_inv) % SECP256K1_N
    u2 = (s * r_inv) % SECP256K1_N
    q_pt = _point_add(_scalar_mul(u1, SECP256K1_G), _scalar_mul(u2, r_pt))
    if q_pt is None:
        return None
    raw = q_pt[0].to_bytes(32, "big") + q_pt[1].to_bytes(32, "big")
    return "0x" + keccak256(raw)[12:].hex()


# -----------------------------------------------------------------------------
# Minimal Solidity ABI Static Encoding Helpers
# -----------------------------------------------------------------------------


def _norm_addr(addr: str) -> str:
    cleaned = addr.lower().removeprefix("0x")
    if len(cleaned) != 40:
        raise ValueError(f"invalid address: {addr}")
    return "0x" + cleaned


def _enc_uint256(val: int) -> bytes:
    if val < 0 or val >= (1 << 256):
        raise ValueError(f"uint256 out of range: {val}")
    return val.to_bytes(32, "big")


def _enc_addr(addr: str) -> bytes:
    raw = bytes.fromhex(_norm_addr(addr)[2:])
    return b"\x00" * 12 + raw


def _enc_bytes32(val: bytes) -> bytes:
    if len(val) != 32:
        raise ValueError(f"bytes32 expected, got {len(val)}")
    return val


# -----------------------------------------------------------------------------
# Reference State-Machine Mirror of GlauxIntent1271SessionAdapter.sol
# -----------------------------------------------------------------------------

EIP712_DOMAIN_TYPEHASH = keccak256(
    b"EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"
)
NAME_HASH = keccak256(b"GlauxIntent1271SessionAdapter")
VERSION_HASH = keccak256(b"1")
INTENT_ORDER_TYPEHASH = keccak256(
    b"IntentOrder(uint256 chainId,address settlementContract,address sellToken,address buyToken,"
    b"address receiver,uint256 maxSellAmount,uint256 minBuyAmount,uint64 deadline,uint64 intentEpoch,"
    b"uint256 nonce,address sessionKey)"
)
PQ_BUMP_EPOCH_TAG = keccak256(b"GLAUX-INTENT-1271-BUMP-EPOCH-V1")
PQ_UNPAUSE_TAG = keccak256(b"GLAUX-INTENT-1271-UNPAUSE-V1")
DEFAULT_MAX_SESSION_DURATION = 7 * 86_400
SIGNATURE_PAYLOAD_LENGTH = 448
ZERO_ADDR = "0x" + "00" * 20
ZERO_HASH = b"\x00" * 32


class AdapterRevert(Exception):
    """Raised on state-mutating contract reverts in the Python reference model."""


@dataclass(frozen=True)
class IntentOrder:
    chain_id: int
    settlement_contract: str
    sell_token: str
    buy_token: str
    receiver: str
    max_sell_amount: int
    min_buy_amount: int
    deadline: int
    intent_epoch: int
    nonce: int
    session_key: str

    def encode_static(self) -> bytes:
        return b"".join(
            (
                _enc_uint256(self.chain_id),
                _enc_addr(self.settlement_contract),
                _enc_addr(self.sell_token),
                _enc_addr(self.buy_token),
                _enc_addr(self.receiver),
                _enc_uint256(self.max_sell_amount),
                _enc_uint256(self.min_buy_amount),
                _enc_uint256(self.deadline),
                _enc_uint256(self.intent_epoch),
                _enc_uint256(self.nonce),
                _enc_addr(self.session_key),
            )
        )


@dataclass(frozen=True)
class SessionKeyInfo:
    active: bool
    valid_until: int


@dataclass(frozen=True)
class PairBound:
    enabled: bool
    max_session_expiry: int
    max_sell_amount: int
    min_buy_amount: int
    min_rate_wad: int = 0


def encode_intent_signature(order: IntentOrder, r: int, s: int, v: int) -> bytes:
    payload = b"".join(
        (
            order.encode_static(),
            _enc_uint256(r),
            _enc_uint256(s),
            _enc_uint256(v),
        )
    )
    assert len(payload) == SIGNATURE_PAYLOAD_LENGTH
    return payload


def decode_intent_signature(payload: bytes) -> tuple[IntentOrder, int, int, int]:
    if len(payload) != SIGNATURE_PAYLOAD_LENGTH:
        raise ValueError("signature payload length must be 448")
    words = [int.from_bytes(payload[i : i + 32], "big") for i in range(0, SIGNATURE_PAYLOAD_LENGTH, 32)]
    if (
        (words[1] >> 160) != 0
        or (words[2] >> 160) != 0
        or (words[3] >> 160) != 0
        or (words[4] >> 160) != 0
        or (words[7] >> 64) != 0
        or (words[8] >> 64) != 0
        or (words[10] >> 160) != 0
        or (words[13] not in (27, 28))
    ):
        raise ValueError("non-canonical ABI high-bit padding in signature payload")
    order = IntentOrder(
        chain_id=words[0],
        settlement_contract=f"0x{words[1]:040x}",
        sell_token=f"0x{words[2]:040x}",
        buy_token=f"0x{words[3]:040x}",
        receiver=f"0x{words[4]:040x}",
        max_sell_amount=words[5],
        min_buy_amount=words[6],
        deadline=words[7],
        intent_epoch=words[8],
        nonce=words[9],
        session_key=f"0x{words[10]:040x}",
    )
    return order, words[11], words[12], words[13]


@dataclass
class MockMigrationGuard:
    state: int = 0
    should_revert: bool = False
    has_code: bool = True
    is_eip7702: bool = False
    malformed_return: bool = False

    def quarantine_state(self, _account: str) -> int:
        if self.should_revert:
            raise RuntimeError("migration guard reverted")
        return self.state


@dataclass
class MockAgentGuardHook:
    global_frozen: bool = False
    supports_erc165_id: bool = True
    supports_agent_guard_id: bool = True
    accepts_invalid_id: bool = False
    should_revert: bool = False
    has_code: bool = True
    is_eip7702: bool = False
    malformed_return: bool = False

    def supports_interface(self, interface_id: bytes) -> bool:
        if interface_id == ERC165_ID:
            return self.supports_erc165_id
        if interface_id == INVALID_SIGNATURE:
            return self.accepts_invalid_id
        if interface_id == AGENT_GUARD_HOOK_ID:
            return self.supports_agent_guard_id
        return False

    def is_global_frozen(self) -> bool:
        if self.should_revert:
            raise RuntimeError("agent guard hook reverted")
        return self.global_frozen


class GlauxIntent1271SessionAdapterRef:
    """Exact Python reference mirror of GlauxIntent1271SessionAdapter.sol."""

    def __init__(
        self,
        *,
        adapter_address: str,
        account: str,
        pq_escape_authority: str,
        pq_root_key_hash: bytes,
        chain_id: int = 1,
        block_timestamp: int = 1_800_000_000,
        pq_verifier: Callable[[bytes, bytes, bytes], bytes] | None = None,
        pq_verifier_has_code: bool = True,
        pq_verifier_is_eip7702: bool = False,
    ) -> None:
        if _norm_addr(account) == ZERO_ADDR or _norm_addr(pq_escape_authority) == ZERO_ADDR:
            raise AdapterRevert("ZeroAddress")
        if len(pq_root_key_hash) != 32 or pq_root_key_hash == ZERO_HASH:
            raise AdapterRevert("ZeroHash")
        if pq_verifier is not None:
            if not pq_verifier_has_code:
                raise AdapterRevert("NotAContract")
            if pq_verifier_is_eip7702:
                raise AdapterRevert("Eip7702TargetForbidden")

        self.adapter_address = _norm_addr(adapter_address)
        self.execution_address = self.adapter_address
        self.account = _norm_addr(account)
        self.pq_escape_authority = _norm_addr(pq_escape_authority)
        self.pq_root_key_hash = pq_root_key_hash
        self.chain_id = chain_id
        self.block_timestamp = block_timestamp
        self.pq_verifier = pq_verifier
        self.pq_verifier_has_code = pq_verifier_has_code
        self.pq_verifier_is_eip7702 = pq_verifier_is_eip7702

        self.local_quarantine_paused = False
        self.pq_quarantine_locked = False
        self.current_intent_epoch = 1
        self.session_key_generation = 1
        self.max_session_duration = DEFAULT_MAX_SESSION_DURATION
        self.migration_guard: MockMigrationGuard | None = None
        self.agent_guard_hook: MockAgentGuardHook | None = None

        self.allowed_settlements: dict[str, bool] = {}
        self.allowed_receivers: dict[str, bool] = {}
        self.session_keys: dict[int, dict[str, SessionKeyInfo]] = {}
        self.revoked_session_keys: dict[str, bool] = {}
        self.pair_bounds: dict[bytes, PairBound] = {}
        self.max_sell_per_token: dict[str, int] = {}
        self.used_pq_nonces: set[int] = set()

    def _require_no_delegatecall(self) -> None:
        if _norm_addr(self.execution_address) != self.adapter_address:
            raise AdapterRevert("DelegatedCallForbidden")

    def _require_only_account(self, caller: str) -> None:
        self._require_no_delegatecall()
        if _norm_addr(caller) != self.account:
            raise AdapterRevert("UnauthorizedCaller")
        if self.pq_quarantine_locked:
            raise AdapterRevert("PqQuarantineUnpauseRequired")

    @staticmethod
    def _require_valid_contract(has_code: bool, is_eip7702: bool) -> None:
        if not has_code:
            raise AdapterRevert("NotAContract")
        if is_eip7702:
            raise AdapterRevert("Eip7702TargetForbidden")

    @staticmethod
    def _supports_erc165(target: MockAgentGuardHook, interface_id: bytes) -> bool:
        if not target.has_code or target.is_eip7702:
            return False
        if not target.supports_interface(ERC165_ID):
            return False
        if target.supports_interface(INVALID_SIGNATURE):
            return False
        return target.supports_interface(interface_id)

    def supports_interface(self, interface_id: bytes) -> bool:
        return interface_id in (ERC165_ID, MAGIC_VALUE)

    def domain_separator(self) -> bytes:
        return keccak256(
            b"".join(
                (
                    _enc_bytes32(EIP712_DOMAIN_TYPEHASH),
                    _enc_bytes32(NAME_HASH),
                    _enc_bytes32(VERSION_HASH),
                    _enc_uint256(self.chain_id),
                    _enc_addr(self.adapter_address),
                )
            )
        )

    @staticmethod
    def hash_intent_order(order: IntentOrder) -> bytes:
        return keccak256(_enc_bytes32(INTENT_ORDER_TYPEHASH) + order.encode_static())

    def compute_intent_digest(self, order: IntentOrder) -> bytes:
        return keccak256(b"\x19\x01" + self.domain_separator() + self.hash_intent_order(order))

    @staticmethod
    def pair_key(sell_token: str, buy_token: str) -> bytes:
        return keccak256(_enc_addr(sell_token) + _enc_addr(buy_token))

    def compute_pq_bump_epoch_digest(self, expected_epoch: int, deadline: int, pq_nonce: int) -> bytes:
        return keccak256(
            b"".join(
                (
                    _enc_bytes32(PQ_BUMP_EPOCH_TAG),
                    _enc_uint256(self.chain_id),
                    _enc_addr(self.account),
                    _enc_addr(self.adapter_address),
                    _enc_uint256(expected_epoch),
                    _enc_uint256(deadline),
                    _enc_uint256(pq_nonce),
                )
            )
        )

    def compute_pq_unpause_digest(self, expected_epoch: int, deadline: int, pq_nonce: int) -> bytes:
        return keccak256(
            b"".join(
                (
                    _enc_bytes32(PQ_UNPAUSE_TAG),
                    _enc_uint256(self.chain_id),
                    _enc_addr(self.account),
                    _enc_addr(self.adapter_address),
                    _enc_uint256(expected_epoch),
                    _enc_uint256(deadline),
                    _enc_uint256(pq_nonce),
                )
            )
        )

    def paused_by_quarantine(self) -> bool:
        if _norm_addr(self.execution_address) != self.adapter_address or self.local_quarantine_paused:
            return True
        if self.migration_guard is not None:
            if (
                not self.migration_guard.has_code
                or self.migration_guard.is_eip7702
                or self.migration_guard.malformed_return
            ):
                return True
            try:
                if self.migration_guard.quarantine_state(self.account) != 0:
                    return True
            except RuntimeError:
                return True
        if self.agent_guard_hook is not None:
            if (
                not self.agent_guard_hook.has_code
                or self.agent_guard_hook.is_eip7702
                or self.agent_guard_hook.malformed_return
            ):
                return True
            try:
                if self.agent_guard_hook.is_global_frozen():
                    return True
            except RuntimeError:
                return True
        return False

    def register_session_key(
        self,
        caller: str,
        session_key: str,
        key_material_hash: bytes,
        valid_until: int | None = None,
    ) -> None:
        self._require_only_account(caller)
        sk = _norm_addr(session_key)
        if sk == ZERO_ADDR:
            raise AdapterRevert("ZeroAddress")
        if len(key_material_hash) != 32 or key_material_hash == ZERO_HASH:
            raise AdapterRevert("ZeroHash")
        addr_raw = bytes.fromhex(sk[2:])
        if (
            sk in (self.account, self.pq_escape_authority)
            or key_material_hash == self.pq_root_key_hash
            or keccak256(_enc_addr(sk)) == self.pq_root_key_hash
            or keccak256(addr_raw) == self.pq_root_key_hash
        ):
            raise AdapterRevert("PqRootKeyReuseForbidden")
        if self.revoked_session_keys.get(sk, False):
            raise AdapterRevert("SessionKeyAlreadyRevoked")
        vu = (self.block_timestamp + self.max_session_duration) if valid_until is None else valid_until
        if vu <= self.block_timestamp or vu > self.block_timestamp + self.max_session_duration:
            raise AdapterRevert("InvalidSessionExpiry")
        gen_map = self.session_keys.setdefault(self.session_key_generation, {})
        gen_map[sk] = SessionKeyInfo(active=True, valid_until=vu)

    def revoke_session_key(self, caller: str, session_key: str) -> None:
        self._require_no_delegatecall()
        if _norm_addr(caller) not in (self.account, self.pq_escape_authority):
            raise AdapterRevert("UnauthorizedCaller")
        sk = _norm_addr(session_key)
        if sk == ZERO_ADDR:
            raise AdapterRevert("ZeroAddress")
        self.session_keys.get(self.session_key_generation, {}).pop(sk, None)
        self.revoked_session_keys[sk] = True

    def set_settlement_allowed(self, caller: str, settlement: str, allowed: bool) -> None:
        self._require_only_account(caller)
        s = _norm_addr(settlement)
        if allowed and s == ZERO_ADDR:
            raise AdapterRevert("ZeroAddress")
        self.allowed_settlements[s] = allowed

    def set_receiver_allowed(self, caller: str, receiver: str, allowed: bool) -> None:
        self._require_only_account(caller)
        r = _norm_addr(receiver)
        if allowed and r == ZERO_ADDR:
            raise AdapterRevert("ZeroAddress")
        self.allowed_receivers[r] = allowed

    def set_max_session_duration(self, caller: str, duration: int) -> None:
        self._require_only_account(caller)
        if duration <= 0:
            raise AdapterRevert("InvalidSessionDuration")
        self.max_session_duration = duration

    def set_pair_bound(self, caller: str, sell_token: str, buy_token: str, bound: PairBound) -> None:
        self._require_only_account(caller)
        st = _norm_addr(sell_token)
        bt = _norm_addr(buy_token)
        if bound.enabled:
            if st == ZERO_ADDR or bt == ZERO_ADDR:
                raise AdapterRevert("ZeroAddress")
            if st == bt or bound.max_sell_amount == 0 or bound.min_buy_amount == 0:
                raise AdapterRevert("InvalidPairBound")
        self.pair_bounds[self.pair_key(st, bt)] = bound

    def set_max_sell_per_token(self, caller: str, sell_token: str, max_sell: int) -> None:
        self._require_only_account(caller)
        st = _norm_addr(sell_token)
        if st == ZERO_ADDR:
            raise AdapterRevert("ZeroAddress")
        self.max_sell_per_token[st] = max_sell

    def set_migration_guard(self, caller: str, guard: MockMigrationGuard | None) -> None:
        self._require_only_account(caller)
        if guard is not None:
            self._require_valid_contract(guard.has_code, guard.is_eip7702)
        self.migration_guard = guard

    def set_agent_guard_hook(self, caller: str, hook: MockAgentGuardHook | None) -> None:
        self._require_only_account(caller)
        if hook is not None:
            self._require_valid_contract(hook.has_code, hook.is_eip7702)
            if not self._supports_erc165(hook, AGENT_GUARD_HOOK_ID):
                raise AdapterRevert("UnsupportedInterface")
        self.agent_guard_hook = hook

    def set_local_quarantine_paused(self, caller: str, paused: bool) -> None:
        self._require_no_delegatecall()
        c = _norm_addr(caller)
        if paused:
            if c not in (self.account, self.pq_escape_authority):
                raise AdapterRevert("UnauthorizedCaller")
            self.local_quarantine_paused = True
            if c == self.pq_escape_authority:
                self.pq_quarantine_locked = True
        else:
            if self.pq_quarantine_locked:
                raise AdapterRevert("PqQuarantineUnpauseRequired")
            if c != self.account:
                raise AdapterRevert("UnauthorizedCaller")
            self.local_quarantine_paused = False

    def bump_intent_epoch(self, caller: str) -> int:
        self._require_no_delegatecall()
        c = _norm_addr(caller)
        if c not in (self.account, self.pq_escape_authority):
            raise AdapterRevert("UnauthorizedCaller")
        self.current_intent_epoch += 1
        self.session_key_generation += 1
        if c == self.pq_escape_authority:
            self.local_quarantine_paused = True
            self.pq_quarantine_locked = True
        return self.current_intent_epoch

    def _verify_and_consume_pq_proof(
        self,
        *,
        expected_epoch: int,
        deadline: int,
        pq_nonce: int,
        digest: bytes,
        pq_public_key: bytes,
        pq_signature: bytes,
    ) -> None:
        self._require_no_delegatecall()
        if self.pq_verifier is None:
            raise AdapterRevert("PqVerifierNotConfigured")
        if not self.pq_verifier_has_code or self.pq_verifier_is_eip7702:
            raise AdapterRevert("PqVerifierCodehashMismatch")
        if expected_epoch != self.current_intent_epoch:
            raise AdapterRevert("EpochMismatch")
        if self.block_timestamp > deadline:
            raise AdapterRevert("AuthorizationExpired")
        if pq_nonce in self.used_pq_nonces:
            raise AdapterRevert("PqNonceAlreadyUsed")
        if keccak256(pq_public_key) != self.pq_root_key_hash:
            raise AdapterRevert("InvalidPqRootKey")
        if self.pq_verifier(pq_public_key, digest, pq_signature) != ERC7913_ID:
            raise AdapterRevert("InvalidPqSignature")
        self.used_pq_nonces.add(pq_nonce)

    def bump_intent_epoch_with_pq_proof(
        self,
        *,
        expected_epoch: int,
        deadline: int,
        pq_nonce: int,
        pq_public_key: bytes,
        pq_signature: bytes,
    ) -> int:
        digest = self.compute_pq_bump_epoch_digest(expected_epoch, deadline, pq_nonce)
        self._verify_and_consume_pq_proof(
            expected_epoch=expected_epoch,
            deadline=deadline,
            pq_nonce=pq_nonce,
            digest=digest,
            pq_public_key=pq_public_key,
            pq_signature=pq_signature,
        )
        self.current_intent_epoch += 1
        self.session_key_generation += 1
        self.local_quarantine_paused = True
        self.pq_quarantine_locked = True
        return self.current_intent_epoch

    def unpause_with_pq_proof(
        self,
        *,
        expected_epoch: int,
        deadline: int,
        pq_nonce: int,
        pq_public_key: bytes,
        pq_signature: bytes,
    ) -> None:
        digest = self.compute_pq_unpause_digest(expected_epoch, deadline, pq_nonce)
        self._verify_and_consume_pq_proof(
            expected_epoch=expected_epoch,
            deadline=deadline,
            pq_nonce=pq_nonce,
            digest=digest,
            pq_public_key=pq_public_key,
            pq_signature=pq_signature,
        )
        self.local_quarantine_paused = False
        self.pq_quarantine_locked = False

    def is_valid_signature(self, msg_hash: bytes, signature: bytes) -> bytes:
        if _norm_addr(self.execution_address) != self.adapter_address or self.paused_by_quarantine():
            return INVALID_SIGNATURE
        if len(msg_hash) != 32 or len(signature) != SIGNATURE_PAYLOAD_LENGTH:
            return INVALID_SIGNATURE

        try:
            order, r, s, v = decode_intent_signature(signature)
        except ValueError:
            return INVALID_SIGNATURE
        if order.chain_id != self.chain_id:
            return INVALID_SIGNATURE
        if order.intent_epoch != self.current_intent_epoch:
            return INVALID_SIGNATURE
        if self.block_timestamp > order.deadline:
            return INVALID_SIGNATURE
        if not self.allowed_settlements.get(_norm_addr(order.settlement_contract), False):
            return INVALID_SIGNATURE

        receiver = _norm_addr(order.receiver)
        if receiver == ZERO_ADDR or (
            receiver != self.account and not self.allowed_receivers.get(receiver, False)
        ):
            return INVALID_SIGNATURE

        key = _norm_addr(order.session_key)
        if (
            key in (ZERO_ADDR, self.account, self.pq_escape_authority)
            or self.revoked_session_keys.get(key, False)
        ):
            return INVALID_SIGNATURE
        key_info = self.session_keys.get(self.session_key_generation, {}).get(key)
        if (
            key_info is None
            or not key_info.active
            or self.block_timestamp > key_info.valid_until
            or order.deadline > key_info.valid_until
        ):
            return INVALID_SIGNATURE

        bound = self.pair_bounds.get(self.pair_key(order.sell_token, order.buy_token))
        if bound is None or not bound.enabled:
            return INVALID_SIGNATURE
        if order.max_sell_amount == 0 or order.max_sell_amount > bound.max_sell_amount:
            return INVALID_SIGNATURE
        if order.min_buy_amount < bound.min_buy_amount:
            return INVALID_SIGNATURE
        if bound.max_session_expiry != 0 and order.deadline > bound.max_session_expiry:
            return INVALID_SIGNATURE
        if bound.min_rate_wad != 0:
            if order.min_buy_amount > ((1 << 256) - 1) // 10**18:
                return INVALID_SIGNATURE
            if (order.min_buy_amount * 10**18) // order.max_sell_amount < bound.min_rate_wad:
                return INVALID_SIGNATURE
        token_cap = self.max_sell_per_token.get(_norm_addr(order.sell_token), 0)
        if token_cap != 0 and order.max_sell_amount > token_cap:
            return INVALID_SIGNATURE

        expected_digest = self.compute_intent_digest(order)
        if msg_hash != expected_digest:
            return INVALID_SIGNATURE

        recovered = ecrecover_strict(expected_digest, v, r, s)
        if recovered is None or recovered != key:
            return INVALID_SIGNATURE
        return MAGIC_VALUE

    def estimate_is_valid_signature_gas(self) -> int:
        """Conservative cold-access EVM gas budget for isValidSignature (Prague/Osaka)."""
        sload_cold = 2_100
        # Packed slot 0 (pause + epoch + migrationGuard), agentGuardHook, settlement,
        # activeSessionKey, revokedSessionKey, 4-slot PairBound, maxSellPerToken = 10 cold SLOADs
        storage_gas = 10 * sload_cold
        staticcall_guards = 0
        if self.migration_guard is not None:
            staticcall_guards += 2_600 + 2_100 + 300
        if self.agent_guard_hook is not None:
            staticcall_guards += 2_600 + 2_100 + 300
        ecrecover_gas = 3_000
        hashing_and_decode_gas = 2_500
        return storage_gas + staticcall_guards + ecrecover_gas + hashing_and_decode_gas


# -----------------------------------------------------------------------------
# Solc Discovery Helper (env SOLC / SOLC_BIN or PATH; zero hardcoded paths)
# -----------------------------------------------------------------------------


def resolve_solc_binary() -> str | None:
    for env_var in ("SOLC", "SOLC_BIN"):
        candidate = os.environ.get(env_var)
        if candidate and Path(candidate).is_file():
            return candidate
    return shutil.which("solc")


def _parse_solc_hashes(stdout: str, contract_name: str) -> dict[str, str]:
    section_re = re.compile(rf"======= .*:{re.escape(contract_name)} =======")
    lines = stdout.splitlines()
    in_section = False
    in_hashes = False
    hashes: dict[str, str] = {}
    for line in lines:
        if section_re.match(line.strip()):
            in_section = True
            in_hashes = False
            continue
        if in_section and line.startswith("======= "):
            break
        if in_section and line.strip() == "Function signatures:":
            in_hashes = True
            continue
        if in_hashes:
            match = re.match(r"^\s*([0-9a-fA-F]{8}):\s*(.+?)\s*$", line)
            if match:
                hashes[match.group(2)] = match.group(1).lower()
            elif line.strip() == "":
                in_hashes = False
    return hashes


# -----------------------------------------------------------------------------
# Test Suite (18 deterministic tests)
# -----------------------------------------------------------------------------


class TestKitFDexIntentPqSession(unittest.TestCase):
    ACCOUNT = "0x1111111111111111111111111111111111111111"
    PQ_ESCAPE = "0x2222222222222222222222222222222222222222"
    ADAPTER = "0x3333333333333333333333333333333333333333"
    COW_SETTLEMENT = "0x9008d19f58aabd9ed0d60971565aa8510560ab41"
    UNISWAPX_REACTOR = "0x6000da47483062a0d734ba3dc7576ce6a0b645c4"
    ONEINCH_LOP = "0x111111125421ca6dc452d289314280a0f8842a65"
    USDC = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
    WETH = "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2"
    WBTC = "0x2260fac5e5542a773aa44fbcfedf7c193bc2c599"

    def setUp(self) -> None:
        self.pq_root_pk = b"GLAUX-SLH-DSA-SHA2-128S-ROOT-PK-32B"[:32]
        self.pq_root_key_hash = keccak256(self.pq_root_pk)
        self.session_priv = (int.from_bytes(keccak256(b"kit-f-session-seed-1"), "big") % (SECP256K1_N - 1)) + 1
        self.session_addr = derive_address(self.session_priv)
        self.session_mat_hash = keccak256(b"session-material-1")

        self.other_priv = (int.from_bytes(keccak256(b"kit-f-session-seed-2"), "big") % (SECP256K1_N - 1)) + 1
        self.other_addr = derive_address(self.other_priv)
        self.other_mat_hash = keccak256(b"session-material-2")

        def mock_pq_verifier(pk: bytes, digest: bytes, sig: bytes) -> bytes:
            expected = keccak256(b"MOCK-PQ-SIG-V1" + pk + digest)
            return ERC7913_ID if sig == expected else INVALID_SIGNATURE

        self.adapter = GlauxIntent1271SessionAdapterRef(
            adapter_address=self.ADAPTER,
            account=self.ACCOUNT,
            pq_escape_authority=self.PQ_ESCAPE,
            pq_root_key_hash=self.pq_root_key_hash,
            chain_id=1,
            block_timestamp=1_800_000_000,
            pq_verifier=mock_pq_verifier,
        )
        self.adapter.register_session_key(
            self.ACCOUNT,
            self.session_addr,
            self.session_mat_hash,
            valid_until=1_800_050_000,
        )
        self.adapter.set_settlement_allowed(self.ACCOUNT, self.COW_SETTLEMENT, True)
        self.adapter.set_pair_bound(
            self.ACCOUNT,
            self.USDC,
            self.WETH,
            PairBound(
                enabled=True,
                max_session_expiry=1_800_010_000,
                max_sell_amount=10_000 * 10**6,  # 10,000 USDC
                min_buy_amount=2 * 10**18,       # 2 WETH floor
                min_rate_wad=25 * 10**25,        # >= 0.00025 WETH per 1 USDC (18-dec / 6-dec * 1e18)
            ),
        )

    def _make_valid_order(self, **overrides: object) -> IntentOrder:
        base = IntentOrder(
            chain_id=1,
            settlement_contract=self.COW_SETTLEMENT,
            sell_token=self.USDC,
            buy_token=self.WETH,
            receiver=self.ACCOUNT,
            max_sell_amount=10_000 * 10**6,
            min_buy_amount=3 * 10**18,
            deadline=1_800_003_600,
            intent_epoch=self.adapter.current_intent_epoch,
            nonce=1,
            session_key=self.session_addr,
        )
        return replace(base, **overrides)  # type: ignore[arg-type]

    def _sign_order(self, order: IntentOrder, priv: int | None = None) -> tuple[bytes, bytes, int, int, int]:
        digest = self.adapter.compute_intent_digest(order)
        r, s, v = sign_secp256k1(self.session_priv if priv is None else priv, digest)
        return digest, encode_intent_signature(order, r, s, v), r, s, v

    def test_01_solc_standalone_compile_zero_warnings(self) -> None:
        solc = resolve_solc_binary()
        if solc is None:
            self.skipTest("solc binary not found on PATH; set SOLC or SOLC_BIN")
        proc = subprocess.run(
            [
                solc,
                "--optimize",
                "--optimize-runs",
                "10000",
                "--evm-version",
                "prague",
                "--metadata-hash",
                "none",
                "--bin",
                "--bin-runtime",
                "--abi",
                "--hashes",
                str(CONTRACT_PATH),
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"solc failed:\n{proc.stderr}")
        self.assertEqual(proc.stderr.strip(), "", f"expected zero solc warnings, got:\n{proc.stderr}")

        # Extract runtime bytecode size of GlauxIntent1271SessionAdapter and check EIP-170 (< 24576 B)
        m_rt = re.search(
            r"======= .*?:GlauxIntent1271SessionAdapter =======.*?Binary of the runtime part:\s*([0-9a-fA-F]+)",
            proc.stdout,
            re.DOTALL,
        )
        self.assertIsNotNone(m_rt, "runtime bytecode not found in solc output")
        runtime_bytes = len(m_rt.group(1)) // 2  # type: ignore[union-attr]
        self.assertGreater(runtime_bytes, 500)
        self.assertLessEqual(runtime_bytes, 24_576, "runtime bytecode exceeds EIP-170 limit")

        m_abi = re.search(
            r"======= .*?:GlauxIntent1271SessionAdapter =======.*?Contract JSON ABI\s*(\[.*?\])\s*(?:=======|\Z)",
            proc.stdout,
            re.DOTALL,
        )
        self.assertIsNotNone(m_abi, "ABI JSON not found in solc output")
        abi = json.loads(m_abi.group(1))  # type: ignore[union-attr]
        fn_names = {entry["name"] for entry in abi if entry.get("type") == "function"}
        for expected_fn in (
            "isValidSignature",
            "bumpIntentEpoch",
            "bumpIntentEpochWithPqProof",
            "unpauseWithPqProof",
            "pausedByQuarantine",
            "supportsInterface",
            "registerSessionKey",
            "setReceiverAllowed",
            "setMaxSessionDuration",
            "sessionKeyGeneration",
            "pqQuarantineLocked",
            "setAgentGuardHook",
            "setMigrationGuard",
        ):
            self.assertIn(expected_fn, fn_names)

    def test_02_erc165_and_erc1271_selectors_match_solc(self) -> None:
        # Known Ethereum Keccak-256 vectors (empty + 135/271-byte rate-boundary padding)
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            keccak256(b"A" * 135).hex(),
            "5d661f2d3aaf313834b69b2948a73a0ed39cb03726e7c29374a411d8d5d4e71a",
        )
        self.assertEqual(
            keccak256(b"B" * 271).hex(),
            "97d61f155172187c3505ab0ad9319898f4bcadc9535053ab6d321c21b379df71",
        )
        self.assertEqual(selector4("isValidSignature(bytes32,bytes)"), MAGIC_VALUE)
        self.assertEqual(selector4("supportsInterface(bytes4)"), ERC165_ID)
        self.assertEqual(selector4("verify(bytes,bytes32,bytes)"), ERC7913_ID)

        # Exact ERC-165 XOR for IAgentGuardHook == 0x15666e5c
        agent_guard_sigs = (
            "reserveExecutionBudget(address,address,uint256,uint256)",
            "commitExecutionBudget(bytes32,uint256)",
            "rollbackExecutionBudget(bytes32)",
            "freezeAllFragments(uint256,bytes)",
            "revokeFragment(uint256,uint256,bytes)",
            "isGlobalFrozen()",
            "isFragmentRevoked(uint256)",
        )
        xor_id = 0
        for sig in agent_guard_sigs:
            xor_id ^= int.from_bytes(selector4(sig), "big")
        self.assertEqual(xor_id.to_bytes(4, "big"), AGENT_GUARD_HOOK_ID)

        self.assertTrue(self.adapter.supports_interface(ERC165_ID))
        self.assertTrue(self.adapter.supports_interface(MAGIC_VALUE))
        self.assertFalse(self.adapter.supports_interface(INVALID_SIGNATURE))

        solc = resolve_solc_binary()
        if solc is not None:
            proc = subprocess.run(
                [solc, "--hashes", str(CONTRACT_PATH)],
                capture_output=True,
                text=True,
                check=True,
            )
            adapter_hashes = _parse_solc_hashes(proc.stdout, "GlauxIntent1271SessionAdapter")
            self.assertEqual(adapter_hashes["isValidSignature(bytes32,bytes)"], "1626ba7e")
            self.assertEqual(adapter_hashes["supportsInterface(bytes4)"], "01ffc9a7")
            self.assertEqual(
                adapter_hashes["bumpIntentEpoch()"],
                selector4("bumpIntentEpoch()").hex(),
            )
            self.assertEqual(
                adapter_hashes["pausedByQuarantine()"],
                selector4("pausedByQuarantine()").hex(),
            )
            hook_hashes = _parse_solc_hashes(proc.stdout, "IAgentGuardHook")
            solc_xor = 0
            for sel_hex in hook_hashes.values():
                solc_xor ^= int(sel_hex, 16)
            self.assertEqual(f"{solc_xor:08x}", "15666e5c")

    def test_03_valid_intent_order_accepted_and_gas_under_45k(self) -> None:
        order = self._make_valid_order()
        digest, sig, _r, _s, _v = self._sign_order(order)
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), MAGIC_VALUE)

        # Gas model with no external guards vs both external guards stays well below 45k & 150k cap
        base_gas = self.adapter.estimate_is_valid_signature_gas()
        self.assertLess(base_gas, 30_000)

        self.adapter.set_migration_guard(self.ACCOUNT, MockMigrationGuard(state=0))
        self.adapter.set_agent_guard_hook(self.ACCOUNT, MockAgentGuardHook(global_frozen=False))
        guarded_gas = self.adapter.estimate_is_valid_signature_gas()
        self.assertLess(guarded_gas, 45_000)
        self.assertLess(guarded_gas, 150_000)
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), MAGIC_VALUE)

    def test_04_expired_deadline_rejected(self) -> None:
        order = self._make_valid_order(deadline=1_800_001_000)
        digest, sig, *_ = self._sign_order(order)

        # Inclusive boundary: block.timestamp == deadline is valid
        self.adapter.block_timestamp = 1_800_001_000
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), MAGIC_VALUE)

        # 1 second past deadline -> rejected
        self.adapter.block_timestamp = 1_800_001_001
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), INVALID_SIGNATURE)

    def test_05_unlisted_settlement_contract_rejected(self) -> None:
        bad_order = self._make_valid_order(settlement_contract=self.UNISWAPX_REACTOR)
        digest, sig, *_ = self._sign_order(bad_order)
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), INVALID_SIGNATURE)

        # Allowlisting enables it; removing invalidates it immediately
        self.adapter.set_settlement_allowed(self.ACCOUNT, self.UNISWAPX_REACTOR, True)
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), MAGIC_VALUE)
        self.adapter.set_settlement_allowed(self.ACCOUNT, self.UNISWAPX_REACTOR, False)
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), INVALID_SIGNATURE)

    def test_06_wrong_chain_id_cross_chain_replay_rejected(self) -> None:
        order_mainnet = self._make_valid_order(chain_id=1)
        digest_mainnet, sig_mainnet, *_ = self._sign_order(order_mainnet)
        self.assertEqual(self.adapter.is_valid_signature(digest_mainnet, sig_mainnet), MAGIC_VALUE)

        # Replay exact mainnet signature on Base (chainId 8453) -> rejected
        self.adapter.chain_id = 8453
        self.assertEqual(self.adapter.is_valid_signature(digest_mainnet, sig_mainnet), INVALID_SIGNATURE)

        # Even if order.chainId is forged to 8453 with mainnet digest, domainSeparator mismatch rejects it
        order_base_field = replace(order_mainnet, chain_id=8453)
        r, s, v = sign_secp256k1(self.session_priv, digest_mainnet)
        forged_sig = encode_intent_signature(order_base_field, r, s, v)
        self.assertEqual(self.adapter.is_valid_signature(digest_mainnet, forged_sig), INVALID_SIGNATURE)

    def test_07_max_sell_amount_cap_violation_rejected(self) -> None:
        # Exceeds pair bound (10,000 USDC)
        over_pair = self._make_valid_order(max_sell_amount=10_000 * 10**6 + 1, min_buy_amount=4 * 10**18)
        d1, s1, *_ = self._sign_order(over_pair)
        self.assertEqual(self.adapter.is_valid_signature(d1, s1), INVALID_SIGNATURE)

        # Zero sell amount rejected
        zero_sell = self._make_valid_order(max_sell_amount=0)
        d2, s2, *_ = self._sign_order(zero_sell)
        self.assertEqual(self.adapter.is_valid_signature(d2, s2), INVALID_SIGNATURE)

        # Global per-token cap tighter than pair bound rejects order
        self.adapter.set_max_sell_per_token(self.ACCOUNT, self.USDC, 5_000 * 10**6)
        over_token = self._make_valid_order(max_sell_amount=6_000 * 10**6, min_buy_amount=2 * 10**18)
        d3, s3, *_ = self._sign_order(over_token)
        self.assertEqual(self.adapter.is_valid_signature(d3, s3), INVALID_SIGNATURE)

    def test_08_min_buy_amount_and_slippage_rate_violation_rejected(self) -> None:
        # Below absolute minBuyAmount floor (2 WETH)
        below_floor = self._make_valid_order(max_sell_amount=5_000 * 10**6, min_buy_amount=2 * 10**18 - 1)
        d1, s1, *_ = self._sign_order(below_floor)
        self.assertEqual(self.adapter.is_valid_signature(d1, s1), INVALID_SIGNATURE)

        # Meets absolute 2 WETH floor, but sells 10,000 USDC -> rate 0.00020 < minRateWad 0.00025
        bad_slippage = self._make_valid_order(max_sell_amount=10_000 * 10**6, min_buy_amount=2 * 10**18)
        d2, s2, *_ = self._sign_order(bad_slippage)
        self.assertEqual(self.adapter.is_valid_signature(d2, s2), INVALID_SIGNATURE)

        # Selling 8,000 USDC for 2 WETH hits exact 0.00025 rate -> valid
        exact_rate = self._make_valid_order(max_sell_amount=8_000 * 10**6, min_buy_amount=2 * 10**18)
        d3, s3, *_ = self._sign_order(exact_rate)
        self.assertEqual(self.adapter.is_valid_signature(d3, s3), MAGIC_VALUE)

    def test_09_malleable_high_s_and_invalid_v_rejected(self) -> None:
        order = self._make_valid_order()
        digest, _sig, r, s, v = self._sign_order(order)
        self.assertLessEqual(s, SECP256K1_HALF_N)

        # Construct malleable high-s counterpart (r, N - s, 55 - v)
        high_s = SECP256K1_N - s
        flipped_v = 28 if v == 27 else 27
        self.assertGreater(high_s, SECP256K1_HALF_N)
        malleable_sig = encode_intent_signature(order, r, high_s, flipped_v)
        self.assertEqual(self.adapter.is_valid_signature(digest, malleable_sig), INVALID_SIGNATURE)

        # Invalid v values and zero r / zero s
        for bad_v in (0, 1, 26, 29, 255):
            self.assertEqual(
                self.adapter.is_valid_signature(digest, encode_intent_signature(order, r, s, bad_v)),
                INVALID_SIGNATURE,
            )
        self.assertEqual(
            self.adapter.is_valid_signature(digest, encode_intent_signature(order, 0, s, v)),
            INVALID_SIGNATURE,
        )
        self.assertEqual(
            self.adapter.is_valid_signature(digest, encode_intent_signature(order, r, 0, v)),
            INVALID_SIGNATURE,
        )

    def test_10_digest_mismatch_and_malformed_signature_length_rejected(self) -> None:
        order = self._make_valid_order()
        digest, sig, *_ = self._sign_order(order)

        # 1-bit flip in passed hash
        tampered_hash = bytes([digest[0] ^ 0x01]) + digest[1:]
        self.assertEqual(self.adapter.is_valid_signature(tampered_hash, sig), INVALID_SIGNATURE)

        # Truncated and oversized signature payloads return 0xffffffff cleanly
        self.assertEqual(self.adapter.is_valid_signature(digest, sig[:-1]), INVALID_SIGNATURE)
        self.assertEqual(self.adapter.is_valid_signature(digest, sig + b"\x00"), INVALID_SIGNATURE)
        self.assertEqual(self.adapter.is_valid_signature(digest, b""), INVALID_SIGNATURE)

    def test_11_pq_bump_intent_epoch_invalidates_all_active_intents_o1(self) -> None:
        self.adapter.set_settlement_allowed(self.ACCOUNT, self.UNISWAPX_REACTOR, True)
        self.adapter.set_settlement_allowed(self.ACCOUNT, self.ONEINCH_LOP, True)
        self.adapter.set_pair_bound(
            self.ACCOUNT,
            self.USDC,
            self.WBTC,
            PairBound(enabled=True, max_session_expiry=0, max_sell_amount=5_000 * 10**6, min_buy_amount=5 * 10**6),
        )

        orders = [
            self._make_valid_order(settlement_contract=self.COW_SETTLEMENT),
            self._make_valid_order(settlement_contract=self.UNISWAPX_REACTOR, max_sell_amount=8_000 * 10**6),
            self._make_valid_order(
                settlement_contract=self.ONEINCH_LOP,
                buy_token=self.WBTC,
                max_sell_amount=4_000 * 10**6,
                min_buy_amount=6 * 10**6,
            ),
        ]
        signed = [self._sign_order(o) for o in orders]
        for digest, sig, *_ in signed:
            self.assertEqual(self.adapter.is_valid_signature(digest, sig), MAGIC_VALUE)

        # Random caller cannot bump epoch
        with self.assertRaises(AdapterRevert):
            self.adapter.bump_intent_epoch(self.session_addr)

        # 1-tx PQ-authorized kill-switch invalidates all 3 intents AND old session keys in O(1),
        # and latches pqQuarantineLocked when triggered by pqEscapeAuthority.
        new_epoch = self.adapter.bump_intent_epoch(self.PQ_ESCAPE)
        self.assertEqual(new_epoch, 2)
        self.assertEqual(self.adapter.session_key_generation, 2)
        self.assertTrue(self.adapter.local_quarantine_paused)
        self.assertTrue(self.adapter.pq_quarantine_locked)
        for digest, sig, *_ in signed:
            self.assertEqual(self.adapter.is_valid_signature(digest, sig), INVALID_SIGNATURE)

        # Compromised old session key CANNOT re-sign under epoch 2 even after unpause!
        unpause_deadline = self.adapter.block_timestamp + 300
        unpause_digest = self.adapter.compute_pq_unpause_digest(2, unpause_deadline, 9001)
        unpause_sig = keccak256(b"MOCK-PQ-SIG-V1" + self.pq_root_pk + unpause_digest)
        self.adapter.unpause_with_pq_proof(
            expected_epoch=2,
            deadline=unpause_deadline,
            pq_nonce=9001,
            pq_public_key=self.pq_root_pk,
            pq_signature=unpause_sig,
        )
        old_key_epoch2 = self._make_valid_order(intent_epoch=2, session_key=self.session_addr)
        d_old, s_old, *_ = self._sign_order(old_key_epoch2, priv=self.session_priv)
        self.assertEqual(self.adapter.is_valid_signature(d_old, s_old), INVALID_SIGNATURE)

        # Newly registered key in generation 2 succeeds on epoch 2
        self.adapter.register_session_key(
            self.ACCOUNT, self.other_addr, self.other_mat_hash, valid_until=1_800_050_000
        )
        order_epoch2 = self._make_valid_order(intent_epoch=2, session_key=self.other_addr)
        d_new, s_new, *_ = self._sign_order(order_epoch2, priv=self.other_priv)
        self.assertEqual(self.adapter.is_valid_signature(d_new, s_new), MAGIC_VALUE)

    def test_12_pq_proof_bump_epoch_single_use_anti_replay(self) -> None:
        order = self._make_valid_order()
        d_ord, s_ord, *_ = self._sign_order(order)
        self.assertEqual(self.adapter.is_valid_signature(d_ord, s_ord), MAGIC_VALUE)

        deadline = self.adapter.block_timestamp + 300
        pq_nonce = 77
        bump_digest = self.adapter.compute_pq_bump_epoch_digest(1, deadline, pq_nonce)
        pq_sig = keccak256(b"MOCK-PQ-SIG-V1" + self.pq_root_pk + bump_digest)

        # Wrong PQ public key fails pqRootKeyHash binding
        with self.assertRaises(AdapterRevert):
            self.adapter.bump_intent_epoch_with_pq_proof(
                expected_epoch=1,
                deadline=deadline,
                pq_nonce=pq_nonce,
                pq_public_key=b"WRONG-PQ-KEY-32-BYTES-0000000000",
                pq_signature=pq_sig,
            )

        # Valid PQ proof atomically bumps epoch + sessionKeyGeneration and latches pqQuarantineLocked
        new_epoch = self.adapter.bump_intent_epoch_with_pq_proof(
            expected_epoch=1,
            deadline=deadline,
            pq_nonce=pq_nonce,
            pq_public_key=self.pq_root_pk,
            pq_signature=pq_sig,
        )
        self.assertEqual(new_epoch, 2)
        self.assertEqual(self.adapter.session_key_generation, 2)
        self.assertTrue(self.adapter.local_quarantine_paused)
        self.assertTrue(self.adapter.pq_quarantine_locked)
        self.assertEqual(self.adapter.is_valid_signature(d_ord, s_ord), INVALID_SIGNATURE)

        # Classical account CANNOT clear pqQuarantineLocked without a PQ proof
        with self.assertRaises(AdapterRevert):
            self.adapter.set_local_quarantine_paused(self.ACCOUNT, False)

        # Compromised session key cannot re-sign under epoch 2 even after PQ-authenticated unpause
        unpause_digest = self.adapter.compute_pq_unpause_digest(2, deadline, pq_nonce + 1)
        unpause_sig = keccak256(b"MOCK-PQ-SIG-V1" + self.pq_root_pk + unpause_digest)
        self.adapter.unpause_with_pq_proof(
            expected_epoch=2,
            deadline=deadline,
            pq_nonce=pq_nonce + 1,
            pq_public_key=self.pq_root_pk,
            pq_signature=unpause_sig,
        )
        self.assertFalse(self.adapter.local_quarantine_paused)
        self.assertFalse(self.adapter.pq_quarantine_locked)
        compromised_epoch2 = self._make_valid_order(intent_epoch=2)
        d_comp, s_comp, *_ = self._sign_order(compromised_epoch2)
        self.assertEqual(self.adapter.is_valid_signature(d_comp, s_comp), INVALID_SIGNATURE)

        # Replaying the exact same pq_nonce fails even for updated epoch digest
        bump_digest_2 = self.adapter.compute_pq_bump_epoch_digest(2, deadline, pq_nonce)
        pq_sig_2 = keccak256(b"MOCK-PQ-SIG-V1" + self.pq_root_pk + bump_digest_2)
        with self.assertRaises(AdapterRevert):
            self.adapter.bump_intent_epoch_with_pq_proof(
                expected_epoch=2,
                deadline=deadline,
                pq_nonce=pq_nonce,
                pq_public_key=self.pq_root_pk,
                pq_signature=pq_sig_2,
            )

    def test_13_paused_by_quarantine_local_canarymesh_and_agentguard(self) -> None:
        order = self._make_valid_order()
        digest, sig, *_ = self._sign_order(order)
        self.assertFalse(self.adapter.paused_by_quarantine())
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), MAGIC_VALUE)

        # (a) Local quarantine pause by account can be unpaused by account;
        # pause latched by PQ escape sets pqQuarantineLocked so account cannot unpause without PQ proof
        self.adapter.set_local_quarantine_paused(self.ACCOUNT, True)
        self.assertTrue(self.adapter.paused_by_quarantine())
        self.assertFalse(self.adapter.pq_quarantine_locked)
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), INVALID_SIGNATURE)
        self.adapter.set_local_quarantine_paused(self.ACCOUNT, False)
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), MAGIC_VALUE)

        self.adapter.set_local_quarantine_paused(self.PQ_ESCAPE, True)
        self.assertTrue(self.adapter.paused_by_quarantine())
        self.assertTrue(self.adapter.pq_quarantine_locked)
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), INVALID_SIGNATURE)
        with self.assertRaises(AdapterRevert):
            self.adapter.set_local_quarantine_paused(self.PQ_ESCAPE, False)
        with self.assertRaises(AdapterRevert):
            self.adapter.set_local_quarantine_paused(self.ACCOUNT, False)
        up_deadline = self.adapter.block_timestamp + 300
        up_digest = self.adapter.compute_pq_unpause_digest(1, up_deadline, 4242)
        up_sig = keccak256(b"MOCK-PQ-SIG-V1" + self.pq_root_pk + up_digest)
        self.adapter.unpause_with_pq_proof(
            expected_epoch=1,
            deadline=up_deadline,
            pq_nonce=4242,
            pq_public_key=self.pq_root_pk,
            pq_signature=up_sig,
        )
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), MAGIC_VALUE)

        # (b) 04-canarymesh SOFT_QUARANTINE (1), PQ_ONLY (2), and reverting guard (fail-closed)
        mg = MockMigrationGuard(state=1)
        self.adapter.set_migration_guard(self.ACCOUNT, mg)
        self.assertTrue(self.adapter.paused_by_quarantine())
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), INVALID_SIGNATURE)
        mg.state = 2
        self.assertTrue(self.adapter.paused_by_quarantine())
        mg.state = 0
        mg.should_revert = True
        self.assertTrue(self.adapter.paused_by_quarantine())
        mg.should_revert = False
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), MAGIC_VALUE)

        # (c) 03-erc-agentguard (0x15666e5c) global freeze and reverting hook (fail-closed)
        ag = MockAgentGuardHook(global_frozen=True)
        self.adapter.set_agent_guard_hook(self.ACCOUNT, ag)
        self.assertTrue(self.adapter.paused_by_quarantine())
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), INVALID_SIGNATURE)
        ag.global_frozen = False
        ag.should_revert = True
        self.assertTrue(self.adapter.paused_by_quarantine())
        ag.should_revert = False
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), MAGIC_VALUE)

    def test_14_non_reusable_pq_root_key_and_revoked_session_key_guard(self) -> None:
        # Cannot register PQ root key material hash as classical session key
        with self.assertRaises(AdapterRevert):
            self.adapter.register_session_key(self.ACCOUNT, self.other_addr, self.pq_root_key_hash)

        # Cannot register account or pqEscapeAuthority addresses as classical session keys
        with self.assertRaises(AdapterRevert):
            self.adapter.register_session_key(self.ACCOUNT, self.ACCOUNT, self.other_mat_hash)
        with self.assertRaises(AdapterRevert):
            self.adapter.register_session_key(self.ACCOUNT, self.PQ_ESCAPE, self.other_mat_hash)

        # Cannot register an address whose abi.encode(addr) or packed hash equals pqRootKeyHash
        derived_root_adapter = GlauxIntent1271SessionAdapterRef(
            adapter_address=self.ADAPTER,
            account=self.ACCOUNT,
            pq_escape_authority=self.PQ_ESCAPE,
            pq_root_key_hash=keccak256(_enc_addr(self.other_addr)),
        )
        with self.assertRaises(AdapterRevert):
            derived_root_adapter.register_session_key(self.ACCOUNT, self.other_addr, self.other_mat_hash)

        # Revoked session key cannot sign and cannot be re-registered
        order = self._make_valid_order()
        digest, sig, *_ = self._sign_order(order)
        self.adapter.revoke_session_key(self.PQ_ESCAPE, self.session_addr)
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), INVALID_SIGNATURE)
        with self.assertRaises(AdapterRevert):
            self.adapter.register_session_key(
            self.ACCOUNT,
            self.session_addr,
            self.session_mat_hash,
            valid_until=1_800_050_000,
        )

    def test_15_agent_guard_hook_erc165_binding_and_pair_expiry(self) -> None:
        # Non-conforming hook lacking ERC-165 0x15666e5c is rejected
        bad_hook = MockAgentGuardHook(supports_agent_guard_id=False)
        with self.assertRaises(AdapterRevert):
            self.adapter.set_agent_guard_hook(self.ACCOUNT, bad_hook)

        # Order deadline exceeding pair's maxSessionExpiry (1_800_010_000) is rejected even if not yet expired
        too_far = self._make_valid_order(deadline=1_800_010_001)
        digest, sig, *_ = self._sign_order(too_far)
        self.assertEqual(self.adapter.is_valid_signature(digest, sig), INVALID_SIGNATURE)

    def test_16_signer_mismatch_and_canonical_448b_encoding(self) -> None:
        self.adapter.register_session_key(
            self.ACCOUNT, self.other_addr, self.other_mat_hash, valid_until=1_800_050_000
        )
        # Order claims session_addr, but signed by other_priv (another active session key) -> rejected
        order = self._make_valid_order(session_key=self.session_addr)
        digest, wrong_signer_sig, *_ = self._sign_order(order, priv=self.other_priv)
        self.assertEqual(len(wrong_signer_sig), SIGNATURE_PAYLOAD_LENGTH)
        self.assertEqual(self.adapter.is_valid_signature(digest, wrong_signer_sig), INVALID_SIGNATURE)

        # Round-trip decode preserves every IntentOrder field identically
        decoded_order, r, s, v = decode_intent_signature(wrong_signer_sig)
        self.assertEqual(decoded_order, order)
        self.assertIn(v, (27, 28))
        self.assertGreater(r, 0)
        self.assertLessEqual(s, SECP256K1_HALF_N)

    def test_17_dirty_abi_padding_returns_invalid_without_revert(self) -> None:
        order = self._make_valid_order()
        digest, valid_sig, *_ = self._sign_order(order)
        self.assertEqual(self.adapter.is_valid_signature(digest, valid_sig), MAGIC_VALUE)

        # Flipping any high padding bit in narrow words (address words 1,2,3,4,10; uint64 words 7,8; uint8 word 13)
        # MUST return INVALID_SIGNATURE (0xffffffff) cleanly without raising/reverting or malleable acceptance.
        narrow_dirty_offsets = (
            (1, 0),   # settlementContract upper byte 0
            (1, 11),  # settlementContract upper byte 11
            (2, 0),   # sellToken upper byte 0
            (3, 11),  # buyToken upper byte 11
            (4, 11),  # receiver upper byte 11
            (7, 23),  # deadline upper byte 23 (bit 64)
            (8, 23),  # intentEpoch upper byte 23 (bit 64)
            (10, 11), # sessionKey upper byte 11
            (13, 30), # v upper byte 30 (bit 8)
        )
        for word_idx, byte_in_word in narrow_dirty_offsets:
            mutated = bytearray(valid_sig)
            mutated[word_idx * 32 + byte_in_word] ^= 0x01
            self.assertEqual(
                self.adapter.is_valid_signature(digest, bytes(mutated)),
                INVALID_SIGNATURE,
                f"dirty high bit at word {word_idx}, byte {byte_in_word} was not rejected cleanly",
            )

        # Out-of-range r >= SECP256K1_N returns INVALID_SIGNATURE cleanly
        _d, _s, _r, s, v = self._sign_order(order)
        r_ge_n_sig = encode_intent_signature(order, SECP256K1_N, s, v)
        self.assertEqual(self.adapter.is_valid_signature(digest, r_ge_n_sig), INVALID_SIGNATURE)

        # Verify in solc assembly that reverting struct ABI decoder is absent from runtime code
        solc = resolve_solc_binary()
        if solc is not None:
            proc = subprocess.run(
                [solc, "--evm-version", "prague", "--asm", str(CONTRACT_PATH)],
                capture_output=True,
                text=True,
                check=True,
            )
            self.assertNotIn("abi_decode_tuple_t_struct$_IntentOrder", proc.stdout)

    def test_18_delegatecall_eip7702_and_malformed_guard_fail_closed(self) -> None:
        order = self._make_valid_order()
        digest, valid_sig, *_ = self._sign_order(order)
        self.assertEqual(self.adapter.is_valid_signature(digest, valid_sig), MAGIC_VALUE)

        # (a) DELEGATECALL context (address(this) != SELF) fails closed in views and reverts on mutations
        self.adapter.execution_address = self.ACCOUNT
        self.assertTrue(self.adapter.paused_by_quarantine())
        self.assertEqual(self.adapter.is_valid_signature(digest, valid_sig), INVALID_SIGNATURE)
        with self.assertRaises(AdapterRevert):
            self.adapter.bump_intent_epoch(self.ACCOUNT)
        with self.assertRaises(AdapterRevert):
            self.adapter.set_local_quarantine_paused(self.ACCOUNT, True)
        self.adapter.execution_address = self.ADAPTER
        self.assertEqual(self.adapter.is_valid_signature(digest, valid_sig), MAGIC_VALUE)

        # (b) EIP-7702 (0xef01) delegated verifiers/guards and EOA targets are rejected
        with self.assertRaises(AdapterRevert):
            GlauxIntent1271SessionAdapterRef(
                adapter_address=self.ADAPTER,
                account=self.ACCOUNT,
                pq_escape_authority=self.PQ_ESCAPE,
                pq_root_key_hash=self.pq_root_key_hash,
                pq_verifier=lambda _pk, _d, _s: ERC7913_ID,
                pq_verifier_is_eip7702=True,
            )
        with self.assertRaises(AdapterRevert):
            self.adapter.set_migration_guard(self.ACCOUNT, MockMigrationGuard(is_eip7702=True))
        with self.assertRaises(AdapterRevert):
            self.adapter.set_migration_guard(self.ACCOUNT, MockMigrationGuard(has_code=False))
        with self.assertRaises(AdapterRevert):
            self.adapter.set_agent_guard_hook(self.ACCOUNT, MockAgentGuardHook(is_eip7702=True))
        with self.assertRaises(AdapterRevert):
            self.adapter.set_agent_guard_hook(self.ACCOUNT, MockAgentGuardHook(accepts_invalid_id=True))
        with self.assertRaises(AdapterRevert):
            self.adapter.set_agent_guard_hook(self.ACCOUNT, MockAgentGuardHook(supports_erc165_id=False))

        # (c) Post-configuration empty code, EIP-7702 transition, or malformed/returnbomb guard fails closed
        mg = MockMigrationGuard(state=0)
        ag = MockAgentGuardHook(global_frozen=False)
        self.adapter.set_migration_guard(self.ACCOUNT, mg)
        self.adapter.set_agent_guard_hook(self.ACCOUNT, ag)
        self.assertEqual(self.adapter.is_valid_signature(digest, valid_sig), MAGIC_VALUE)

        mg.malformed_return = True
        self.assertTrue(self.adapter.paused_by_quarantine())
        self.assertEqual(self.adapter.is_valid_signature(digest, valid_sig), INVALID_SIGNATURE)
        mg.malformed_return = False
        mg.has_code = False
        self.assertEqual(self.adapter.is_valid_signature(digest, valid_sig), INVALID_SIGNATURE)
        mg.has_code = True

        ag.malformed_return = True
        self.assertTrue(self.adapter.paused_by_quarantine())
        self.assertEqual(self.adapter.is_valid_signature(digest, valid_sig), INVALID_SIGNATURE)
        ag.malformed_return = False
        ag.is_eip7702 = True
        self.assertEqual(self.adapter.is_valid_signature(digest, valid_sig), INVALID_SIGNATURE)
        ag.is_eip7702 = False
        self.assertEqual(self.adapter.is_valid_signature(digest, valid_sig), MAGIC_VALUE)

        # Failed PQ signature does NOT consume pq_nonce
        deadline = self.adapter.block_timestamp + 300
        pq_nonce = 888
        with self.assertRaises(AdapterRevert):
            self.adapter.bump_intent_epoch_with_pq_proof(
                expected_epoch=1,
                deadline=deadline,
                pq_nonce=pq_nonce,
                pq_public_key=self.pq_root_pk,
                pq_signature=b"bad-sig",
            )
        self.assertNotIn(pq_nonce, self.adapter.used_pq_nonces)

    def test_19_attacker_receiver_drain_rejected_and_receiver_allowlist_enforced(self) -> None:
        attacker = "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
        vault = "0x4444444444444444444444444444444444444444"

        # Compromised session key attempting to redirect buy proceeds to attacker -> rejected
        drain_order = self._make_valid_order(receiver=attacker)
        d_drain, s_drain, *_ = self._sign_order(drain_order)
        self.assertEqual(self.adapter.is_valid_signature(d_drain, s_drain), INVALID_SIGNATURE)

        # Zero receiver -> rejected
        zero_order = self._make_valid_order(receiver=ZERO_ADDR)
        d_zero, s_zero, *_ = self._sign_order(zero_order)
        self.assertEqual(self.adapter.is_valid_signature(d_zero, s_zero), INVALID_SIGNATURE)

        # Explicitly allowlisted receiver works and stops working once removed
        vault_order = self._make_valid_order(receiver=vault)
        d_vault, s_vault, *_ = self._sign_order(vault_order)
        self.assertEqual(self.adapter.is_valid_signature(d_vault, s_vault), INVALID_SIGNATURE)
        self.adapter.set_receiver_allowed(self.ACCOUNT, vault, True)
        self.assertEqual(self.adapter.is_valid_signature(d_vault, s_vault), MAGIC_VALUE)
        self.adapter.set_receiver_allowed(self.ACCOUNT, vault, False)
        self.assertEqual(self.adapter.is_valid_signature(d_vault, s_vault), INVALID_SIGNATURE)

    def test_20_order_nonce_domain_binding_prevents_cross_nonce_substitution(self) -> None:
        order_n1 = self._make_valid_order(nonce=1)
        order_n2 = self._make_valid_order(nonce=2)
        d1, s1, *_ = self._sign_order(order_n1)
        d2, s2, *_ = self._sign_order(order_n2)

        self.assertNotEqual(d1, d2)
        self.assertEqual(self.adapter.is_valid_signature(d1, s1), MAGIC_VALUE)
        self.assertEqual(self.adapter.is_valid_signature(d2, s2), MAGIC_VALUE)
        # Signature for nonce=1 fails against digest for nonce=2
        self.assertEqual(self.adapter.is_valid_signature(d2, s1), INVALID_SIGNATURE)

    def test_21_per_key_valid_until_and_max_session_duration_enforced(self) -> None:
        # Cannot register key with expired validUntil or exceeding maxSessionDuration
        with self.assertRaises(AdapterRevert):
            self.adapter.register_session_key(
                self.ACCOUNT, self.other_addr, self.other_mat_hash, valid_until=self.adapter.block_timestamp
            )
        with self.assertRaises(AdapterRevert):
            self.adapter.register_session_key(
                self.ACCOUNT,
                self.other_addr,
                self.other_mat_hash,
                valid_until=self.adapter.block_timestamp + DEFAULT_MAX_SESSION_DURATION + 1,
            )

        # Register short-lived key expiring at t + 600
        short_expiry = self.adapter.block_timestamp + 600
        self.adapter.register_session_key(
            self.ACCOUNT, self.other_addr, self.other_mat_hash, valid_until=short_expiry
        )

        # Order with deadline > key.validUntil is rejected even before expiry
        beyond_key_order = self._make_valid_order(
            session_key=self.other_addr, deadline=short_expiry + 1
        )
        d_far, s_far, *_ = self._sign_order(beyond_key_order, priv=self.other_priv)
        self.assertEqual(self.adapter.is_valid_signature(d_far, s_far), INVALID_SIGNATURE)

        # Order within key.validUntil succeeds until short_expiry, fails 1s after
        within_order = self._make_valid_order(session_key=self.other_addr, deadline=short_expiry)
        d_ok, s_ok, *_ = self._sign_order(within_order, priv=self.other_priv)
        self.assertEqual(self.adapter.is_valid_signature(d_ok, s_ok), MAGIC_VALUE)
        self.adapter.block_timestamp = short_expiry + 1
        self.assertEqual(self.adapter.is_valid_signature(d_ok, s_ok), INVALID_SIGNATURE)

    def test_22_pq_quarantine_lock_blocks_classical_account_policy_and_key_staging(self) -> None:
        mg = MockMigrationGuard(state=0)
        ag = MockAgentGuardHook(global_frozen=False)
        self.adapter.set_migration_guard(self.ACCOUNT, mg)
        self.adapter.set_agent_guard_hook(self.ACCOUNT, ag)

        deadline = self.adapter.block_timestamp + 300
        bump_digest = self.adapter.compute_pq_bump_epoch_digest(1, deadline, 5150)
        pq_sig = keccak256(b"MOCK-PQ-SIG-V1" + self.pq_root_pk + bump_digest)
        self.adapter.bump_intent_epoch_with_pq_proof(
            expected_epoch=1,
            deadline=deadline,
            pq_nonce=5150,
            pq_public_key=self.pq_root_pk,
            pq_signature=pq_sig,
        )
        self.assertTrue(self.adapter.pq_quarantine_locked)

        # Compromised classical account CANNOT stage backdoor session keys, receivers, settlements,
        # looser bounds, or detach migrationGuard / agentGuardHook while pqQuarantineLocked is true.
        for blocked_mutation in (
            lambda: self.adapter.register_session_key(
                self.ACCOUNT, self.other_addr, self.other_mat_hash, valid_until=1_800_050_000
            ),
            lambda: self.adapter.set_receiver_allowed(self.ACCOUNT, self.other_addr, True),
            lambda: self.adapter.set_settlement_allowed(self.ACCOUNT, self.UNISWAPX_REACTOR, True),
            lambda: self.adapter.set_max_session_duration(self.ACCOUNT, 14 * 86_400),
            lambda: self.adapter.set_pair_bound(
                self.ACCOUNT,
                self.USDC,
                self.WBTC,
                PairBound(enabled=True, max_session_expiry=0, max_sell_amount=1, min_buy_amount=1),
            ),
            lambda: self.adapter.set_max_sell_per_token(self.ACCOUNT, self.USDC, 10**18),
            lambda: self.adapter.set_migration_guard(self.ACCOUNT, None),
            lambda: self.adapter.set_agent_guard_hook(self.ACCOUNT, None),
        ):
            with self.assertRaises(AdapterRevert) as ctx:
                blocked_mutation()
            self.assertEqual(str(ctx.exception), "PqQuarantineUnpauseRequired")

        # Defensive revocations and epoch bumps remain available during PQ quarantine lock.
        self.adapter.revoke_session_key(self.ACCOUNT, self.session_addr)
        self.assertEqual(self.adapter.bump_intent_epoch(self.ACCOUNT), 3)

        # Fresh PQ proof unpauses and unlocks account administration.
        unpause_digest = self.adapter.compute_pq_unpause_digest(3, deadline, 5151)
        unpause_sig = keccak256(b"MOCK-PQ-SIG-V1" + self.pq_root_pk + unpause_digest)
        self.adapter.unpause_with_pq_proof(
            expected_epoch=3,
            deadline=deadline,
            pq_nonce=5151,
            pq_public_key=self.pq_root_pk,
            pq_signature=unpause_sig,
        )
        self.adapter.register_session_key(
            self.ACCOUNT, self.other_addr, self.other_mat_hash, valid_until=1_800_050_000
        )


if __name__ == "__main__":
    unittest.main()
