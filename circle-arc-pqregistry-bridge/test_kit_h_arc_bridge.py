"""Standalone compile, selector, and state-machine verification suite for circle-arc-pqregistry-bridge.

Zero external Python dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import unittest
from dataclasses import dataclass
from pathlib import Path

KIT_DIR = Path(__file__).resolve().parent
CONTRACT_PATH = KIT_DIR / "ArcPqRegistryVerifierBridge.sol"

ERC165_ID = bytes.fromhex("01ffc9a7")
ERC7913_MAGIC = bytes.fromhex("024ad318")
ERC7913_INVALID = bytes.fromhex("ffffffff")
ARC_PRECOMPILE_SELECTOR = bytes.fromhex("bf4db8ba")

ARC_SLH_PRECOMPILE = "0x1800000000000000000000000000000000000004"
ZERO_ADDR = "0x0000000000000000000000000000000000000000"
SLH_PK_BYTES = 32
SLH_SIG_BYTES = 7856
EIP170_LIMIT = 24_576
EIP7702_PREFIX = b"\xef\x01"

POP_DOMAIN_TAG = "GLAUX_ARC_POP_V1"
ROTATE_DOMAIN_TAG = "GLAUX_ARC_ROTATE_V1"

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


def _norm_addr(addr: str) -> str:
    raw = addr.lower().removeprefix("0x")
    if len(raw) != 40:
        raise ValueError(f"invalid address: {addr}")
    int(raw, 16)
    return "0x" + raw


def _addr_int(addr: str) -> int:
    return int(_norm_addr(addr), 16)


def _abi_word_uint(value: int) -> bytes:
    return value.to_bytes(32, "big")


def _abi_word_addr(addr: str) -> bytes:
    return bytes(12) + bytes.fromhex(_norm_addr(addr)[2:])


def _abi_encode_dynamic_string_tuple(tag: str, tail_words: list[bytes]) -> bytes:
    tag_bytes = tag.encode("utf-8")
    pad_len = (-len(tag_bytes)) % 32
    head_len = (1 + len(tail_words)) * 32
    head = [_abi_word_uint(head_len), *tail_words]
    tail = _abi_word_uint(len(tag_bytes)) + tag_bytes + bytes(pad_len)
    return b"".join(head) + tail


def compute_pop_digest(chain_id: int, bridge_addr: str, account: str, pq_pub_key32: bytes) -> bytes:
    assert len(pq_pub_key32) == 32
    encoded = _abi_encode_dynamic_string_tuple(
        POP_DOMAIN_TAG,
        [
            _abi_word_uint(chain_id),
            _abi_word_addr(bridge_addr),
            _abi_word_addr(account),
            pq_pub_key32,
        ],
    )
    return keccak256(encoded)


def compute_rotation_digest(
    chain_id: int,
    bridge_addr: str,
    account: str,
    new_pq_pub_key32: bytes,
    rotation_nonce: int,
) -> bytes:
    assert len(new_pq_pub_key32) == 32
    encoded = _abi_encode_dynamic_string_tuple(
        ROTATE_DOMAIN_TAG,
        [
            _abi_word_uint(chain_id),
            _abi_word_addr(bridge_addr),
            _abi_word_addr(account),
            new_pq_pub_key32,
            _abi_word_uint(rotation_nonce),
        ],
    )
    return keccak256(encoded)


def _xor_lsb32(digest: bytes) -> bytes:
    assert len(digest) == 32
    buf = bytearray(digest)
    buf[31] ^= 0x01
    return bytes(buf)


def _xor_first_byte(sig: bytes) -> bytes:
    assert len(sig) == SLH_SIG_BYTES
    buf = bytearray(sig)
    buf[0] ^= 0x01
    return bytes(buf)


# -----------------------------------------------------------------------------
# Deterministic 32 B Key / 7,856 B SLH-DSA-SHA2-128s Reference Oracle
# -----------------------------------------------------------------------------


def derive_slh_keypair(seed_label: bytes) -> tuple[bytes, bytes]:
    sk = hashlib.sha256(b"SLH_SK:" + seed_label).digest()
    pk = hashlib.sha256(b"SLH_PK:" + sk).digest()
    return sk, pk


def sign_slh_pure(sk: bytes, pk: bytes, digest: bytes) -> bytes:
    assert len(pk) == SLH_PK_BYTES
    assert len(digest) == 32
    tag = hashlib.sha256(b"SLH_SIG_PURE_EMPTY_CTX:" + pk + digest + sk).digest()
    body = hashlib.shake_256(tag + pk + digest).digest(SLH_SIG_BYTES - 32)
    return tag + body


def verify_slh_pure_reference(sk_by_pk: dict[bytes, bytes], pk: bytes, digest: bytes, sig: bytes) -> bool:
    if len(pk) != SLH_PK_BYTES or len(digest) != 32 or len(sig) != SLH_SIG_BYTES:
        return False
    sk = sk_by_pk.get(pk)
    if sk is None:
        return False
    return sig == sign_slh_pure(sk, pk, digest)


# -----------------------------------------------------------------------------
# Reference EVM State Machine Mirroring ArcPqRegistryVerifierBridge.sol
# -----------------------------------------------------------------------------


class BridgeRevert(Exception):
    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass
class AccountPqState:
    pq_pub_key32: bytes = bytes(32)
    enrolled_block: int = 0
    cutoff_block: int = 0
    rotation_nonce: int = 0
    classical_locked: bool = False


@dataclass
class StaticCallResult:
    ok: bool
    returndata: bytes


class MockVerifierTarget:
    """Simulates an EVM target (pure-EVM verifier or Arc precompile) with exact STATICCALL semantics."""

    def __init__(
        self,
        address: str,
        code: bytes,
        sk_by_pk: dict[bytes, bytes],
        *,
        override_result: StaticCallResult | None = None,
        custom_handler: object | None = None,
    ) -> None:
        self.address = _norm_addr(address)
        self.code = code
        self.sk_by_pk = sk_by_pk
        self.override_result = override_result
        self.custom_handler = custom_handler
        self.call_count = 0

    @property
    def codehash(self) -> bytes:
        return keccak256(self.code) if self.code else bytes(32)

    def staticcall(self, pk: bytes, digest: bytes, sig: bytes) -> StaticCallResult:
        self.call_count += 1
        if self.custom_handler is not None:
            return self.custom_handler(pk, digest, sig)  # type: ignore[operator]
        if self.override_result is not None:
            return self.override_result
        valid = verify_slh_pure_reference(self.sk_by_pk, pk, digest, sig)
        return StaticCallResult(ok=True, returndata=_abi_word_uint(1 if valid else 0))


class ArcPqRegistryVerifierBridgeModel:
    """Exact Python mirror of ArcPqRegistryVerifierBridge.sol (zero admin roles)."""

    def __init__(
        self,
        *,
        bridge_address: str,
        chain_id: int,
        block_number: int,
        slh_target: MockVerifierTarget,
        arc_target: MockVerifierTarget | None,
        precompile_gas_cap: int = 250_000,
        global_cutoff_block: int = 0,
    ) -> None:
        self.bridge_address = _norm_addr(bridge_address)
        self.self_address = self.bridge_address
        self.chain_id = chain_id
        self.block_number = block_number
        self.targets: dict[str, MockVerifierTarget] = {slh_target.address: slh_target}
        if arc_target is not None:
            self.targets[arc_target.address] = arc_target

        if slh_target.address == ZERO_ADDR or len(slh_target.code) == 0:
            raise BridgeRevert("InvalidSlhVerifier")
        if self._is_eip7702_delegated(slh_target.address):
            raise BridgeRevert("Eip7702TargetForbidden")
        if precompile_gas_cap == 0:
            raise BridgeRevert("InvalidPrecompileGasCap")

        arc_addr = arc_target.address if arc_target is not None else ZERO_ADDR
        canonical_arc = _norm_addr(ARC_SLH_PRECOMPILE)
        if arc_addr not in (ZERO_ADDR, canonical_arc):
            raise BridgeRevert("InvalidArcPrecompile")
        if arc_addr != ZERO_ADDR and self._is_eip7702_delegated(arc_addr):
            raise BridgeRevert("Eip7702TargetForbidden")

        self.slh_verifier = slh_target.address
        self.slh_verifier_codehash = slh_target.codehash
        self.arc_precompile = arc_addr
        self.arc_precompile_enabled = False
        self.precompile_gas_cap = precompile_gas_cap
        self.global_cutoff_block = global_cutoff_block
        self.accounts: dict[str, AccountPqState] = {}

    def _is_eip7702_delegated(self, target_addr: str) -> bool:
        target = self.targets.get(_norm_addr(target_addr))
        if target is None or len(target.code) < 2:
            return False
        return target.code[:2] == EIP7702_PREFIX

    def _check_no_delegatecall(self, exec_context_addr: str | None) -> None:
        ctx = self.self_address if exec_context_addr is None else _norm_addr(exec_context_addr)
        if ctx != self.self_address:
            raise BridgeRevert("DelegatedCallForbidden")

    def _staticcall_canonical_bool32(
        self, target_addr: str, pk: bytes, digest: bytes, sig: bytes
    ) -> tuple[bool, bool]:
        target = self.targets.get(_norm_addr(target_addr))
        if target is None:
            # Unactivated precompile / empty account returns ok=True, returndata=b"" -> fails closed.
            return False, False
        res = target.staticcall(pk, digest, sig)
        if not res.ok or len(res.returndata) != 32:
            return False, False
        word = int.from_bytes(res.returndata, "big")
        if word >= 2:
            return False, False
        return True, word == 1

    def _staticcall_bool32(self, target_addr: str, pk: bytes, digest: bytes, sig: bytes) -> bool:
        _, valid = self._staticcall_canonical_bool32(target_addr, pk, digest, sig)
        return valid

    def _verify_pure_evm(self, pq_pub_key32: bytes, digest: bytes, signature: bytes) -> bool:
        target = self.targets.get(self.slh_verifier)
        if target is None or len(target.code) == 0:
            return False
        if self._is_eip7702_delegated(self.slh_verifier):
            return False
        if target.codehash != self.slh_verifier_codehash:
            return False
        return self._staticcall_bool32(self.slh_verifier, pq_pub_key32, digest, signature)

    def _verify_dual_path(self, pq_pub_key32: bytes, digest: bytes, signature: bytes) -> bool:
        if len(pq_pub_key32) != SLH_PK_BYTES or pq_pub_key32 == bytes(32) or len(signature) != SLH_SIG_BYTES:
            return False

        if self.arc_precompile_enabled:
            if self.arc_precompile != _norm_addr(ARC_SLH_PRECOMPILE) or self._is_eip7702_delegated(
                self.arc_precompile
            ):
                return False
            return self._staticcall_bool32(self.arc_precompile, pq_pub_key32, digest, signature)

        return self._verify_pure_evm(pq_pub_key32, digest, signature)

    def _effective_cutoff_block(self, account: str) -> int:
        st = self.accounts.get(_norm_addr(account), AccountPqState())
        if st.cutoff_block == 0:
            return self.global_cutoff_block
        if self.global_cutoff_block == 0:
            return st.cutoff_block
        return min(st.cutoff_block, self.global_cutoff_block)

    def _is_classical_overwrite_locked(self, account: str) -> bool:
        st = self.accounts.get(_norm_addr(account), AccountPqState())
        if st.classical_locked:
            return True
        cutoff = self._effective_cutoff_block(account)
        return cutoff != 0 and self.block_number >= cutoff

    def effective_cutoff_block(self, account: str, *, exec_context_addr: str | None = None) -> int:
        self._check_no_delegatecall(exec_context_addr)
        return self._effective_cutoff_block(account)

    def is_classical_overwrite_locked(self, account: str, *, exec_context_addr: str | None = None) -> bool:
        self._check_no_delegatecall(exec_context_addr)
        return self._is_classical_overwrite_locked(account)

    def get_account_pq_state(self, account: str, *, exec_context_addr: str | None = None) -> AccountPqState:
        self._check_no_delegatecall(exec_context_addr)
        return self.accounts.get(_norm_addr(account), AccountPqState())

    def compute_pop_digest_view(
        self, account: str, pq_pub_key32: bytes, *, exec_context_addr: str | None = None
    ) -> bytes:
        self._check_no_delegatecall(exec_context_addr)
        return compute_pop_digest(self.chain_id, self.self_address, account, pq_pub_key32)

    def compute_rotation_digest_view(
        self,
        account: str,
        new_pq_pub_key32: bytes,
        rotation_nonce: int,
        *,
        exec_context_addr: str | None = None,
    ) -> bytes:
        self._check_no_delegatecall(exec_context_addr)
        return compute_rotation_digest(self.chain_id, self.self_address, account, new_pq_pub_key32, rotation_nonce)

    def enroll_verified_pq_key(
        self,
        sender: str,
        pq_pub_key32: bytes,
        pop_signature: bytes,
        *,
        exec_context_addr: str | None = None,
    ) -> None:
        self._check_no_delegatecall(exec_context_addr)
        sender_norm = _norm_addr(sender)
        if _addr_int(sender_norm) <= 0xFFFF:
            raise BridgeRevert("InvalidSender")
        if len(pq_pub_key32) != SLH_PK_BYTES or pq_pub_key32 == bytes(32):
            raise BridgeRevert("InvalidPqPublicKey")
        if self._is_classical_overwrite_locked(sender_norm):
            raise BridgeRevert("ClassicalOverwriteLocked")

        existing = self.accounts.get(sender_norm)
        previous_key = existing.pq_pub_key32 if existing is not None else bytes(32)
        if pq_pub_key32 == previous_key:
            raise BridgeRevert("SamePqPublicKey")

        digest = compute_pop_digest(self.chain_id, self.self_address, sender_norm, pq_pub_key32)
        if not self._verify_dual_path(pq_pub_key32, digest, pop_signature):
            raise BridgeRevert("InvalidPopSignature")

        st = self.accounts.setdefault(sender_norm, AccountPqState())
        if previous_key != bytes(32):
            st.rotation_nonce += 1
        st.pq_pub_key32 = pq_pub_key32
        st.enrolled_block = self.block_number

    def lock_classical_overwrite(self, sender: str, *, exec_context_addr: str | None = None) -> None:
        self._check_no_delegatecall(exec_context_addr)
        sender_norm = _norm_addr(sender)
        if _addr_int(sender_norm) <= 0xFFFF:
            raise BridgeRevert("InvalidSender")
        st = self.accounts.get(sender_norm)
        if st is None or st.pq_pub_key32 == bytes(32):
            raise BridgeRevert("AccountNotEnrolled")
        st.classical_locked = True

    def set_account_cutoff_block(
        self,
        sender: str,
        cutoff_block: int,
        *,
        exec_context_addr: str | None = None,
    ) -> None:
        self._check_no_delegatecall(exec_context_addr)
        sender_norm = _norm_addr(sender)
        if _addr_int(sender_norm) <= 0xFFFF:
            raise BridgeRevert("InvalidSender")
        st = self.accounts.get(sender_norm)
        if st is None or st.pq_pub_key32 == bytes(32):
            raise BridgeRevert("AccountNotEnrolled")
        if self._is_classical_overwrite_locked(sender_norm):
            raise BridgeRevert("ClassicalOverwriteLocked")
        if cutoff_block == 0:
            raise BridgeRevert("InvalidCutoffBlock")
        current_effective = self._effective_cutoff_block(sender_norm)
        if current_effective != 0 and cutoff_block >= current_effective:
            raise BridgeRevert("InvalidCutoffBlock")
        st.cutoff_block = cutoff_block

    def rotate_pq_key(
        self,
        account: str,
        new_pq_pub_key32: bytes,
        current_key_signature: bytes,
        new_key_pop_signature: bytes,
        *,
        exec_context_addr: str | None = None,
    ) -> None:
        self._check_no_delegatecall(exec_context_addr)
        acct_norm = _norm_addr(account)
        if _addr_int(acct_norm) <= 0xFFFF:
            raise BridgeRevert("InvalidSender")
        if len(new_pq_pub_key32) != SLH_PK_BYTES or new_pq_pub_key32 == bytes(32):
            raise BridgeRevert("InvalidPqPublicKey")
        st = self.accounts.get(acct_norm)
        if st is None or st.pq_pub_key32 == bytes(32):
            raise BridgeRevert("AccountNotEnrolled")
        if new_pq_pub_key32 == st.pq_pub_key32:
            raise BridgeRevert("SamePqPublicKey")

        rotate_digest = compute_rotation_digest(
            self.chain_id,
            self.self_address,
            acct_norm,
            new_pq_pub_key32,
            st.rotation_nonce,
        )
        if not self._verify_dual_path(st.pq_pub_key32, rotate_digest, current_key_signature):
            raise BridgeRevert("InvalidRotationSignature")

        new_pop_digest = compute_pop_digest(self.chain_id, self.self_address, acct_norm, new_pq_pub_key32)
        if not self._verify_dual_path(new_pq_pub_key32, new_pop_digest, new_key_pop_signature):
            raise BridgeRevert("InvalidPopSignature")

        st.rotation_nonce += 1
        st.pq_pub_key32 = new_pq_pub_key32
        st.enrolled_block = self.block_number

    def activate_arc_precompile(
        self,
        probe_pub_key32: bytes,
        probe_digest: bytes,
        probe_signature: bytes,
        *,
        exec_context_addr: str | None = None,
    ) -> None:
        self._check_no_delegatecall(exec_context_addr)
        if self.arc_precompile_enabled:
            raise BridgeRevert("ArcPrecompileAlreadyEnabled")
        if self.arc_precompile != _norm_addr(ARC_SLH_PRECOMPILE):
            raise BridgeRevert("InvalidArcPrecompile")
        if self._is_eip7702_delegated(self.arc_precompile):
            raise BridgeRevert("Eip7702TargetForbidden")
        if len(probe_pub_key32) != SLH_PK_BYTES or probe_pub_key32 == bytes(32):
            raise BridgeRevert("InvalidPqPublicKey")
        if len(probe_signature) != SLH_SIG_BYTES:
            raise BridgeRevert("InvalidProbeSignature")
        if not self._verify_pure_evm(probe_pub_key32, probe_digest, probe_signature):
            raise BridgeRevert("InvalidProbeSignature")

        pos_answered, pos_valid = self._staticcall_canonical_bool32(
            self.arc_precompile, probe_pub_key32, probe_digest, probe_signature
        )
        if not pos_answered or not pos_valid:
            raise BridgeRevert("ArcPrecompileProbeFailed")

        flipped_digest = _xor_lsb32(probe_digest)
        neg_dig_answered, neg_dig_valid = self._staticcall_canonical_bool32(
            self.arc_precompile, probe_pub_key32, flipped_digest, probe_signature
        )
        if not neg_dig_answered or neg_dig_valid:
            raise BridgeRevert("ArcPrecompileProbeFailed")

        flipped_pk = _xor_lsb32(probe_pub_key32)
        neg_pk_answered, neg_pk_valid = self._staticcall_canonical_bool32(
            self.arc_precompile, flipped_pk, probe_digest, probe_signature
        )
        if not neg_pk_answered or neg_pk_valid:
            raise BridgeRevert("ArcPrecompileProbeFailed")

        flipped_sig = _xor_first_byte(probe_signature)
        neg_sig_answered, neg_sig_valid = self._staticcall_canonical_bool32(
            self.arc_precompile, probe_pub_key32, probe_digest, flipped_sig
        )
        if not neg_sig_answered or neg_sig_valid:
            raise BridgeRevert("ArcPrecompileProbeFailed")

        self.arc_precompile_enabled = True

    def verify_signature(
        self,
        pq_pub_key32: bytes,
        digest: bytes,
        signature: bytes,
        *,
        exec_context_addr: str | None = None,
    ) -> bool:
        ctx = self.self_address if exec_context_addr is None else _norm_addr(exec_context_addr)
        if ctx != self.self_address:
            return False
        if len(pq_pub_key32) != SLH_PK_BYTES or pq_pub_key32 == bytes(32) or len(signature) != SLH_SIG_BYTES:
            return False
        return self._verify_dual_path(pq_pub_key32, digest, signature)

    def verify_account_signature(
        self,
        account: str,
        digest: bytes,
        signature: bytes,
        *,
        exec_context_addr: str | None = None,
    ) -> bool:
        ctx = self.self_address if exec_context_addr is None else _norm_addr(exec_context_addr)
        if ctx != self.self_address:
            return False
        st = self.accounts.get(_norm_addr(account))
        if st is None or st.pq_pub_key32 == bytes(32) or len(signature) != SLH_SIG_BYTES:
            return False
        return self._verify_dual_path(st.pq_pub_key32, digest, signature)

    def verify_erc7913(
        self,
        key: bytes,
        digest: bytes,
        signature: bytes,
        *,
        exec_context_addr: str | None = None,
    ) -> bytes:
        ctx = self.self_address if exec_context_addr is None else _norm_addr(exec_context_addr)
        if ctx != self.self_address:
            return ERC7913_INVALID
        if len(key) != SLH_PK_BYTES or len(signature) != SLH_SIG_BYTES:
            return ERC7913_INVALID
        if key == bytes(32):
            return ERC7913_INVALID
        return ERC7913_MAGIC if self._verify_dual_path(key, digest, signature) else ERC7913_INVALID

    def supports_interface(self, interface_id: bytes) -> bool:
        return interface_id in (ERC165_ID, ERC7913_MAGIC)


# -----------------------------------------------------------------------------
# Solc Discovery & Compilation Helper
# -----------------------------------------------------------------------------


def resolve_solc() -> str | None:
    env_solc = os.environ.get("SOLC")
    if env_solc and Path(env_solc).is_file():
        return env_solc
    return shutil.which("solc")


def compile_bridge_with_solc(solc_bin: str) -> tuple[bytes, dict[str, str], list[dict[str, object]], str]:
    cmd = [
        solc_bin,
        "--optimize",
        "--optimize-runs",
        "10000",
        "--evm-version",
        "prague",
        "--metadata-hash",
        "none",
        "--bin-runtime",
        "--hashes",
        "--abi",
        str(CONTRACT_PATH),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"solc failed (rc={proc.returncode}):\n{proc.stderr}")

    header_match = re.search(
        r"^======= .*ArcPqRegistryVerifierBridge\.sol:ArcPqRegistryVerifierBridge =======$",
        proc.stdout,
        re.MULTILINE,
    )
    if not header_match:
        raise AssertionError(f"Bridge output section missing:\n{proc.stdout}")
    section = proc.stdout[header_match.end() :]
    next_header = re.search(r"^======= ", section, re.MULTILINE)
    if next_header:
        section = section[: next_header.start()]

    runtime_match = re.search(r"Binary of the runtime part:\s*\n([0-9a-fA-F]+)", section)
    if not runtime_match:
        raise AssertionError(f"Runtime bytecode missing in solc output:\n{section}")
    runtime_bytes = bytes.fromhex(runtime_match.group(1))

    abi_match = re.search(r"Contract JSON ABI\s*\n(\[.*\])", section)
    if not abi_match:
        raise AssertionError(f"Contract JSON ABI missing in solc output:\n{section}")
    abi_items = json.loads(abi_match.group(1))

    hashes: dict[str, str] = {}
    for line in section.splitlines():
        m = re.match(r"^([0-9a-f]{8}):\s+(.+)$", line.strip())
        if m:
            hashes[m.group(2)] = m.group(1)

    return runtime_bytes, hashes, abi_items, proc.stderr


# -----------------------------------------------------------------------------
# Unit & Adversarial Test Suite
# -----------------------------------------------------------------------------


class TestKitHCompileAndSelectors(unittest.TestCase):
    def test_01_solc_compile_zero_warnings_eip170_and_zero_admin_abi(self) -> None:
        solc_bin = resolve_solc()
        if solc_bin is None:
            self.skipTest("SOLC not configured and solc not found on PATH")
        runtime_bytes, hashes, abi_items, stderr = compile_bridge_with_solc(solc_bin)
        self.assertEqual(stderr.strip(), "", f"expected zero compiler warnings, got:\n{stderr}")
        self.assertGreater(len(runtime_bytes), 0)
        self.assertLessEqual(len(runtime_bytes), EIP170_LIMIT)
        self.assertGreaterEqual(len(hashes), 12)

        # Verify zero admin functions, events, errors, or constructor arguments in compiled ABI
        abi_names = {str(item.get("name", "")).lower() for item in abi_items}
        for forbidden in ("admin", "setarcprecompileenabled", "renounceadmin", "unauthorizedadmin"):
            self.assertNotIn(forbidden, abi_names, f"forbidden admin symbol in ABI: {forbidden}")
        ctor = next(item for item in abi_items if item.get("type") == "constructor")
        ctor_inputs = [inp["name"] for inp in ctor["inputs"]]  # type: ignore[index]
        self.assertEqual(
            ctor_inputs,
            [
                "_slhVerifier",
                "_arcPrecompile",
                "_precompileGasCap",
                "_globalCutoffBlock",
            ],
        )
        self.assertNotIn("_arcPrecompileEnabled", ctor_inputs)

    def test_02_exact_erc165_erc7913_and_arc_selectors(self) -> None:
        self.assertEqual(selector4("supportsInterface(bytes4)"), ERC165_ID)
        self.assertEqual(selector4("verify(bytes,bytes32,bytes)"), ERC7913_MAGIC)
        self.assertEqual(selector4("verifySlhDsaSha2128s(bytes,bytes,bytes)"), ARC_PRECOMPILE_SELECTOR)

        solc_bin = resolve_solc()
        if solc_bin is None:
            return
        _, hashes, _, _ = compile_bridge_with_solc(solc_bin)
        self.assertEqual(hashes.get("supportsInterface(bytes4)"), ERC165_ID.hex())
        self.assertEqual(hashes.get("verify(bytes,bytes32,bytes)"), ERC7913_MAGIC.hex())
        for sig in (
            "enrollVerifiedPqKey(bytes32,bytes)",
            "lockClassicalOverwrite()",
            "setAccountCutoffBlock(uint64)",
            "rotatePqKey(address,bytes32,bytes,bytes)",
            "activateArcPrecompile(bytes32,bytes32,bytes)",
            "verifySignature(bytes32,bytes32,bytes)",
            "verifyAccountSignature(address,bytes32,bytes)",
            "computePopDigest(address,bytes32)",
            "computeRotationDigest(address,bytes32,uint64)",
            "effectiveCutoffBlock(address)",
            "isClassicalOverwriteLocked(address)",
            "getAccountPqState(address)",
        ):
            self.assertEqual(hashes.get(sig), selector4(sig).hex(), f"selector mismatch for {sig}")

    def test_03_source_zero_imports_and_hardening_guards_present(self) -> None:
        src = CONTRACT_PATH.read_text(encoding="utf-8")
        self.assertNotRegex(src, r"^\s*import\b", "standalone kit contract must have zero external imports")
        self.assertIn("0x1800000000000000000000000000000000000004", src)
        self.assertIn("eq(returndatasize(), 0x20)", src)
        self.assertIn("eq(word, 1)", src)
        self.assertIn("0xef01", src)
        self.assertIn("address(this) != SELF", src)


class TestKitHStateMachine(unittest.TestCase):
    BRIDGE = "0x00000000000000000000000000000000000b41d6"
    OTHER_BRIDGE = "0x00000000000000000000000000000000000b41d7"
    SLH_VERIFIER = "0x0000000000000000000000000000000000514128"
    FAKE_PRECOMPILE = "0x00000000000000000000000000000000deadbeef"
    ALICE = "0x1111111111111111111111111111111111111111"
    BOB = "0x2222222222222222222222222222222222222222"
    RELAYER = "0x3333333333333333333333333333333333333333"
    ARC_TESTNET_CHAIN_ID = 5042002
    ARC_MAINNET_CHAIN_ID = 5042

    def setUp(self) -> None:
        self.sk1, self.pk1 = derive_slh_keypair(b"alice-key-1")
        self.sk2, self.pk2 = derive_slh_keypair(b"alice-key-2")
        self.sk3, self.pk3 = derive_slh_keypair(b"alice-key-3")
        self.sk_bob, self.pk_bob = derive_slh_keypair(b"bob-key-1")
        self.sk_by_pk = {
            self.pk1: self.sk1,
            self.pk2: self.sk2,
            self.pk3: self.sk3,
            self.pk_bob: self.sk_bob,
        }
        self.slh_target = MockVerifierTarget(self.SLH_VERIFIER, b"\x60\x80\x60\x40" + b"\x00" * 64, self.sk_by_pk)
        self.arc_target = MockVerifierTarget(ARC_SLH_PRECOMPILE, b"", self.sk_by_pk)
        self.bridge = ArcPqRegistryVerifierBridgeModel(
            bridge_address=self.BRIDGE,
            chain_id=self.ARC_TESTNET_CHAIN_ID,
            block_number=100,
            slh_target=self.slh_target,
            arc_target=self.arc_target,
            global_cutoff_block=0,
        )

    def _sign_pop(self, bridge: ArcPqRegistryVerifierBridgeModel, account: str, sk: bytes, pk: bytes) -> bytes:
        digest = compute_pop_digest(bridge.chain_id, bridge.self_address, account, pk)
        return sign_slh_pure(sk, pk, digest)

    def _sign_rotate(
        self,
        bridge: ArcPqRegistryVerifierBridgeModel,
        account: str,
        current_sk: bytes,
        current_pk: bytes,
        new_pk: bytes,
        nonce: int,
    ) -> bytes:
        digest = compute_rotation_digest(bridge.chain_id, bridge.self_address, account, new_pk, nonce)
        return sign_slh_pure(current_sk, current_pk, digest)

    def test_04_valid_pop_enrollment_and_account_verification(self) -> None:
        pop_sig = self._sign_pop(self.bridge, self.ALICE, self.sk1, self.pk1)
        self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, pop_sig)

        st = self.bridge.accounts[self.ALICE]
        self.assertEqual(st.pq_pub_key32, self.pk1)
        self.assertEqual(st.enrolled_block, 100)
        self.assertEqual(st.rotation_nonce, 0)
        self.assertFalse(st.classical_locked)

        msg_digest = keccak256(b"usdc-transfer-auth")
        sig = sign_slh_pure(self.sk1, self.pk1, msg_digest)
        self.assertTrue(self.bridge.verify_account_signature(self.ALICE, msg_digest, sig))
        self.assertFalse(self.bridge.verify_account_signature(self.BOB, msg_digest, sig))

    def test_05_invalid_pop_rejected_without_state_change(self) -> None:
        bad_sig = bytearray(self._sign_pop(self.bridge, self.ALICE, self.sk1, self.pk1))
        bad_sig[0] ^= 0x01
        with self.assertRaises(BridgeRevert) as ctx:
            self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, bytes(bad_sig))
        self.assertEqual(ctx.exception.reason, "InvalidPopSignature")
        self.assertNotIn(self.ALICE, self.bridge.accounts)

        with self.assertRaises(BridgeRevert) as ctx2:
            self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, b"\x00" * 64)
        self.assertEqual(ctx2.exception.reason, "InvalidPopSignature")

    def test_06_zero_pubkey_and_low_precompile_sender_rejected(self) -> None:
        with self.assertRaises(BridgeRevert) as ctx:
            self.bridge.enroll_verified_pq_key(self.ALICE, bytes(32), b"\x11" * SLH_SIG_BYTES)
        self.assertEqual(ctx.exception.reason, "InvalidPqPublicKey")

        low_sender = "0x000000000000000000000000000000000000ffff"
        pop_sig = self._sign_pop(self.bridge, low_sender, self.sk1, self.pk1)
        with self.assertRaises(BridgeRevert) as ctx2:
            self.bridge.enroll_verified_pq_key(low_sender, self.pk1, pop_sig)
        self.assertEqual(ctx2.exception.reason, "InvalidSender")

    def test_07_cross_chain_cross_contract_and_cross_account_pop_replay_rejected(self) -> None:
        # Cross-chain replay (signed for Arc Mainnet 5042, replayed on Arc Testnet 5042002)
        mainnet_digest = compute_pop_digest(self.ARC_MAINNET_CHAIN_ID, self.BRIDGE, self.ALICE, self.pk1)
        mainnet_pop = sign_slh_pure(self.sk1, self.pk1, mainnet_digest)
        with self.assertRaises(BridgeRevert) as ctx_chain:
            self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, mainnet_pop)
        self.assertEqual(ctx_chain.exception.reason, "InvalidPopSignature")

        # Cross-contract replay (signed for OTHER_BRIDGE, replayed on BRIDGE)
        other_bridge_digest = compute_pop_digest(self.ARC_TESTNET_CHAIN_ID, self.OTHER_BRIDGE, self.ALICE, self.pk1)
        other_bridge_pop = sign_slh_pure(self.sk1, self.pk1, other_bridge_digest)
        with self.assertRaises(BridgeRevert) as ctx_bridge:
            self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, other_bridge_pop)
        self.assertEqual(ctx_bridge.exception.reason, "InvalidPopSignature")

        # Cross-account replay (Alice's valid PoP replayed by Bob)
        alice_pop = self._sign_pop(self.bridge, self.ALICE, self.sk1, self.pk1)
        with self.assertRaises(BridgeRevert) as ctx_acct:
            self.bridge.enroll_verified_pq_key(self.BOB, self.pk1, alice_pop)
        self.assertEqual(ctx_acct.exception.reason, "InvalidPopSignature")

    def test_08_pre_cutoff_classical_update_advances_nonce_and_rejects_duplicate_or_aba_replay(self) -> None:
        pop1 = self._sign_pop(self.bridge, self.ALICE, self.sk1, self.pk1)
        self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, pop1)
        self.bridge.set_account_cutoff_block(self.ALICE, 200)

        # Duplicate enrollment of active key rejected before bumping enrolled_block
        self.bridge.block_number = 120
        with self.assertRaises(BridgeRevert) as ctx_dup:
            self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, pop1)
        self.assertEqual(ctx_dup.exception.reason, "SamePqPublicKey")
        self.assertEqual(self.bridge.accounts[self.ALICE].enrolled_block, 100)

        # Pre-signed rotation pk1 -> pk3 at nonce 0, discarded before broadcast
        discarded_rot0 = self._sign_rotate(self.bridge, self.ALICE, self.sk1, self.pk1, self.pk3, 0)
        pk3_pop = self._sign_pop(self.bridge, self.ALICE, self.sk3, self.pk3)

        # Classical update pk1 -> pk2 advances rotation_nonce to 1
        self.bridge.block_number = 150
        pop2 = self._sign_pop(self.bridge, self.ALICE, self.sk2, self.pk2)
        self.bridge.enroll_verified_pq_key(self.ALICE, self.pk2, pop2)
        self.assertEqual(self.bridge.accounts[self.ALICE].pq_pub_key32, self.pk2)
        self.assertEqual(self.bridge.accounts[self.ALICE].enrolled_block, 150)
        self.assertEqual(self.bridge.accounts[self.ALICE].rotation_nonce, 1)

        # Classical update pk2 -> pk1 (A -> B -> A) advances rotation_nonce to 2; then Alice locks
        self.bridge.block_number = 199
        self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, pop1)
        self.assertEqual(self.bridge.accounts[self.ALICE].rotation_nonce, 2)
        self.bridge.lock_classical_overwrite(self.ALICE)

        # Discarded nonce-0 rotation pk1 -> pk3 cannot hijack the locked account
        with self.assertRaises(BridgeRevert) as ctx_aba:
            self.bridge.rotate_pq_key(self.ALICE, self.pk3, discarded_rot0, pk3_pop)
        self.assertEqual(ctx_aba.exception.reason, "InvalidRotationSignature")

    def test_09_post_cutoff_classical_overwrite_rejected_and_monotonic_tightening(self) -> None:
        pop1 = self._sign_pop(self.bridge, self.ALICE, self.sk1, self.pk1)
        self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, pop1)
        self.bridge.set_account_cutoff_block(self.ALICE, 200)

        # Postponing cutoff must revert
        with self.assertRaises(BridgeRevert) as ctx_later:
            self.bridge.set_account_cutoff_block(self.ALICE, 250)
        self.assertEqual(ctx_later.exception.reason, "InvalidCutoffBlock")

        # Tightening cutoff earlier is allowed
        self.bridge.set_account_cutoff_block(self.ALICE, 150)
        self.assertEqual(self.bridge.effective_cutoff_block(self.ALICE), 150)

        # Reaching cutoff block permanently blocks classical overwrite
        self.bridge.block_number = 150
        self.assertTrue(self.bridge.is_classical_overwrite_locked(self.ALICE))
        with self.assertRaises(BridgeRevert) as ctx_locked:
            self.bridge.enroll_verified_pq_key(
                self.ALICE, self.pk2, self._sign_pop(self.bridge, self.ALICE, self.sk2, self.pk2)
            )
        self.assertEqual(ctx_locked.exception.reason, "ClassicalOverwriteLocked")

    def test_10_global_cutoff_blocks_overwrite_and_rejects_weaker_account_cutoff(self) -> None:
        bridge = ArcPqRegistryVerifierBridgeModel(
            bridge_address=self.BRIDGE,
            chain_id=self.ARC_TESTNET_CHAIN_ID,
            block_number=90,
            slh_target=self.slh_target,
            arc_target=self.arc_target,
            global_cutoff_block=100,
        )
        bridge.enroll_verified_pq_key(self.ALICE, self.pk1, self._sign_pop(bridge, self.ALICE, self.sk1, self.pk1))

        # Setting per-account cutoff >= globalCutoffBlock is rejected
        with self.assertRaises(BridgeRevert) as ctx_weaker:
            bridge.set_account_cutoff_block(self.ALICE, 100)
        self.assertEqual(ctx_weaker.exception.reason, "InvalidCutoffBlock")
        with self.assertRaises(BridgeRevert) as ctx_weaker2:
            bridge.set_account_cutoff_block(self.ALICE, 150)
        self.assertEqual(ctx_weaker2.exception.reason, "InvalidCutoffBlock")

        bridge.block_number = 100
        self.assertTrue(bridge.is_classical_overwrite_locked(self.ALICE))
        with self.assertRaises(BridgeRevert) as ctx:
            bridge.enroll_verified_pq_key(self.ALICE, self.pk2, self._sign_pop(bridge, self.ALICE, self.sk2, self.pk2))
        self.assertEqual(ctx.exception.reason, "ClassicalOverwriteLocked")

    def test_11_irrevocable_manual_lock_blocks_classical_overwrite(self) -> None:
        # Locking before enrollment must fail
        with self.assertRaises(BridgeRevert) as ctx_unenrolled:
            self.bridge.lock_classical_overwrite(self.ALICE)
        self.assertEqual(ctx_unenrolled.exception.reason, "AccountNotEnrolled")

        pop1 = self._sign_pop(self.bridge, self.ALICE, self.sk1, self.pk1)
        self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, pop1)
        self.bridge.lock_classical_overwrite(self.ALICE)
        self.assertTrue(self.bridge.is_classical_overwrite_locked(self.ALICE))

        with self.assertRaises(BridgeRevert) as ctx_locked:
            self.bridge.enroll_verified_pq_key(
                self.ALICE, self.pk2, self._sign_pop(self.bridge, self.ALICE, self.sk2, self.pk2)
            )
        self.assertEqual(ctx_locked.exception.reason, "ClassicalOverwriteLocked")

    def test_12_pq_signed_rotation_succeeds_post_lock_and_rejects_replay(self) -> None:
        pop1 = self._sign_pop(self.bridge, self.ALICE, self.sk1, self.pk1)
        self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, pop1)
        self.bridge.lock_classical_overwrite(self.ALICE)
        self.bridge.block_number = 500

        rot_sig = self._sign_rotate(self.bridge, self.ALICE, self.sk1, self.pk1, self.pk2, 0)
        new_pop = self._sign_pop(self.bridge, self.ALICE, self.sk2, self.pk2)
        self.bridge.rotate_pq_key(self.ALICE, self.pk2, rot_sig, new_pop)

        st = self.bridge.accounts[self.ALICE]
        self.assertEqual(st.pq_pub_key32, self.pk2)
        self.assertEqual(st.rotation_nonce, 1)
        self.assertEqual(st.enrolled_block, 500)

        # Old key no longer verifies for Alice; new key does
        msg = keccak256(b"post-rotation-tx")
        self.assertFalse(self.bridge.verify_account_signature(self.ALICE, msg, sign_slh_pure(self.sk1, self.pk1, msg)))
        self.assertTrue(self.bridge.verify_account_signature(self.ALICE, msg, sign_slh_pure(self.sk2, self.pk2, msg)))

        # Replaying rotation 0 (now nonce == 1 and key == pk2) fails
        with self.assertRaises(BridgeRevert) as ctx_same:
            self.bridge.rotate_pq_key(self.ALICE, self.pk2, rot_sig, new_pop)
        self.assertEqual(ctx_same.exception.reason, "SamePqPublicKey")

        # Rotating back to pk1 using stale nonce=0 fails even with valid pk2 signature
        stale_rot_sig = self._sign_rotate(self.bridge, self.ALICE, self.sk2, self.pk2, self.pk1, 0)
        pk1_pop = self._sign_pop(self.bridge, self.ALICE, self.sk1, self.pk1)
        with self.assertRaises(BridgeRevert) as ctx_replay:
            self.bridge.rotate_pq_key(self.ALICE, self.pk1, stale_rot_sig, pk1_pop)
        self.assertEqual(ctx_replay.exception.reason, "InvalidRotationSignature")

        # Valid nonce=1 rotation to pk3 succeeds
        rot_sig_1 = self._sign_rotate(self.bridge, self.ALICE, self.sk2, self.pk2, self.pk3, 1)
        pk3_pop = self._sign_pop(self.bridge, self.ALICE, self.sk3, self.pk3)
        self.bridge.rotate_pq_key(self.ALICE, self.pk3, rot_sig_1, pk3_pop)
        self.assertEqual(self.bridge.accounts[self.ALICE].pq_pub_key32, self.pk3)
        self.assertEqual(self.bridge.accounts[self.ALICE].rotation_nonce, 2)

    def test_13_rotation_requires_valid_new_key_pop_and_domain_separation(self) -> None:
        pop1 = self._sign_pop(self.bridge, self.ALICE, self.sk1, self.pk1)
        self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, pop1)
        rot_sig = self._sign_rotate(self.bridge, self.ALICE, self.sk1, self.pk1, self.pk2, 0)
        pop2_digest = compute_pop_digest(self.ARC_TESTNET_CHAIN_ID, self.BRIDGE, self.ALICE, self.pk2)
        bad_new_pop = sign_slh_pure(self.sk1, self.pk1, pop2_digest)
        with self.assertRaises(BridgeRevert) as ctx_pop:
            self.bridge.rotate_pq_key(self.ALICE, self.pk2, rot_sig, bad_new_pop)
        self.assertEqual(ctx_pop.exception.reason, "InvalidPopSignature")
        self.assertEqual(self.bridge.accounts[self.ALICE].rotation_nonce, 0)

        # PoP signature cannot substitute for rotation signature (domain separation)
        pop_as_rot = self._sign_pop(self.bridge, self.ALICE, self.sk1, self.pk1)
        good_new_pop = self._sign_pop(self.bridge, self.ALICE, self.sk2, self.pk2)
        with self.assertRaises(BridgeRevert) as ctx_dom:
            self.bridge.rotate_pq_key(self.ALICE, self.pk2, pop_as_rot, good_new_pop)
        self.assertEqual(ctx_dom.exception.reason, "InvalidRotationSignature")

    def test_14_dual_path_routing_pure_evm_vs_cryptographic_arc_activation(self) -> None:
        digest = keccak256(b"dual-path-check")
        sig = sign_slh_pure(self.sk1, self.pk1, digest)

        # Disabled -> routes exclusively to pure-EVM slhVerifier
        self.assertTrue(self.bridge.verify_signature(self.pk1, digest, sig))
        self.assertEqual(self.slh_target.call_count, 1)
        self.assertEqual(self.arc_target.call_count, 0)

        # Permissionless four-vector cryptographic probe activates Arc precompile (1 pure-EVM + 4 precompile calls)
        self.bridge.activate_arc_precompile(self.pk1, digest, sig)
        self.assertTrue(self.bridge.arc_precompile_enabled)
        self.assertEqual(self.slh_target.call_count, 2)
        self.assertEqual(self.arc_target.call_count, 4)

        # Subsequent verifications route exclusively to arcPrecompile
        self.assertTrue(self.bridge.verify_signature(self.pk1, digest, sig))
        self.assertEqual(self.slh_target.call_count, 2)
        self.assertEqual(self.arc_target.call_count, 5)

    def test_15_arc_precompile_empty_malformed_dirty_and_revert_fail_closed(self) -> None:
        digest = keccak256(b"precompile-fail-closed")
        sig = sign_slh_pure(self.sk1, self.pk1, digest)
        self.bridge.activate_arc_precompile(self.pk1, digest, sig)
        pure_calls_before = self.slh_target.call_count

        malformed_cases = (
            StaticCallResult(ok=True, returndata=b""),  # unactivated precompile
            StaticCallResult(ok=True, returndata=b"\x01" * 16),  # truncated
            StaticCallResult(ok=True, returndata=_abi_word_uint(1) + _abi_word_uint(0)),  # 64 B / returnbomb
            StaticCallResult(ok=True, returndata=_abi_word_uint(2)),  # non-canonical non-zero word
            StaticCallResult(ok=True, returndata=_abi_word_uint(0)),  # explicit false
            StaticCallResult(ok=False, returndata=_abi_word_uint(1)),  # reverted
        )
        for case in malformed_cases:
            self.arc_target.override_result = case
            self.assertFalse(self.bridge.verify_signature(self.pk1, digest, sig))
            self.assertEqual(self.bridge.verify_erc7913(self.pk1, digest, sig), ERC7913_INVALID)
        # Ensure pure-EVM fallback was NOT silently invoked while arcPrecompileEnabled=True
        self.assertEqual(self.slh_target.call_count, pure_calls_before)

    def test_16_eip7702_delegated_and_mutated_verifier_rejected(self) -> None:
        delegated_code = EIP7702_PREFIX + b"\x00" + bytes(20)
        delegated_target = MockVerifierTarget(
            "0x0000000000000000000000000000000000770201", delegated_code, self.sk_by_pk
        )
        with self.assertRaises(BridgeRevert) as ctx_ctor:
            ArcPqRegistryVerifierBridgeModel(
                bridge_address=self.BRIDGE,
                chain_id=self.ARC_TESTNET_CHAIN_ID,
                block_number=100,
                slh_target=delegated_target,
                arc_target=self.arc_target,
            )
        self.assertEqual(ctx_ctor.exception.reason, "Eip7702TargetForbidden")

        digest = keccak256(b"runtime-verifier-guard")
        sig = sign_slh_pure(self.sk1, self.pk1, digest)

        # Runtime mutation into EIP-7702 delegation fails closed
        self.slh_target.code = delegated_code
        self.assertFalse(self.bridge.verify_signature(self.pk1, digest, sig))

        # Runtime codehash change fails closed
        self.slh_target.code = b"\x60\x00\x60\x00\xf3"
        self.assertFalse(self.bridge.verify_signature(self.pk1, digest, sig))

        # Cleared code fails closed
        self.slh_target.code = b""
        self.assertFalse(self.bridge.verify_signature(self.pk1, digest, sig))

    def test_17_erc7913_and_erc165_conformance_non_reverting(self) -> None:
        self.assertTrue(self.bridge.supports_interface(ERC165_ID))
        self.assertTrue(self.bridge.supports_interface(ERC7913_MAGIC))
        self.assertFalse(self.bridge.supports_interface(ERC7913_INVALID))
        self.assertFalse(self.bridge.supports_interface(bytes.fromhex("12345678")))

        digest = keccak256(b"erc7913-payload")
        sig = sign_slh_pure(self.sk1, self.pk1, digest)
        self.assertEqual(self.bridge.verify_erc7913(self.pk1, digest, sig), ERC7913_MAGIC)

        # Invalid key lengths (!= 32 B) return 0xffffffff without reverting
        for bad_key in (b"", b"\xaa" * 20, b"\xaa" * 31, b"\xaa" * 33, b"\xaa" * 64, bytes(32)):
            self.assertEqual(self.bridge.verify_erc7913(bad_key, digest, sig), ERC7913_INVALID)

        # Invalid signature lengths (!= 7,856 B) return 0xffffffff without reverting
        for bad_sig in (b"", b"\xbb" * 65, b"\xbb" * (SLH_SIG_BYTES - 1), b"\xbb" * (SLH_SIG_BYTES + 1)):
            self.assertEqual(self.bridge.verify_erc7913(self.pk1, digest, bad_sig), ERC7913_INVALID)

    def test_18_delegatecall_self_isolation_across_mutations_and_views(self) -> None:
        pop_sig = self._sign_pop(self.bridge, self.ALICE, self.sk1, self.pk1)
        self.bridge.enroll_verified_pq_key(self.ALICE, self.pk1, pop_sig)

        bob_pop = self._sign_pop(self.bridge, self.BOB, self.sk_bob, self.pk_bob)
        with self.assertRaises(BridgeRevert) as ctx_enroll:
            self.bridge.enroll_verified_pq_key(self.BOB, self.pk_bob, bob_pop, exec_context_addr=self.ALICE)
        self.assertEqual(ctx_enroll.exception.reason, "DelegatedCallForbidden")

        with self.assertRaises(BridgeRevert) as ctx_lock:
            self.bridge.lock_classical_overwrite(self.ALICE, exec_context_addr=self.ALICE)
        self.assertEqual(ctx_lock.exception.reason, "DelegatedCallForbidden")

        for view_fn in (
            lambda: self.bridge.effective_cutoff_block(self.ALICE, exec_context_addr=self.ALICE),
            lambda: self.bridge.is_classical_overwrite_locked(self.ALICE, exec_context_addr=self.ALICE),
            lambda: self.bridge.get_account_pq_state(self.ALICE, exec_context_addr=self.ALICE),
            lambda: self.bridge.compute_pop_digest_view(self.ALICE, self.pk1, exec_context_addr=self.ALICE),
            lambda: self.bridge.compute_rotation_digest_view(self.ALICE, self.pk2, 0, exec_context_addr=self.ALICE),
        ):
            with self.assertRaises(BridgeRevert) as ctx_view:
                view_fn()
            self.assertEqual(ctx_view.exception.reason, "DelegatedCallForbidden")

        digest = keccak256(b"delegatecall-view")
        sig = sign_slh_pure(self.sk1, self.pk1, digest)
        self.assertFalse(self.bridge.verify_signature(self.pk1, digest, sig, exec_context_addr=self.ALICE))
        self.assertFalse(self.bridge.verify_account_signature(self.ALICE, digest, sig, exec_context_addr=self.ALICE))
        erc7913_res = self.bridge.verify_erc7913(self.pk1, digest, sig, exec_context_addr=self.ALICE)
        self.assertEqual(erc7913_res, ERC7913_INVALID)

    def test_19_non_canonical_precompile_backdoor_rejected_at_construction(self) -> None:
        fake_target = MockVerifierTarget(self.FAKE_PRECOMPILE, b"", self.sk_by_pk)
        with self.assertRaises(BridgeRevert) as ctx_fake:
            ArcPqRegistryVerifierBridgeModel(
                bridge_address=self.BRIDGE,
                chain_id=self.ARC_TESTNET_CHAIN_ID,
                block_number=100,
                slh_target=self.slh_target,
                arc_target=fake_target,
            )
        self.assertEqual(ctx_fake.exception.reason, "InvalidArcPrecompile")

    def test_20_adminless_precompile_activation_rejects_unactivated_or_always_true_targets(self) -> None:
        digest = keccak256(b"probe-vector")
        sig = sign_slh_pure(self.sk1, self.pk1, digest)

        # 1. Non-Arc deployment (arc_target=None -> address(0)) permanently forbids precompile activation
        pure_only_bridge = ArcPqRegistryVerifierBridgeModel(
            bridge_address=self.BRIDGE,
            chain_id=self.ARC_TESTNET_CHAIN_ID,
            block_number=100,
            slh_target=self.slh_target,
            arc_target=None,
        )
        with self.assertRaises(BridgeRevert) as ctx_disabled:
            pure_only_bridge.activate_arc_precompile(self.pk1, digest, sig)
        self.assertEqual(ctx_disabled.exception.reason, "InvalidArcPrecompile")

        # 2. Invalid probe signature rejected by pure-EVM GlauxSlhVerifier before touching precompile
        bad_sig = bytearray(sig)
        bad_sig[10] ^= 0xFF
        with self.assertRaises(BridgeRevert) as ctx_badsig:
            self.bridge.activate_arc_precompile(self.pk1, digest, bytes(bad_sig))
        self.assertEqual(ctx_badsig.exception.reason, "InvalidProbeSignature")
        self.assertEqual(self.arc_target.call_count, 0)

        # 3. Unactivated precompile (0-byte return) cannot be prematurely enabled to DoS accounts
        self.arc_target.override_result = StaticCallResult(ok=True, returndata=b"")
        with self.assertRaises(BridgeRevert) as ctx_empty:
            self.bridge.activate_arc_precompile(self.pk1, digest, sig)
        self.assertEqual(ctx_empty.exception.reason, "ArcPrecompileProbeFailed")
        self.assertFalse(self.bridge.arc_precompile_enabled)

        # 4. Broken always-true precompile fails the bit-flipped negative probe
        self.arc_target.override_result = StaticCallResult(ok=True, returndata=_abi_word_uint(1))
        with self.assertRaises(BridgeRevert) as ctx_always_true:
            self.bridge.activate_arc_precompile(self.pk1, digest, sig)
        self.assertEqual(ctx_always_true.exception.reason, "ArcPrecompileProbeFailed")
        self.assertFalse(self.bridge.arc_precompile_enabled)

        # 5. Healthy precompile passes both positive and negative probes and latches one-way
        self.arc_target.override_result = None
        self.bridge.activate_arc_precompile(self.pk1, digest, sig)
        self.assertTrue(self.bridge.arc_precompile_enabled)
        with self.assertRaises(BridgeRevert) as ctx_already:
            self.bridge.activate_arc_precompile(self.pk1, digest, sig)
        self.assertEqual(ctx_already.exception.reason, "ArcPrecompileAlreadyEnabled")

    def test_21_constructor_cannot_bypass_probe_and_starts_disabled(self) -> None:
        self.assertFalse(self.bridge.arc_precompile_enabled)
        with self.assertRaises(TypeError):
            ArcPqRegistryVerifierBridgeModel(  # type: ignore[call-arg]
                bridge_address=self.BRIDGE,
                chain_id=self.ARC_TESTNET_CHAIN_ID,
                block_number=100,
                slh_target=self.slh_target,
                arc_target=self.arc_target,
                arc_precompile_enabled=True,
            )
        src = CONTRACT_PATH.read_text(encoding="utf-8")
        self.assertNotIn("_arcPrecompileEnabled", src)

    def test_22_probe_rejects_stub_ignoring_pubkey_or_signature(self) -> None:
        digest = keccak256(b"probe-full-binding")
        sig = sign_slh_pure(self.sk1, self.pk1, digest)

        # Stub that only checks digest == expected digest (ignores pubkey) MUST fail probe
        self.arc_target.custom_handler = lambda _pk, d, _s: StaticCallResult(
            ok=True, returndata=_abi_word_uint(1 if d == digest else 0)
        )
        with self.assertRaises(BridgeRevert) as ctx_pk:
            self.bridge.activate_arc_precompile(self.pk1, digest, sig)
        self.assertEqual(ctx_pk.exception.reason, "ArcPrecompileProbeFailed")
        self.assertFalse(self.bridge.arc_precompile_enabled)

        # Stub that checks pk & digest but ignores signature bytes MUST fail probe
        self.arc_target.custom_handler = lambda pk, d, _s: StaticCallResult(
            ok=True, returndata=_abi_word_uint(1 if (pk == self.pk1 and d == digest) else 0)
        )
        with self.assertRaises(BridgeRevert) as ctx_sig:
            self.bridge.activate_arc_precompile(self.pk1, digest, sig)
        self.assertEqual(ctx_sig.exception.reason, "ArcPrecompileProbeFailed")
        self.assertFalse(self.bridge.arc_precompile_enabled)


if __name__ == "__main__":
    unittest.main()
