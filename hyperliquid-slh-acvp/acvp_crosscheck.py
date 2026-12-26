#!/usr/bin/env python3
"""Offline FIPS 205 SLH-DSA-SHA2-128s ACVP cross-check & Hyperliquid clear-sign / lockout guard.

Targets hyperliquid-dex/slh-auth-example@9b0e4fff (issues #2 and #3):
  1. Verifies real NIST ACVP SLH-DSA-SHA2-128s pure-mode vectors against OpenSSL 3.5+ (including
     invoking OpenSSL directly on 7,855 B and 7,857 B signature-length negative vectors).
  2. Exercises Hyperliquid domain separation (SLH_CONTEXT = b"Hyperliquid") with live sign/verify
     and 1-bit tamper rejection.
  3. Enforces canonical MessagePack top-level envelope ("a" | "k" | "e"), strict /core action
     field order ("c", "k", "u", "a", "n", ["e"]), and post-Dec-24 key-message field order
     ("c", "u") with lowercase 0x addresses and inner action nonce parity.
  4. Detects third-party setAuthState lock-out attempts where an untrusted caller supplies a valid
     SLH possession proof (post-Dec-24 MessagePack {"k": {"c", "u"}}, with optional explicit
     legacy pre-Dec-24 0x01 0x02 || address support) for a key the user does not own.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ALGORITHM = "SLH-DSA-SHA2-128s"
MIN_OPENSSL_VERSION = (3, 5)
SLH_PK_LEN = 32
SLH_SIG_LEN = 7856
SLH_CONTEXT = b"Hyperliquid"
ECDSA_PREFIX = b"\x19Hyperliquid"
LEGACY_SET_AUTH_TESTNET_PREFIX = b"\x01\x02"
DEFAULT_MAX_MSGPACK_DEPTH = 32

# DER SubjectPublicKeyInfo prefix for OID 2.16.840.1.101.3.4.3.20 (id-slh-dsa-sha2-128s)
SPKI_PREFIX = bytes.fromhex("3030300b0609608648016503040314032100")

TOP_LEVEL_KEYS = frozenset({"a", "k", "e"})
VALID_CHAINS = frozenset({"Testnet", "Mainnet"})
KEY_MSG_ORDER = ("c", "u")
CORE_REQUIRED_ORDER = ("c", "k", "u", "a", "n")
CORE_OPTIONAL_ORDER = ("c", "k", "u", "a", "n", "e")
# Always use `.fullmatch()`: with `.match()`, `$` would also accept a trailing newline.
EVM_ADDRESS_RE = re.compile(r"0x[0-9a-fA-F]{40}")
LOWERCASE_EVM_ADDRESS_RE = re.compile(r"0x[0-9a-f]{40}")


class OpensslError(RuntimeError):
    """Operational OpenSSL failure (never silently treated as signature rejection)."""


class PayloadValidationError(ValueError):
    """Raised when a Hyperliquid MessagePack or setAuthState payload violates safety rules."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.detail = message


# ---------------------------------------------------------------------------
# OpenSSL 3.5+ SLH-DSA-SHA2-128s wrapper
# ---------------------------------------------------------------------------

def find_openssl() -> str:
    requested = os.environ.get("OPENSSL")
    if requested:
        resolved = shutil.which(requested) or (requested if Path(requested).is_file() else None)
        if resolved is None:
            raise OpensslError(f"OPENSSL binary not found: {requested}")
        return resolved
    homebrew = "/opt/homebrew/opt/openssl@3/bin/openssl"
    if os.access(homebrew, os.X_OK):
        return homebrew
    fallback = shutil.which("openssl")
    if fallback is None:
        raise OpensslError("openssl binary not found on PATH")
    return fallback


def _run_openssl(binary: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [binary, *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        errors="replace",
        timeout=120,
        check=False,
    )


def check_openssl_support(binary: str) -> str:
    ver_res = _run_openssl(binary, "version")
    if ver_res.returncode != 0:
        raise OpensslError(f"openssl version failed: {ver_res.stderr.strip()}")
    version_text = ver_res.stdout.strip()
    match = re.match(r"OpenSSL (\d+)\.(\d+)\.(\d+)", version_text)
    if match is None:
        raise OpensslError(f"OpenSSL 3.5+ required, got: {version_text!r}")
    version_tuple = tuple(int(p) for p in match.groups())
    if version_tuple[:2] < MIN_OPENSSL_VERSION:
        raise OpensslError(f"OpenSSL 3.5+ required, got: {version_text!r}")

    alg_res = _run_openssl(binary, "list", "-signature-algorithms")
    if alg_res.returncode != 0:
        raise OpensslError(f"openssl list failed: {alg_res.stderr.strip()}")
    if not re.search(rf"(?<![\w-]){re.escape(ALGORITHM)}(?![\w-])", alg_res.stdout, re.IGNORECASE):
        raise OpensslError(f"{version_text} does not support {ALGORITHM}")
    return version_text


def encode_spki(pk: bytes) -> bytes:
    if len(pk) != SLH_PK_LEN:
        raise ValueError(f"public key must be {SLH_PK_LEN} bytes, got {len(pk)}")
    return SPKI_PREFIX + pk


def decode_spki(spki: bytes) -> bytes:
    expected_len = len(SPKI_PREFIX) + SLH_PK_LEN
    if len(spki) != expected_len or not spki.startswith(SPKI_PREFIX):
        raise ValueError(f"unexpected DER SPKI encoding for {ALGORITHM}")
    return spki[len(SPKI_PREFIX):]


def generate_keypair(binary: str, directory: Path, seed: bytes | None = None) -> tuple[Path, bytes]:
    key_pem = directory / "sk.pem"
    pub_der = directory / "pk.der"
    opts: list[str] = []
    if seed is not None:
        if len(seed) != 48:
            raise ValueError(f"seed must be 48 bytes, got {len(seed)}")
        opts = ["-pkeyopt", f"hexseed:{seed.hex()}"]
    res = _run_openssl(binary, "genpkey", "-algorithm", ALGORITHM, *opts, "-out", str(key_pem))
    if res.returncode != 0:
        raise OpensslError(f"genpkey failed: {res.stderr.strip()}")
    pub_res = _run_openssl(binary, "pkey", "-in", str(key_pem), "-pubout", "-outform", "DER", "-out", str(pub_der))
    if pub_res.returncode != 0:
        raise OpensslError(f"pkey export failed: {pub_res.stderr.strip()}")
    return key_pem, decode_spki(pub_der.read_bytes())


def sign_pure(
    binary: str,
    key_pem: Path,
    message: bytes,
    context: bytes = b"",
    deterministic: bool = True,
) -> bytes:
    if len(context) > 255:
        raise ValueError("context length must be <= 255 bytes")
    with tempfile.TemporaryDirectory(prefix="slh-sign-") as tmp:
        tmp_dir = Path(tmp)
        msg_path = tmp_dir / "msg.bin"
        sig_path = tmp_dir / "sig.bin"
        msg_path.write_bytes(message)
        args = ["pkeyutl", "-sign", "-rawin", "-inkey", str(key_pem), "-in", str(msg_path), "-out", str(sig_path)]
        if context:
            args += ["-pkeyopt", f"hexcontext-string:{context.hex()}"]
        if deterministic:
            args += ["-pkeyopt", "deterministic:1"]
        res = _run_openssl(binary, *args)
        if res.returncode != 0:
            raise OpensslError(f"sign failed: {res.stderr.strip()}")
        sig = sig_path.read_bytes()
        if len(sig) != SLH_SIG_LEN:
            raise OpensslError(f"unexpected signature length {len(sig)}")
        return sig


def verify_pure(binary: str, pk: bytes, message: bytes, signature: bytes, context: bytes = b"") -> bool:
    """Verify a FIPS 205 SLH-DSA-SHA2-128s pure-mode signature via OpenSSL 3.5+.

    Pre-OpenSSL framing checks apply ONLY to the 32-byte SPKI DER public key encoding and the
    FIPS 205 255-byte context length ceiling; signature length validation (including 7,855 B and
    7,857 B boundary vectors) is delegated directly to OpenSSL `pkeyutl -verify -rawin`.
    """
    if len(pk) != SLH_PK_LEN or len(context) > 255:
        return False
    with tempfile.TemporaryDirectory(prefix="slh-verify-") as tmp:
        tmp_dir = Path(tmp)
        pub_der = tmp_dir / "pub.der"
        msg_path = tmp_dir / "msg.bin"
        sig_path = tmp_dir / "sig.bin"
        pub_der.write_bytes(encode_spki(pk))
        msg_path.write_bytes(message)
        sig_path.write_bytes(signature)
        args = [
            "pkeyutl",
            "-verify",
            "-rawin",
            "-pubin",
            "-keyform",
            "DER",
            "-inkey",
            str(pub_der),
            "-in",
            str(msg_path),
            "-sigfile",
            str(sig_path),
        ]
        if context:
            args += ["-pkeyopt", f"hexcontext-string:{context.hex()}"]
        res = _run_openssl(binary, *args)
        verdict = res.stdout.strip()
        if res.returncode == 0 and verdict == "Signature Verified Successfully":
            return True
        stderr = res.stderr.strip()
        if res.returncode == 1 and verdict == "Signature Verification Failure":
            mismatch = ":digital envelope routines:EVP_DigestVerify:provider signature failure:"
            if not stderr or (mismatch in stderr and "\n" not in stderr):
                return False
        raise OpensslError(f"unexpected OpenSSL verify outcome (rc={res.returncode}): {stderr or verdict}")


# ---------------------------------------------------------------------------
# Strict order-preserving MessagePack codec (zero third-party deps)
# ---------------------------------------------------------------------------

def msgpack_encode(value: Any) -> bytes:
    """Encode Python values (dict preserving insertion order, list, str, bytes, int, bool, None)."""
    out = bytearray()

    def encode_str(s: str) -> None:
        raw = s.encode("utf-8")
        n = len(raw)
        if n <= 31:
            out.append(0xA0 | n)
        elif n <= 0xFF:
            out.extend((0xD9, n))
        elif n <= 0xFFFF:
            out.append(0xDA)
            out.extend(struct.pack(">H", n))
        else:
            out.append(0xDB)
            out.extend(struct.pack(">I", n))
        out.extend(raw)

    def encode_bin(b: bytes) -> None:
        n = len(b)
        if n <= 0xFF:
            out.extend((0xC4, n))
        elif n <= 0xFFFF:
            out.append(0xC5)
            out.extend(struct.pack(">H", n))
        else:
            out.append(0xC6)
            out.extend(struct.pack(">I", n))
        out.extend(b)

    def encode_int(v: int) -> None:
        if 0 <= v <= 0x7F:
            out.append(v)
        elif -32 <= v < 0:
            out.append(v & 0xFF)
        elif 0 <= v <= 0xFF:
            out.extend((0xCC, v))
        elif 0 <= v <= 0xFFFF:
            out.append(0xCD)
            out.extend(struct.pack(">H", v))
        elif 0 <= v <= 0xFFFFFFFF:
            out.append(0xCE)
            out.extend(struct.pack(">I", v))
        elif 0 <= v <= 0xFFFFFFFFFFFFFFFF:
            out.append(0xCF)
            out.extend(struct.pack(">Q", v))
        elif -128 <= v < 0:
            out.append(0xD0)
            out.extend(struct.pack(">b", v))
        elif -32768 <= v < 0:
            out.append(0xD1)
            out.extend(struct.pack(">h", v))
        elif -2147483648 <= v < 0:
            out.append(0xD2)
            out.extend(struct.pack(">i", v))
        elif -(1 << 63) <= v < 0:
            out.append(0xD3)
            out.extend(struct.pack(">q", v))
        else:
            raise ValueError(f"integer out of MessagePack 64-bit range: {v}")

    def emit(obj: Any) -> None:
        if obj is None:
            out.append(0xC0)
        elif isinstance(obj, bool):
            out.append(0xC3 if obj else 0xC2)
        elif isinstance(obj, int):
            encode_int(obj)
        elif isinstance(obj, str):
            encode_str(obj)
        elif isinstance(obj, (bytes, bytearray)):
            encode_bin(bytes(obj))
        elif isinstance(obj, (list, tuple)):
            n = len(obj)
            if n <= 15:
                out.append(0x90 | n)
            elif n <= 0xFFFF:
                out.append(0xDC)
                out.extend(struct.pack(">H", n))
            else:
                out.append(0xDD)
                out.extend(struct.pack(">I", n))
            for item in obj:
                emit(item)
        elif isinstance(obj, dict):
            n = len(obj)
            if n <= 15:
                out.append(0x80 | n)
            elif n <= 0xFFFF:
                out.append(0xDE)
                out.extend(struct.pack(">H", n))
            else:
                out.append(0xDF)
                out.extend(struct.pack(">I", n))
            for k, v in obj.items():
                emit(k)
                emit(v)
        else:
            raise TypeError(f"unsupported MessagePack type: {type(obj).__name__}")

    emit(value)
    return bytes(out)


@dataclass(frozen=True)
class OrderedMap:
    entries: tuple[tuple[Any, Any], ...]

    @property
    def keys(self) -> tuple[Any, ...]:
        return tuple(k for k, _ in self.entries)

    def as_dict(self) -> dict[Any, Any]:
        return dict(self.entries)


def msgpack_decode_ordered(data: bytes, *, max_depth: int = DEFAULT_MAX_MSGPACK_DEPTH) -> Any:
    """Decode MessagePack preserving exact wire key order, depth-bounded, rejecting duplicate keys."""
    if max_depth < 1:
        raise ValueError("max_depth must be >= 1")
    pos = 0
    end = len(data)

    def read_bytes(n: int) -> bytes:
        nonlocal pos
        if pos + n > end:
            raise PayloadValidationError("TRUNCATED_MSGPACK", "unexpected end of MessagePack buffer")
        chunk = data[pos : pos + n]
        pos += n
        return chunk

    def decode_utf8(raw: bytes) -> str:
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise PayloadValidationError("INVALID_UTF8", f"invalid UTF-8 string in MessagePack: {exc}") from exc

    def read_map(n: int, depth: int) -> OrderedMap:
        next_depth = depth + 1
        if next_depth > max_depth:
            raise PayloadValidationError("MAX_DEPTH_EXCEEDED", f"MessagePack nesting depth exceeds {max_depth}")
        entries: list[tuple[Any, Any]] = []
        seen: set[Any] = set()
        for _ in range(n):
            k = decode_one(next_depth)
            try:
                is_dup = k in seen
            except TypeError as exc:
                raise PayloadValidationError("INVALID_MAP_KEY", "MessagePack map keys must be hashable") from exc
            if is_dup:
                raise PayloadValidationError("DUPLICATE_MAP_KEY", f"duplicate MessagePack map key {k!r}")
            seen.add(k)
            v = decode_one(next_depth)
            entries.append((k, v))
        return OrderedMap(tuple(entries))

    def read_array(n: int, depth: int) -> list[Any]:
        next_depth = depth + 1
        if next_depth > max_depth:
            raise PayloadValidationError("MAX_DEPTH_EXCEEDED", f"MessagePack nesting depth exceeds {max_depth}")
        return [decode_one(next_depth) for _ in range(n)]

    def decode_one(depth: int) -> Any:
        b = read_bytes(1)[0]
        if b <= 0x7F:
            return b
        if b >= 0xE0:
            return b - 256
        if 0x80 <= b <= 0x8F:
            return read_map(b & 0x0F, depth)
        if 0x90 <= b <= 0x9F:
            return read_array(b & 0x0F, depth)
        if 0xA0 <= b <= 0xBF:
            return decode_utf8(read_bytes(b & 0x1F))
        if b == 0xC0:
            return None
        if b == 0xC2:
            return False
        if b == 0xC3:
            return True
        if b == 0xC4:
            return read_bytes(read_bytes(1)[0])
        if b == 0xC5:
            return read_bytes(struct.unpack(">H", read_bytes(2))[0])
        if b == 0xC6:
            return read_bytes(struct.unpack(">I", read_bytes(4))[0])
        if b == 0xCC:
            return read_bytes(1)[0]
        if b == 0xCD:
            return struct.unpack(">H", read_bytes(2))[0]
        if b == 0xCE:
            return struct.unpack(">I", read_bytes(4))[0]
        if b == 0xCF:
            return struct.unpack(">Q", read_bytes(8))[0]
        if b == 0xD0:
            return struct.unpack(">b", read_bytes(1))[0]
        if b == 0xD1:
            return struct.unpack(">h", read_bytes(2))[0]
        if b == 0xD2:
            return struct.unpack(">i", read_bytes(4))[0]
        if b == 0xD3:
            return struct.unpack(">q", read_bytes(8))[0]
        if b == 0xD9:
            return decode_utf8(read_bytes(read_bytes(1)[0]))
        if b == 0xDA:
            return decode_utf8(read_bytes(struct.unpack(">H", read_bytes(2))[0]))
        if b == 0xDB:
            return decode_utf8(read_bytes(struct.unpack(">I", read_bytes(4))[0]))
        if b == 0xDC:
            return read_array(struct.unpack(">H", read_bytes(2))[0], depth)
        if b == 0xDD:
            return read_array(struct.unpack(">I", read_bytes(4))[0], depth)
        if b == 0xDE:
            return read_map(struct.unpack(">H", read_bytes(2))[0], depth)
        if b == 0xDF:
            return read_map(struct.unpack(">I", read_bytes(4))[0], depth)
        raise PayloadValidationError("UNSUPPORTED_MSGPACK_TAG", f"unsupported MessagePack tag 0x{b:02x}")

    obj = decode_one(0)
    if pos != end:
        raise PayloadValidationError("TRAILING_BYTES", f"{end - pos} trailing bytes after MessagePack object")
    return obj


def _to_plain_dict(obj: Any) -> Any:
    if isinstance(obj, OrderedMap):
        # The generic decoder allows hashable map keys, but msgpack_encode() cannot re-encode them.
        if any(isinstance(k, OrderedMap) for k in obj.keys):
            raise PayloadValidationError("INVALID_MAP_KEY", "Hyperliquid payload map keys must be scalar values")
        return {k: _to_plain_dict(v) for k, v in obj.entries}
    if isinstance(obj, list):
        return [_to_plain_dict(x) for x in obj]
    return obj


# ---------------------------------------------------------------------------
# Hyperliquid clear-signing & setAuthState lock-out guards (9b0e4fff, #2 & #3)
# ---------------------------------------------------------------------------

def _validate_chain(chain: Any) -> str:
    if not isinstance(chain, str) or chain not in VALID_CHAINS:
        raise PayloadValidationError(
            "INVALID_CHAIN", f"field 'c' must be one of {sorted(VALID_CHAINS)}, got {chain!r}"
        )
    return chain


def _validate_lowercase_address(user: Any) -> str:
    if not isinstance(user, str) or not LOWERCASE_EVM_ADDRESS_RE.fullmatch(user):
        raise PayloadValidationError(
            "INVALID_USER_ADDRESS", f"field 'u' must be lowercase 0x + 40 hex chars, got {user!r}"
        )
    return user


def validate_hyperliquid_payload(raw_msgpack: bytes) -> dict[str, Any]:
    """Validate Hyperliquid top-level MessagePack envelope against slh-auth-example@9b0e4fff.

    Enforces:
      - Top-level map has exactly 1 key in {"a", "k", "e"}.
      - "e" (HyperEVM tx): non-empty raw binary payload.
      - "k" (key/possession message, src/signing.rs:230-243): exact field order ("c", "u") with
        c in {"Testnet", "Mainnet"} and lowercase 0x[0-9a-f]{40} u.
      - "a" (/core action): exact field order ("c", "k", "u", "a", "n") or
        ("c", "k", "u", "a", "n", "e") with c in {"Testnet", "Mainnet"}, lowercase u, uint64 n,
        optional uint64 e, and inner action["nonce"] == n when present.
      - Canonical re-encoding matches the original wire bytes identically.
    """
    decoded = msgpack_decode_ordered(raw_msgpack)
    if not isinstance(decoded, OrderedMap):
        raise PayloadValidationError("INVALID_TOP_LEVEL", "top-level payload must be a MessagePack map")
    if len(decoded.entries) != 1:
        raise PayloadValidationError(
            "NON_SINGLE_KEY_ENVELOPE",
            f"top-level map must have exactly 1 key in {sorted(TOP_LEVEL_KEYS)}, got {decoded.keys!r}",
        )
    envelope_tag, body = decoded.entries[0]
    if envelope_tag not in TOP_LEVEL_KEYS:
        raise PayloadValidationError(
            "UNKNOWN_ENVELOPE_TAG",
            f"top-level key must be one of {sorted(TOP_LEVEL_KEYS)}, got {envelope_tag!r}",
        )

    if envelope_tag == "e":
        if not isinstance(body, bytes) or len(body) == 0:
            raise PayloadValidationError("INVALID_EVM_TX", "HyperEVM 'e' payload must be non-empty binary")
        reencoded = msgpack_encode({"e": body})
        if reencoded != raw_msgpack:
            raise PayloadValidationError("NON_CANONICAL_ENCODING", "wire bytes do not match canonical MessagePack")
        return {"envelope": "e", "rawEvmTxBytes": len(body)}

    if envelope_tag == "k":
        if not isinstance(body, OrderedMap):
            raise PayloadValidationError("INVALID_KEY_BODY", "'k' key-message body must be a MessagePack map")
        keys = body.keys
        if keys != KEY_MSG_ORDER:
            key_set = set(keys)
            if key_set == set(KEY_MSG_ORDER):
                raise PayloadValidationError(
                    "NON_CANONICAL_FIELD_ORDER",
                    f"'k' key-message fields must follow exact order c, u; got {list(keys)}",
                )
            missing = [k for k in KEY_MSG_ORDER if k not in key_set]
            extra = [k for k in keys if k not in set(KEY_MSG_ORDER)]
            if missing:
                raise PayloadValidationError("MISSING_REQUIRED_FIELDS", f"missing 'k' key-message fields: {missing}")
            raise PayloadValidationError("UNKNOWN_FIELDS", f"unknown 'k' key-message fields: {extra}")

        fields = body.as_dict()
        chain = _validate_chain(fields["c"])
        user = _validate_lowercase_address(fields["u"])

        reencoded = msgpack_encode({"k": _to_plain_dict(body)})
        if reencoded != raw_msgpack:
            raise PayloadValidationError("NON_CANONICAL_ENCODING", "wire bytes differ from canonical MessagePack")

        return {
            "envelope": "k",
            "fieldOrder": list(keys),
            "chain": chain,
            "user": user,
        }

    # envelope_tag == "a" (/core action)
    if not isinstance(body, OrderedMap):
        raise PayloadValidationError("INVALID_CORE_BODY", "'a' body must be a MessagePack map")

    keys = body.keys
    if keys not in (CORE_REQUIRED_ORDER, CORE_OPTIONAL_ORDER):
        key_set = set(keys)
        if key_set in (set(CORE_REQUIRED_ORDER), set(CORE_OPTIONAL_ORDER)):
            raise PayloadValidationError(
                "NON_CANONICAL_FIELD_ORDER",
                f"/core fields must follow exact order c, k, u, a, n, [e]; got {list(keys)}",
            )
        missing = [k for k in CORE_REQUIRED_ORDER if k not in key_set]
        extra = [k for k in keys if k not in set(CORE_OPTIONAL_ORDER)]
        if missing:
            raise PayloadValidationError("MISSING_REQUIRED_FIELDS", f"missing /core fields: {missing}")
        raise PayloadValidationError("UNKNOWN_FIELDS", f"unknown /core fields: {extra}")

    fields = body.as_dict()
    chain = _validate_chain(fields["c"])
    kind = fields["k"]
    if not isinstance(kind, str) or not kind:
        raise PayloadValidationError("INVALID_ACTION_KIND", f"field 'k' must be a non-empty string, got {kind!r}")
    user = _validate_lowercase_address(fields["u"])
    nonce = fields["n"]
    if isinstance(nonce, bool) or not isinstance(nonce, int) or nonce < 0 or nonce >= (1 << 64):
        raise PayloadValidationError("INVALID_NONCE", f"field 'n' must be uint64, got {nonce!r}")
    if "e" in fields:
        exp = fields["e"]
        if isinstance(exp, bool) or not isinstance(exp, int) or exp < 0 or exp >= (1 << 64):
            raise PayloadValidationError("INVALID_EXPIRES_AFTER", f"field 'e' must be uint64, got {exp!r}")

    action = fields["a"]
    if isinstance(action, OrderedMap):
        action_dict = action.as_dict()
        # `True == 1` in Python, so a boolean inner nonce must be rejected explicitly.
        if "nonce" in action_dict and (
            isinstance(action_dict["nonce"], bool) or action_dict["nonce"] != nonce
        ):
            raise PayloadValidationError(
                "NONCE_MISMATCH",
                f"inner action['nonce'] ({action_dict['nonce']!r}) != outer field 'n' ({nonce!r})",
            )

    reencoded = msgpack_encode({"a": _to_plain_dict(body)})
    if reencoded != raw_msgpack:
        raise PayloadValidationError("NON_CANONICAL_ENCODING", "wire bytes differ from canonical MessagePack encoding")

    return {
        "envelope": "a",
        "fieldOrder": list(keys),
        "chain": chain,
        "kind": kind,
        "user": user,
        "nonce": nonce,
    }


def build_set_auth_possession_message(
    user_address: str,
    *,
    chain: str = "Testnet",
    legacy_prefix: bytes | None = None,
) -> bytes:
    """Build Hyperliquid setAuthState possession proof message.

    Post-Dec-24 (slh-auth-example@9b0e4fff, src/signing.rs:230-243) default:
        MessagePack({"k": {"c": chain, "u": user_address.lower()}})

    Legacy pre-Dec-24 binary format (superseded by 9b0e4fff):
        Only emitted when `legacy_prefix` (e.g. LEGACY_SET_AUTH_TESTNET_PREFIX = b"\\x01\\x02")
        is passed explicitly.
    """
    if not isinstance(user_address, str) or not EVM_ADDRESS_RE.fullmatch(user_address):
        raise PayloadValidationError("INVALID_USER_ADDRESS", f"invalid EVM address: {user_address!r}")
    if legacy_prefix is not None:
        if len(legacy_prefix) < 2:
            raise PayloadValidationError("INVALID_NETWORK_PREFIX", "explicit legacy prefix (>= 2 B) required")
        return legacy_prefix + bytes.fromhex(user_address[2:])
    _validate_chain(chain)
    return msgpack_encode({"k": {"c": chain, "u": user_address.lower()}})


def validate_set_auth_state(
    binary: str,
    *,
    user_address: str,
    proposed_slh_pk: bytes,
    possession_sig: bytes,
    trusted_user_pubkeys: set[bytes],
    chain: str = "Testnet",
    legacy_prefix: bytes | None = None,
) -> dict[str, Any]:
    """Verify setAuthState possession proof AND guard against third-party key lock-out (Issue #2).

    A valid SLH signature over the key-message envelope {"k": {"c", "u"}} proves only that *some*
    party holds the private key for `proposed_slh_pk`. Before signing the ECDSA half of
    `setAuthState`, the signer MUST confirm `proposed_slh_pk` belongs to the user's attested key
    inventory; otherwise a malicious dApp can bind its own SLH key and lock the account out of
    every subsequent action.
    """
    msg = build_set_auth_possession_message(user_address, chain=chain, legacy_prefix=legacy_prefix)
    if legacy_prefix is None:
        validate_hyperliquid_payload(msg)
    if len(proposed_slh_pk) != SLH_PK_LEN:
        raise PayloadValidationError(
            "INVALID_SLH_PUBKEY", f"expected {SLH_PK_LEN} B pubkey, got {len(proposed_slh_pk)}"
        )
    if len(possession_sig) != SLH_SIG_LEN:
        raise PayloadValidationError("INVALID_SLH_SIG_LEN", f"expected {SLH_SIG_LEN} B sig, got {len(possession_sig)}")

    sig_ok = verify_pure(binary, proposed_slh_pk, msg, possession_sig, context=SLH_CONTEXT)
    if not sig_ok:
        raise PayloadValidationError(
            "INVALID_POSSESSION_PROOF",
            "SLH-DSA possession proof signature failed verification under Hyperliquid context",
        )

    if proposed_slh_pk not in trusted_user_pubkeys:
        raise PayloadValidationError(
            "THIRD_PARTY_LOCKOUT_RISK",
            "possession proof is cryptographically valid, but proposed SLH pubkey is NOT in user's "
            "attested local/hardware key set; refusing ECDSA setAuthState to prevent account lock-out",
        )

    result: dict[str, Any] = {
        "status": "APPROVED",
        "format": "legacy-binary" if legacy_prefix is not None else "msgpack-k",
        "userAddress": user_address.lower(),
        "slhPubkey": "0x" + proposed_slh_pk.hex(),
    }
    if legacy_prefix is not None:
        result["legacyPrefix"] = "0x" + legacy_prefix.hex()
    else:
        result["chain"] = chain
    return result


def flip_bit(data: bytes, byte_index: int = -1, bit_mask: int = 0x01) -> bytes:
    buf = bytearray(data)
    buf[byte_index] ^= bit_mask
    return bytes(buf)


def _unhex(s: str) -> bytes:
    return bytes.fromhex(s.removeprefix("0x"))


# ---------------------------------------------------------------------------
# CLI runner
# ---------------------------------------------------------------------------

def run_crosscheck(vectors_path: Path) -> int:
    binary = find_openssl()
    version = check_openssl_support(binary)
    doc = json.loads(vectors_path.read_text(encoding="utf-8"))
    vectors = doc["vectors"]

    print(f"OpenSSL: {version}")
    print(f"Corpus:  {doc['source']} @ {doc['sourceCommit'][:12]} ({doc['parameterSet']}, {len(vectors)} vectors)")
    print("-" * 78)

    passed_pos = 0
    rejected_neg = 0
    failures = 0

    for vec in vectors:
        pk = _unhex(vec["pk"])
        ctx = _unhex(vec["context"])
        msg = _unhex(vec["message"])
        sig = _unhex(vec["signature"])
        expected = bool(vec["expected"])
        actual = verify_pure(binary, pk, msg, sig, context=ctx)
        ok = actual == expected
        if not ok:
            failures += 1
        elif expected:
            passed_pos += 1
        else:
            rejected_neg += 1
        tag = "PASS" if ok else "FAIL"
        verdict_str = "VALID" if actual else "REJECTED"
        print(f"  [{tag}] {vec['id']:<20} expected={expected!s:<5} actual={verdict_str:<8} ({vec['reason']})")

    print("-" * 78)
    print("Hyperliquid live context + clear-signing + setAuthState lockout checks:")

    with tempfile.TemporaryDirectory(prefix="hl-kit-b-") as tmp:
        tmp_dir = Path(tmp)
        user_sk, user_pk = generate_keypair(binary, tmp_dir)
        attacker_dir = tmp_dir / "attacker"
        attacker_dir.mkdir()
        attacker_sk, attacker_pk = generate_keypair(binary, attacker_dir)

        # 1. Canonical /core payload + Hyperliquid SLH context sign/verify + 1-bit tamper
        canonical_payload = msgpack_encode(
            {
                "a": {
                    "c": "Testnet",
                    "k": "m",
                    "u": "0x1111111111111111111111111111111111111111",
                    "a": {"type": "order", "asset": 0, "isBuy": True, "limitPx": "100000", "sz": "1"},
                    "n": 1735123456789,
                }
            }
        )
        validate_hyperliquid_payload(canonical_payload)
        hl_sig = sign_pure(binary, user_sk, canonical_payload, context=SLH_CONTEXT)
        assert verify_pure(binary, user_pk, canonical_payload, hl_sig, context=SLH_CONTEXT), "live HL verify failed"
        assert not verify_pure(binary, user_pk, canonical_payload, flip_bit(hl_sig, -1), context=SLH_CONTEXT), (
            "1-bit tampered sig was NOT rejected"
        )
        assert not verify_pure(binary, user_pk, canonical_payload, hl_sig, context=b""), (
            "empty-context domain confusion was NOT rejected"
        )
        print("  [PASS] live SLH_CONTEXT=b'Hyperliquid' verify + 1-bit tamper reject + wrong-context reject")

        # 2. Out-of-order MessagePack /core fields rejected
        bad_order_payload = msgpack_encode(
            {
                "a": {
                    "k": "m",
                    "c": "Testnet",
                    "u": "0x1111111111111111111111111111111111111111",
                    "a": {"type": "cancel"},
                    "n": 1735123456790,
                }
            }
        )
        try:
            validate_hyperliquid_payload(bad_order_payload)
            failures += 1
            print("  [FAIL] out-of-order MessagePack fields were NOT rejected")
        except PayloadValidationError as err:
            assert err.code == "NON_CANONICAL_FIELD_ORDER"
            print(f"  [PASS] out-of-order MessagePack rejected ({err.code})")

        # 3. Third-party setAuthState lockout caught on post-Dec-24 {"k": {"c", "u"}} envelope
        victim = "0x2222222222222222222222222222222222222222"
        possession_msg = build_set_auth_possession_message(victim, chain="Testnet")
        validate_hyperliquid_payload(possession_msg)
        user_pos_sig = sign_pure(binary, user_sk, possession_msg, context=SLH_CONTEXT)
        validate_set_auth_state(
            binary,
            user_address=victim,
            proposed_slh_pk=user_pk,
            possession_sig=user_pos_sig,
            trusted_user_pubkeys={user_pk},
            chain="Testnet",
        )
        attacker_pos_sig = sign_pure(binary, attacker_sk, possession_msg, context=SLH_CONTEXT)
        try:
            validate_set_auth_state(
                binary,
                user_address=victim,
                proposed_slh_pk=attacker_pk,
                possession_sig=attacker_pos_sig,
                trusted_user_pubkeys={user_pk},
                chain="Testnet",
            )
            failures += 1
            print("  [FAIL] third-party setAuthState lockout was NOT rejected")
        except PayloadValidationError as err:
            assert err.code == "THIRD_PARTY_LOCKOUT_RISK"
            print(f"  [PASS] third-party setAuthState lockout caught on {{'k': {{'c', 'u'}}}} ({err.code})")

    print("-" * 78)
    print(
        f"Summary: {passed_pos} ACVP positive passed, {rejected_neg} ACVP negative rejected, "
        f"3 live Hyperliquid security guards verified, {failures} failures."
    )
    return 0 if failures == 0 else 1


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hyperliquid SLH-DSA-SHA2-128s ACVP & clear-sign cross-check")
    parser.add_argument(
        "--vectors",
        type=Path,
        default=Path(__file__).resolve().parent / "vectors" / "acvp_slh_128s_pure.json",
        help="Path to NIST ACVP SLH-DSA-SHA2-128s pure-mode JSON vectors",
    )
    args = parser.parse_args(argv)
    return run_crosscheck(args.vectors)


if __name__ == "__main__":
    sys.exit(main())
