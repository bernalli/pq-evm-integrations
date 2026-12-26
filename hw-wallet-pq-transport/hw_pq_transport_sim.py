# SPDX-License-Identifier: MIT
"""Hardware Wallet Post-Quantum Transport Framing, Chunking & Silicon-Budget Simulator (hw-wallet-pq-transport).

Zero-external-dependency Python 3 stdlib library and CLI modeling:
1. Verified PQ signature payload catalog (`SLH-DSA-SHA2-128s`, `leanSPHINCS-160`,
   `ML-DSA-65`, `Calendar-SHRINCS` fast/compact, `Glaux MIGRA PqPair`).
2. Deterministic binary framing, chunking, reassembly, and integrity checks across
   all four hardware wallet transports:
   - USB Full-Speed HID (`64 B` reports, `7 B` header with CRC16-CCITT, `>= 1 ms/pkt` floor)
   - BLE 5.x ATT (`MTU 247` / `244 B` ATT payload and `MTU 512` / `509 B` ATT payload)
   - ISO 7816-4 NFC Type-4 Short APDU chaining (`CLA | 0x10`, `Lc <= 255 B`, `Le <= 256 B`,
     `261 B` Android `IsoDep` floor, iOS `CoreNFC` `20 s` tag-link / `60 s` session caps,
     explicit `UNSAFE_NON_PORTABLE` policy guard rejecting ISO 7816-4 Extended APDU by default)
   - Animated QR (`BC-UR` / `BBQr` minimal RFC 8949 CBOR byte-string framing, `200-400 B/frame`,
     XOR fountain redundancy shards, explicit QR v40-L `2,953 B` single-frame rejection)
3. Hardware wallet silicon & memory-budget evaluator covering Ledger (`ST33K1M5` 64 KB),
   Tangem (`S3D350A` 11 KB), Trezor Safe 5/7, Keystone 3 Pro, Coldcard Q, Foundation
   Passport Core, Apple iOS 26 Secure Enclave, and Android 17 KeyMint / StrongBox.

Unaudited offline simulator for protocol engineering and transport sizing only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import struct
import sys
from collections.abc import Sequence
from dataclasses import asdict, dataclass
from typing import Any

# ---------------------------------------------------------------------------
# 1. Exceptions
# ---------------------------------------------------------------------------


class TransportError(ValueError):
    """Base error for hardware wallet PQ transport framing and policy checks."""


class FramingError(TransportError):
    """Raised on malformed report/packet/APDU/CBOR frame structure or oversized chunk."""


class IntegrityError(TransportError):
    """Raised when CRC16-CCITT or length integrity checks fail."""


class SequenceError(TransportError):
    """Raised on missing, duplicate, or out-of-order chunks."""


class PolicyViolationError(TransportError):
    """Raised when a non-portable transport policy (e.g., Extended APDU) is rejected."""


class SessionTimeoutError(TransportError):
    """Raised when a simulated transfer exceeds a platform transport timeout cap."""


class QrCapacityError(TransportError):
    """Raised when a payload exceeds the single-frame QR v40-L 2,953 B ceiling."""


# ---------------------------------------------------------------------------
# 2. Protocol Constants & Verified PQ Payload Catalog
# ---------------------------------------------------------------------------

USB_HID_REPORT_BYTES = 64
USB_HID_HEADER_BYTES = 7  # channel(1) + tag(1) + seq(2) + payload_len(1) + crc16(2)
USB_HID_MAX_PAYLOAD = USB_HID_REPORT_BYTES - USB_HID_HEADER_BYTES  # 57 B
USB_HID_MIN_CONT_PAYLOAD = 57
USB_HID_MAX_CONT_PAYLOAD = 63
USB_HID_TAG_DATA = 0x05
USB_HID_TAG_FINAL = 0x85
USB_HID_POLL_MS = 1.0  # Full-Speed USB HID interrupt polling floor (>= 1 ms/pkt)

BLE_ATT_OVERHEAD_BYTES = 3
BLE_MTU_DEFAULT = 247
BLE_MTU_EXTENDED = 512
BLE_WALLET_HEADER_BYTES = 5  # flags(1) + seq(2) + crc16(2)
BLE_FLAG_MORE = 0x00
BLE_FLAG_FINAL = 0x01

NFC_CLA_BASE = 0x80
NFC_CLA_CHAINING_BIT = 0x10
NFC_INS_PQ_CHUNK = 0x52
NFC_SHORT_LC_MAX = 255
NFC_SHORT_LE_MAX = 256
NFC_ANDROID_ISODEP_FLOOR_BYTES = 261  # 4 B hdr + 1 B Lc + 255 B data + 1 B Le
NFC_EXTENDED_LC_MAX = 65_535
NFC_ENVELOPE_MAGIC = b"GP"
NFC_ENVELOPE_BASE_BYTES = 6  # magic(2) + total_len(2) + crc16(2)
NFC_CORENFC_TAG_LINK_CAP_MS = 20_000
NFC_CORENFC_SESSION_CAP_MS = 60_000
NFC_DEFAULT_APDU_RTT_MS = 55.0

QR_V40_L_MAX_BYTES = 2_953
QR_PRACTICAL_MIN_BYTES = 200
QR_PRACTICAL_MAX_BYTES = 400
QR_DEFAULT_CHUNK_BYTES = 250
QR_DEFAULT_FPS = 5.0
QR_FRAME_MAGIC = b"UQ"
QR_SHARD_DATA = 0x00
QR_SHARD_XOR_ALL = 0x01
QR_SHARD_XOR_EVEN = 0x02
QR_SHARD_XOR_ODD = 0x03


@dataclass(frozen=True)
class PqPayloadProfile:
    """Verified post-quantum signature / bundle payload specification."""

    scheme_id: str
    display_name: str
    payload_bytes: int
    standard: str
    stateless: bool
    notes: str


PQ_PAYLOAD_CATALOG: dict[str, PqPayloadProfile] = {
    "slh-dsa-sha2-128s": PqPayloadProfile(
        scheme_id="slh-dsa-sha2-128s",
        display_name="SLH-DSA-SHA2-128s",
        payload_bytes=7_856,
        standard="FIPS 205",
        stateless=True,
        notes="Conservative pure hash-based stateless signature (128-bit security).",
    ),
    "leansphincs-160": PqPayloadProfile(
        scheme_id="leansphincs-160",
        display_name="leanSPHINCS-160",
        payload_bytes=6_772,
        standard="Compact hash-based",
        stateless=True,
        notes="Compact stateless hash-based signature used in phone-bridge prototypes.",
    ),
    "ml-dsa-65": PqPayloadProfile(
        scheme_id="ml-dsa-65",
        display_name="ML-DSA-65",
        payload_bytes=3_309,
        standard="FIPS 204",
        stateless=True,
        notes="Native in iOS 26 SE & Android 17 KeyMint; leaves only 6 B spare @ 255 B NFC APDU.",
    ),
    "calendar-shrincs-fast": PqPayloadProfile(
        scheme_id="calendar-shrincs-fast",
        display_name="Calendar-SHRINCS (fast)",
        payload_bytes=926,
        standard="Stateful WOTS+C (Tier-0b)",
        stateless=False,
        notes="Stateful fast-tier signature fitting inside a single QR v40-L frame.",
    ),
    "calendar-shrincs-compact": PqPayloadProfile(
        scheme_id="calendar-shrincs-compact",
        display_name="Calendar-SHRINCS (compact)",
        payload_bytes=614,
        standard="Stateful WOTS+C (Tier-0a)",
        stateless=False,
        notes="Compact stateful fast-tier signature (3 NFC short APDUs / 1 QR frame).",
    ),
    "glaux-migra-pqpair": PqPayloadProfile(
        scheme_id="glaux-migra-pqpair",
        display_name="Glaux MIGRA PqPair (2-of-m SLH-DSA)",
        payload_bytes=15_778,
        standard="FIPS 205 2-of-m bundle",
        stateless=True,
        notes="Two SLH-DSA-SHA2-128s signatures plus compact MIGRA framing envelope.",
    ),
}


# ---------------------------------------------------------------------------
# 3. Deterministic Integrity & RFC 8949 CBOR Primitives
# ---------------------------------------------------------------------------


def crc16_ccitt(data: bytes, init: int = 0xFFFF) -> int:
    """Deterministic CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF)."""
    raw = _require_bytes(data, "CRC16 data")
    crc = _require_int_range(init, "init", 0, 0xFFFF)
    for byte in raw:
        crc ^= byte << 8
        for _ in range(8):
            if crc & 0x8000:
                crc = ((crc << 1) ^ 0x1021) & 0xFFFF
            else:
                crc = (crc << 1) & 0xFFFF
    return crc


def _require_bytes(val: Any, label: str, *, allow_empty: bool = True) -> bytes:
    if not isinstance(val, (bytes, bytearray)):
        raise FramingError(f"{label} must be bytes or bytearray")
    raw = bytes(val)
    if not allow_empty and len(raw) == 0:
        raise FramingError(f"{label} must be non-empty")
    return raw


def _require_bool(val: Any, label: str) -> bool:
    if not isinstance(val, bool):
        raise FramingError(f"{label} must be a strict bool")
    return val


def _require_int_range(
    val: Any, label: str, min_val: int, max_val: int | None = None
) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise FramingError(f"{label} must be a strict int (not bool/float)")
    if val < min_val or (max_val is not None and val > max_val):
        bound = f">= {min_val}" if max_val is None else f"in [{min_val}, {max_val}]"
        raise FramingError(f"{label} must be {bound}, got {val}")
    return val


def _require_positive_finite_number(val: Any, label: str) -> float:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        raise FramingError(f"{label} must be a finite positive number (not bool)")
    fval = float(val)
    if not math.isfinite(fval) or fval <= 0.0:
        raise FramingError(f"{label} must be finite and > 0, got {val}")
    return fval


def make_deterministic_payload(scheme_id: str, seed: bytes = b"kit-j-demo") -> bytes:
    """Generate a reproducible byte payload of the exact catalog length for `scheme_id`."""
    if not isinstance(scheme_id, str) or scheme_id not in PQ_PAYLOAD_CATALOG:
        raise TransportError(f"unknown scheme_id: {scheme_id}")
    seed_bytes = _require_bytes(seed, "seed")
    target_len = PQ_PAYLOAD_CATALOG[scheme_id].payload_bytes
    out = bytearray()
    counter = 0
    while len(out) < target_len:
        block = hashlib.sha256(
            b"KITJ:PAYLOAD:" + scheme_id.encode("ascii") + seed_bytes + struct.pack(">I", counter)
        ).digest()
        out.extend(block)
        counter += 1
    return bytes(out[:target_len])


def encode_cbor_bstr(data: bytes) -> bytes:
    """Minimal deterministic RFC 8949 CBOR byte-string encoder (major type 2)."""
    if not isinstance(data, (bytes, bytearray)):
        raise FramingError("CBOR byte string requires bytes")
    raw = bytes(data)
    n = len(raw)
    if n < 24:
        header = bytes([0x40 | n])
    elif n < 256:
        header = bytes([0x58, n])
    elif n < 65_536:
        header = bytes([0x59]) + struct.pack(">H", n)
    elif n < (1 << 32):
        header = bytes([0x5A]) + struct.pack(">I", n)
    else:
        raise FramingError("CBOR byte string exceeds uint32 length")
    return header + raw


def decode_cbor_bstr(encoded: bytes) -> bytes:
    """Minimal strict RFC 8949 CBOR byte-string decoder (major type 2, canonical length only)."""
    if not isinstance(encoded, (bytes, bytearray)) or len(encoded) == 0:
        raise FramingError("empty CBOR buffer")
    buf = bytes(encoded)
    ib = buf[0]
    major = (ib >> 5) & 0x07
    ai = ib & 0x1F
    if major != 2:
        raise FramingError(f"expected CBOR major type 2 (bstr), got {major}")
    if ai < 24:
        length, off = ai, 1
    elif ai == 24:
        if len(buf) < 2:
            raise FramingError("truncated CBOR 1-byte length")
        length, off = buf[1], 2
        if length < 24:
            raise FramingError("non-canonical CBOR 1-byte length")
    elif ai == 25:
        if len(buf) < 3:
            raise FramingError("truncated CBOR 2-byte length")
        (length,) = struct.unpack(">H", buf[1:3])
        off = 3
        if length < 256:
            raise FramingError("non-canonical CBOR 2-byte length")
    elif ai == 26:
        if len(buf) < 5:
            raise FramingError("truncated CBOR 4-byte length")
        (length,) = struct.unpack(">I", buf[1:5])
        off = 5
        if length < 65_536:
            raise FramingError("non-canonical CBOR 4-byte length")
    else:
        raise FramingError(f"unsupported CBOR additional info: {ai}")
    if len(buf) - off != length:
        raise FramingError(f"CBOR length mismatch: declared {length}, actual {len(buf) - off}")
    return buf[off:]


# ---------------------------------------------------------------------------
# 4. Transport 1 — USB Full-Speed HID (64 B Reports, 7 B Header, >= 1 ms/pkt)
# ---------------------------------------------------------------------------


def frame_usb_hid(
    payload: bytes,
    *,
    channel: int = 0x01,
    payload_per_report: int = USB_HID_MAX_PAYLOAD,
) -> list[bytes]:
    """Frame payload into fixed 64-byte USB Full-Speed HID reports.

    7-byte header layout: `channel(1B) | tag(1B) | seq(2B) | len(1B) | crc16(2B)`.
    CRC16-CCITT covers `header[:5] + chunk_bytes`. Each report is zero-padded to 64 B.
    """
    raw = _require_bytes(payload, "USB HID payload", allow_empty=False)
    _require_int_range(channel, "USB HID channel", 0, 0xFF)
    _require_int_range(payload_per_report, "payload_per_report", 1, USB_HID_MAX_PAYLOAD)

    total_chunks = math.ceil(len(raw) / payload_per_report)
    if total_chunks > 0xFFFF:
        raise FramingError("USB HID sequence overflow (> 65535 packets)")

    reports: list[bytes] = []
    for seq in range(total_chunks):
        chunk = raw[seq * payload_per_report : (seq + 1) * payload_per_report]
        tag = USB_HID_TAG_FINAL if seq == total_chunks - 1 else USB_HID_TAG_DATA
        prefix = struct.pack(">BBHB", channel, tag, seq, len(chunk))
        crc = crc16_ccitt(prefix + chunk)
        report = prefix + struct.pack(">H", crc) + chunk
        pad_len = USB_HID_REPORT_BYTES - len(report)
        reports.append(report + (b"\x00" * pad_len))
    return reports


def reassemble_usb_hid(reports: Sequence[bytes], *, expected_channel: int = 0x01) -> bytes:
    """Validate and reassemble 64-byte USB HID reports fail-closed."""
    _require_int_range(expected_channel, "expected_channel", 0, 0xFF)
    if isinstance(reports, (bytes, bytearray, str)) or not reports:
        raise FramingError("empty or invalid USB HID report stream")
    out = bytearray()
    saw_final = False

    for expected_seq, report in enumerate(reports):
        if saw_final:
            raise SequenceError("unexpected trailing USB HID report after FINAL packet")
        if not isinstance(report, (bytes, bytearray)) or len(report) != USB_HID_REPORT_BYTES:
            raise FramingError(f"USB HID report must be exactly {USB_HID_REPORT_BYTES} bytes")
        buf = bytes(report)
        channel, tag, seq, length, crc_rx = struct.unpack(">BBHBH", buf[:USB_HID_HEADER_BYTES])
        if channel != expected_channel:
            raise FramingError(f"USB HID channel mismatch: {channel} != {expected_channel}")
        if tag not in (USB_HID_TAG_DATA, USB_HID_TAG_FINAL):
            raise FramingError(f"invalid USB HID tag: 0x{tag:02x}")
        if seq != expected_seq:
            raise SequenceError(f"USB HID sequence mismatch: expected {expected_seq}, got {seq}")
        if length == 0 or length > USB_HID_MAX_PAYLOAD:
            raise FramingError(f"USB HID chunk length out of bounds: {length}")
        if any(buf[USB_HID_HEADER_BYTES + length :]):
            raise FramingError("non-zero trailing padding in USB HID report")
        chunk = buf[USB_HID_HEADER_BYTES : USB_HID_HEADER_BYTES + length]
        crc_calc = crc16_ccitt(buf[:5] + chunk)
        if crc_calc != crc_rx:
            raise IntegrityError(
                f"USB HID CRC16 mismatch at seq {seq}: 0x{crc_calc:04x} != 0x{crc_rx:04x}"
            )
        out.extend(chunk)
        if tag == USB_HID_TAG_FINAL:
            saw_final = True

    if not saw_final:
        raise IntegrityError("truncated USB HID stream: missing FINAL report")
    return bytes(out)


def usb_hid_packet_range(payload_bytes: int) -> tuple[int, int]:
    """Return `(min_packets_63b, max_packets_57b)` matching 57-63 B/pkt HID framing."""
    size = _require_int_range(payload_bytes, "payload_bytes", 1)
    return (
        math.ceil(size / USB_HID_MAX_CONT_PAYLOAD),
        math.ceil(size / USB_HID_MIN_CONT_PAYLOAD),
    )


# ---------------------------------------------------------------------------
# 5. Transport 2 — BLE 5.x ATT (MTU 247 / 512 + Explicit Wallet Header)
# ---------------------------------------------------------------------------


def frame_ble_att(
    payload: bytes,
    *,
    mtu: int = BLE_MTU_DEFAULT,
    wallet_header_bytes: int = BLE_WALLET_HEADER_BYTES,
) -> list[bytes]:
    """Frame payload into BLE 5.x ATT packets (`att_payload = mtu - 3`).

    5-byte wallet header: `flags(1B) | seq(2B) | crc16(2B)` covering `flags + seq + chunk`.
    """
    raw = _require_bytes(payload, "BLE payload", allow_empty=False)
    _require_int_range(mtu, "BLE ATT MTU", BLE_MTU_DEFAULT, BLE_MTU_EXTENDED)
    if mtu not in (BLE_MTU_DEFAULT, BLE_MTU_EXTENDED):
        raise FramingError(f"unsupported BLE ATT MTU: {mtu} (expected 247 or 512)")
    _require_int_range(
        wallet_header_bytes,
        "wallet_header_bytes",
        BLE_WALLET_HEADER_BYTES,
        BLE_WALLET_HEADER_BYTES,
    )

    att_max = mtu - BLE_ATT_OVERHEAD_BYTES
    max_chunk = att_max - wallet_header_bytes
    total = math.ceil(len(raw) / max_chunk)
    if total > 0xFFFF:
        raise FramingError("BLE ATT sequence overflow (> 65535 packets)")
    packets: list[bytes] = []
    for seq in range(total):
        chunk = raw[seq * max_chunk : (seq + 1) * max_chunk]
        flags = BLE_FLAG_FINAL if seq == total - 1 else BLE_FLAG_MORE
        prefix = struct.pack(">BH", flags, seq)
        crc = crc16_ccitt(prefix + chunk)
        pkt = prefix + struct.pack(">H", crc) + chunk
        if len(pkt) > att_max:
            raise FramingError("BLE packet exceeded ATT payload cap")
        packets.append(pkt)
    return packets


def reassemble_ble_att(packets: Sequence[bytes], *, mtu: int = BLE_MTU_DEFAULT) -> bytes:
    """Validate and reassemble BLE 5.x ATT framed packets fail-closed."""
    if isinstance(packets, (bytes, bytearray, str)) or not packets:
        raise FramingError("empty or invalid BLE ATT packet stream")
    _require_int_range(mtu, "BLE ATT MTU", BLE_MTU_DEFAULT, BLE_MTU_EXTENDED)
    if mtu not in (BLE_MTU_DEFAULT, BLE_MTU_EXTENDED):
        raise FramingError(f"unsupported BLE ATT MTU: {mtu}")
    att_max = mtu - BLE_ATT_OVERHEAD_BYTES
    out = bytearray()
    saw_final = False

    for expected_seq, pkt in enumerate(packets):
        if saw_final:
            raise SequenceError("unexpected BLE packet after FINAL packet")
        if not isinstance(pkt, (bytes, bytearray)):
            raise FramingError("BLE packet must be bytes")
        buf = bytes(pkt)
        if len(buf) <= BLE_WALLET_HEADER_BYTES or len(buf) > att_max:
            raise FramingError(f"BLE packet length {len(buf)} outside (5, {att_max}]")
        flags, seq, crc_rx = struct.unpack(">BHH", buf[:BLE_WALLET_HEADER_BYTES])
        if flags not in (BLE_FLAG_MORE, BLE_FLAG_FINAL):
            raise FramingError(f"invalid BLE flags: 0x{flags:02x}")
        if seq != expected_seq:
            raise SequenceError(f"BLE sequence mismatch: expected {expected_seq}, got {seq}")
        chunk = buf[BLE_WALLET_HEADER_BYTES:]
        crc_calc = crc16_ccitt(buf[:3] + chunk)
        if crc_calc != crc_rx:
            raise IntegrityError(
                f"BLE CRC16 mismatch at seq {seq}: 0x{crc_calc:04x} != 0x{crc_rx:04x}"
            )
        out.extend(chunk)
        if flags == BLE_FLAG_FINAL:
            saw_final = True

    if not saw_final:
        raise IntegrityError("truncated BLE ATT stream: missing FINAL packet")
    return bytes(out)


# ---------------------------------------------------------------------------
# 6. Transport 3 — ISO 7816-4 NFC Type-4 Short APDU Chaining & Extended Guard
# ---------------------------------------------------------------------------


def frame_nfc_short_apdu(
    payload: bytes,
    *,
    cla: int = NFC_CLA_BASE,
    ins: int = NFC_INS_PQ_CHUNK,
    max_lc: int = NFC_SHORT_LC_MAX,
    include_integrity_envelope: bool = True,
    extra_header_bytes: int = 0,
    per_apdu_ms: float = NFC_DEFAULT_APDU_RTT_MS,
    tag_link_cap_ms: int = NFC_CORENFC_TAG_LINK_CAP_MS,
    session_cap_ms: int = NFC_CORENFC_SESSION_CAP_MS,
    enforce_android_isodep_floor: bool = True,
) -> tuple[list[bytes], list[str]]:
    """Frame payload into ISO 7816-4 Type-4 Short APDUs (`CLA | 0x10` chaining bit).

    When `include_integrity_envelope=True` (default), prepends a 6-byte outer envelope
    `GP || uint16(len(payload)) || uint16(crc16(payload))` plus `extra_header_bytes` zero
    extension bytes (for testing header-margin sensitivity such as ML-DSA-65's 6 B spare
    at 255 B/APDU -> 13 vs 14 APDUs).
    """
    raw = _require_bytes(payload, "NFC APDU payload", allow_empty=False)
    _require_int_range(cla, "CLA", 0, 0xFF)
    _require_int_range(ins, "INS", 0, 0xFF)
    _require_int_range(max_lc, "Short APDU Lc", 1, NFC_SHORT_LC_MAX)
    _require_bool(include_integrity_envelope, "include_integrity_envelope")
    _require_int_range(extra_header_bytes, "extra_header_bytes", 0, 255)
    rtt_ms = _require_positive_finite_number(per_apdu_ms, "per_apdu_ms")
    _require_int_range(tag_link_cap_ms, "tag_link_cap_ms", 1)
    _require_int_range(session_cap_ms, "session_cap_ms", 1)
    _require_bool(enforce_android_isodep_floor, "enforce_android_isodep_floor")
    if (cla & NFC_CLA_CHAINING_BIT) != 0:
        raise FramingError("base CLA must not pre-set chaining bit 0x10")

    warnings: list[str] = []
    envelope_overhead = (
        NFC_ENVELOPE_BASE_BYTES if include_integrity_envelope else 0
    ) + extra_header_bytes

    if len(raw) == 3_309 and max_lc == NFC_SHORT_LC_MAX:
        raw_apdus = math.ceil(len(raw) / max_lc)  # 13
        raw_spare = raw_apdus * max_lc - len(raw)  # 6 bytes
        if envelope_overhead > raw_spare:
            warnings.append(
                f"ML_DSA_65_APDU_OVERFLOW_TO_14: header {envelope_overhead} B exceeds "
                f"{raw_spare} B spare at 255 B/APDU"
            )
        else:
            warnings.append(
                f"ML_DSA_65_TIGHT_MARGIN: only {raw_spare} B raw spare at 255 B/APDU "
                f"({raw_spare - envelope_overhead} B remaining after {envelope_overhead} B header)"
            )

    if include_integrity_envelope:
        if len(raw) > 0xFFFF:
            raise FramingError("payload exceeds 65535-byte NFC envelope uint16 length")
        body = (
            NFC_ENVELOPE_MAGIC
            + struct.pack(">HH", len(raw), crc16_ccitt(raw))
            + (b"\x00" * extra_header_bytes)
            + raw
        )
    else:
        body = (b"\x00" * extra_header_bytes) + raw

    total = math.ceil(len(body) / max_lc)
    if total > 0xFFFF:
        raise FramingError("NFC APDU sequence overflow")

    est_ms = total * rtt_ms
    if est_ms > session_cap_ms:
        raise SessionTimeoutError(
            f"NFC transfer {est_ms:.1f} ms exceeds iOS CoreNFC session cap ({session_cap_ms} ms)"
        )
    if est_ms > tag_link_cap_ms:
        raise SessionTimeoutError(
            f"NFC transfer {est_ms:.1f} ms exceeds iOS CoreNFC tag-link cap ({tag_link_cap_ms} ms)"
        )

    apdus: list[bytes] = []
    for seq in range(total):
        chunk = body[seq * max_lc : (seq + 1) * max_lc]
        is_final = seq == total - 1
        eff_cla = (cla & ~NFC_CLA_CHAINING_BIT) if is_final else (cla | NFC_CLA_CHAINING_BIT)
        p1 = (seq >> 8) & 0xFF
        p2 = seq & 0xFF
        # Case 4S APDU with Le=0x00 (requesting up to 256 B response): total <= 261 B
        apdu = bytes([eff_cla, ins, p1, p2, len(chunk)]) + chunk + b"\x00"
        if enforce_android_isodep_floor and len(apdu) > NFC_ANDROID_ISODEP_FLOOR_BYTES:
            raise FramingError(
                f"APDU length {len(apdu)} B exceeds Android IsoDep floor "
                f"({NFC_ANDROID_ISODEP_FLOOR_BYTES} B)"
            )
        apdus.append(apdu)
    return apdus, warnings


def reassemble_nfc_short_apdu(
    apdus: Sequence[bytes],
    *,
    expected_cla: int = NFC_CLA_BASE,
    expected_ins: int = NFC_INS_PQ_CHUNK,
    include_integrity_envelope: bool = True,
    extra_header_bytes: int = 0,
) -> bytes:
    """Validate ISO 7816-4 chaining bits, sequence numbers, IsoDep floor, and CRC16 fail-closed."""
    if isinstance(apdus, (bytes, bytearray, str)) or not apdus:
        raise FramingError("empty or invalid NFC APDU sequence")
    _require_int_range(expected_cla, "expected_cla", 0, 0xFF)
    _require_int_range(expected_ins, "expected_ins", 0, 0xFF)
    _require_bool(include_integrity_envelope, "include_integrity_envelope")
    _require_int_range(extra_header_bytes, "extra_header_bytes", 0, 255)
    if (expected_cla & NFC_CLA_CHAINING_BIT) != 0:
        raise FramingError("expected_cla must not set chaining bit")

    body = bytearray()
    saw_final = False

    for expected_seq, apdu in enumerate(apdus):
        if saw_final:
            raise SequenceError("unexpected APDU after final unchained APDU")
        if not isinstance(apdu, (bytes, bytearray)):
            raise FramingError("APDU must be bytes")
        buf = bytes(apdu)
        if len(buf) < 6 or len(buf) > NFC_ANDROID_ISODEP_FLOOR_BYTES:
            raise FramingError(
                f"Short APDU length {len(buf)} outside [6, {NFC_ANDROID_ISODEP_FLOOR_BYTES}]"
            )
        cla, ins, p1, p2, lc = buf[0], buf[1], buf[2], buf[3], buf[4]
        if (cla & ~NFC_CLA_CHAINING_BIT) != expected_cla:
            raise FramingError(f"unexpected APDU CLA: 0x{cla:02x}")
        if ins != expected_ins:
            raise FramingError(f"unexpected APDU INS: 0x{ins:02x}")
        if lc == 0 or lc > NFC_SHORT_LC_MAX:
            raise FramingError(f"invalid Short APDU Lc: {lc}")
        # Expect header(5) + data(lc) + Le(1)
        if len(buf) != 5 + lc + 1:
            raise FramingError(f"APDU Lc={lc} mismatches total length {len(buf)}")
        seq = (p1 << 8) | p2
        if seq != expected_seq:
            raise SequenceError(f"NFC APDU sequence mismatch: expected {expected_seq}, got {seq}")
        is_chained = bool(cla & NFC_CLA_CHAINING_BIT)
        body.extend(buf[5 : 5 + lc])
        if not is_chained:
            saw_final = True

    if not saw_final:
        raise IntegrityError("truncated NFC APDU chain: missing final APDU with CLA chaining bit cleared")

    assembled = bytes(body)
    if include_integrity_envelope:
        min_hdr = NFC_ENVELOPE_BASE_BYTES + extra_header_bytes
        if len(assembled) < min_hdr:
            raise IntegrityError("truncated NFC integrity envelope")
        if assembled[:2] != NFC_ENVELOPE_MAGIC:
            raise IntegrityError("invalid NFC integrity envelope magic")
        if any(assembled[NFC_ENVELOPE_BASE_BYTES:min_hdr]):
            raise IntegrityError("non-zero NFC extra header padding")
        declared_len, crc_rx = struct.unpack(">HH", assembled[2:6])
        payload = assembled[min_hdr:]
        if len(payload) != declared_len:
            raise IntegrityError(
                f"NFC payload length mismatch: declared {declared_len}, actual {len(payload)}"
            )
        crc_calc = crc16_ccitt(payload)
        if crc_calc != crc_rx:
            raise IntegrityError(
                f"NFC CRC16 mismatch: 0x{crc_calc:04x} != 0x{crc_rx:04x}"
            )
        return payload

    if len(assembled) <= extra_header_bytes:
        raise IntegrityError("truncated NFC payload")
    return assembled[extra_header_bytes:]


def frame_nfc_extended_apdu(
    payload: bytes,
    *,
    allow_unsafe_extended_apdu: bool = False,
    cla: int = NFC_CLA_BASE,
    ins: int = NFC_INS_PQ_CHUNK,
) -> bytes:
    """ISO 7816-4 Extended APDU (`Lc <= 65,535 B`) gated behind `UNSAFE_NON_PORTABLE` policy."""
    _require_bool(allow_unsafe_extended_apdu, "allow_unsafe_extended_apdu")
    _require_int_range(cla, "CLA", 0, 0xFF)
    _require_int_range(ins, "INS", 0, 0xFF)
    if (cla & NFC_CLA_CHAINING_BIT) != 0:
        raise FramingError("Extended APDU CLA must not set chaining bit 0x10")
    if not allow_unsafe_extended_apdu:
        raise PolicyViolationError(
            "UNSAFE_NON_PORTABLE: ISO 7816-4 Extended APDU is broken/inconsistent across "
            "Android OEMs and CoreNFC; chunk with Short APDU (255 B) or pass "
            "allow_unsafe_extended_apdu=True explicitly."
        )
    raw = _require_bytes(payload, "Extended APDU payload", allow_empty=False)
    if len(raw) > NFC_EXTENDED_LC_MAX:
        raise FramingError(f"Extended APDU payload must be in [1, {NFC_EXTENDED_LC_MAX}] bytes")
    # ISO 7816-4 Extended Lc encoding: 0x00 || uint16(Lc) || data || 0x00 0x00 (Le=65536)
    return (
        bytes([cla, ins, 0x00, 0x00, 0x00])
        + struct.pack(">H", len(raw))
        + raw
        + b"\x00\x00"
    )


# ---------------------------------------------------------------------------
# 7. Transport 4 — Animated QR (`BC-UR` / `BBQr` CBOR + XOR Fountain Shards)
# ---------------------------------------------------------------------------


def check_single_qr_v40_l(payload: bytes) -> bytes:
    """Enforce single-frame QR v40-L binary capacity ceiling (`2,953 B`)."""
    raw = _require_bytes(payload, "QR payload", allow_empty=False)
    if len(raw) > QR_V40_L_MAX_BYTES:
        raise QrCapacityError(
            f"SINGLE_QR_V40_L_EXCEEDED: payload {len(raw)} B > {QR_V40_L_MAX_BYTES} B "
            f"v40-L ceiling; use animated BC-UR/BBQr chunking"
        )
    return encode_cbor_bstr(raw)


def qr_frame_range(payload_bytes: int) -> tuple[int, int]:
    """Return practical animated QR frame count range `(at_400b, at_200b)`."""
    size = _require_int_range(payload_bytes, "payload_bytes", 1)
    return (
        math.ceil(size / QR_PRACTICAL_MAX_BYTES),
        math.ceil(size / QR_PRACTICAL_MIN_BYTES),
    )


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def frame_animated_qr(
    payload: bytes,
    *,
    chunk_bytes: int = QR_DEFAULT_CHUNK_BYTES,
    include_fountain_shards: bool = True,
) -> list[bytes]:
    """Encode payload into CBOR-wrapped animated QR frames (`200-400 B/frame`) + XOR fountain shards.

    Each frame is a canonical RFC 8949 CBOR byte-string wrapping:
      `magic(2) | shard_type(1) | seq(2) | total_k(2) | total_len(4) | full_crc16(2) | frame_crc16(2) | data`
    When `include_fountain_shards=True`, appends up to 3 XOR redundancy shards:
      - `QR_SHARD_XOR_ALL`: XOR of all K padded data chunks
      - `QR_SHARD_XOR_EVEN`: XOR of even-indexed chunks (when K >= 2)
      - `QR_SHARD_XOR_ODD`: XOR of odd-indexed chunks (when K >= 2)
    """
    raw = _require_bytes(payload, "QR payload", allow_empty=False)
    _require_int_range(chunk_bytes, "QR chunk_bytes", QR_PRACTICAL_MIN_BYTES, QR_PRACTICAL_MAX_BYTES)
    _require_bool(include_fountain_shards, "include_fountain_shards")

    total_len = len(raw)
    if total_len >= (1 << 32):
        raise FramingError("QR payload exceeds uint32 length")
    full_crc = crc16_ccitt(raw)
    total_k = math.ceil(total_len / chunk_bytes)
    if total_k + (3 if include_fountain_shards else 0) > 0xFFFF:
        raise FramingError("QR frame sequence overflow (> 65535 frames)")
    padded_chunks: list[bytes] = []
    for i in range(total_k):
        part = raw[i * chunk_bytes : (i + 1) * chunk_bytes]
        if len(part) < chunk_bytes:
            part = part + (b"\x00" * (chunk_bytes - len(part)))
        padded_chunks.append(part)

    def _pack_frame(shard_type: int, seq: int, data: bytes) -> bytes:
        hdr_no_fcrc = struct.pack(
            ">2sBHHIH", QR_FRAME_MAGIC, shard_type, seq, total_k, total_len, full_crc
        )
        fcrc = crc16_ccitt(hdr_no_fcrc + data)
        inner = hdr_no_fcrc + struct.pack(">H", fcrc) + data
        return encode_cbor_bstr(inner)

    frames = [_pack_frame(QR_SHARD_DATA, i, chunk) for i, chunk in enumerate(padded_chunks)]
    if include_fountain_shards:
        xor_all = b"\x00" * chunk_bytes
        for chunk in padded_chunks:
            xor_all = _xor_bytes(xor_all, chunk)
        frames.append(_pack_frame(QR_SHARD_XOR_ALL, total_k, xor_all))
        if total_k >= 2:
            xor_even = b"\x00" * chunk_bytes
            xor_odd = b"\x00" * chunk_bytes
            for idx, chunk in enumerate(padded_chunks):
                if idx % 2 == 0:
                    xor_even = _xor_bytes(xor_even, chunk)
                else:
                    xor_odd = _xor_bytes(xor_odd, chunk)
            frames.append(_pack_frame(QR_SHARD_XOR_EVEN, total_k + 1, xor_even))
            frames.append(_pack_frame(QR_SHARD_XOR_ODD, total_k + 2, xor_odd))
    return frames


def reassemble_animated_qr(frames: Sequence[bytes]) -> bytes:
    """Decode CBOR frames, verify per-frame CRC16, peel XOR fountain shards if needed, verify full CRC16."""
    if isinstance(frames, (bytes, bytearray, str)) or not frames:
        raise FramingError("empty or invalid animated QR frame stream")

    expected_meta: tuple[int, int, int, int] | None = None  # (total_k, total_len, full_crc, chunk_len)
    data_chunks: dict[int, bytes] = {}
    parity_shards: dict[int, bytes] = {}

    hdr_len = struct.calcsize(">2sBHHIHH")
    for frame in frames:
        inner = decode_cbor_bstr(frame)
        if len(inner) <= hdr_len:
            raise FramingError("truncated animated QR inner frame")
        magic, shard_type, seq, total_k, total_len, full_crc, frame_crc = struct.unpack(
            ">2sBHHIHH", inner[:hdr_len]
        )
        if magic != QR_FRAME_MAGIC:
            raise FramingError("invalid QR frame magic")
        data = inner[hdr_len:]
        chunk_len = len(data)
        if not (QR_PRACTICAL_MIN_BYTES <= chunk_len <= QR_PRACTICAL_MAX_BYTES):
            raise FramingError(
                f"QR frame chunk_len {chunk_len} outside "
                f"[{QR_PRACTICAL_MIN_BYTES}, {QR_PRACTICAL_MAX_BYTES}]"
            )
        calc_fcrc = crc16_ccitt(inner[: hdr_len - 2] + data)
        if calc_fcrc != frame_crc:
            raise IntegrityError(
                f"QR frame CRC16 mismatch at seq {seq}: 0x{calc_fcrc:04x} != 0x{frame_crc:04x}"
            )
        if total_k == 0 or total_len == 0:
            raise FramingError("invalid QR total_k or total_len")
        if not ((total_k - 1) * chunk_len < total_len <= total_k * chunk_len):
            raise FramingError(
                f"QR total_len {total_len} inconsistent with total_k={total_k}, chunk_len={chunk_len}"
            )
        meta = (total_k, total_len, full_crc, chunk_len)
        if expected_meta is None:
            expected_meta = meta
        elif expected_meta != meta:
            raise IntegrityError("inconsistent metadata across animated QR frames")

        if shard_type == QR_SHARD_DATA:
            if seq >= total_k:
                raise SequenceError(f"QR data frame seq {seq} >= total_k {total_k}")
            if seq in data_chunks and data_chunks[seq] != data:
                raise SequenceError(f"conflicting duplicate QR frame for seq {seq}")
            data_chunks[seq] = data
        elif shard_type in (QR_SHARD_XOR_ALL, QR_SHARD_XOR_EVEN, QR_SHARD_XOR_ODD):
            expected_parity_seq = {
                QR_SHARD_XOR_ALL: total_k,
                QR_SHARD_XOR_EVEN: total_k + 1,
                QR_SHARD_XOR_ODD: total_k + 2,
            }[shard_type]
            if shard_type in (QR_SHARD_XOR_EVEN, QR_SHARD_XOR_ODD) and total_k < 2:
                raise FramingError("even/odd QR parity shards invalid when total_k < 2")
            if seq != expected_parity_seq:
                raise SequenceError(
                    f"QR parity shard 0x{shard_type:02x} seq {seq} != expected {expected_parity_seq}"
                )
            if shard_type in parity_shards and parity_shards[shard_type] != data:
                raise SequenceError(f"conflicting duplicate QR parity shard 0x{shard_type:02x}")
            parity_shards[shard_type] = data
        else:
            raise FramingError(f"unknown QR shard type: 0x{shard_type:02x}")

    assert expected_meta is not None
    total_k, total_len, full_crc, chunk_len = expected_meta

    # Deterministic XOR peeling over parity shards (recover missing systematic frames).
    shard_index_sets: dict[int, list[int]] = {
        QR_SHARD_XOR_EVEN: [i for i in range(total_k) if i % 2 == 0],
        QR_SHARD_XOR_ODD: [i for i in range(total_k) if i % 2 == 1],
        QR_SHARD_XOR_ALL: list(range(total_k)),
    }
    progressed = True
    while len(data_chunks) < total_k and progressed:
        progressed = False
        for shard_type, indices in shard_index_sets.items():
            if shard_type not in parity_shards:
                continue
            missing = [i for i in indices if i not in data_chunks]
            if len(missing) == 1:
                recovered = parity_shards[shard_type]
                for i in indices:
                    if i != missing[0]:
                        recovered = _xor_bytes(recovered, data_chunks[i])
                data_chunks[missing[0]] = recovered
                progressed = True

    if len(data_chunks) < total_k:
        missing_all = [i for i in range(total_k) if i not in data_chunks]
        raise SequenceError(f"incomplete animated QR transfer: missing frames {missing_all}")

    for shard_type, parity_data in parity_shards.items():
        expected_xor = b"\x00" * chunk_len
        for i in shard_index_sets[shard_type]:
            expected_xor = _xor_bytes(expected_xor, data_chunks[i])
        if expected_xor != parity_data:
            raise IntegrityError(f"QR fountain parity shard 0x{shard_type:02x} mismatch")

    raw_joined = b"".join(data_chunks[i] for i in range(total_k))
    if any(raw_joined[total_len:]):
        raise FramingError("non-zero trailing padding in final animated QR data chunk")
    assembled = raw_joined[:total_len]
    calc_full_crc = crc16_ccitt(assembled)
    if calc_full_crc != full_crc:
        raise IntegrityError(
            f"QR whole-payload CRC16 mismatch: 0x{calc_full_crc:04x} != 0x{full_crc:04x}"
        )
    return assembled


# ---------------------------------------------------------------------------
# 8. Verified Hardware Silicon & Memory-Budget Evaluator
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HardwareDeviceProfile:
    """Verified hardware wallet / mobile enclave silicon and transport profile."""

    device_id: str
    display_name: str
    silicon: str
    ram_kb: int | None  # None when proprietary / [NEEDS_VERIFY]
    flash_kb: int | None
    cache_kb: int | None
    transports: tuple[str, ...]
    ram_budget_verdict: str
    pq_firmware_status: str
    needs_verify: tuple[str, ...]
    corenfc_enforced: bool = False


HARDWARE_DEVICE_CATALOG: dict[str, HardwareDeviceProfile] = {
    "ledger-flex-stax-gen5": HardwareDeviceProfile(
        device_id="ledger-flex-stax-gen5",
        display_name="Ledger Flex / Stax / Nano Gen 5",
        silicon="ST33K1M5 SE (Cortex-M35P, 63-70 MHz, CC EAL6+)",
        ram_kb=64,
        flash_kb=1536,
        cache_kb=2,
        transports=("usb_hid", "ble_att_247", "nfc_short_apdu"),
        ram_budget_verdict="TIGHT_STREAMING_REQUIRED",
        pq_firmware_status="ledger-secure-sdk exp. ML-DSA/ML-KEM (Jun 2026); SLH-DSA tx [NEEDS_VERIFY]",
        needs_verify=("SLH-DSA tx firmware status", "device-negotiated BLE MTU"),
    ),
    "tangem": HardwareDeviceProfile(
        device_id="tangem",
        display_name="Tangem Cards / Ring",
        silicon="Samsung S3D350A family (S3D232A/S3D350A, EAL6+)",
        ram_kb=11,
        flash_kb=352,
        cache_kb=None,
        transports=("nfc_short_apdu",),
        ram_budget_verdict="PHONE_OFFLOAD_REQUIRED",
        pq_firmware_status=(
            "Mainnet hybrid live (2026-12-10, block 26602404): ECDSA on-card + "
            "leanSPHINCS in phone RAM (Quantum Bridge)"
        ),
        needs_verify=("exact mainnet 0x tx hash for block 26602404",),
    ),
    "trezor-safe-5": HardwareDeviceProfile(
        device_id="trezor-safe-5",
        display_name="Trezor Safe 5",
        silicon="STM32U5 (M33) + OPTIGA Trust M V3 (EAL6+)",
        ram_kb=786,
        flash_kb=2048,
        cache_kb=None,
        transports=("usb_hid",),
        ram_budget_verdict="MCU_SRAM_FEASIBLE_NO_PQ_FW",
        pq_firmware_status="Classical boot & tx only (no PQ firmware)",
        needs_verify=("exact STM32U575/U585 SKU",),
    ),
    "trezor-safe-7": HardwareDeviceProfile(
        device_id="trezor-safe-7",
        display_name="Trezor Safe 7",
        silicon="STM32U5G (M33, 160 MHz) + TROPIC01 + OPTIGA V3",
        ram_kb=3072,
        flash_kb=4096,
        cache_kb=None,
        transports=("usb_hid", "ble_att_247", "ble_att_512"),
        ram_budget_verdict="HIGH_FEASIBILITY_MCU_SRAM",
        pq_firmware_status="Internal PQ live: SLH-DSA-128 boardloader + ML-DSA-44 attestation; no PQ tx",
        needs_verify=("exact STM32U5G SKU", "device-negotiated BLE MTU"),
    ),
    "keystone-3-pro": HardwareDeviceProfile(
        device_id="keystone-3-pro",
        display_name="Keystone 3 Pro",
        silicon="Triple SE: ATECC608B + DS28S60 + MAX32520 (136 KB RAM + 34 KB ECC)",
        ram_kb=136,
        flash_kb=None,
        cache_kb=None,
        transports=("qr_animated",),
        ram_budget_verdict="QR_TRANSPORT_OK_SIGNING_NEEDS_VERIFY",
        pq_firmware_status="Classical tx only; no production SLH-DSA / ML-DSA",
        needs_verify=("main app MCU/RAM proprietary", "on-device PQ signing budget"),
    ),
    "coldcard-q": HardwareDeviceProfile(
        device_id="coldcard-q",
        display_name="Coldcard Q",
        silicon="STM32L4S5 (M4, 120 MHz) + ATECC608 + DS28C36B",
        ram_kb=640,
        flash_kb=None,
        cache_kb=None,
        transports=("qr_animated", "usb_hid", "nfc_short_apdu"),
        ram_budget_verdict="MODERATE_STREAMED_PQ",
        pq_firmware_status="Benchmark/experimental PQ only on M4 (no production tx)",
        needs_verify=("production EVM/PQ firmware timeline",),
    ),
    "foundation-passport-core": HardwareDeviceProfile(
        device_id="foundation-passport-core",
        display_name="Foundation Passport Core",
        silicon="STM32H753 (M7, 480 MHz) + ATECC608A",
        ram_kb=1024,
        flash_kb=None,
        cache_kb=None,
        transports=("qr_animated",),
        ram_budget_verdict="HIGH_FEASIBILITY_MCU_SRAM",
        pq_firmware_status="Core: QR/SD; Prime demoed PQSB/SHRINCS overlay (<15 s), no prod SLH-DSA",
        needs_verify=("Prime exact RAM capacity",),
    ),
    "apple-ios26-se": HardwareDeviceProfile(
        device_id="apple-ios26-se",
        display_name="Apple iOS 26 Secure Enclave",
        silicon="Apple Secure Enclave (CryptoKit native)",
        ram_kb=None,
        flash_kb=None,
        cache_kb=None,
        transports=("nfc_short_apdu", "ble_att_247", "ble_att_512", "qr_animated"),
        ram_budget_verdict="NATIVE_ML_DSA_65_SW_HASH_PQ",
        pq_firmware_status="Native prod: SecureEnclave.MLDSA65/87, ML-KEM-768/1024, X-Wing; SLH-DSA SW-only",
        needs_verify=("SE internal RAM ceiling",),
        corenfc_enforced=True,
    ),
    "android-17-keymint": HardwareDeviceProfile(
        device_id="android-17-keymint",
        display_name="Android 17 KeyMint / StrongBox",
        silicon="KeyMint / TEE / StrongBox (Titan M / vendor eSE)",
        ram_kb=None,
        flash_kb=None,
        cache_kb=None,
        transports=("nfc_short_apdu", "ble_att_247", "ble_att_512", "qr_animated", "usb_hid"),
        ram_budget_verdict="NATIVE_ML_DSA_65_SW_HASH_PQ",
        pq_firmware_status="Native prod: AVB + KeyMint + Keystore JCA ML-DSA-65/87 + hybrid APK v3.2",
        needs_verify=("vendor-dependent StrongBox RAM", "OEM StrongBox ML-DSA-65 rollout"),
    ),
}


@dataclass(frozen=True)
class SimulationResult:
    """Structured simulation output for a `(device, scheme, transport)` tuple."""

    device_id: str
    scheme_id: str
    transport: str
    payload_bytes: int
    device_supports_transport: bool
    ram_budget_verdict: str
    on_device_signing_verdict: str
    packets_or_frames: int
    raw_baseline_packets: int
    wire_bytes_total: int
    estimated_min_ms: float
    single_qr_v40_l_fits: bool
    roundtrip_verified: bool
    warnings: tuple[str, ...]
    needs_verify: tuple[str, ...]


def evaluate_on_device_signing(device: HardwareDeviceProfile, scheme: PqPayloadProfile) -> str:
    """Return honest silicon/RAM feasibility verdict for signing `scheme` on `device`."""
    if device.device_id == "tangem":
        return "PHONE_OFFLOAD_REQUIRED"
    if device.device_id == "ledger-flex-stax-gen5":
        if scheme.scheme_id == "ml-dsa-65":
            return "TIGHT_STREAMING_REQUIRED"
        if scheme.scheme_id in ("calendar-shrincs-fast", "calendar-shrincs-compact"):
            return "TIGHT_STREAMING_REQUIRED"
        return "TIGHT_STREAMING_REQUIRED_HEAVY_SLH_DSA"
    if device.device_id in ("apple-ios26-se", "android-17-keymint"):
        if scheme.scheme_id == "ml-dsa-65":
            return "NATIVE_HARDWARE_ML_DSA_65"
        return "SOFTWARE_ONLY_HASH_PQ"
    if device.device_id == "keystone-3-pro":
        return "QR_TRANSPORT_OK_SIGNING_NEEDS_VERIFY"
    if device.ram_kb is not None and device.ram_kb >= 1024:
        return "HIGH_SRAM_FEASIBILITY"
    if device.ram_kb is not None and device.ram_kb >= 512:
        return "MODERATE_SRAM_FEASIBILITY"
    return "NEEDS_VERIFY"


def simulate_transfer(
    device_id: str,
    scheme_id: str,
    transport: str,
    *,
    allow_unsafe_extended_apdu: bool = False,
    nfc_extra_header_bytes: int = 0,
    nfc_per_apdu_ms: float = NFC_DEFAULT_APDU_RTT_MS,
    qr_chunk_bytes: int = QR_DEFAULT_CHUNK_BYTES,
) -> SimulationResult:
    """Run an end-to-end binary framing + reassembly + silicon-budget simulation."""
    if not isinstance(device_id, str) or device_id not in HARDWARE_DEVICE_CATALOG:
        raise TransportError(f"unknown device_id: {device_id}")
    if not isinstance(scheme_id, str) or scheme_id not in PQ_PAYLOAD_CATALOG:
        raise TransportError(f"unknown scheme_id: {scheme_id}")
    if not isinstance(transport, str):
        raise TransportError(f"unsupported transport: {transport}")
    _require_bool(allow_unsafe_extended_apdu, "allow_unsafe_extended_apdu")
    _require_int_range(nfc_extra_header_bytes, "nfc_extra_header_bytes", 0, 255)
    _require_positive_finite_number(nfc_per_apdu_ms, "nfc_per_apdu_ms")
    _require_int_range(
        qr_chunk_bytes, "qr_chunk_bytes", QR_PRACTICAL_MIN_BYTES, QR_PRACTICAL_MAX_BYTES
    )

    device = HARDWARE_DEVICE_CATALOG[device_id]
    scheme = PQ_PAYLOAD_CATALOG[scheme_id]
    payload = make_deterministic_payload(scheme_id)
    warnings: list[str] = []
    supports_transport = transport in device.transports
    if not supports_transport:
        warnings.append(
            f"TRANSPORT_NOT_NATIVE_ON_DEVICE: {device.display_name} supports {list(device.transports)}"
        )

    single_qr_fits = len(payload) <= QR_V40_L_MAX_BYTES

    if transport == "usb_hid":
        reports = frame_usb_hid(payload)
        recovered = reassemble_usb_hid(reports)
        roundtrip_ok = recovered == payload
        min_pkts, max_pkts = usb_hid_packet_range(len(payload))
        packets = len(reports)
        raw_baseline = min_pkts
        wire_total = sum(len(r) for r in reports)
        est_ms = max_pkts * USB_HID_POLL_MS
    elif transport in ("ble_att_247", "ble_att_512"):
        mtu = BLE_MTU_DEFAULT if transport == "ble_att_247" else BLE_MTU_EXTENDED
        att_cap = mtu - BLE_ATT_OVERHEAD_BYTES
        pkts = frame_ble_att(payload, mtu=mtu)
        recovered = reassemble_ble_att(pkts, mtu=mtu)
        roundtrip_ok = recovered == payload
        packets = len(pkts)
        raw_baseline = math.ceil(len(payload) / att_cap)
        wire_total = sum(len(p) for p in pkts)
        # Practical BLE connection interval (~15-30 ms per ATT burst, conservative 30 ms/pkt).
        est_ms = packets * 30.0
    elif transport == "nfc_short_apdu":
        apdus, nfc_warns = frame_nfc_short_apdu(
            payload,
            extra_header_bytes=nfc_extra_header_bytes,
            per_apdu_ms=nfc_per_apdu_ms,
            tag_link_cap_ms=NFC_CORENFC_TAG_LINK_CAP_MS,
            session_cap_ms=NFC_CORENFC_SESSION_CAP_MS,
        )
        warnings.extend(nfc_warns)
        if device.corenfc_enforced:
            warnings.append("CORENFC_20S_TAG_60S_SESSION_CAP_ENFORCED")
        recovered = reassemble_nfc_short_apdu(
            apdus, extra_header_bytes=nfc_extra_header_bytes
        )
        roundtrip_ok = recovered == payload
        packets = len(apdus)
        raw_baseline = math.ceil(len(payload) / NFC_SHORT_LC_MAX)
        wire_total = sum(len(a) for a in apdus)
        est_ms = packets * nfc_per_apdu_ms
    elif transport == "nfc_extended_apdu":
        ext_apdu = frame_nfc_extended_apdu(
            payload, allow_unsafe_extended_apdu=allow_unsafe_extended_apdu
        )
        warnings.append("UNSAFE_NON_PORTABLE_OVERRIDE_USED")
        roundtrip_ok = ext_apdu[7 : 7 + len(payload)] == payload
        packets = 1
        raw_baseline = 1
        wire_total = len(ext_apdu)
        est_ms = nfc_per_apdu_ms
    elif transport == "qr_animated":
        frames = frame_animated_qr(payload, chunk_bytes=qr_chunk_bytes, include_fountain_shards=True)
        recovered = reassemble_animated_qr(frames)
        roundtrip_ok = recovered == payload
        packets = len(frames)
        raw_baseline = math.ceil(len(payload) / qr_chunk_bytes)
        wire_total = sum(len(f) for f in frames)
        est_ms = (packets / QR_DEFAULT_FPS) * 1000.0
        if not single_qr_fits:
            warnings.append(
                f"SINGLE_QR_V40_L_REJECTED: {len(payload)} B > {QR_V40_L_MAX_BYTES} B ceiling"
            )
    else:
        raise TransportError(f"unsupported transport: {transport}")

    return SimulationResult(
        device_id=device.device_id,
        scheme_id=scheme.scheme_id,
        transport=transport,
        payload_bytes=len(payload),
        device_supports_transport=supports_transport,
        ram_budget_verdict=device.ram_budget_verdict,
        on_device_signing_verdict=evaluate_on_device_signing(device, scheme),
        packets_or_frames=packets,
        raw_baseline_packets=raw_baseline,
        wire_bytes_total=wire_total,
        estimated_min_ms=round(est_ms, 2),
        single_qr_v40_l_fits=single_qr_fits,
        roundtrip_verified=roundtrip_ok,
        warnings=tuple(warnings),
        needs_verify=device.needs_verify,
    )


def build_transport_matrix() -> list[dict[str, Any]]:
    """Build complete transport framing matrix across all verified PQ payload profiles."""
    rows: list[dict[str, Any]] = []
    for scheme in PQ_PAYLOAD_CATALOG.values():
        size = scheme.payload_bytes
        usb_min, usb_max = usb_hid_packet_range(size)
        qr_min, qr_max = qr_frame_range(size)
        rows.append(
            {
                "scheme_id": scheme.scheme_id,
                "display_name": scheme.display_name,
                "payload_bytes": size,
                "usb_hid_pkts_range": [usb_min, usb_max],
                "usb_hid_floor_ms": [usb_min, usb_max],
                "ble_att_244b_pkts": math.ceil(size / 244),
                "ble_att_509b_pkts": math.ceil(size / 509),
                "nfc_short_apdu_255b": math.ceil(size / 255),
                "qr_animated_frames_range": [qr_min, qr_max],
                "single_qr_v40_l_fits": size <= QR_V40_L_MAX_BYTES,
            }
        )
    return rows


def run_self_test() -> dict[str, Any]:
    """Execute built-in deterministic framing & policy self-checks."""
    checked = 0
    for scheme_id in PQ_PAYLOAD_CATALOG:
        for transport in ("usb_hid", "ble_att_247", "ble_att_512", "nfc_short_apdu", "qr_animated"):
            res = simulate_transfer("android-17-keymint", scheme_id, transport)
            if not res.roundtrip_verified:
                raise AssertionError(f"roundtrip failed for {scheme_id}/{transport}")
            checked += 1
    # Verify Extended APDU policy fail-closed default.
    try:
        frame_nfc_extended_apdu(b"test", allow_unsafe_extended_apdu=False)
        raise AssertionError("Extended APDU should fail closed by default")
    except PolicyViolationError:
        checked += 1
    return {"status": "PASS", "checks_passed": checked}


# ---------------------------------------------------------------------------
# 9. CLI Entrypoint
# ---------------------------------------------------------------------------


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Hardware Wallet PQ Transport Framing & Silicon-Budget Simulator",
        allow_abbrev=False,
    )
    parser.add_argument("--matrix", action="store_true", help="Print full PQ transport matrix.")
    parser.add_argument(
        "--simulate",
        nargs=3,
        metavar=("DEVICE", "SCHEME", "TRANSPORT"),
        help="Simulate (device, scheme, transport) framing, reassembly, and silicon budget.",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON output.")
    parser.add_argument("--self-test", action="store_true", help="Run built-in round-trip self-test.")
    parser.add_argument(
        "--allow-unsafe-extended-apdu",
        action="store_true",
        help="Explicitly override UNSAFE_NON_PORTABLE guard for nfc_extended_apdu.",
    )
    args = parser.parse_args(argv)

    try:
        if args.self_test:
            res = run_self_test()
            if args.json:
                print(json.dumps(res, indent=2))
            else:
                print(f"SELF-TEST {res['status']} ({res['checks_passed']} checks)")
            return 0

        if args.simulate:
            dev_id, scheme_id, transport = args.simulate
            sim = simulate_transfer(
                dev_id,
                scheme_id,
                transport,
                allow_unsafe_extended_apdu=args.allow_unsafe_extended_apdu,
            )
            if args.json:
                print(json.dumps(asdict(sim), indent=2))
            else:
                print(
                    f"{sim.device_id} | {sim.scheme_id} ({sim.payload_bytes} B) | {sim.transport}: "
                    f"pkts={sim.packets_or_frames} (raw={sim.raw_baseline_packets}), "
                    f"wire={sim.wire_bytes_total} B, min_ms={sim.estimated_min_ms}, "
                    f"ram={sim.ram_budget_verdict}, sign={sim.on_device_signing_verdict}, "
                    f"roundtrip={'OK' if sim.roundtrip_verified else 'FAIL'}"
                )
                for warn in sim.warnings:
                    print(f"  WARN: {warn}")
            return 0

        if args.matrix or (not args.simulate and not args.self_test):
            matrix = build_transport_matrix()
            if args.json:
                print(
                    json.dumps(
                        {
                            "transport_matrix": matrix,
                            "devices": {k: asdict(v) for k, v in HARDWARE_DEVICE_CATALOG.items()},
                        },
                        indent=2,
                    )
                )
            else:
                print(
                    f"{'Scheme':<26} {'Bytes':>6} {'USB HID':>10} {'BLE244':>7} "
                    f"{'BLE509':>7} {'NFC255':>7} {'QR(400-200)':>12} {'1-QR?'}"
                )
                for row in matrix:
                    usb = f"{row['usb_hid_pkts_range'][0]}-{row['usb_hid_pkts_range'][1]}"
                    qr = f"{row['qr_animated_frames_range'][0]}-{row['qr_animated_frames_range'][1]}"
                    print(
                        f"{row['scheme_id']:<26} {row['payload_bytes']:>6} {usb:>10} "
                        f"{row['ble_att_244b_pkts']:>7} {row['ble_att_509b_pkts']:>7} "
                        f"{row['nfc_short_apdu_255b']:>7} {qr:>12} "
                        f"{'YES' if row['single_qr_v40_l_fits'] else 'NO'}"
                    )
            return 0
    except TransportError as exc:
        if args.json:
            print(json.dumps({"status": "ERROR", "error": type(exc).__name__, "detail": str(exc)}))
        else:
            print(f"ERROR ({type(exc).__name__}): {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
