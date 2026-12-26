# SPDX-License-Identifier: MIT
"""Unit tests for Hardware Wallet PQ Transport Framing & Silicon-Budget Simulator."""

from __future__ import annotations

import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path

_KIT_DIR = Path(__file__).resolve().parent
if str(_KIT_DIR) not in sys.path:
    sys.path.insert(0, str(_KIT_DIR))

import hw_pq_transport_sim as sim


class TestKitJHwPqTransportSim(unittest.TestCase):
    """Verify binary framing, exact packet/APDU/QR math, silicon verdicts, tampering, and CLI."""

    def test_01_payload_catalog_exact_verified_sizes(self) -> None:
        cat = sim.PQ_PAYLOAD_CATALOG
        self.assertEqual(cat["slh-dsa-sha2-128s"].payload_bytes, 7_856)
        self.assertEqual(cat["leansphincs-160"].payload_bytes, 6_772)
        self.assertEqual(cat["ml-dsa-65"].payload_bytes, 3_309)
        self.assertEqual(cat["calendar-shrincs-fast"].payload_bytes, 926)
        self.assertEqual(cat["calendar-shrincs-compact"].payload_bytes, 614)
        self.assertEqual(cat["glaux-migra-pqpair"].payload_bytes, 15_778)

    def test_02_usb_hid_roundtrip_all_profiles_and_exact_packet_latency_math(self) -> None:
        for scheme_id in sim.PQ_PAYLOAD_CATALOG:
            payload = sim.make_deterministic_payload(scheme_id)
            reports = sim.frame_usb_hid(payload)
            self.assertTrue(all(len(r) == 64 for r in reports))
            self.assertEqual(sim.reassemble_usb_hid(reports), payload)

        # Exact packet ranges & >= 1 ms/pkt Full-Speed USB HID polling floor.
        self.assertEqual(sim.usb_hid_packet_range(7_856), (125, 138))
        self.assertEqual(sim.usb_hid_packet_range(6_772), (108, 119))
        self.assertEqual(sim.usb_hid_packet_range(3_309), (53, 59))

        res_slh = sim.simulate_transfer("trezor-safe-7", "slh-dsa-sha2-128s", "usb_hid")
        self.assertEqual(res_slh.packets_or_frames, 138)
        self.assertGreaterEqual(res_slh.estimated_min_ms, 125.0)
        self.assertTrue(res_slh.roundtrip_verified)

        res_lean = sim.simulate_transfer("trezor-safe-7", "leansphincs-160", "usb_hid")
        self.assertEqual(res_lean.packets_or_frames, 119)
        self.assertGreaterEqual(res_lean.estimated_min_ms, 108.0)

    def test_03_ble_att_247_and_512_roundtrip_and_exact_packet_counts(self) -> None:
        for scheme_id in sim.PQ_PAYLOAD_CATALOG:
            payload = sim.make_deterministic_payload(scheme_id)
            for mtu in (247, 512):
                pkts = sim.frame_ble_att(payload, mtu=mtu)
                self.assertTrue(all(len(p) <= mtu - 3 for p in pkts))
                self.assertEqual(sim.reassemble_ble_att(pkts, mtu=mtu), payload)

        # Raw 244 B ATT baseline counts: 33 / 28 / 14; 509 B @ MTU 512: 16 / 14 / 7.
        matrix = {row["scheme_id"]: row for row in sim.build_transport_matrix()}
        self.assertEqual(matrix["slh-dsa-sha2-128s"]["ble_att_244b_pkts"], 33)
        self.assertEqual(matrix["leansphincs-160"]["ble_att_244b_pkts"], 28)
        self.assertEqual(matrix["ml-dsa-65"]["ble_att_244b_pkts"], 14)
        self.assertEqual(matrix["slh-dsa-sha2-128s"]["ble_att_509b_pkts"], 16)
        self.assertEqual(matrix["leansphincs-160"]["ble_att_509b_pkts"], 14)
        self.assertEqual(matrix["ml-dsa-65"]["ble_att_509b_pkts"], 7)

    def test_04_nfc_short_apdu_chaining_roundtrip_and_exact_counts(self) -> None:
        for scheme_id in sim.PQ_PAYLOAD_CATALOG:
            payload = sim.make_deterministic_payload(scheme_id)
            apdus, _ = sim.frame_nfc_short_apdu(payload)
            # Every non-final APDU has chaining bit 0x10 set; final APDU has bit 0x10 cleared.
            for apdu in apdus[:-1]:
                self.assertNotEqual(apdu[0] & sim.NFC_CLA_CHAINING_BIT, 0)
                self.assertLessEqual(len(apdu), sim.NFC_ANDROID_ISODEP_FLOOR_BYTES)
            self.assertEqual(apdus[-1][0] & sim.NFC_CLA_CHAINING_BIT, 0)
            self.assertEqual(sim.reassemble_nfc_short_apdu(apdus), payload)

        # Exact Short APDU counts at 255 B/APDU (even with 6 B integrity envelope!).
        slh_apdus, _ = sim.frame_nfc_short_apdu(sim.make_deterministic_payload("slh-dsa-sha2-128s"))
        lean_apdus, _ = sim.frame_nfc_short_apdu(sim.make_deterministic_payload("leansphincs-160"))
        mldsa_apdus, mldsa_warns = sim.frame_nfc_short_apdu(sim.make_deterministic_payload("ml-dsa-65"))
        self.assertEqual(len(slh_apdus), 31)
        self.assertEqual(len(lean_apdus), 27)
        self.assertEqual(len(mldsa_apdus), 13)
        self.assertTrue(any("ML_DSA_65_TIGHT_MARGIN" in w for w in mldsa_warns))

    def test_05_nfc_mldsa65_six_byte_spare_bumps_to_14_apdus_when_header_exceeds_6b(self) -> None:
        payload = sim.make_deterministic_payload("ml-dsa-65")
        apdus_14, warns_14 = sim.frame_nfc_short_apdu(payload, extra_header_bytes=1)
        self.assertEqual(len(apdus_14), 14)
        self.assertTrue(any("ML_DSA_65_APDU_OVERFLOW_TO_14" in w for w in warns_14))
        self.assertEqual(sim.reassemble_nfc_short_apdu(apdus_14, extra_header_bytes=1), payload)

    def test_06_nfc_extended_apdu_rejected_by_default_unsafe_non_portable(self) -> None:
        payload = sim.make_deterministic_payload("slh-dsa-sha2-128s")
        with self.assertRaisesRegex(sim.PolicyViolationError, "UNSAFE_NON_PORTABLE"):
            sim.frame_nfc_extended_apdu(payload)
        with self.assertRaisesRegex(sim.PolicyViolationError, "UNSAFE_NON_PORTABLE"):
            sim.simulate_transfer("android-17-keymint", "slh-dsa-sha2-128s", "nfc_extended_apdu")

        # Explicit override works and flags warning.
        res = sim.simulate_transfer(
            "android-17-keymint",
            "slh-dsa-sha2-128s",
            "nfc_extended_apdu",
            allow_unsafe_extended_apdu=True,
        )
        self.assertEqual(res.packets_or_frames, 1)
        self.assertTrue(res.roundtrip_verified)
        self.assertIn("UNSAFE_NON_PORTABLE_OVERRIDE_USED", res.warnings)

    def test_07_nfc_corenfc_20s_tag_link_and_60s_session_timeout_caps_enforced(self) -> None:
        payload = sim.make_deterministic_payload("glaux-migra-pqpair")  # 62 APDUs
        # 62 * 350 ms = 21,700 ms > 20,000 ms CoreNFC tag-link cap -> MUST raise!
        with self.assertRaisesRegex(sim.SessionTimeoutError, "CoreNFC tag-link cap"):
            sim.frame_nfc_short_apdu(payload, per_apdu_ms=350.0)
        # 62 * 1,000 ms = 62,000 ms > 60,000 ms CoreNFC session cap -> MUST raise session cap!
        with self.assertRaisesRegex(sim.SessionTimeoutError, "CoreNFC session cap"):
            sim.frame_nfc_short_apdu(payload, per_apdu_ms=1_000.0)

    def test_08_animated_qr_cbor_roundtrip_and_exact_frame_ranges(self) -> None:
        for scheme_id in sim.PQ_PAYLOAD_CATALOG:
            payload = sim.make_deterministic_payload(scheme_id)
            frames = sim.frame_animated_qr(payload, chunk_bytes=250, include_fountain_shards=True)
            self.assertEqual(sim.reassemble_animated_qr(frames), payload)

        # Exact practical frame ranges at 200-400 B/frame: 20-40, 17-34, 9-17.
        self.assertEqual(sim.qr_frame_range(7_856), (20, 40))
        self.assertEqual(sim.qr_frame_range(6_772), (17, 34))
        self.assertEqual(sim.qr_frame_range(3_309), (9, 17))

    def test_09_qr_v40_l_single_frame_ceiling_rejects_slh_lean_mldsa_accepts_shrincs(self) -> None:
        for big_scheme in ("slh-dsa-sha2-128s", "leansphincs-160", "ml-dsa-65", "glaux-migra-pqpair"):
            payload = sim.make_deterministic_payload(big_scheme)
            with self.assertRaisesRegex(sim.QrCapacityError, "SINGLE_QR_V40_L_EXCEEDED"):
                sim.check_single_qr_v40_l(payload)

        for small_scheme in ("calendar-shrincs-fast", "calendar-shrincs-compact"):
            payload = sim.make_deterministic_payload(small_scheme)
            cbor = sim.check_single_qr_v40_l(payload)
            self.assertEqual(sim.decode_cbor_bstr(cbor), payload)

    def test_10_animated_qr_fountain_xor_recovers_dropped_frames(self) -> None:
        payload = sim.make_deterministic_payload("ml-dsa-65")
        frames = sim.frame_animated_qr(payload, chunk_bytes=250, include_fountain_shards=True)
        # Drop one even frame (seq=2) AND one odd frame (seq=5); even/odd XOR shards recover both!
        dropped = [f for idx, f in enumerate(frames) if idx not in (2, 5)]
        self.assertEqual(sim.reassemble_animated_qr(dropped), payload)

    def test_11_cbor_bstr_rejects_non_major2_non_canonical_truncated_and_trailing_bytes(self) -> None:
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(b"")  # empty CBOR
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(b"\x61a")  # major type 3 (text string), not 2
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(b"\xf5")  # CBOR bool true (major 7)
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(b"\xfb\x3f\xf0\x00\x00\x00\x00\x00\x00")  # CBOR float64 (major 7)
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(b"\x20")  # CBOR negative int -1 (major 1)
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(b"\x5f\x41a\xff")  # indefinite-length bstr (ai=31)
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(b"\x58\x05hello")  # non-canonical 1-byte len for 5 < 24
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(b"\x59\x00\x20" + b"x" * 32)  # non-canonical 2-byte len for 32 < 256
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(b"\x5a\x00\x00\x01\x00" + b"x" * 256)  # non-canonical 4-byte len
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(b"\x58")  # truncated 1-byte length header
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(b"\x45abc")  # truncated payload (declared 5, actual 3)
        with self.assertRaises(sim.FramingError):
            sim.decode_cbor_bstr(sim.encode_cbor_bstr(b"hello") + b"\x00")  # trailing byte

    def test_12_silicon_ram_budget_verdicts_across_all_nine_platforms(self) -> None:
        self.assertEqual(len(sim.HARDWARE_DEVICE_CATALOG), 9)

        tangem = sim.simulate_transfer("tangem", "leansphincs-160", "nfc_short_apdu")
        self.assertEqual(sim.HARDWARE_DEVICE_CATALOG["tangem"].ram_kb, 11)
        self.assertEqual(tangem.ram_budget_verdict, "PHONE_OFFLOAD_REQUIRED")
        self.assertEqual(tangem.on_device_signing_verdict, "PHONE_OFFLOAD_REQUIRED")

        ledger = sim.simulate_transfer("ledger-flex-stax-gen5", "ml-dsa-65", "ble_att_247")
        self.assertEqual(sim.HARDWARE_DEVICE_CATALOG["ledger-flex-stax-gen5"].ram_kb, 64)
        self.assertEqual(ledger.ram_budget_verdict, "TIGHT_STREAMING_REQUIRED")
        self.assertEqual(ledger.on_device_signing_verdict, "TIGHT_STREAMING_REQUIRED")

        t7 = sim.simulate_transfer("trezor-safe-7", "slh-dsa-sha2-128s", "usb_hid")
        self.assertEqual(sim.HARDWARE_DEVICE_CATALOG["trezor-safe-7"].ram_kb, 3072)
        self.assertEqual(t7.on_device_signing_verdict, "HIGH_SRAM_FEASIBILITY")

        ios = sim.simulate_transfer("apple-ios26-se", "ml-dsa-65", "nfc_short_apdu")
        self.assertEqual(ios.on_device_signing_verdict, "NATIVE_HARDWARE_ML_DSA_65")
        ios_slh = sim.simulate_transfer("apple-ios26-se", "slh-dsa-sha2-128s", "nfc_short_apdu")
        self.assertEqual(ios_slh.on_device_signing_verdict, "SOFTWARE_ONLY_HASH_PQ")

        keystone = sim.simulate_transfer("keystone-3-pro", "slh-dsa-sha2-128s", "qr_animated")
        self.assertEqual(keystone.on_device_signing_verdict, "QR_TRANSPORT_OK_SIGNING_NEEDS_VERIFY")
        self.assertTrue(keystone.device_supports_transport)

    def test_13_negative_usb_hid_crc_corruption_rejected(self) -> None:
        reports = sim.frame_usb_hid(sim.make_deterministic_payload("calendar-shrincs-compact"))
        bad = bytearray(reports[2])
        bad[10] ^= 0x01
        reports[2] = bytes(bad)
        with self.assertRaisesRegex(sim.IntegrityError, "CRC16 mismatch"):
            sim.reassemble_usb_hid(reports)

    def test_14_negative_usb_hid_reordered_duplicate_and_truncated_rejected(self) -> None:
        reports = sim.frame_usb_hid(sim.make_deterministic_payload("calendar-shrincs-compact"))
        # Reordered
        reordered = list(reports)
        reordered[1], reordered[2] = reordered[2], reordered[1]
        with self.assertRaises(sim.SequenceError):
            sim.reassemble_usb_hid(reordered)
        # Duplicate
        with self.assertRaises(sim.SequenceError):
            sim.reassemble_usb_hid([reports[0], reports[0], *reports[1:]])
        # Truncated (missing final)
        with self.assertRaisesRegex(sim.IntegrityError, "truncated"):
            sim.reassemble_usb_hid(reports[:-1])

    def test_15_negative_ble_crc_flip_oversized_and_missing_chunk_rejected(self) -> None:
        pkts = sim.frame_ble_att(sim.make_deterministic_payload("calendar-shrincs-fast"), mtu=247)
        # CRC flip
        corrupt = list(pkts)
        b = bytearray(corrupt[1])
        b[-1] ^= 0x80
        corrupt[1] = bytes(b)
        with self.assertRaisesRegex(sim.IntegrityError, "CRC16 mismatch"):
            sim.reassemble_ble_att(corrupt, mtu=247)
        # Oversized packet (> 244 B)
        with self.assertRaises(sim.FramingError):
            sim.reassemble_ble_att([pkts[0] + b"\x00" * 20, *pkts[1:]], mtu=247)
        # Missing middle chunk
        with self.assertRaises(sim.SequenceError):
            sim.reassemble_ble_att([pkts[0], *pkts[2:]], mtu=247)

    def test_16_negative_nfc_invalid_chaining_bit_and_crc_tamper_rejected(self) -> None:
        apdus, _ = sim.frame_nfc_short_apdu(sim.make_deterministic_payload("calendar-shrincs-fast"))
        # Clear chaining bit prematurely on chunk 0 -> trailing APDU rejected!
        bad_chain = list(apdus)
        first = bytearray(bad_chain[0])
        first[0] &= ~sim.NFC_CLA_CHAINING_BIT
        bad_chain[0] = bytes(first)
        with self.assertRaises(sim.SequenceError):
            sim.reassemble_nfc_short_apdu(bad_chain)

        # Keep chaining bit set on final APDU -> truncated chain rejected!
        never_end = list(apdus)
        last = bytearray(never_end[-1])
        last[0] |= sim.NFC_CLA_CHAINING_BIT
        never_end[-1] = bytes(last)
        with self.assertRaisesRegex(sim.IntegrityError, "missing final APDU"):
            sim.reassemble_nfc_short_apdu(never_end)

        # Flip payload byte -> outer CRC16 integrity check fails!
        tampered = list(apdus)
        mid = bytearray(tampered[1])
        mid[12] ^= 0xFF
        tampered[1] = bytes(mid)
        with self.assertRaisesRegex(sim.IntegrityError, "NFC CRC16 mismatch"):
            sim.reassemble_nfc_short_apdu(tampered)

    def test_17_negative_qr_crc_flip_and_excessive_frame_loss_rejected(self) -> None:
        frames = sim.frame_animated_qr(
            sim.make_deterministic_payload("ml-dsa-65"), chunk_bytes=250, include_fountain_shards=True
        )
        # Flip one byte inside CBOR frame payload -> frame CRC fails.
        corrupt = list(frames)
        f0 = bytearray(corrupt[0])
        f0[-1] ^= 0x01
        corrupt[0] = bytes(f0)
        with self.assertRaisesRegex(sim.IntegrityError, "QR frame CRC16 mismatch"):
            sim.reassemble_animated_qr(corrupt)

        # Drop two even frames (0 and 2) -> unrecoverable by single even-XOR + global-XOR.
        too_many_dropped = [f for idx, f in enumerate(frames) if idx not in (0, 2, 4)]
        with self.assertRaisesRegex(sim.SequenceError, "incomplete animated QR"):
            sim.reassemble_animated_qr(too_many_dropped)

    def test_18_cli_json_matrix_simulate_and_self_test(self) -> None:
        script = str(_KIT_DIR / "hw_pq_transport_sim.py")

        proc_st = subprocess.run(
            [sys.executable, "-B", script, "--self-test", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc_st.returncode, 0, proc_st.stderr)
        st_data = json.loads(proc_st.stdout)
        self.assertEqual(st_data["status"], "PASS")
        self.assertGreaterEqual(st_data["checks_passed"], 31)

        proc_sim = subprocess.run(
            [
                sys.executable,
                "-B",
                script,
                "--simulate",
                "ledger-flex-stax-gen5",
                "slh-dsa-sha2-128s",
                "nfc_short_apdu",
                "--json",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc_sim.returncode, 0, proc_sim.stderr)
        sim_data = json.loads(proc_sim.stdout)
        self.assertEqual(sim_data["packets_or_frames"], 31)
        self.assertEqual(sim_data["ram_budget_verdict"], "TIGHT_STREAMING_REQUIRED")
        self.assertTrue(sim_data["roundtrip_verified"])

        proc_mat = subprocess.run(
            [sys.executable, "-B", script, "--matrix", "--json"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc_mat.returncode, 0, proc_mat.stderr)
        mat_data = json.loads(proc_mat.stdout)
        self.assertEqual(len(mat_data["transport_matrix"]), 6)
        self.assertEqual(len(mat_data["devices"]), 9)

        # Unknown and abbreviated CLI flags MUST fail closed (allow_abbrev=False).
        for bad_args in (
            ["--unknown-flag"],
            ["--mat"],
            [
                "--simulate",
                "android-17-keymint",
                "slh-dsa-sha2-128s",
                "nfc_extended_apdu",
                "--allow",
            ],
            [
                "--simulate",
                "android-17-keymint",
                "slh-dsa-sha2-128s",
                "nfc_extended_apdu",
            ],
        ):
            proc_bad = subprocess.run(
                [sys.executable, "-B", script, *bad_args],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            self.assertNotEqual(proc_bad.returncode, 0, f"expected failure for {bad_args}")

    def test_19_negative_parser_rejects_bools_floats_negative_lengths_and_empty_payloads(self) -> None:
        payload = sim.make_deterministic_payload("calendar-shrincs-compact")

        # Empty payloads rejected across all framers & streams.
        with self.assertRaises(sim.FramingError):
            sim.frame_usb_hid(b"")
        with self.assertRaises(sim.FramingError):
            sim.frame_ble_att(b"")
        with self.assertRaises(sim.FramingError):
            sim.frame_nfc_short_apdu(b"")
        with self.assertRaises(sim.FramingError):
            sim.frame_nfc_extended_apdu(b"", allow_unsafe_extended_apdu=True)
        with self.assertRaises(sim.FramingError):
            sim.check_single_qr_v40_l(b"")
        with self.assertRaises(sim.FramingError):
            sim.frame_animated_qr(b"")

        # Bools, floats, and negative lengths rejected everywhere.
        with self.assertRaises(sim.FramingError):
            sim.frame_usb_hid(payload, channel=True)  # type: ignore[arg-type]
        with self.assertRaises(sim.FramingError):
            sim.frame_usb_hid(payload, payload_per_report=True)  # type: ignore[arg-type]
        with self.assertRaises(sim.FramingError):
            sim.frame_usb_hid(payload, payload_per_report=12.5)  # type: ignore[arg-type]
        with self.assertRaises(sim.FramingError):
            sim.frame_usb_hid(payload, payload_per_report=-1)
        with self.assertRaises(sim.FramingError):
            sim.usb_hid_packet_range(0)
        with self.assertRaises(sim.FramingError):
            sim.usb_hid_packet_range(True)  # type: ignore[arg-type]
        with self.assertRaises(sim.FramingError):
            sim.qr_frame_range(-200)
        with self.assertRaises(sim.FramingError):
            sim.frame_ble_att(payload, mtu=247.0)  # type: ignore[arg-type]
        with self.assertRaises(sim.FramingError):
            sim.frame_nfc_short_apdu(payload, max_lc=True)  # type: ignore[arg-type]
        with self.assertRaises(sim.FramingError):
            sim.frame_nfc_short_apdu(payload, extra_header_bytes=-1)
        with self.assertRaises(sim.FramingError):
            sim.frame_nfc_short_apdu(payload, per_apdu_ms=0.0)
        with self.assertRaises(sim.FramingError):
            sim.frame_nfc_short_apdu(payload, per_apdu_ms=float("nan"))
        apdus, _ = sim.frame_nfc_short_apdu(payload)
        with self.assertRaises(sim.FramingError):
            sim.reassemble_nfc_short_apdu(apdus, extra_header_bytes=-2)
        with self.assertRaises(sim.FramingError):
            sim.reassemble_nfc_short_apdu(apdus, expected_cla=True)  # type: ignore[arg-type]
        with self.assertRaises(sim.FramingError):
            sim.frame_nfc_extended_apdu(payload, allow_unsafe_extended_apdu=1)  # type: ignore[arg-type]
        with self.assertRaises(sim.FramingError):
            sim.frame_animated_qr(payload, chunk_bytes=250.0)  # type: ignore[arg-type]

    def test_20_negative_usb_padding_and_qr_bounds_conflicting_chunks_and_parity_mismatch(self) -> None:
        # 1) USB HID non-zero trailing padding in final short report MUST be rejected.
        reports = sim.frame_usb_hid(sim.make_deterministic_payload("calendar-shrincs-compact"))
        padded_tamper = list(reports)
        last = bytearray(padded_tamper[-1])
        last[-1] = 0xAA  # in zero-padding tail beyond declared length
        padded_tamper[-1] = bytes(last)
        with self.assertRaisesRegex(sim.FramingError, "trailing padding"):
            sim.reassemble_usb_hid(padded_tamper)

        # 2) QR out-of-range seq, conflicting duplicate data chunk, forged parity shard, & bad total_len.
        payload = sim.make_deterministic_payload("calendar-shrincs-fast")  # 926 B -> K=4 @ 250 B
        frames = sim.frame_animated_qr(payload, chunk_bytes=250, include_fountain_shards=True)

        def _repack_qr(
            shard_type: int, seq: int, total_k: int, total_len: int, full_crc: int, data: bytes
        ) -> bytes:
            hdr = struct.pack(
                ">2sBHHIH", sim.QR_FRAME_MAGIC, shard_type, seq, total_k, total_len, full_crc
            )
            fcrc = sim.crc16_ccitt(hdr + data)
            return sim.encode_cbor_bstr(hdr + struct.pack(">H", fcrc) + data)

        inner0 = sim.decode_cbor_bstr(frames[0])
        _, _, _, total_k, total_len, full_crc, _ = struct.unpack(">2sBHHIHH", inner0[:15])
        chunk0 = inner0[15:]

        # Out-of-range data seq >= total_k
        bad_seq_frame = _repack_qr(sim.QR_SHARD_DATA, total_k, total_k, total_len, full_crc, chunk0)
        with self.assertRaisesRegex(sim.SequenceError, ">= total_k"):
            sim.reassemble_animated_qr([bad_seq_frame, *frames[1:]])

        # Conflicting duplicate data chunk for seq=0 (with valid frame CRC!)
        alt_chunk0 = bytes([chunk0[0] ^ 0xFF]) + chunk0[1:]
        conflict_data = _repack_qr(sim.QR_SHARD_DATA, 0, total_k, total_len, full_crc, alt_chunk0)
        with self.assertRaisesRegex(sim.SequenceError, "conflicting duplicate QR frame"):
            sim.reassemble_animated_qr([frames[0], conflict_data, *frames[1:]])

        # Forged parity shard in an otherwise complete data stream MUST fail parity check!
        forged_parity = _repack_qr(
            sim.QR_SHARD_XOR_ALL, total_k, total_k, total_len, full_crc, b"\x55" * len(chunk0)
        )
        with self.assertRaisesRegex(sim.IntegrityError, "parity shard"):
            sim.reassemble_animated_qr([*frames[:total_k], forged_parity])

        # Oversized declared total_len > total_k * chunk_len MUST fail FramingError!
        small = b"A" * 250
        bad_total_len = _repack_qr(
            sim.QR_SHARD_DATA, 0, 1, 50_000, sim.crc16_ccitt(small), small
        )
        with self.assertRaisesRegex(sim.FramingError, "inconsistent"):
            sim.reassemble_animated_qr([bad_total_len])


if __name__ == "__main__":
    unittest.main()
