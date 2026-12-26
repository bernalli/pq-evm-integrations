#!/usr/bin/env python3
"""Unit and adversarial negative tests for hyperliquid-slh-acvp (Hyperliquid SLH-DSA-SHA2-128s)."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import acvp_crosscheck as kit

VECTORS_PATH = Path(__file__).resolve().parent / "vectors" / "acvp_slh_128s_pure.json"

# Official deterministic vector from hyperliquid-dex/slh-auth-example@9b0e4fff (src/signing/tests.rs:69)
OFFICIAL_KEY_MSG_ADDR = "0x1a642f0e3c3af545e7acbd38b07251b3990914f1"
OFFICIAL_KEY_MSG_HEX = (
    "81a16b82a163a7546573746e6574a175d92a"
    "307831613634326630653363336166353435653761636264333862303732353162333939303931346631"
)


class TestKitBHyperliquidSlhAcvp(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.openssl = kit.find_openssl()
        cls.openssl_version = kit.check_openssl_support(cls.openssl)
        cls.corpus = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="kit-b-test-")
        base = Path(cls.tmpdir.name)
        user_dir = base / "user"
        attacker_dir = base / "attacker"
        user_dir.mkdir()
        attacker_dir.mkdir()
        cls.user_sk, cls.user_pk = kit.generate_keypair(cls.openssl, user_dir)
        cls.attacker_sk, cls.attacker_pk = kit.generate_keypair(cls.openssl, attacker_dir)

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmpdir.cleanup()

    def test_acvp_positive_vectors_verify(self) -> None:
        positives = [v for v in self.corpus["vectors"] if v["expected"] is True]
        self.assertGreaterEqual(len(positives), 5)
        for v in positives:
            with self.subTest(vector=v["id"]):
                ok = kit.verify_pure(
                    self.openssl,
                    bytes.fromhex(v["pk"][2:]),
                    bytes.fromhex(v["message"][2:]),
                    bytes.fromhex(v["signature"][2:]),
                    context=bytes.fromhex(v["context"][2:]),
                )
                self.assertTrue(ok, f"ACVP positive vector {v['id']} failed to verify")

    def test_acvp_negative_vectors_reject_via_openssl(self) -> None:
        negatives = [v for v in self.corpus["vectors"] if v["expected"] is False]
        self.assertEqual(len(negatives), 12)
        with mock.patch.object(kit, "_run_openssl", wraps=kit._run_openssl) as spy:
            for v in negatives:
                with self.subTest(vector=v["id"], reason=v["reason"]):
                    before_calls = spy.call_count
                    ok = kit.verify_pure(
                        self.openssl,
                        bytes.fromhex(v["pk"][2:]),
                        bytes.fromhex(v["message"][2:]),
                        bytes.fromhex(v["signature"][2:]),
                        context=bytes.fromhex(v["context"][2:]),
                    )
                    self.assertFalse(ok, f"ACVP negative vector {v['id']} ({v['reason']}) was accepted")
                    self.assertEqual(
                        spy.call_count,
                        before_calls + 1,
                        f"ACVP negative vector {v['id']} short-circuited without invoking OpenSSL",
                    )

    def test_hyperliquid_context_sign_verify_and_1bit_tamper_rejected(self) -> None:
        payload = kit.msgpack_encode(
            {
                "a": {
                    "c": "Testnet",
                    "k": "m",
                    "u": "0x3333333333333333333333333333333333333333",
                    "a": {
                        "type": "usdSend",
                        "destination": "0x4444444444444444444444444444444444444444",
                        "amount": "10",
                    },
                    "n": 42,
                    "e": 1799999999999,
                }
            }
        )
        parsed = kit.validate_hyperliquid_payload(payload)
        self.assertEqual(parsed["fieldOrder"], ["c", "k", "u", "a", "n", "e"])
        self.assertEqual(parsed["chain"], "Testnet")

        sig = kit.sign_pure(self.openssl, self.user_sk, payload, context=kit.SLH_CONTEXT)
        self.assertEqual(len(sig), kit.SLH_SIG_LEN)
        self.assertTrue(kit.verify_pure(self.openssl, self.user_pk, payload, sig, context=kit.SLH_CONTEXT))

        # Negative: 1-bit flip in R (byte 0), FORS (byte 100), and HT (last byte) MUST fail
        for idx in (0, 100, kit.SLH_SIG_LEN - 1):
            with self.subTest(tampered_byte=idx):
                tampered = kit.flip_bit(sig, idx)
                self.assertFalse(
                    kit.verify_pure(self.openssl, self.user_pk, payload, tampered, context=kit.SLH_CONTEXT)
                )

        # Negative: wrong context string MUST fail
        self.assertFalse(kit.verify_pure(self.openssl, self.user_pk, payload, sig, context=b""))
        self.assertFalse(kit.verify_pure(self.openssl, self.user_pk, payload, sig, context=b"Hyperliquid2"))

        # Negative: wrong signature length MUST fail via OpenSSL pkeyutl
        self.assertFalse(kit.verify_pure(self.openssl, self.user_pk, payload, sig[:-1], context=kit.SLH_CONTEXT))
        self.assertFalse(kit.verify_pure(self.openssl, self.user_pk, payload, sig + b"\x00", context=kit.SLH_CONTEXT))

    def test_official_9b0e4fff_key_message_vector_and_schema(self) -> None:
        encoded = kit.build_set_auth_possession_message(OFFICIAL_KEY_MSG_ADDR, chain="Testnet")
        self.assertEqual(encoded.hex(), OFFICIAL_KEY_MSG_HEX)

        parsed = kit.validate_hyperliquid_payload(bytes.fromhex(OFFICIAL_KEY_MSG_HEX))
        self.assertEqual(
            parsed,
            {
                "envelope": "k",
                "fieldOrder": ["c", "u"],
                "chain": "Testnet",
                "user": OFFICIAL_KEY_MSG_ADDR,
            },
        )

        # Mainnet "k" envelope is also canonical
        mainnet_msg = kit.build_set_auth_possession_message(
            OFFICIAL_KEY_MSG_ADDR.upper().replace("0X", "0x"), chain="Mainnet"
        )
        mainnet_parsed = kit.validate_hyperliquid_payload(mainnet_msg)
        self.assertEqual(mainnet_parsed["chain"], "Mainnet")
        self.assertEqual(mainnet_parsed["user"], OFFICIAL_KEY_MSG_ADDR)

        # Negative: out-of-order "k" fields ("u" before "c")
        swapped_k = kit.msgpack_encode({"k": {"u": OFFICIAL_KEY_MSG_ADDR, "c": "Testnet"}})
        with self.assertRaises(kit.PayloadValidationError) as ctx_k:
            kit.validate_hyperliquid_payload(swapped_k)
        self.assertEqual(ctx_k.exception.code, "NON_CANONICAL_FIELD_ORDER")

        # Negative: mixed-case checksummed address inside "k" wire bytes rejected
        mixed_addr = "0x1A642f0e3c3af545e7acbd38b07251b3990914f1"
        mixed_k = kit.msgpack_encode({"k": {"c": "Testnet", "u": mixed_addr}})
        with self.assertRaises(kit.PayloadValidationError) as ctx_mixed:
            kit.validate_hyperliquid_payload(mixed_k)
        self.assertEqual(ctx_mixed.exception.code, "INVALID_USER_ADDRESS")

        # Negative: lowercase "testnet" rejected (must be "Testnet" | "Mainnet")
        bad_chain_k = kit.msgpack_encode({"k": {"c": "testnet", "u": OFFICIAL_KEY_MSG_ADDR}})
        with self.assertRaises(kit.PayloadValidationError) as ctx_chain:
            kit.validate_hyperliquid_payload(bad_chain_k)
        self.assertEqual(ctx_chain.exception.code, "INVALID_CHAIN")

    def test_msgpack_canonical_order_nonce_parity_and_depth_guard(self) -> None:
        valid_action = kit.msgpack_encode(
            {
                "a": {
                    "c": "Testnet",
                    "k": "m",
                    "u": "0x1111111111111111111111111111111111111111",
                    "a": {"type": "sendAsset", "nonce": 77, "amount": "5"},
                    "n": 77,
                }
            }
        )
        res = kit.validate_hyperliquid_payload(valid_action)
        self.assertEqual(res["envelope"], "a")
        self.assertEqual(res["fieldOrder"], ["c", "k", "u", "a", "n"])

        valid_evm = kit.msgpack_encode({"e": b"\x02\xf8\x50\x01"})
        evm_res = kit.validate_hyperliquid_payload(valid_evm)
        self.assertEqual(evm_res["envelope"], "e")
        self.assertEqual(evm_res["rawEvmTxBytes"], 4)

        # Negative: inner action["nonce"] != outer "n" rejected
        bad_nonce_action = kit.msgpack_encode(
            {
                "a": {
                    "c": "Testnet",
                    "k": "m",
                    "u": "0x1111111111111111111111111111111111111111",
                    "a": {"type": "sendAsset", "nonce": 99, "amount": "5"},
                    "n": 77,
                }
            }
        )
        with self.assertRaises(kit.PayloadValidationError) as ctx_nonce:
            kit.validate_hyperliquid_payload(bad_nonce_action)
        self.assertEqual(ctx_nonce.exception.code, "NONCE_MISMATCH")

        # Negative: out-of-order /core fields (k before c)
        swapped = kit.msgpack_encode(
            {
                "a": {
                    "k": "m",
                    "c": "Testnet",
                    "u": "0x1111111111111111111111111111111111111111",
                    "a": {"type": "order"},
                    "n": 1,
                }
            }
        )
        with self.assertRaises(kit.PayloadValidationError) as ctx:
            kit.validate_hyperliquid_payload(swapped)
        self.assertEqual(ctx.exception.code, "NON_CANONICAL_FIELD_ORDER")

        # Negative: mixed-case address in /core "a" rejected
        mixed_a = kit.msgpack_encode(
            {
                "a": {
                    "c": "Testnet",
                    "k": "m",
                    "u": "0x111111111111111111111111111111111111111A",
                    "a": {"type": "order"},
                    "n": 1,
                }
            }
        )
        with self.assertRaises(kit.PayloadValidationError) as ctx_u:
            kit.validate_hyperliquid_payload(mixed_a)
        self.assertEqual(ctx_u.exception.code, "INVALID_USER_ADDRESS")

        # Negative: duplicate map key crafted directly in MessagePack wire format
        # fixmap(2) { "a": 1, "a": 2 }
        dup_map = b"\x82\xa1a\x01\xa1a\x02"
        with self.assertRaises(kit.PayloadValidationError) as ctx_dup:
            kit.validate_hyperliquid_payload(dup_map)
        self.assertEqual(ctx_dup.exception.code, "DUPLICATE_MAP_KEY")

        # Negative: multi-key top-level map rejected
        multi_top = kit.msgpack_encode({"a": {}, "e": b"\x01"})
        with self.assertRaises(kit.PayloadValidationError) as ctx_multi:
            kit.validate_hyperliquid_payload(multi_top)
        self.assertEqual(ctx_multi.exception.code, "NON_SINGLE_KEY_ENVELOPE")

        # Negative: deeply nested MessagePack hits MAX_DEPTH_EXCEEDED (never RecursionError)
        deep_nested = b"\x91" * 64 + b"\x00"
        with self.assertRaises(kit.PayloadValidationError) as ctx_depth:
            kit.msgpack_decode_ordered(deep_nested)
        self.assertEqual(ctx_depth.exception.code, "MAX_DEPTH_EXCEEDED")

    def test_trailing_newline_address_nested_map_key_and_bool_nonce_rejected(self) -> None:
        def core_action(user: str, inner_nonce: object) -> bytes:
            return kit.msgpack_encode(
                {
                    "a": {
                        "c": "Testnet",
                        "k": "m",
                        "u": user,
                        "a": {"type": "sendAsset", "nonce": inner_nonce},
                        "n": 1,
                    }
                }
            )

        # Baseline: the same shapes are accepted with a clean address and integer nonce.
        self.assertEqual(kit.validate_hyperliquid_payload(core_action(OFFICIAL_KEY_MSG_ADDR, 1))["nonce"], 1)

        # A trailing newline must not pass the address check in either envelope.
        newline_addr = OFFICIAL_KEY_MSG_ADDR + "\n"
        for wire in (
            kit.msgpack_encode({"k": {"c": "Testnet", "u": newline_addr}}),
            core_action(newline_addr, 1),
        ):
            with self.assertRaises(kit.PayloadValidationError) as ctx_wire:
                kit.validate_hyperliquid_payload(wire)
            self.assertEqual(ctx_wire.exception.code, "INVALID_USER_ADDRESS")

        # The possession-message builder rejects it too, on both the current and legacy paths.
        for bad_user, prefix in (
            (newline_addr, None),
            (newline_addr, kit.LEGACY_SET_AUTH_TESTNET_PREFIX),
            (None, None),
        ):
            with self.assertRaises(kit.PayloadValidationError) as ctx_build:
                kit.build_set_auth_possession_message(bad_user, legacy_prefix=prefix)  # type: ignore[arg-type]
            self.assertEqual(ctx_build.exception.code, "INVALID_USER_ADDRESS")

        # Unhashable keys raise the typed error, never a raw TypeError: {[]: 0}, {[1]: 0}, {{0: []}: 0}
        for bad_map in (b"\x81\x90\x00", b"\x81\x91\x01\x00", b"\x81\x81\x00\x90\x00"):
            for reject in (kit.msgpack_decode_ordered, kit.validate_hyperliquid_payload):
                with self.assertRaises(kit.PayloadValidationError) as ctx_key:
                    reject(bad_map)
                self.assertEqual(ctx_key.exception.code, "INVALID_MAP_KEY")

        # Hashable map keys decode generically ({{}: 0}), and duplicates are still caught ({{}: 0, {}: 0}).
        empty_key_map = b"\x81\x80\x00"
        self.assertEqual(
            kit.msgpack_decode_ordered(empty_key_map), kit.OrderedMap(((kit.OrderedMap(()), 0),))
        )
        with self.assertRaises(kit.PayloadValidationError) as ctx_dup:
            kit.msgpack_decode_ordered(b"\x82\x80\x00\x80\x00")
        self.assertEqual(ctx_dup.exception.code, "DUPLICATE_MAP_KEY")

        # The Hyperliquid validator still rejects them, both as the envelope tag and nested in an action.
        nested = core_action(OFFICIAL_KEY_MSG_ADDR, 1).replace(b"\xa4type\xa9sendAsset", b"\x80\xa9sendAsset")
        for wire, code in ((empty_key_map, "UNKNOWN_ENVELOPE_TAG"), (nested, "INVALID_MAP_KEY")):
            with self.assertRaises(kit.PayloadValidationError) as ctx_map:
                kit.validate_hyperliquid_payload(wire)
            self.assertEqual(ctx_map.exception.code, code)

        # Boolean `True` must not satisfy nonce parity against integer 1.
        with self.assertRaises(kit.PayloadValidationError) as ctx_nonce:
            kit.validate_hyperliquid_payload(core_action(OFFICIAL_KEY_MSG_ADDR, True))
        self.assertEqual(ctx_nonce.exception.code, "NONCE_MISMATCH")

    def test_set_auth_state_third_party_lockout_caught_and_rejected(self) -> None:
        victim = "0x5555555555555555555555555555555555555555"
        pos_msg = kit.build_set_auth_possession_message(victim, chain="Testnet")
        parsed_pos = kit.validate_hyperliquid_payload(pos_msg)
        self.assertEqual(parsed_pos["envelope"], "k")
        self.assertEqual(parsed_pos["chain"], "Testnet")

        # Positive: user's own attested SLH key + valid post-Dec-24 {"k": {"c", "u"}} possession proof
        user_sig = kit.sign_pure(self.openssl, self.user_sk, pos_msg, context=kit.SLH_CONTEXT)
        approved = kit.validate_set_auth_state(
            self.openssl,
            user_address=victim,
            proposed_slh_pk=self.user_pk,
            possession_sig=user_sig,
            trusted_user_pubkeys={self.user_pk},
            chain="Testnet",
        )
        self.assertEqual(approved["status"], "APPROVED")
        self.assertEqual(approved["format"], "msgpack-k")

        # Negative: third-party attacker supplies a VALID SLH signature for attacker's own key
        attacker_sig = kit.sign_pure(self.openssl, self.attacker_sk, pos_msg, context=kit.SLH_CONTEXT)
        self.assertTrue(kit.verify_pure(self.openssl, self.attacker_pk, pos_msg, attacker_sig, context=kit.SLH_CONTEXT))
        with self.assertRaises(kit.PayloadValidationError) as ctx:
            kit.validate_set_auth_state(
                self.openssl,
                user_address=victim,
                proposed_slh_pk=self.attacker_pk,
                possession_sig=attacker_sig,
                trusted_user_pubkeys={self.user_pk},
                chain="Testnet",
            )
        self.assertEqual(ctx.exception.code, "THIRD_PARTY_LOCKOUT_RISK")

        # Negative: tampered possession signature rejected
        with self.assertRaises(kit.PayloadValidationError) as ctx_sig:
            kit.validate_set_auth_state(
                self.openssl,
                user_address=victim,
                proposed_slh_pk=self.user_pk,
                possession_sig=kit.flip_bit(user_sig, 0),
                trusted_user_pubkeys={self.user_pk},
                chain="Testnet",
            )
        self.assertEqual(ctx_sig.exception.code, "INVALID_POSSESSION_PROOF")

        # Negative: possession proof signed for a different address rejected
        other_msg = kit.build_set_auth_possession_message(
            "0x6666666666666666666666666666666666666666", chain="Testnet"
        )
        wrong_addr_sig = kit.sign_pure(self.openssl, self.user_sk, other_msg, context=kit.SLH_CONTEXT)
        with self.assertRaises(kit.PayloadValidationError) as ctx_addr:
            kit.validate_set_auth_state(
                self.openssl,
                user_address=victim,
                proposed_slh_pk=self.user_pk,
                possession_sig=wrong_addr_sig,
                trusted_user_pubkeys={self.user_pk},
                chain="Testnet",
            )
        self.assertEqual(ctx_addr.exception.code, "INVALID_POSSESSION_PROOF")

        # Negative: Mainnet possession proof rejected when verifying for Testnet (chain binding)
        mainnet_msg = kit.build_set_auth_possession_message(victim, chain="Mainnet")
        mainnet_sig = kit.sign_pure(self.openssl, self.user_sk, mainnet_msg, context=kit.SLH_CONTEXT)
        with self.assertRaises(kit.PayloadValidationError) as ctx_chain:
            kit.validate_set_auth_state(
                self.openssl,
                user_address=victim,
                proposed_slh_pk=self.user_pk,
                possession_sig=mainnet_sig,
                trusted_user_pubkeys={self.user_pk},
                chain="Testnet",
            )
        self.assertEqual(ctx_chain.exception.code, "INVALID_POSSESSION_PROOF")

        # Explicit legacy pre-Dec-24 opt-in (0x01 0x02 || address) still works when explicitly flagged
        legacy_msg = kit.build_set_auth_possession_message(
            victim, legacy_prefix=kit.LEGACY_SET_AUTH_TESTNET_PREFIX
        )
        self.assertEqual(len(legacy_msg), 22)
        self.assertTrue(legacy_msg.startswith(b"\x01\x02"))
        legacy_sig = kit.sign_pure(self.openssl, self.user_sk, legacy_msg, context=kit.SLH_CONTEXT)
        legacy_approved = kit.validate_set_auth_state(
            self.openssl,
            user_address=victim,
            proposed_slh_pk=self.user_pk,
            possession_sig=legacy_sig,
            trusted_user_pubkeys={self.user_pk},
            legacy_prefix=kit.LEGACY_SET_AUTH_TESTNET_PREFIX,
        )
        self.assertEqual(legacy_approved["status"], "APPROVED")
        self.assertEqual(legacy_approved["format"], "legacy-binary")


if __name__ == "__main__":
    unittest.main()
