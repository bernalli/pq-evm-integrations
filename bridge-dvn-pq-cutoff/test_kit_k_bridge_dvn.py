"""Standalone compile, selector, state-machine, preset & CLI suite for bridge-dvn-pq-cutoff.

Zero external Python dependencies (Python 3 stdlib only).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from sim_bridge_dvn_cutoff import (
    BRIDGE_ADAPTER_INTERFACE_ID,
    BRIDGE_PRESETS,
    COA_ROTATION_GATE_INTERFACE_ID,
    EIP170_MAX_RUNTIME_BYTES,
    ERC165_INTERFACE_ID,
    ERC1271_INVALID_VALUE,
    ERC1271_MAGIC_VALUE,
    ERC8569_INTERFACE_ID,
    PURPOSE_LAYERZERO_DVN,
    ZERO_ADDR,
    AdapterRevert,
    BridgePqDvnAdapterModel,
    MockClassicalVerifierTarget,
    MockCoaRotationGateTarget,
    MockQuorumVerifierTarget,
    StaticCallResult,
    abi_encode_coa_exec_config,
    abi_encode_single_bytes,
    abi_encode_three_bytes,
    abi_uint,
    build_coa_policy_bytes,
    compare_pq_rails,
    compute_anchor_cutoff_digest,
    compute_domain_tuple_hash,
    compute_hyperlane_action_digest,
    compute_layerzero_action_digest,
    compute_message_action_digest,
    compute_rotate_committee_digest,
    evaluate_coa_rotation,
    keccak256,
    make_classical_sig,
    make_pq_quorum_proof,
    selector4,
    simulate_preset,
)

KIT_DIR = Path(__file__).resolve().parent
CONTRACT_PATH = KIT_DIR / "BridgePqDvnAdapter.sol"
SIM_PATH = KIT_DIR / "sim_bridge_dvn_cutoff.py"

ADAPTER_ADDR = "0x1111111111111111111111111111111111111111"
ALT_ADAPTER_ADDR = "0x9999999999999999999999999999999999999999"
QV_ADDR = "0x2222222222222222222222222222222222222222"
CV_ADDR = "0x3333333333333333333333333333333333333333"
COA_ADDR = "0x4444444444444444444444444444444444444444"

ROSTER_0 = keccak256(b"KIT_K_ROSTER_0")
ROSTER_1 = keccak256(b"KIT_K_ROSTER_1")
SECRET_0 = keccak256(b"KIT_K_SECRET_0")
SECRET_1 = keccak256(b"KIT_K_SECRET_1")
CLASSICAL_SECRET = keccak256(b"KIT_K_CLASSICAL_SECRET")
POLICY_0 = (13 << 16) | 19
POLICY_1 = (14 << 16) | 19


def resolve_solc() -> str:
    env_solc = os.environ.get("SOLC")
    if env_solc and Path(env_solc).is_file():
        return env_solc
    found = shutil.which("solc")
    if found:
        return found
    raise RuntimeError("solc 0.8.28 not found; set SOLC=/path/to/solc")


def compile_adapter_with_solc() -> tuple[bytes, dict[str, dict[str, str]], str]:
    solc_bin = resolve_solc()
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
        str(CONTRACT_PATH),
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"solc failed (rc={proc.returncode}):\n{proc.stderr}\n{proc.stdout}")

    sections: dict[str, str] = {}
    current_name: str | None = None
    buf: list[str] = []
    for line in proc.stdout.splitlines():
        m = re.match(r"^======= .*?:(\w+) =======$", line.strip())
        if m:
            if current_name is not None:
                sections[current_name] = "\n".join(buf)
            current_name = m.group(1)
            buf = []
        else:
            buf.append(line)
    if current_name is not None:
        sections[current_name] = "\n".join(buf)

    adapter_sec = sections["BridgePqDvnAdapter"]
    bin_match = re.search(r"Binary of the runtime part:\s*\n([0-9a-fA-F]+)", adapter_sec)
    if not bin_match:
        raise AssertionError("missing runtime binary in solc output")
    runtime_bytes = bytes.fromhex(bin_match.group(1).strip())

    hashes_by_contract: dict[str, dict[str, str]] = {}
    for name, body in sections.items():
        fn_block = body.split("Function signatures:", 1)
        if len(fn_block) < 2:
            hashes_by_contract[name] = {}
            continue
        fn_lines = fn_block[1].split("Error signatures:", 1)[0].split("Event signatures:", 1)[0]
        mapping: dict[str, str] = {}
        for ln in fn_lines.splitlines():
            sm = re.match(r"^([0-9a-fA-F]{8}):\s+(.+)$", ln.strip())
            if sm:
                mapping[sm.group(2).strip()] = sm.group(1).lower()
        hashes_by_contract[name] = mapping

    return runtime_bytes, hashes_by_contract, proc.stderr.strip()


def find_forbidden_opcodes(runtime_bytes: bytes) -> list[tuple[int, int]]:
    """Disassemble EVM runtime bytecode skipping PUSH1..PUSH32 immediates."""
    banned: list[tuple[int, int]] = []
    i = 0
    n = len(runtime_bytes)
    while i < n:
        op = runtime_bytes[i]
        if op in (0xF4, 0xFF):
            banned.append((i, op))
        if 0x60 <= op <= 0x7F:
            i += 1 + (op - 0x5F)
        else:
            i += 1
    return banned


def make_default_adapter(
    *,
    with_coa: bool = False,
    activate_coa: bool = True,
    coa_domains: int = 5,
    coa_threshold: int = 4,
    coa_min_blocking: int = 2,
    with_classical: bool = True,
    chain_id: int = 1,
    adapter_addr: str = ADAPTER_ADDR,
    initial_policy: int | None = None,
) -> tuple[
    BridgePqDvnAdapterModel,
    MockQuorumVerifierTarget,
    MockClassicalVerifierTarget | None,
    MockCoaRotationGateTarget | None,
    bytes,
]:
    qv = MockQuorumVerifierTarget(QV_ADDR, b"\x60\x80\x60\x40\x52_ERC8569_V1", {ROSTER_0: SECRET_0, ROSTER_1: SECRET_1})
    cv = (
        MockClassicalVerifierTarget(CV_ADDR, b"\x60\x80\x60\x40\x52_CLASSICAL_V1", CLASSICAL_SECRET)
        if with_classical
        else None
    )
    coa: MockCoaRotationGateTarget | None = None
    init_pol = b""
    resolved_policy = (
        initial_policy
        if initial_policy is not None
        else (((coa_threshold << 16) | coa_domains) if with_coa else POLICY_0)
    )
    if with_coa:
        init_pol = build_coa_policy_bytes(ROSTER_0, list(range(coa_domains)), coa_threshold)
        coa = MockCoaRotationGateTarget(
            COA_ADDR,
            b"\x60\x80\x60\x40\x52_COA_GATE_V1",
            init_pol,
            account=adapter_addr,
            domain_count=coa_domains,
            min_blocking=coa_min_blocking,
            chain_id=chain_id,
        )
    adapter = BridgePqDvnAdapterModel(
        adapter_address=adapter_addr,
        chain_id=chain_id,
        timestamp=1_800_000_000,
        quorum_verifier=qv,
        verifier_gas_cap=16_500_000,
        coa_rotation_gate=coa,
        coa_gate_gas_cap=500_000 if coa is not None else 0,
        classical_verifier=cv,
        initial_roster_root=ROSTER_0,
        initial_policy=resolved_policy,
    )
    if coa is not None and activate_coa:
        adapter.activate_coa_gate(init_pol)
    return adapter, qv, cv, coa, init_pol


class TestKitKBridgeDvn(unittest.TestCase):
    _compiled: tuple[bytes, dict[str, dict[str, str]], str] | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._compiled = compile_adapter_with_solc()

    def test_01_solc_compile_zero_warnings_and_eip170(self) -> None:
        assert self._compiled is not None
        runtime_bytes, _, stderr_text = self._compiled
        self.assertEqual(stderr_text, "", f"unexpected solc warnings: {stderr_text}")
        self.assertGreater(len(runtime_bytes), 0)
        self.assertLess(len(runtime_bytes), EIP170_MAX_RUNTIME_BYTES)
        self.assertEqual(find_forbidden_opcodes(runtime_bytes), [])
        readme_text = (KIT_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn(f"{len(runtime_bytes):,} B", readme_text, "README.md runtime byte count drifted")
        forge_bin = shutil.which("forge") or str(Path.home() / ".foundry" / "bin" / "forge")
        if Path(forge_bin).is_file():
            fmt = subprocess.run(
                [forge_bin, "fmt", "--check", CONTRACT_PATH.name],
                cwd=KIT_DIR,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fmt.returncode, 0, f"forge fmt --check failed:\n{fmt.stdout}\n{fmt.stderr}")

    def test_02_erc165_ids_and_selector_non_collision(self) -> None:
        assert self._compiled is not None
        runtime_bytes, hashes, _ = self._compiled

        def xor_interface(sigs: dict[str, str]) -> bytes:
            acc = 0
            for hex_sel in sigs.values():
                acc ^= int(hex_sel, 16)
            return acc.to_bytes(4, "big")

        adapter_iface_id = xor_interface(hashes["IBridgePqDvnAdapter"])
        coa_iface_id = xor_interface(hashes["ICoaRotationGate"])
        quorum_sel = bytes.fromhex(hashes["IQuorumVerifier"]["verifyQuorum(bytes32,bytes32,uint256,bytes)"])

        self.assertEqual(adapter_iface_id, BRIDGE_ADAPTER_INTERFACE_ID)
        self.assertEqual(coa_iface_id, COA_ROTATION_GATE_INTERFACE_ID)
        self.assertEqual(quorum_sel, ERC8569_INTERFACE_ID)

        # Ensure ERC-165 ID is embedded in runtime bytecode and has zero collisions
        self.assertIn(BRIDGE_ADAPTER_INTERFACE_ID, runtime_bytes)
        all_adapter_selectors = set(hashes["BridgePqDvnAdapter"].values())
        self.assertEqual(len(all_adapter_selectors), len(hashes["BridgePqDvnAdapter"]))
        self.assertNotIn(ERC8569_INTERFACE_ID.hex(), all_adapter_selectors)
        self.assertNotIn(COA_ROTATION_GATE_INTERFACE_ID.hex(), all_adapter_selectors)
        self.assertNotIn("ffffffff", all_adapter_selectors)
        self.assertNotEqual(adapter_iface_id, ERC8569_INTERFACE_ID)
        self.assertNotEqual(adapter_iface_id, COA_ROTATION_GATE_INTERFACE_ID)
        self.assertNotEqual(adapter_iface_id, ERC165_INTERFACE_ID)

        # Cross-check pure-Python selector4 against solc --hashes for every adapter function
        self.assertEqual(hashes["BridgePqDvnAdapter"]["isValidSignature(bytes32,bytes)"], ERC1271_MAGIC_VALUE.hex())
        self.assertIn("activateCoaGate(bytes)", hashes["BridgePqDvnAdapter"])
        for sig, expected_hex in hashes["BridgePqDvnAdapter"].items():
            self.assertEqual(selector4(sig).hex(), expected_hex, sig)

    def test_03_keccak256_vectors_including_135_byte_boundary(self) -> None:
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        # len == 135 (135 % 136 == 135) single-byte 0x81 pad boundary
        self.assertEqual(
            keccak256(b"a" * 135).hex(),
            "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446",
        )
        self.assertNotEqual(keccak256(b"a" * 135), keccak256(b"a" * 136))
        self.assertEqual(len(keccak256(b"b" * 271)), 32)  # 271 % 136 == 135

    def test_04_constructor_rejects_empty_and_0xef_verifiers(self) -> None:
        # Empty quorum verifier code
        bad_empty = MockQuorumVerifierTarget(QV_ADDR, b"", {ROSTER_0: SECRET_0})
        with self.assertRaises(AdapterRevert) as cm:
            BridgePqDvnAdapterModel(
                adapter_address=ADAPTER_ADDR,
                chain_id=1,
                timestamp=100,
                quorum_verifier=bad_empty,
                initial_roster_root=ROSTER_0,
                initial_policy=POLICY_0,
            )
        self.assertEqual(cm.exception.reason, "InvalidQuorumVerifier")

        # EIP-7702 (0xef0100), EIP-3541 (0xef00), and single-byte 0xef prefixes
        for prefix in (b"\xef\x01\x00" + bytes(20), b"\xef\x00\x01", b"\xef"):
            bad_qv = MockQuorumVerifierTarget(QV_ADDR, prefix, {ROSTER_0: SECRET_0})
            with self.assertRaises(AdapterRevert) as cm:
                BridgePqDvnAdapterModel(
                    adapter_address=ADAPTER_ADDR,
                    chain_id=1,
                    timestamp=100,
                    quorum_verifier=bad_qv,
                    initial_roster_root=ROSTER_0,
                    initial_policy=POLICY_0,
                )
            self.assertEqual(cm.exception.reason, "Banned0xefTarget")

        # EIP-7702 prefix on optional CoA gate (checked at activate_coa_gate) and classical verifier
        good_qv = MockQuorumVerifierTarget(QV_ADDR, b"\x60\x80", {ROSTER_0: SECRET_0})
        init_pol = build_coa_policy_bytes(ROSTER_0, [0, 1, 2], 2)
        bad_coa = MockCoaRotationGateTarget(
            COA_ADDR, b"\xef\x01\x00" + bytes(20), init_pol, account=ADAPTER_ADDR, domain_count=3
        )
        pending_adapter = BridgePqDvnAdapterModel(
            adapter_address=ADAPTER_ADDR,
            chain_id=1,
            timestamp=100,
            quorum_verifier=good_qv,
            coa_rotation_gate=bad_coa,
            coa_gate_gas_cap=500_000,
            initial_roster_root=ROSTER_0,
            initial_policy=(2 << 16) | 3,
        )
        self.assertFalse(pending_adapter.coa_gate_activated)
        with self.assertRaises(AdapterRevert) as cm:
            pending_adapter.activate_coa_gate(init_pol)
        self.assertEqual(cm.exception.reason, "Banned0xefTarget")

        bad_cv = MockClassicalVerifierTarget(CV_ADDR, b"\xef\x01\x00" + bytes(20), CLASSICAL_SECRET)
        with self.assertRaises(AdapterRevert) as cm:
            BridgePqDvnAdapterModel(
                adapter_address=ADAPTER_ADDR,
                chain_id=1,
                timestamp=100,
                quorum_verifier=good_qv,
                classical_verifier=bad_cv,
                initial_roster_root=ROSTER_0,
                initial_policy=POLICY_0,
            )
        self.assertEqual(cm.exception.reason, "Banned0xefTarget")

        # Zero address / missing ERC-165 / missing 0x01ffc9a7 / 0xffffffff always-true mock
        no_erc165 = MockQuorumVerifierTarget(QV_ADDR, b"\x60\x80", {ROSTER_0: SECRET_0}, erc165_supported=False)
        with self.assertRaises(AdapterRevert):
            BridgePqDvnAdapterModel(
                adapter_address=ADAPTER_ADDR,
                chain_id=1,
                timestamp=100,
                quorum_verifier=no_erc165,
                initial_roster_root=ROSTER_0,
                initial_policy=POLICY_0,
            )
        missing_165_self_qv = MockQuorumVerifierTarget(
            QV_ADDR, b"\x60\x80", {ROSTER_0: SECRET_0}, erc165_missing_self=True
        )
        with self.assertRaises(AdapterRevert) as cm:
            BridgePqDvnAdapterModel(
                adapter_address=ADAPTER_ADDR,
                chain_id=1,
                timestamp=100,
                quorum_verifier=missing_165_self_qv,
                initial_roster_root=ROSTER_0,
                initial_policy=POLICY_0,
            )
        self.assertEqual(cm.exception.reason, "InvalidQuorumVerifier")
        always_true_qv = MockQuorumVerifierTarget(QV_ADDR, b"\x60\x80", {ROSTER_0: SECRET_0}, erc165_always_true=True)
        with self.assertRaises(AdapterRevert) as cm:
            BridgePqDvnAdapterModel(
                adapter_address=ADAPTER_ADDR,
                chain_id=1,
                timestamp=100,
                quorum_verifier=always_true_qv,
                initial_roster_root=ROSTER_0,
                initial_policy=POLICY_0,
            )
        self.assertEqual(cm.exception.reason, "InvalidQuorumVerifier")
        for bad_coa_cfg in (
            MockCoaRotationGateTarget(
                COA_ADDR, b"\x60\x80", init_pol, account=ADAPTER_ADDR, domain_count=3, erc165_always_true=True
            ),
            MockCoaRotationGateTarget(
                COA_ADDR, b"\x60\x80", init_pol, account=ADAPTER_ADDR, domain_count=3, erc165_missing_self=True
            ),
        ):
            bad_coa_adapter = BridgePqDvnAdapterModel(
                adapter_address=ADAPTER_ADDR,
                chain_id=1,
                timestamp=100,
                quorum_verifier=good_qv,
                coa_rotation_gate=bad_coa_cfg,
                coa_gate_gas_cap=500_000,
                initial_roster_root=ROSTER_0,
                initial_policy=(2 << 16) | 3,
            )
            with self.assertRaises(AdapterRevert) as cm:
                bad_coa_adapter.activate_coa_gate(init_pol)
            self.assertEqual(cm.exception.reason, "InvalidCoaRotationGate")
        zero_qv = MockQuorumVerifierTarget(ZERO_ADDR, b"\x60\x80", {ROSTER_0: SECRET_0})
        with self.assertRaises(AdapterRevert):
            BridgePqDvnAdapterModel(
                adapter_address=ADAPTER_ADDR,
                chain_id=1,
                timestamp=100,
                quorum_verifier=zero_qv,
                initial_roster_root=ROSTER_0,
                initial_policy=POLICY_0,
            )

    def test_05_runtime_codehash_and_0xef_mutation_fail_closed(self) -> None:
        adapter, qv, _, _, _ = make_default_adapter()
        msg_hash = keccak256(b"MSG_CODEHASH_TEST")
        digest = compute_message_action_digest(
            adapter.chain_id,
            adapter.self_address,
            adapter.quorum_verifier_codehash,
            42161,
            1000,
            msg_hash,
            ROSTER_0,
            POLICY_0,
            0,
        )
        proof = make_pq_quorum_proof(SECRET_0, ROSTER_0, digest, POLICY_0)
        self.assertTrue(adapter.verify_message_attestation(42161, 1000, msg_hash, False, proof))

        # Inject EIP-7702 delegation designator post-deploy -> fails closed
        qv.code = b"\xef\x01\x00" + bytes(20)
        self.assertFalse(adapter.verify_message_attestation(42161, 1000, msg_hash, False, proof))

        # Replace with different non-0xef code (codehash mismatch) -> fails closed
        qv.code = b"\x60\x80\x60\x40\x52_TAMPERED"
        self.assertFalse(adapter.verify_message_attestation(42161, 1000, msg_hash, False, proof))

        # Wipe code -> fails closed
        qv.code = b""
        self.assertFalse(adapter.verify_message_attestation(42161, 1000, msg_hash, False, proof))

    def test_06_returnbomb_and_dirty_bool_word_fail_closed(self) -> None:
        adapter, qv, _, _, _ = make_default_adapter()
        msg_hash = keccak256(b"MSG_RETURNBOMB")
        digest = compute_message_action_digest(
            adapter.chain_id,
            adapter.self_address,
            adapter.quorum_verifier_codehash,
            10,
            500,
            msg_hash,
            ROSTER_0,
            POLICY_0,
            0,
        )
        proof = make_pq_quorum_proof(SECRET_0, ROSTER_0, digest, POLICY_0)

        for malformed in (
            StaticCallResult(True, abi_uint(1) + bytes(64)),  # returnbomb > 32 B
            StaticCallResult(True, b""),  # empty return
            StaticCallResult(True, b"\x01" * 16),  # short return
            StaticCallResult(True, abi_uint(2)),  # dirty non-canonical true
            StaticCallResult(True, b"\xff" * 32),  # dirty all-ones word
            StaticCallResult(False, abi_uint(1)),  # revert
        ):
            qv.override_result = malformed
            self.assertFalse(adapter.verify_message_attestation(10, 500, msg_hash, False, proof))

    def test_07_delegatecall_self_isolation_all_entrypoints(self) -> None:
        adapter, _, _, _, _ = make_default_adapter()
        msg_hash = keccak256(b"MSG_DELEGATE")
        pq_digest = compute_message_action_digest(
            adapter.chain_id,
            adapter.self_address,
            adapter.quorum_verifier_codehash,
            1,
            100,
            msg_hash,
            ROSTER_0,
            POLICY_0,
            0,
        )
        pq_proof = make_pq_quorum_proof(SECRET_0, ROSTER_0, pq_digest, POLICY_0)

        self.assertFalse(
            adapter.verify_message_attestation(1, 100, msg_hash, False, pq_proof, exec_ctx=ALT_ADAPTER_ADDR)
        )
        self.assertFalse(
            adapter.verify_layerzero_dvn_attestation(
                1, 100, msg_hash, ROSTER_0, POLICY_0, pq_proof, exec_ctx=ALT_ADAPTER_ADDR
            )
        )
        self.assertFalse(adapter.verify_hyperlane_ism_metadata(1, 100, msg_hash, pq_proof, exec_ctx=ALT_ADAPTER_ADDR))

        with self.assertRaises(AdapterRevert) as cm:
            adapter.anchor_dvn_cutoff_and_revoke_classical(
                1, 1000, True, 1, adapter.timestamp + 60, pq_proof, exec_ctx=ALT_ADAPTER_ADDR
            )
        self.assertEqual(cm.exception.reason, "DelegatedCallForbidden")

        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1, POLICY_1, 1, 2, adapter.timestamp + 60, pq_proof, exec_ctx=ALT_ADAPTER_ADDR
            )
        self.assertEqual(cm.exception.reason, "DelegatedCallForbidden")

        with self.assertRaises(AdapterRevert) as cm:
            adapter.activate_coa_gate(b"", exec_ctx=ALT_ADAPTER_ADDR)
        self.assertEqual(cm.exception.reason, "DelegatedCallForbidden")
        self.assertEqual(
            adapter.is_valid_signature(msg_hash, b"", caller=COA_ADDR, exec_ctx=ALT_ADAPTER_ADDR),
            ERC1271_INVALID_VALUE,
        )

    def test_08_five_tuple_domain_isolation(self) -> None:
        adapter_l1, _, _, _, _ = make_default_adapter(chain_id=1, adapter_addr=ADAPTER_ADDR)
        adapter_arb, _, _, _, _ = make_default_adapter(chain_id=42161, adapter_addr=ADAPTER_ADDR)
        adapter_alt, _, _, _, _ = make_default_adapter(chain_id=1, adapter_addr=ALT_ADAPTER_ADDR)

        payload = keccak256(b"DOMAIN_PAYLOAD")
        lz_digest_l1 = compute_layerzero_action_digest(
            1, ADAPTER_ADDR, adapter_l1.quorum_verifier_codehash, 10, 777, payload, ROSTER_0, POLICY_0, 0
        )
        lz_proof_l1 = make_pq_quorum_proof(SECRET_0, ROSTER_0, lz_digest_l1, POLICY_0)

        # Valid on intended (chainId=1, adapter_l1, PURPOSE_LAYERZERO_DVN)
        self.assertTrue(adapter_l1.verify_layerzero_dvn_attestation(10, 777, payload, ROSTER_0, POLICY_0, lz_proof_l1))
        # Fails cross-chain (chainId=42161)
        self.assertFalse(
            adapter_arb.verify_layerzero_dvn_attestation(10, 777, payload, ROSTER_0, POLICY_0, lz_proof_l1)
        )
        # Fails cross-adapter (ALT_ADAPTER_ADDR)
        self.assertFalse(
            adapter_alt.verify_layerzero_dvn_attestation(10, 777, payload, ROSTER_0, POLICY_0, lz_proof_l1)
        )
        # Fails cross-purpose (Hyperlane ISM & generic message endpoints)
        self.assertFalse(adapter_l1.verify_hyperlane_ism_metadata(10, 777, payload, lz_proof_l1))
        self.assertFalse(adapter_l1.verify_message_attestation(10, 777, payload, False, lz_proof_l1))

    def test_09_layerzero_dvn_rejects_spoofed_roster_and_policy(self) -> None:
        adapter, qv, _, _, _ = make_default_adapter()
        payload = keccak256(b"LZ_PAYLOAD")
        bad_roster = keccak256(b"ATTACKER_1OF1_ROSTER")
        bad_secret = keccak256(b"ATTACKER_1OF1_SECRET")
        bad_policy = (1 << 16) | 1
        # Register attacker roster in mock verifier so ONLY the adapter's roster/policy check can reject it
        qv.secrets_by_roster[bad_roster] = bad_secret

        bad_digest_roster = compute_layerzero_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 8453, 555, payload, bad_roster, bad_policy, 0
        )
        bad_proof_roster = make_pq_quorum_proof(bad_secret, bad_roster, bad_digest_roster, bad_policy)
        # Prove verifier itself WOULD accept this proof if adapter did not enforce activeRosterRoot/activePolicy
        self.assertEqual(
            qv.verify_quorum(bad_roster, bad_digest_roster, bad_policy, bad_proof_roster),
            StaticCallResult(True, abi_uint(1)),
        )

        bad_digest_policy = compute_layerzero_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 8453, 555, payload, ROSTER_0, bad_policy, 0
        )
        bad_proof_policy = make_pq_quorum_proof(SECRET_0, ROSTER_0, bad_digest_policy, bad_policy)
        self.assertEqual(
            qv.verify_quorum(ROSTER_0, bad_digest_policy, bad_policy, bad_proof_policy),
            StaticCallResult(True, abi_uint(1)),
        )

        calls_before = qv.call_count
        self.assertFalse(
            adapter.verify_layerzero_dvn_attestation(8453, 555, payload, bad_roster, bad_policy, bad_proof_roster)
        )
        self.assertFalse(
            adapter.verify_layerzero_dvn_attestation(8453, 555, payload, ROSTER_0, bad_policy, bad_proof_policy)
        )
        self.assertEqual(qv.call_count, calls_before)

    def test_10_hyperlane_ism_verification_and_epoch_binding(self) -> None:
        adapter, _, _, _, _ = make_default_adapter()
        cp = keccak256(b"HYPERLANE_CHECKPOINT")
        d0 = compute_hyperlane_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 999, cp, ROSTER_0, POLICY_0, 0
        )
        p0 = make_pq_quorum_proof(SECRET_0, ROSTER_0, d0, POLICY_0)
        self.assertTrue(adapter.verify_hyperlane_ism_metadata(10, 999, cp, p0))

        # Isolate epoch binding: rotate epoch 0 -> 1 keeping ROSTER_0 and POLICY_0 IDENTICAL
        rot_same = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            POLICY_0,
            ROSTER_0,
            POLICY_0,
            1,
            2_000_000_000,
            b"",
        )
        adapter.rotate_committee_roster(
            ROSTER_0, POLICY_0, 1, 1, 2_000_000_000, make_pq_quorum_proof(SECRET_0, ROSTER_0, rot_same, POLICY_0)
        )
        # Epoch 0 proof MUST fail even though roster & policy are unchanged
        self.assertFalse(adapter.verify_hyperlane_ism_metadata(10, 999, cp, p0))

        # Fresh epoch 1 proof with same roster succeeds
        d1_same = compute_hyperlane_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 999, cp, ROSTER_0, POLICY_0, 1
        )
        p1_same = make_pq_quorum_proof(SECRET_0, ROSTER_0, d1_same, POLICY_0)
        self.assertTrue(adapter.verify_hyperlane_ism_metadata(10, 999, cp, p1_same))

        # Rotate committee to epoch 2 with new roster & policy -> epoch 1 proof fails, epoch 2 succeeds
        rot_new = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            1,
            2,
            ROSTER_0,
            POLICY_0,
            ROSTER_1,
            POLICY_1,
            2,
            2_000_000_000,
            b"",
        )
        adapter.rotate_committee_roster(
            ROSTER_1, POLICY_1, 2, 2, 2_000_000_000, make_pq_quorum_proof(SECRET_0, ROSTER_0, rot_new, POLICY_0)
        )
        self.assertFalse(adapter.verify_hyperlane_ism_metadata(10, 999, cp, p1_same))

        d2 = compute_hyperlane_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 999, cp, ROSTER_1, POLICY_1, 2
        )
        p2 = make_pq_quorum_proof(SECRET_1, ROSTER_1, d2, POLICY_1)
        self.assertTrue(adapter.verify_hyperlane_ism_metadata(10, 999, cp, p2))

    def test_11_monotonic_cutoff_tightening_and_loosening_rejection(self) -> None:
        adapter, _, _, _, _ = make_default_adapter()
        dl = adapter.timestamp + 3600

        def anchor(cid: int, blk: int, rev: bool, nonce: int) -> None:
            d = compute_anchor_cutoff_digest(
                1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, cid, blk, rev, nonce, dl, 0, ROSTER_0, POLICY_0
            )
            adapter.anchor_dvn_cutoff_and_revoke_classical(
                cid, blk, rev, nonce, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d, POLICY_0)
            )

        # Initial anchor at block 10_000
        anchor(42161, 10_000, False, 1)
        self.assertEqual(adapter.dvn_anchored_registry_cutoff_block[42161], 10_000)

        # Loosening to 10_001 MUST revert
        with self.assertRaises(AdapterRevert) as cm:
            anchor(42161, 10_001, False, 2)
        self.assertEqual(cm.exception.reason, "CutoffLooseningForbidden")

        # No-op at 10_000 with revoke=False MUST revert
        with self.assertRaises(AdapterRevert) as cm:
            anchor(42161, 10_000, False, 3)
        self.assertEqual(cm.exception.reason, "NoCutoffStateChange")

        # Tightening to 9_500 succeeds
        anchor(42161, 9_500, False, 4)
        self.assertEqual(adapter.dvn_anchored_registry_cutoff_block[42161], 9_500)

        # Zero cutoff rejected
        with self.assertRaises(AdapterRevert) as cm:
            anchor(42161, 0, False, 5)
        self.assertEqual(cm.exception.reason, "InvalidCutoffBlock")

    def test_12_irreversible_revoked_by_pq_non_resurrection(self) -> None:
        adapter, _, _, _, _ = make_default_adapter()
        dl = adapter.timestamp + 3600
        cid = 8453
        msg = keccak256(b"CCTP_BURN_MSG")

        def anchor(blk: int, rev: bool, nonce: int) -> None:
            d = compute_anchor_cutoff_digest(
                1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, cid, blk, rev, nonce, dl, 0, ROSTER_0, POLICY_0
            )
            adapter.anchor_dvn_cutoff_and_revoke_classical(
                cid, blk, rev, nonce, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d, POLICY_0)
            )

        # Anchor cutoff 5000 without revocation -> pre-cutoff classical valid, post-cutoff rejected
        anchor(5000, False, 1)
        sig_4000 = make_classical_sig(CLASSICAL_SECRET, cid, 4000, msg)
        sig_5001 = make_classical_sig(CLASSICAL_SECRET, cid, 5001, msg)
        self.assertTrue(adapter.verify_message_attestation(cid, 4000, msg, True, sig_4000))
        self.assertFalse(adapter.verify_message_attestation(cid, 5001, msg, True, sig_5001))

        # Latch classicalRevokedByPq at same cutoff 5000 -> even block 4000 classical is permanently rejected
        anchor(5000, True, 2)
        self.assertTrue(adapter.classical_revoked_by_pq[cid])
        self.assertFalse(adapter.verify_message_attestation(cid, 4000, msg, True, sig_4000))

        # Tightening cutoff to 3000 with revokeClassical=False MUST NOT resurrect classical verification
        anchor(3000, False, 3)
        self.assertTrue(adapter.classical_revoked_by_pq[cid])
        sig_2000 = make_classical_sig(CLASSICAL_SECRET, cid, 2000, msg)
        self.assertFalse(adapter.verify_message_attestation(cid, 2000, msg, True, sig_2000))

    def test_13_nonce_replay_and_expired_deadline_rejection(self) -> None:
        adapter, _, _, _, _ = make_default_adapter()
        # Expired deadline rejected
        expired_dl = adapter.timestamp - 1
        d_exp = compute_anchor_cutoff_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 100, True, 7, expired_dl, 0, ROSTER_0, POLICY_0
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.anchor_dvn_cutoff_and_revoke_classical(
                10, 100, True, 7, expired_dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d_exp, POLICY_0)
            )
        self.assertEqual(cm.exception.reason, "ProofExpired")

        # Exact boundary timestamp == deadline succeeds
        exact_dl = adapter.timestamp
        d_ok = compute_anchor_cutoff_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 100, False, 7, exact_dl, 0, ROSTER_0, POLICY_0
        )
        adapter.anchor_dvn_cutoff_and_revoke_classical(
            10, 100, False, 7, exact_dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d_ok, POLICY_0)
        )

        # Replaying nonce 7 on another chain or rotation MUST revert NonceAlreadyUsed
        d_rep = compute_anchor_cutoff_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 137, 200, True, 7, exact_dl, 0, ROSTER_0, POLICY_0
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.anchor_dvn_cutoff_and_revoke_classical(
                137, 200, True, 7, exact_dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d_rep, POLICY_0)
            )
        self.assertEqual(cm.exception.reason, "NonceAlreadyUsed")

        d_rot_rep7 = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            POLICY_0,
            ROSTER_1,
            POLICY_1,
            7,
            exact_dl,
            b"",
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1,
                POLICY_1,
                1,
                7,
                exact_dl,
                make_pq_quorum_proof(SECRET_0, ROSTER_0, d_rot_rep7, POLICY_0),
            )
        self.assertEqual(cm.exception.reason, "NonceAlreadyUsed")

        # Valid committee rotation MUST also burn its nonce (nonce 8) against subsequent replay
        d_rot_ok = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            POLICY_0,
            ROSTER_1,
            POLICY_1,
            8,
            exact_dl,
            b"",
        )
        adapter.rotate_committee_roster(
            ROSTER_1, POLICY_1, 1, 8, exact_dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d_rot_ok, POLICY_0)
        )
        self.assertIn(8, adapter.used_nonces)

        d_after_rot_rep8 = compute_anchor_cutoff_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 137, 200, True, 8, exact_dl, 1, ROSTER_1, POLICY_1
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.anchor_dvn_cutoff_and_revoke_classical(
                137, 200, True, 8, exact_dl, make_pq_quorum_proof(SECRET_1, ROSTER_1, d_after_rot_rep8, POLICY_1)
            )
        self.assertEqual(cm.exception.reason, "NonceAlreadyUsed")

    def test_14_staggered_cross_chain_replay_circle_cctp_v2(self) -> None:
        # Scenario: Chain A (Ethereum=1) upgraded to PQ; Chain B (Arbitrum=42161) lags during Circle's
        # staggered per-chain migration; CRQC breaks Circle's 2/2 secp256k1 attesters and tries to forge
        # a classical CCTP attestation from lagging Chain B.
        adapter, _, _, _, _ = make_default_adapter(with_classical=True)
        dl = adapter.timestamp + 3600
        chain_a, chain_b = 1, 42161

        # Chain A revoked immediately; Chain B anchored at cutoff 390_000_000 initially
        for cid, blk, rev, nonce in ((chain_a, 24_500_000, True, 1), (chain_b, 390_000_000, False, 2)):
            d = compute_anchor_cutoff_digest(
                1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, cid, blk, rev, nonce, dl, 0, ROSTER_0, POLICY_0
            )
            adapter.anchor_dvn_cutoff_and_revoke_classical(
                cid, blk, rev, nonce, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d, POLICY_0)
            )

        forged_msg = keccak256(b"SHOR_FORGED_CCTP_MINT_100M_USDC")
        # Forger submits post-cutoff classical attestation from lagging Chain B -> rejected!
        forged_sig_post = make_classical_sig(CLASSICAL_SECRET, chain_b, 390_000_005, forged_msg)
        self.assertFalse(adapter.verify_message_attestation(chain_b, 390_000_005, forged_msg, True, forged_sig_post))

        # Forger tries back-dating to pre-cutoff height 389_999_990 -> PQ quorum latches revoked_by_pq on Chain B!
        d_rev = compute_anchor_cutoff_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, chain_b, 390_000_000, True, 3, dl, 0, ROSTER_0, POLICY_0
        )
        adapter.anchor_dvn_cutoff_and_revoke_classical(
            chain_b, 390_000_000, True, 3, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d_rev, POLICY_0)
        )
        forged_sig_backdated = make_classical_sig(CLASSICAL_SECRET, chain_b, 389_999_990, forged_msg)
        self.assertFalse(
            adapter.verify_message_attestation(chain_b, 389_999_990, forged_msg, True, forged_sig_backdated)
        )

        # Legitimate PQ-quorum attestation from Chain B continues working unaffected
        pq_d = compute_message_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, chain_b, 390_000_010, forged_msg, ROSTER_0, POLICY_0, 0
        )
        pq_p = make_pq_quorum_proof(SECRET_0, ROSTER_0, pq_d, POLICY_0)
        self.assertTrue(adapter.verify_message_attestation(chain_b, 390_000_010, forged_msg, False, pq_p))

    def test_15_coa_committee_consolidation_rejected_and_atomic_rollback(self) -> None:
        coa_pol = (4 << 16) | 5
        adapter, qv, _, coa, init_pol = make_default_adapter(
            with_coa=True, activate_coa=False, coa_domains=5, coa_threshold=4, coa_min_blocking=2
        )
        assert coa is not None
        self.assertEqual(adapter.active_policy, coa_pol)
        self.assertFalse(adapter.coa_gate_activated)
        dl = adapter.timestamp + 3600
        witness_ok = dl.to_bytes(8, "big")

        # Pre-activation: ALL operational entrypoints (verify*, anchor cutoff, rotate) MUST fail closed!
        pre_msg_hash = keccak256(b"PRE_ACTIVATION_PROBE")
        pre_lz_d = compute_layerzero_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 500, pre_msg_hash, ROSTER_0, coa_pol, 0
        )
        pre_hl_d = compute_hyperlane_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 500, pre_msg_hash, ROSTER_0, coa_pol, 0
        )
        pre_msg_d = compute_message_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 500, pre_msg_hash, ROSTER_0, coa_pol, 0
        )
        pre_lz_proof = make_pq_quorum_proof(SECRET_0, ROSTER_0, pre_lz_d, coa_pol)
        pre_hl_proof = make_pq_quorum_proof(SECRET_0, ROSTER_0, pre_hl_d, coa_pol)
        pre_msg_proof = make_pq_quorum_proof(SECRET_0, ROSTER_0, pre_msg_d, coa_pol)
        pre_cl_sig = make_classical_sig(CLASSICAL_SECRET, 10, 500, pre_msg_hash)
        self.assertFalse(
            adapter.verify_layerzero_dvn_attestation(10, 500, pre_msg_hash, ROSTER_0, coa_pol, pre_lz_proof)
        )
        self.assertFalse(adapter.verify_hyperlane_ism_metadata(10, 500, pre_msg_hash, pre_hl_proof))
        self.assertFalse(adapter.verify_message_attestation(10, 500, pre_msg_hash, False, pre_msg_proof))
        self.assertFalse(adapter.verify_message_attestation(10, 500, pre_msg_hash, True, pre_cl_sig))

        pre_anc_d = compute_anchor_cutoff_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 1000, False, 8, dl, 0, ROSTER_0, coa_pol
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.anchor_dvn_cutoff_and_revoke_classical(
                10, 1000, False, 8, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, pre_anc_d, coa_pol)
            )
        self.assertEqual(cm.exception.reason, "CoaGateNotActivated")
        self.assertNotIn(8, adapter.used_nonces)

        good_pol = build_coa_policy_bytes(ROSTER_1, [0, 1, 2, 3, 4], 4)
        good_data = abi_encode_three_bytes(init_pol, good_pol, witness_ok)
        pre_act_d = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            9,
            dl,
            good_data,
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1, coa_pol, 1, 9, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, pre_act_d, coa_pol), good_data
            )
        self.assertEqual(cm.exception.reason, "CoaGateNotActivated")

        # CoA gate whose fixed policy verifier has 0xef0100 prefix MUST be rejected at activate_coa_gate
        orig_ver_code = coa.verifier_code
        coa.verifier_code = b"\xef\x01\x00" + bytes(20)
        with self.assertRaises(AdapterRevert) as cm:
            adapter.activate_coa_gate(init_pol)
        self.assertEqual(cm.exception.reason, "Banned0xefTarget")
        self.assertFalse(adapter.coa_gate_activated)
        coa.verifier_code = orig_ver_code

        # One-shot post-deploy activation succeeds; second call reverts CoaGateAlreadyActivated; verify* now pass
        adapter.activate_coa_gate(init_pol)
        self.assertTrue(adapter.coa_gate_activated)
        self.assertEqual(adapter.coa_rotation_gate_codehash, coa.codehash)
        self.assertEqual(adapter.coa_policy_verifier_codehash, coa.verifier_codehash)
        self.assertTrue(
            adapter.verify_layerzero_dvn_attestation(10, 500, pre_msg_hash, ROSTER_0, coa_pol, pre_lz_proof)
        )
        self.assertTrue(adapter.verify_hyperlane_ism_metadata(10, 500, pre_msg_hash, pre_hl_proof))
        self.assertTrue(adapter.verify_message_attestation(10, 500, pre_msg_hash, False, pre_msg_proof))
        with self.assertRaises(AdapterRevert) as cm:
            adapter.activate_coa_gate(init_pol)
        self.assertEqual(cm.exception.reason, "CoaGateAlreadyActivated")

        # Transient ERC-1271 returns 0xffffffff outside migrate (even when called by gate!)
        sample_mig_dig = coa.migration_digest(keccak256(good_pol), dl)
        self.assertEqual(adapter.is_valid_signature(sample_mig_dig, b"", caller=COA_ADDR), ERC1271_INVALID_VALUE)
        self.assertEqual(
            adapter.is_valid_signature(sample_mig_dig, b"", caller=ALT_ADAPTER_ADDR), ERC1271_INVALID_VALUE
        )

        # Malicious rotation: consolidate 4 of 5 seats under domain 0 (breaks Safety & Blocking!)
        bad_pol = build_coa_policy_bytes(ROSTER_1, [0, 0, 0, 0, 1], 4)
        bad_data = abi_encode_three_bytes(init_pol, bad_pol, witness_ok)
        bad_d = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            10,
            dl,
            bad_data,
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1, coa_pol, 1, 10, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, bad_d, coa_pol), bad_data
            )
        self.assertTrue(cm.exception.reason.startswith("AuthorityConcentrationDetected"))

        # Verify full atomic rollback
        self.assertEqual(adapter.committee_epoch, 0)
        self.assertEqual(adapter.active_roster_root, ROSTER_0)
        self.assertEqual(adapter.active_policy, coa_pol)
        self.assertNotIn(10, adapter.used_nonces)

        # Negative tests: mismatched newPolicy against 4-of-5 good_pol MUST revert CoaPolicyConfigMismatch
        for mismatched_pol in ((1 << 16) | 5, POLICY_1, (1 << 24) | coa_pol):
            mm_d = compute_rotate_committee_digest(
                1,
                ADAPTER_ADDR,
                adapter.quorum_verifier_codehash,
                0,
                1,
                ROSTER_0,
                coa_pol,
                ROSTER_1,
                mismatched_pol,
                10,
                dl,
                good_data,
            )
            with self.assertRaises(AdapterRevert) as cm:
                adapter.rotate_committee_roster(
                    ROSTER_1,
                    mismatched_pol,
                    1,
                    10,
                    dl,
                    make_pq_quorum_proof(SECRET_0, ROSTER_0, mm_d, coa_pol),
                    good_data,
                )
            self.assertEqual(cm.exception.reason, "CoaPolicyConfigMismatch")
            self.assertEqual(adapter.committee_epoch, 0)
            self.assertNotIn(10, adapter.used_nonces)

        # Activation binding negative tests: wrong gate.account(), wrong initial_policy, disabled gate
        wrong_acct_coa = MockCoaRotationGateTarget(
            COA_ADDR, b"\x60\x80", init_pol, account=ALT_ADAPTER_ADDR, domain_count=5, min_blocking=2
        )
        wrong_acct_adapter = BridgePqDvnAdapterModel(
            adapter_address=ADAPTER_ADDR,
            chain_id=1,
            timestamp=100,
            quorum_verifier=qv,
            coa_rotation_gate=wrong_acct_coa,
            coa_gate_gas_cap=500_000,
            initial_roster_root=ROSTER_0,
            initial_policy=coa_pol,
        )
        with self.assertRaises(AdapterRevert) as cm:
            wrong_acct_adapter.activate_coa_gate(init_pol)
        self.assertEqual(cm.exception.reason, "InvalidCoaRotationGate")

        wrong_pol_adapter = BridgePqDvnAdapterModel(
            adapter_address=ADAPTER_ADDR,
            chain_id=1,
            timestamp=100,
            quorum_verifier=qv,
            coa_rotation_gate=coa,
            coa_gate_gas_cap=500_000,
            initial_roster_root=ROSTER_0,
            initial_policy=(1 << 16) | 5,
        )
        with self.assertRaises(AdapterRevert) as cm:
            wrong_pol_adapter.activate_coa_gate(init_pol)
        self.assertEqual(cm.exception.reason, "CoaPolicyConfigMismatch")

        no_coa_adapter = BridgePqDvnAdapterModel(
            adapter_address=ADAPTER_ADDR,
            chain_id=1,
            timestamp=100,
            quorum_verifier=qv,
            initial_roster_root=ROSTER_0,
            initial_policy=POLICY_0,
        )
        self.assertTrue(no_coa_adapter.coa_gate_activated)
        with self.assertRaises(AdapterRevert) as cm:
            no_coa_adapter.activate_coa_gate(init_pol)
        self.assertEqual(cm.exception.reason, "InvalidCoaRotationGate")

        # Short authWitness (< 8 B) and zero migrationDigest rejected
        short_data = abi_encode_three_bytes(init_pol, good_pol, b"\x01\x02")
        short_d = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            10,
            dl,
            short_data,
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1, coa_pol, 1, 10, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, short_d, coa_pol), short_data
            )
        self.assertEqual(cm.exception.reason, "CoaGateMigrationCheckFailed")

        coa.tamper_zero_migration_digest = True
        zero_mig_d = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            10,
            dl,
            good_data,
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1, coa_pol, 1, 10, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, zero_mig_d, coa_pol), good_data
            )
        self.assertEqual(cm.exception.reason, "CoaGateMigrationCheckFailed")
        coa.tamper_zero_migration_digest = False

        # Valid independence-preserving rotation with matching 4-of-5 newPolicy succeeds
        good_d = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            10,
            dl,
            good_data,
        )
        adapter.rotate_committee_roster(
            ROSTER_1, coa_pol, 1, 10, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, good_d, coa_pol), good_data
        )
        self.assertEqual(adapter.committee_epoch, 1)
        self.assertEqual(adapter.active_roster_root, ROSTER_1)
        self.assertEqual(adapter.active_policy, coa_pol)
        self.assertEqual(coa.epoch, 1)
        self.assertEqual(coa.active_policy_hash, keccak256(good_pol))
        self.assertEqual(adapter.is_valid_signature(sample_mig_dig, b"", caller=COA_ADDR), ERC1271_INVALID_VALUE)

    def test_16_coa_policy_roster_mismatch_and_tampered_gate_rejected(self) -> None:
        coa_pol = (4 << 16) | 5
        adapter, _, _, coa, init_pol = make_default_adapter(with_coa=True, coa_domains=5, coa_threshold=4)
        assert coa is not None
        dl = adapter.timestamp + 3600
        witness_ok = dl.to_bytes(8, "big")

        # Policy embeds wrong rosterRoot (ROSTER_0 instead of ROSTER_1)
        mismatch_pol = build_coa_policy_bytes(ROSTER_0, [0, 1, 2, 3, 4], 4)
        mismatch_data = abi_encode_three_bytes(init_pol, mismatch_pol, witness_ok)
        d1 = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            20,
            dl,
            mismatch_data,
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1, coa_pol, 1, 20, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d1, coa_pol), mismatch_data
            )
        self.assertEqual(cm.exception.reason, "CoaPolicyRosterMismatch")

        # Tampered gate that fails to increment epoch()
        coa.tamper_skip_epoch_increment = True
        good_pol = build_coa_policy_bytes(ROSTER_1, [0, 1, 2, 3, 4], 4)
        good_data = abi_encode_three_bytes(init_pol, good_pol, witness_ok)
        d2 = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            21,
            dl,
            good_data,
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1, coa_pol, 1, 21, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d2, coa_pol), good_data
            )
        self.assertEqual(cm.exception.reason, "CoaGateMigrationCheckFailed")
        self.assertEqual(adapter.committee_epoch, 0)

    def test_17_large_committee_coa_bellman_dp_wormhole_and_axelar(self) -> None:
        # Wormhole 13-of-19: 19 independent Guardians -> consolidating 7 Guardians under Org 0 fails Safety!
        wh_old = [1] * 19
        wh_bad = [7, 0, 0, 0, 0, 0, 0] + [1] * 12
        v_wh_bad = evaluate_coa_rotation(wh_old, 13, wh_bad, 13, min_blocking=7)
        self.assertFalse(v_wh_bad.accepted)
        self.assertEqual(v_wh_bad.reason, "SAFETY")

        # Wormhole independence-preserving PQ key rotation passes
        v_wh_ok = evaluate_coa_rotation(wh_old, 13, [1] * 19, 13, min_blocking=7)
        self.assertTrue(v_wh_ok.accepted)

        # Axelar 64-of-100: stake concentration onto top 2 operators fails Safety
        ax_old = [1] * 100
        ax_bad = [35, 30] + [0] * 63 + [1] * 35
        v_ax_bad = evaluate_coa_rotation(ax_old, 64, ax_bad, 64, min_blocking=34)
        self.assertFalse(v_ax_bad.accepted)
        self.assertEqual(v_ax_bad.reason, "SAFETY")

    def test_18_all_five_bridge_presets_and_factual_guards(self) -> None:
        self.assertEqual(
            set(BRIDGE_PRESETS.keys()),
            {"wormhole-13of19", "layerzero-v2-dvn", "hyperlane-agg-ism", "axelar-amplifier", "circle-cctp-v2"},
        )
        for pid in BRIDGE_PRESETS:
            res = simulate_preset(pid)
            chk = res["simulation_checks"]
            self.assertTrue(chk["layerzero_dvn_pq_verified"], pid)
            self.assertTrue(chk["hyperlane_ism_pq_verified"], pid)
            self.assertTrue(chk["committee_rotation_succeeded"], pid)
            if res["uses_coa_gate"]:
                self.assertTrue(chk["coa_consolidation_rejected"], pid)
            self.assertIn("unaudited", res["disclosure"].lower())
            self.assertIn("136.6-198.8 KB", res["disclosure"])
            self.assertIn("informational", res["disclosure"].lower())

        # Axelar factual accuracy: non-interactive weighted multisig (GG20 removed), >52M raw SLH-DSA gas
        ax = simulate_preset("axelar-amplifier")
        self.assertIn("non-interactive weighted multisig", ax["signing_model"].lower())
        self.assertGreater(ax["pq_rails"]["raw_slh_dsa_128s"]["frame_exec_gas"], 52_000_000)

        # Circle CCTP v2 factual accuracy: 2/2 on-chain, March 31, 2027 target
        cctp = simulate_preset("circle-cctp-v2")
        self.assertEqual(cctp["committee_size"], 2)
        self.assertEqual(cctp["quorum_threshold"], 2)
        self.assertIn("2/2", cctp["classical_scheme"])
        self.assertIn("March 31, 2027", cctp["pq_migration_notes"])

    def test_19_pq_rail_caps_geth_arbitrum_linea_eip7825(self) -> None:
        rails_13of19 = compare_pq_rails(13, 19, use_eip7976=True)
        # Raw 13-of-19 SLH-DSA: 256 + 13 * 7856 = 102,384 B (< 128 KiB), ~12.8M tx gas
        # Fits public L1, fails Arbitrum 95 KB and Linea 60 KB sequencer caps.
        raw = rails_13of19["raw_slh_dsa_128s"]
        self.assertEqual(raw["wire_bytes"], 256 + 13 * 7856)
        self.assertTrue(raw["fits_geth_128kib_mempool"])
        self.assertFalse(raw["fits_arbitrum_95kb"])
        self.assertFalse(raw["fits_linea_60kb"])

        # Fp4Compact128V2 C64 fits Geth 128 KiB and EIP-7825 tightly, fails Arbitrum & Linea
        c64 = rails_13of19["fp4_compact128_v2_c64"]
        self.assertTrue(c64["fits_geth_128kib_mempool"])
        self.assertTrue(c64["fits_eip7825_16777216_gas"])
        self.assertFalse(c64["fits_arbitrum_95kb"])
        self.assertFalse(c64["fits_linea_60kb"])

        # Fp4Compact128V2 C128 fits Geth 128 KiB wire, fails EIP-7825 gas cap
        c128 = rails_13of19["fp4_compact128_v2_c128"]
        self.assertTrue(c128["fits_geth_128kib_mempool"])
        self.assertFalse(c128["fits_eip7825_16777216_gas"])

        # v0.9.0 Fp4 Single-L2 exceeds Geth 128 KiB, Arbitrum 95 KB, and Linea 60 KB
        v090 = rails_13of19["v090_fp4_single_l2"]
        self.assertFalse(v090["fits_geth_128kib_mempool"])
        self.assertFalse(v090["fits_arbitrum_95kb"])
        self.assertFalse(v090["fits_linea_60kb"])

    def test_20_cli_all_preset_json_and_self_test(self) -> None:
        env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
        for cli_args in (
            ["--self-test", "--json"],
            ["--preset", "circle-cctp-v2", "--json"],
            ["--all", "--json"],
        ):
            proc = subprocess.run(
                [sys.executable, "-B", str(SIM_PATH), *cli_args],
                capture_output=True,
                text=True,
                env=env,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            parsed = json.loads(proc.stdout)
            self.assertIsInstance(parsed, dict)
            if "--self-test" in cli_args:
                self.assertEqual(parsed["self_test"], "PASS")
            elif "--all" in cli_args:
                self.assertEqual(len(parsed["presets"]), 5)
            else:
                self.assertEqual(parsed["preset_id"], "circle-cctp-v2")

    def test_21_hygiene_zero_forbidden_mentions_and_clean_tree(self) -> None:
        forbidden_vendor = "open" + "zeppelin"
        local_home_prefix = "/" + "Users" + "/"
        internal_id_re = re.compile(r"\b" + "[DF]" + r"-\d{1,4}\b")
        internal_finding_re = re.compile(r"\bP[0-3]-\d+\b")
        for path in KIT_DIR.iterdir():
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            self.assertNotIn(forbidden_vendor, text.lower(), f"forbidden mention in {path.name}")
            self.assertNotIn(local_home_prefix, text, f"local host path leak in {path.name}")
            self.assertIsNone(internal_id_re.search(text), f"internal ID leak in {path.name}")
            self.assertIsNone(internal_finding_re.search(text), f"internal finding tag leak in {path.name}")
        self.assertFalse((KIT_DIR / "__pycache__").exists(), "__pycache__ must not exist")

    def test_22_canonical_coa_policy_abi_roots_old_roster_and_witness_expiry(self) -> None:
        # Canonical ABI-encoded controlDomainsRoot & executionConfigRoot per ICoaRotationGate (0x124b7e98)
        pol = build_coa_policy_bytes(ROSTER_0, [0, 1, 2], 2)
        self.assertEqual(len(pol), 104)
        seats = bytes([0, 1, 2])
        prog = bytes([1, 3, 2, 3])
        self.assertEqual(pol[32:64], keccak256(abi_encode_single_bytes(seats)))
        self.assertEqual(pol[0:32], keccak256(abi_encode_coa_exec_config(ROSTER_0, 3, seats, prog)))
        self.assertEqual(pol[64:96], ROSTER_0)

        # Activation rejects stale CoA gate (epoch != 0)
        good_qv = MockQuorumVerifierTarget(QV_ADDR, b"\x60\x80", {ROSTER_0: SECRET_0})
        stale_coa = MockCoaRotationGateTarget(COA_ADDR, b"\x60\x80", pol, account=ADAPTER_ADDR, domain_count=3)
        stale_coa.epoch = 1
        stale_adapter = BridgePqDvnAdapterModel(
            adapter_address=ADAPTER_ADDR,
            chain_id=1,
            timestamp=100,
            quorum_verifier=good_qv,
            coa_rotation_gate=stale_coa,
            coa_gate_gas_cap=500_000,
            initial_roster_root=ROSTER_0,
            initial_policy=(2 << 16) | 3,
        )
        with self.assertRaises(AdapterRevert) as cm:
            stale_adapter.activate_coa_gate(pol)
        self.assertEqual(cm.exception.reason, "InvalidCoaRotationGate")

        # Expired authWitness[:8] (validUntil < adapter.timestamp) rejected with Expired
        coa_pol = (4 << 16) | 5
        adapter, _, _, coa, init_pol = make_default_adapter(with_coa=True, coa_domains=5, coa_threshold=4)
        assert coa is not None
        dl = adapter.timestamp + 3600
        good_pol = build_coa_policy_bytes(ROSTER_1, [0, 1, 2, 3, 4], 4)
        exp_witness = (adapter.timestamp - 1).to_bytes(8, "big")
        exp_data = abi_encode_three_bytes(init_pol, good_pol, exp_witness)
        d_exp = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            30,
            dl,
            exp_data,
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1, coa_pol, 1, 30, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d_exp, coa_pol), exp_data
            )
        self.assertEqual(cm.exception.reason, "Expired")

        # Incumbent oldPolicy[64:96] != activeRosterRoot rejected with CoaPolicyRosterMismatch
        fake_old_roster = keccak256(b"FAKE_INCUMBENT_ROSTER")
        fake_old_pol = build_coa_policy_bytes(fake_old_roster, [0, 1, 2, 3, 4], 4)
        coa.active_policy_hash = keccak256(fake_old_pol)
        mismatch_old_data = abi_encode_three_bytes(fake_old_pol, good_pol, dl.to_bytes(8, "big"))
        d_old = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            31,
            dl,
            mismatch_old_data,
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1,
                coa_pol,
                1,
                31,
                dl,
                make_pq_quorum_proof(SECRET_0, ROSTER_0, d_old, coa_pol),
                mismatch_old_data,
            )
        self.assertEqual(cm.exception.reason, "CoaPolicyRosterMismatch")

        # Restore incumbent hash and verify length, program header, and execConfigRoot checks
        coa.active_policy_hash = keccak256(init_pol)
        valid_witness = dl.to_bytes(8, "big")
        for idx, (bad_new_pol, expected_reason) in enumerate(
            (
                (good_pol[:99], "CoaPolicyInvalidLength"),
                (good_pol + b"\x00", "CoaPolicyInvalidLength"),
                (good_pol[:-4] + bytes([2]) + good_pol[-3:], "CoaPolicyConfigMismatch"),
                (bytes([good_pol[0] ^ 0xFF]) + good_pol[1:], "CoaPolicyConfigMismatch"),
            ),
            start=32,
        ):
            bad_payload = abi_encode_three_bytes(init_pol, bad_new_pol, valid_witness)
            d_bad = compute_rotate_committee_digest(
                1,
                ADAPTER_ADDR,
                adapter.quorum_verifier_codehash,
                0,
                1,
                ROSTER_0,
                coa_pol,
                ROSTER_1,
                coa_pol,
                idx,
                dl,
                bad_payload,
            )
            with self.assertRaises(AdapterRevert) as cm:
                adapter.rotate_committee_roster(
                    ROSTER_1,
                    coa_pol,
                    1,
                    idx,
                    dl,
                    make_pq_quorum_proof(SECRET_0, ROSTER_0, d_bad, coa_pol),
                    bad_payload,
                )
            self.assertEqual(cm.exception.reason, expected_reason)

    def test_23_reentrancy_and_readonly_reentrancy_fail_closed(self) -> None:
        coa_pol = (4 << 16) | 5
        adapter, _, _, coa, init_pol = make_default_adapter(with_coa=True, coa_domains=5, coa_threshold=4)
        assert coa is not None
        dl = adapter.timestamp + 3600
        good_pol = build_coa_policy_bytes(ROSTER_1, [0, 1, 2, 3, 4], 4)
        good_data = abi_encode_three_bytes(init_pol, good_pol, dl.to_bytes(8, "big"))
        msg_hash = keccak256(b"RO_REENTRANCY_PROBE")

        msg_digest = compute_message_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 500, msg_hash, ROSTER_0, coa_pol, 0
        )
        lz_digest = compute_layerzero_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 500, msg_hash, ROSTER_0, coa_pol, 0
        )
        hl_digest = compute_hyperlane_action_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 500, msg_hash, ROSTER_0, coa_pol, 0
        )
        valid_msg_proof = make_pq_quorum_proof(SECRET_0, ROSTER_0, msg_digest, coa_pol)
        valid_lz_proof = make_pq_quorum_proof(SECRET_0, ROSTER_0, lz_digest, coa_pol)
        valid_hl_proof = make_pq_quorum_proof(SECRET_0, ROSTER_0, hl_digest, coa_pol)

        # Positive baseline before rotation: all 3 entrypoints accept their domain-specific proofs
        self.assertTrue(adapter.verify_message_attestation(10, 500, msg_hash, False, valid_msg_proof))
        self.assertTrue(
            adapter.verify_layerzero_dvn_attestation(10, 500, msg_hash, ROSTER_0, coa_pol, valid_lz_proof)
        )
        self.assertTrue(adapter.verify_hyperlane_ism_metadata(10, 500, msg_hash, valid_hl_proof))

        callback_observations: dict[str, object] = {}

        def _reentrant_probe() -> None:
            # 1. Storage has NOT prematurely exposed unvetted ROSTER_1 before CoA approval
            callback_observations["roster_during_gate"] = adapter.active_roster_root
            callback_observations["epoch_during_gate"] = adapter.committee_epoch
            # 2. All 3 read-only verify_* entrypoints fail closed solely due to _reentrancy_lock == 2
            callback_observations["msg_verify"] = adapter.verify_message_attestation(
                10, 500, msg_hash, False, valid_msg_proof
            )
            callback_observations["lz_verify"] = adapter.verify_layerzero_dvn_attestation(
                10, 500, msg_hash, ROSTER_0, coa_pol, valid_lz_proof
            )
            callback_observations["hl_verify"] = adapter.verify_hyperlane_ism_metadata(
                10, 500, msg_hash, valid_hl_proof
            )
            # 3. Mutating entrypoints revert with ReentrancyForbidden
            try:
                adapter.anchor_dvn_cutoff_and_revoke_classical(10, 500, True, 99, dl, valid_msg_proof)
            except AdapterRevert as exc:
                callback_observations["mut_revert"] = exc.reason

        coa.on_migrate_callback = _reentrant_probe
        rot_d = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            40,
            dl,
            good_data,
        )
        adapter.rotate_committee_roster(
            ROSTER_1, coa_pol, 1, 40, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, rot_d, coa_pol), good_data
        )

        self.assertEqual(callback_observations["roster_during_gate"], ROSTER_0)
        self.assertEqual(callback_observations["epoch_during_gate"], 0)
        self.assertFalse(callback_observations["msg_verify"])
        self.assertFalse(callback_observations["lz_verify"])
        self.assertFalse(callback_observations["hl_verify"])
        self.assertEqual(callback_observations["mut_revert"], "ReentrancyForbidden")
        self.assertEqual(adapter.active_roster_root, ROSTER_1)
        self.assertEqual(adapter.committee_epoch, 1)

    def test_24_classical_verifier_and_coa_gate_runtime_0xef_and_returnbomb(self) -> None:
        coa_pol = (4 << 16) | 5
        adapter, _, cv, coa, init_pol = make_default_adapter(with_coa=True, with_classical=True)
        assert cv is not None and coa is not None
        dl = adapter.timestamp + 3600
        d_anc = compute_anchor_cutoff_digest(
            1, ADAPTER_ADDR, adapter.quorum_verifier_codehash, 10, 1000, False, 1, dl, 0, ROSTER_0, coa_pol
        )
        adapter.anchor_dvn_cutoff_and_revoke_classical(
            10, 1000, False, 1, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, d_anc, coa_pol)
        )
        msg = keccak256(b"CLASSICAL_HARDENING")
        sig = make_classical_sig(CLASSICAL_SECRET, 10, 900, msg)
        self.assertTrue(adapter.verify_message_attestation(10, 900, msg, True, sig))

        # Classical returnbomb / dirty bool word fail closed
        for bad_res in (
            StaticCallResult(True, abi_uint(1) + bytes(32)),
            StaticCallResult(True, abi_uint(2)),
            StaticCallResult(False, abi_uint(1)),
        ):
            cv.override_result = bad_res
            self.assertFalse(adapter.verify_message_attestation(10, 900, msg, True, sig))
        cv.override_result = None

        # Classical 0xef0100 runtime mutation fails closed
        cv.code = b"\xef\x01\x00" + bytes(20)
        self.assertFalse(adapter.verify_message_attestation(10, 900, msg, True, sig))

        # Pre-call CoA gate 0xef0100 runtime mutation reverts CoaGateCodehashMismatch
        orig_coa_code = coa.code
        coa.code = b"\xef\x01\x00" + bytes(20)
        good_pol = build_coa_policy_bytes(ROSTER_1, [0, 1, 2, 3, 4], 4)
        good_data = abi_encode_three_bytes(init_pol, good_pol, dl.to_bytes(8, "big"))
        rot_d = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            2,
            dl,
            good_data,
        )
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1, coa_pol, 1, 2, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, rot_d, coa_pol), good_data
            )
        self.assertEqual(cm.exception.reason, "CoaGateCodehashMismatch")

        # Post-call CoA gate code mutation inside on_migrate_callback reverts CoaGateCodehashMismatch
        coa.code = orig_coa_code

        def _mutate_code_mid_migrate() -> None:
            coa.code = b"\xef\x01\x00" + bytes(20)

        coa.on_migrate_callback = _mutate_code_mid_migrate
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1, coa_pol, 1, 2, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, rot_d, coa_pol), good_data
            )
        self.assertEqual(cm.exception.reason, "CoaGateCodehashMismatch")
        self.assertNotIn(2, adapter.used_nonces)
        self.assertEqual(adapter.committee_epoch, 0)

        # Post-activation CoA policy verifier 0xef0100 mutation also reverts CoaGateCodehashMismatch
        coa.on_migrate_callback = None
        orig_ver_code = coa.verifier_code
        coa.verifier_code = b"\xef\x01\x00" + bytes(20)
        with self.assertRaises(AdapterRevert) as cm:
            adapter.rotate_committee_roster(
                ROSTER_1, coa_pol, 1, 2, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, rot_d, coa_pol), good_data
            )
        self.assertEqual(cm.exception.reason, "CoaGateCodehashMismatch")
        coa.verifier_code = orig_ver_code

        # Post-call CoA gate controlDomainsRoot tampering reverts CoaGateMigrationCheckFailed
        adapter2, _, _, coa2, init_pol2 = make_default_adapter(with_coa=True, with_classical=False)
        assert coa2 is not None
        good_data2 = abi_encode_three_bytes(init_pol2, good_pol, dl.to_bytes(8, "big"))
        rot_d2 = compute_rotate_committee_digest(
            1,
            ADAPTER_ADDR,
            adapter2.quorum_verifier_codehash,
            0,
            1,
            ROSTER_0,
            coa_pol,
            ROSTER_1,
            coa_pol,
            3,
            dl,
            good_data2,
        )
        orig_migrate = coa2.migrate

        def _tamper_control_root(
            old_policy: bytes,
            new_policy: bytes,
            auth_witness: bytes,
            *,
            current_timestamp: int = 0,
            account_erc1271: object = None,
        ) -> None:
            orig_migrate(
                old_policy,
                new_policy,
                auth_witness,
                current_timestamp=current_timestamp,
                account_erc1271=account_erc1271,  # type: ignore[arg-type]
            )
            coa2.control_domains_root = keccak256(b"TAMPERED_CONTROL_DOMAINS_ROOT")

        coa2.migrate = _tamper_control_root  # type: ignore[method-assign]
        with self.assertRaises(AdapterRevert) as cm:
            adapter2.rotate_committee_roster(
                ROSTER_1, coa_pol, 1, 3, dl, make_pq_quorum_proof(SECRET_0, ROSTER_0, rot_d2, coa_pol), good_data2
            )
        self.assertEqual(cm.exception.reason, "CoaGateMigrationCheckFailed")
        self.assertNotIn(3, adapter2.used_nonces)
        self.assertEqual(adapter2.committee_epoch, 0)

    def test_25_large_committee_coa_exact_mode_loss_and_blocking_floor(self) -> None:
        # 19 Guardians: raising threshold 13 -> 14 passes Safety, but MUST fail LOSS (code 3) in exact_mode!
        wh = [1] * 19
        v_safety = evaluate_coa_rotation(wh, 13, wh, 14, min_blocking=6, exact_mode=False)
        self.assertTrue(v_safety.accepted)

        v_exact = evaluate_coa_rotation(wh, 13, wh, 14, min_blocking=6, exact_mode=True)
        self.assertFalse(v_exact.accepted)
        self.assertEqual(v_exact.reason_code, 3)
        self.assertEqual(v_exact.reason, "LOSS")
        self.assertEqual(v_exact.witness_mask.bit_count(), 13)

        # Blocking floor violation (14-of-19 leaves max blocking tolerance 6 < min_blocking=7)
        v_blk = evaluate_coa_rotation(wh, 13, wh, 14, min_blocking=7, exact_mode=False)
        self.assertFalse(v_blk.accepted)
        self.assertEqual(v_blk.reason_code, 2)
        self.assertEqual(v_blk.reason, "BLOCKING")

        # Invalid negative weights or zero threshold rejected
        with self.assertRaises(ValueError):
            evaluate_coa_rotation([1, -1], 1, [1, 1], 1)
        with self.assertRaises(ValueError):
            evaluate_coa_rotation([1, 1], 0, [1, 1], 1)

    def test_26_solidity_evm_bytecode_execution_and_digest_parity(self) -> None:
        solc_bin = resolve_solc()
        forge_bin = shutil.which("forge") or str(Path.home() / ".foundry" / "bin" / "forge")
        self.assertTrue(Path(forge_bin).is_file(), f"forge binary not found: {forge_bin}")

        coa_ref_dir = KIT_DIR / "test" / "fixtures"
        self.assertTrue(coa_ref_dir.is_dir(), f"missing CoA reference dir: {coa_ref_dir}")
        self.assertTrue((coa_ref_dir / "CoaRotationGateReference.sol").is_file())
        self.assertTrue((coa_ref_dir / "ICoaRotationGate.sol").is_file())

        fixed_deployer = "0x1000000000000000000000000000000000000001"
        fixed_qv_addr = "0x2000000000000000000000000000000000000002"
        # RLP([20-byte deployer, nonce=1..3]) -> deterministic CREATE addresses
        expected_adapter_addr = (
            "0x" + keccak256(b"\xd6\x94" + bytes.fromhex(fixed_deployer[2:]) + b"\x01")[12:].hex()
        )
        expected_coa_ver_addr = (
            "0x" + keccak256(b"\xd6\x94" + bytes.fromhex(fixed_deployer[2:]) + b"\x02")[12:].hex()
        )
        expected_real_gate_addr = (
            "0x" + keccak256(b"\xd6\x94" + bytes.fromhex(fixed_deployer[2:]) + b"\x03")[12:].hex()
        )

        payload_h = keccak256(b"EVM_PARITY_LZ_PAYLOAD")
        checkpoint_h = keccak256(b"EVM_PARITY_HL_CHECKPOINT")
        msg_h = keccak256(b"EVM_PARITY_MESSAGE_HASH")
        coa_sample = b"\xaa\xbb\xcc\xdd"
        init_pol_4of5 = build_coa_policy_bytes(ROSTER_0, [0, 1, 2, 3, 4], 4)
        next_pol_4of5 = build_coa_policy_bytes(ROSTER_1, [0, 1, 2, 3, 4], 4)
        bad_consolidate_4of5 = build_coa_policy_bytes(ROSTER_1, [0, 0, 0, 0, 1], 4)
        exp_coa_mig_digest = MockCoaRotationGateTarget(
            expected_real_gate_addr,
            b"\x60\x80",
            init_pol_4of5,
            account=expected_adapter_addr,
            verifier_address=expected_coa_ver_addr,
            domain_universe_root=keccak256(b"KIT_K_REAL_DOMAIN_UNIVERSE"),
            domain_count=5,
            min_blocking=2,
            chain_id=1,
        ).migration_digest(keccak256(next_pol_4of5), 1_800_003_600)

        mocks_sol = """// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {
    IERC165,
    IQuorumVerifier,
    ICoaRotationGate,
    IClassicalAttestationVerifier,
    BridgePqDvnAdapter
} from "../src/BridgePqDvnAdapter.sol";

contract MockEvmQuorumVerifier is IQuorumVerifier {
    mapping(bytes32 => bytes32) public secretByRoster;
    uint8 public mode; // 0=normal, 1=dirty_two, 2=return_64b, 3=empty, 4=returnbomb_10kb

    function setSecret(bytes32 rosterRoot, bytes32 secret) external {
        secretByRoster[rosterRoot] = secret;
    }

    function setMode(uint8 newMode) external {
        mode = newMode;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == 0xcf61b5e4;
    }

    function verifyQuorum(bytes32 rosterRoot, bytes32 actionDigest, uint256 policy, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        uint8 m = mode;
        if (m == 1) {
            assembly {
                mstore(0x00, 2)
                return(0x00, 0x20)
            }
        }
        if (m == 2) {
            assembly {
                mstore(0x00, 1)
                mstore(0x20, 0)
                return(0x00, 0x40)
            }
        }
        if (m == 3) {
            assembly {
                return(0x00, 0x00)
            }
        }
        if (m == 4) {
            bytes memory bomb = new bytes(10240);
            bomb[31] = 0x01;
            assembly {
                return(add(bomb, 0x20), mload(bomb))
            }
        }
        bytes32 sec = secretByRoster[rosterRoot];
        if (sec == bytes32(0)) return false;
        bytes memory expected = abi.encodePacked(keccak256(abi.encode(sec, rosterRoot, actionDigest, policy)));
        return keccak256(proof) == keccak256(expected);
    }
}

contract MockEvmClassicalVerifier is IClassicalAttestationVerifier {
    bytes32 public secret;
    uint8 public mode;

    function setSecret(bytes32 s) external {
        secret = s;
    }

    function setMode(uint8 m) external {
        mode = m;
    }

    function verifyClassicalAttestation(uint64 srcChainId, uint64 srcBlock, bytes32 messageHash, bytes calldata proof)
        external
        view
        override
        returns (bool)
    {
        if (mode == 1) {
            assembly {
                mstore(0x00, 2)
                return(0x00, 0x20)
            }
        }
        bytes memory expected = abi.encodePacked(keccak256(abi.encode(secret, srcChainId, srcBlock, messageHash)));
        return keccak256(proof) == keccak256(expected);
    }
}

contract AlwaysTrueErc165Mock is IERC165 {
    function supportsInterface(bytes4) external pure override returns (bool) {
        return true;
    }
}

contract MissingErc165SelfMock is IERC165 {
    bytes4 public immutable targetId;

    constructor(bytes4 id) {
        targetId = id;
    }

    function supportsInterface(bytes4 interfaceId) external view override returns (bool) {
        return interfaceId == targetId;
    }
}

contract DirtyFalseErc165Mock is IERC165 {
    uint8 public immutable dirtyMode; // 0=uint256(2) dirty word, 1=64-byte zero return

    constructor(uint8 m) {
        dirtyMode = m;
    }

    function supportsInterface(bytes4 interfaceId) external view override returns (bool) {
        if (interfaceId == type(IERC165).interfaceId || interfaceId == 0xcf61b5e4) {
            return true;
        }
        uint8 m = dirtyMode;
        if (m == 0) {
            assembly {
                mstore(0x00, 2)
                return(0x00, 0x20)
            }
        }
        assembly {
            mstore(0x00, 0)
            mstore(0x20, 0)
            return(0x00, 0x40)
        }
    }
}

contract MockEvmCoaRotationGate is IERC165, ICoaRotationGate {
    address private _account;
    address private _verifier;
    bytes32 private _activePolicyHash;
    bytes32 private _controlDomainsRoot;
    uint64 private _epoch;
    bool public skipEpochIncrement;
    bool public triggerReentrancy;
    bool public dirtyAccountHighBit;
    bool public dirtyEpochHighBit;
    bool public zeroMigrationDigest;
    bool public observedRoMsgVerify;
    bool public observedRoLzVerify;
    bool public observedRoHlVerify;
    bool public observedWriteReverted;
    bytes4 public observedWriteRevertSelector;
    bytes public reentMsgProof;
    bytes public reentLzProof;
    bytes public reentHlProof;
    bytes public reentAnchorProof;
    uint64 public reentAnchorDeadline;
    bytes32 public reentRosterRoot;
    uint256 public reentPolicy;

    constructor(address acct, address ver, bytes memory initialPolicy) {
        _account = acct;
        _verifier = ver;
        _activePolicyHash = keccak256(initialPolicy);
        bytes32 ctrl;
        assembly {
            ctrl := mload(add(initialPolicy, 0x40))
        }
        _controlDomainsRoot = ctrl;
        _epoch = 0;
    }

    function supportsInterface(bytes4 interfaceId) external pure override returns (bool) {
        return interfaceId == type(IERC165).interfaceId || interfaceId == 0x124b7e98;
    }

    function verifier() external view override returns (address) { return _verifier; }

    function account() external view override returns (address) {
        address acct = _account;
        if (dirtyAccountHighBit) {
            assembly {
                mstore(0x00, or(shl(160, 1), acct))
                return(0x00, 0x20)
            }
        }
        return acct;
    }

    function activePolicyHash() external view override returns (bytes32) { return _activePolicyHash; }
    function controlDomainsRoot() external view override returns (bytes32) { return _controlDomainsRoot; }
    function domainUniverseRoot() external pure override returns (bytes32) { return bytes32(uint256(1)); }
    function domainCount() external pure override returns (uint8) { return 5; }
    function minBlocking() external pure override returns (uint8) { return 2; }

    function epoch() external view override returns (uint64) {
        uint64 ep = _epoch;
        if (dirtyEpochHighBit) {
            assembly {
                mstore(0x00, or(shl(64, 1), ep))
                return(0x00, 0x20)
            }
        }
        return ep;
    }

    function conservationMode() external pure override returns (uint8) { return 1; }
    function migrationDigest(bytes32 proposedHash, uint64 validUntil) public view override returns (bytes32) {
        if (zeroMigrationDigest) return bytes32(0);
        return keccak256(abi.encode(address(this), _account, _epoch, _activePolicyHash, proposedHash, validUntil));
    }

    function configureReentrancyProbes(
        bytes32 rosterRoot,
        uint256 policy,
        bytes calldata msgProof,
        bytes calldata lzProof,
        bytes calldata hlProof,
        bytes calldata anchorProof,
        uint64 anchorDeadline
    ) external {
        triggerReentrancy = true;
        reentRosterRoot = rosterRoot;
        reentPolicy = policy;
        reentMsgProof = msgProof;
        reentLzProof = lzProof;
        reentHlProof = hlProof;
        reentAnchorProof = anchorProof;
        reentAnchorDeadline = anchorDeadline;
    }

    function setDirtyModes(bool acctHigh, bool epochHigh) external {
        dirtyAccountHighBit = acctHigh;
        dirtyEpochHighBit = epochHigh;
    }

    function setZeroMigrationDigest(bool enable) external {
        zeroMigrationDigest = enable;
    }

    function setSkipEpochIncrement(bool skip) external {
        skipEpochIncrement = skip;
    }

    function setActivePolicyHash(bytes32 h) external {
        _activePolicyHash = h;
    }

    function migrate(bytes calldata oldPolicy, bytes calldata newPolicy, bytes calldata authWitness) external override {
        if (keccak256(oldPolicy) != _activePolicyHash) revert IncumbentMismatch();
        if (authWitness.length < 8) revert Unauthorized();
        uint64 validUntil = uint64(bytes8(authWitness[:8]));
        if (block.timestamp > validUntil) revert Expired();
        bytes32 migDig = migrationDigest(keccak256(newPolicy), validUntil);
        if (BridgePqDvnAdapter(_account).isValidSignature(migDig, authWitness[8:]) != bytes4(0x1626ba7e)) {
            revert Unauthorized();
        }
        if (triggerReentrancy) {
            BridgePqDvnAdapter adapter = BridgePqDvnAdapter(_account);
            bytes32 reentHash = keccak256("REENT_MSG");
            observedRoMsgVerify =
                adapter.verifyMessageAttestation(10, 500, reentHash, false, reentMsgProof);
            observedRoLzVerify = adapter.verifyLayerZeroDvnAttestation(
                10, 500, reentHash, reentRosterRoot, reentPolicy, reentLzProof
            );
            observedRoHlVerify = adapter.verifyHyperlaneIsmMetadata(10, 500, reentHash, reentHlProof);
            (bool ok, bytes memory ret) = _account.call(
                abi.encodeCall(
                    BridgePqDvnAdapter.anchorDvnCutoffAndRevokeClassical,
                    (10, 500, true, 999, reentAnchorDeadline, reentAnchorProof)
                )
            );
            observedWriteReverted = !ok;
            observedWriteRevertSelector = ret.length >= 4 ? bytes4(ret) : bytes4(0);
        }
        _activePolicyHash = keccak256(newPolicy);
        bytes32 ctrl;
        assembly {
            ctrl := calldataload(add(newPolicy.offset, 0x20))
        }
        _controlDomainsRoot = ctrl;
        if (!skipEpochIncrement) {
            _epoch += 1;
        }
    }
}

contract DelegateCallProxy {
    function forwardStatic(address target, bytes calldata data) external returns (bool ok, bytes memory ret) {
        return target.delegatecall(data);
    }
}
"""

        with tempfile.TemporaryDirectory(prefix="kitk_evm_") as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "src" / "coa").mkdir(parents=True)
            (tmp_path / "test").mkdir()
            shutil.copy2(CONTRACT_PATH, tmp_path / "src" / "BridgePqDvnAdapter.sol")
            shutil.copy2(coa_ref_dir / "ICoaRotationGate.sol", tmp_path / "src" / "coa" / "ICoaRotationGate.sol")
            shutil.copy2(
                coa_ref_dir / "CoaRotationGateReference.sol",
                tmp_path / "src" / "coa" / "CoaRotationGateReference.sol",
            )
            mocks_path = tmp_path / "test" / "EvmMocks.sol"
            mocks_path.write_text(mocks_sol, encoding="utf-8")

            # Compile MockEvmQuorumVerifier runtime bytecode with solc so Python knows exact qv.codehash
            solc_mock = subprocess.run(
                [
                    solc_bin,
                    "--base-path",
                    str(tmp_path),
                    "--optimize",
                    "--optimize-runs",
                    "10000",
                    "--evm-version",
                    "prague",
                    "--metadata-hash",
                    "none",
                    "--bin-runtime",
                    str(mocks_path),
                ],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(solc_mock.returncode, 0, solc_mock.stderr)
            qv_match = re.search(
                r"MockEvmQuorumVerifier =======\nBinary of the runtime part:\n([0-9a-fA-F]+)",
                solc_mock.stdout,
            )
            self.assertIsNotNone(qv_match, "failed to extract MockEvmQuorumVerifier runtime bytecode")
            assert qv_match is not None
            qv_runtime_hex = qv_match.group(1).strip()
            qv_codehash = keccak256(bytes.fromhex(qv_runtime_hex))

            # Dynamically compute all 6 Python reference digests bound to exact (chainId=1, adapterAddr, qvCodehash)
            exp_domain = compute_domain_tuple_hash(
                1, expected_adapter_addr, qv_codehash, PURPOSE_LAYERZERO_DVN, 7
            )
            exp_lz = compute_layerzero_action_digest(
                1, expected_adapter_addr, qv_codehash, 42161, 123456, payload_h, ROSTER_0, POLICY_0, 0
            )
            exp_hl = compute_hyperlane_action_digest(
                1, expected_adapter_addr, qv_codehash, 10, 654321, checkpoint_h, ROSTER_0, POLICY_0, 0
            )
            exp_msg = compute_message_action_digest(
                1, expected_adapter_addr, qv_codehash, 8453, 999999, msg_h, ROSTER_0, POLICY_0, 0
            )
            exp_anchor = compute_anchor_cutoff_digest(
                1, expected_adapter_addr, qv_codehash, 42161, 500000, True, 42, 1800003600, 0, ROSTER_0, POLICY_0
            )
            exp_rotate = compute_rotate_committee_digest(
                1,
                expected_adapter_addr,
                qv_codehash,
                0,
                1,
                ROSTER_0,
                POLICY_0,
                ROSTER_1,
                POLICY_1,
                43,
                1800003600,
                coa_sample,
            )

            foundry_toml = """[profile.default]
src = "src"
test = "test"
out = "out"
cache_path = "cache"
solc_version = "0.8.28"
optimizer = true
optimizer_runs = 10000
evm_version = "prague"
bytecode_hash = "none"
"""
            (tmp_path / "foundry.toml").write_text(foundry_toml, encoding="utf-8")

            test_sol = f"""// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {{BridgePqDvnAdapter, IBridgePqDvnAdapter, IERC165}} from "../src/BridgePqDvnAdapter.sol";
import {{CoaPolicyVerifierReference, CoaRotationGateReference}} from "../src/coa/CoaRotationGateReference.sol";
import {{ICoaRotationGate as RefICoaRotationGate}} from "../src/coa/ICoaRotationGate.sol";
import {{
    MockEvmQuorumVerifier,
    MockEvmClassicalVerifier,
    MockEvmCoaRotationGate,
    AlwaysTrueErc165Mock,
    MissingErc165SelfMock,
    DirtyFalseErc165Mock,
    DelegateCallProxy
}} from "./EvmMocks.sol";

interface Vm {{
    function chainId(uint256 newChainId) external;
    function warp(uint256 newTimestamp) external;
    function etch(address target, bytes calldata newRuntimeBytecode) external;
    function prank(address msgSender) external;
    function setNonce(address account, uint64 newNonce) external;
    function getNonce(address account) external view returns (uint64);
    function load(address target, bytes32 slot) external view returns (bytes32);
    function store(address target, bytes32 slot, bytes32 value) external;
    function computeCreateAddress(address deployer, uint256 nonce) external pure returns (address);
    function expectRevert(bytes4 revertData) external;
    function expectRevert(bytes calldata revertData) external;
}}

contract BridgePqDvnAdapterEvmTest {{
    Vm private constant vm = Vm(address(uint160(uint256(keccak256("hevm cheat code")))));

    address private constant FIXED_DEPLOYER = {fixed_deployer};
    address private constant FIXED_QV_ADDR = {fixed_qv_addr};
    address private constant EXPECTED_ADAPTER_ADDR = address(uint160(0x00{expected_adapter_addr[2:]}));
    bytes32 private constant EXPECTED_QV_CODEHASH = 0x{qv_codehash.hex()};
    bytes32 private constant ROSTER_0 = 0x{ROSTER_0.hex()};
    bytes32 private constant ROSTER_1 = 0x{ROSTER_1.hex()};
    bytes32 private constant SECRET_0 = 0x{SECRET_0.hex()};
    bytes32 private constant SECRET_1 = 0x{SECRET_1.hex()};
    bytes32 private constant CLASSICAL_SECRET = 0x{CLASSICAL_SECRET.hex()};
    uint256 private constant POLICY_0 = {POLICY_0};
    uint256 private constant POLICY_1 = {POLICY_1};
    uint256 private constant COA_POLICY_4OF5 = {(4 << 16) | 5};
    bytes32 private constant PAYLOAD_H = 0x{payload_h.hex()};
    bytes32 private constant CHECKPOINT_H = 0x{checkpoint_h.hex()};
    bytes32 private constant MSG_H = 0x{msg_h.hex()};

    function _makePqProof(bytes32 sec, bytes32 roster, bytes32 digest, uint256 pol)
        private
        pure
        returns (bytes memory)
    {{
        return abi.encodePacked(keccak256(abi.encode(sec, roster, digest, pol)));
    }}

    function _makeClassicalProof(uint64 cid, uint64 blk, bytes32 mhash) private pure returns (bytes memory) {{
        return abi.encodePacked(keccak256(abi.encode(CLASSICAL_SECRET, cid, blk, mhash)));
    }}

    function _deployBasic()
        private
        returns (BridgePqDvnAdapter adapter, MockEvmQuorumVerifier qv, MockEvmClassicalVerifier cv)
    {{
        vm.chainId(1);
        vm.warp(1_800_000_000);
        vm.etch(FIXED_QV_ADDR, hex"{qv_runtime_hex}");
        qv = MockEvmQuorumVerifier(FIXED_QV_ADDR);
        qv.setSecret(ROSTER_0, SECRET_0);
        qv.setSecret(ROSTER_1, SECRET_1);
        cv = new MockEvmClassicalVerifier();
        cv.setSecret(CLASSICAL_SECRET);
        vm.setNonce(FIXED_DEPLOYER, 1);
        vm.prank(FIXED_DEPLOYER);
        adapter = new BridgePqDvnAdapter(
            address(qv), 16_500_000, address(0), 0, address(cv), ROSTER_0, POLICY_0
        );
    }}

    function test_01_digestParityWithPython() external {{
        (BridgePqDvnAdapter adapter, MockEvmQuorumVerifier qv,) = _deployBasic();
        require(address(adapter) == EXPECTED_ADAPTER_ADDR, "adapter addr mismatch");
        require(address(qv).codehash == EXPECTED_QV_CODEHASH, "qv codehash mismatch");

        bytes32 dDomain = adapter.computeDomainTupleHash(adapter.PURPOSE_LAYERZERO_DVN(), 7);
        require(dDomain == 0x{exp_domain.hex()}, "domain tuple parity mismatch");

        bytes32 dLz = adapter.computeLayerZeroActionDigest(42161, 123456, PAYLOAD_H, ROSTER_0, POLICY_0, 0);
        require(dLz == 0x{exp_lz.hex()}, "lz digest parity mismatch");

        bytes32 dHl = adapter.computeHyperlaneActionDigest(10, 654321, CHECKPOINT_H, ROSTER_0, POLICY_0, 0);
        require(dHl == 0x{exp_hl.hex()}, "hl digest parity mismatch");

        bytes32 dMsg = adapter.computeMessageActionDigest(8453, 999999, MSG_H, ROSTER_0, POLICY_0, 0);
        require(dMsg == 0x{exp_msg.hex()}, "msg digest parity mismatch");

        bytes32 dAnc = adapter.computeAnchorCutoffDigest(42161, 500000, true, 42, 1800003600);
        require(dAnc == 0x{exp_anchor.hex()}, "anchor digest parity mismatch");

        bytes32 dRot = adapter.computeRotateCommitteeDigest(
            1, ROSTER_1, POLICY_1, 43, 1800003600, keccak256(hex"{coa_sample.hex()}")
        );
        require(dRot == 0x{exp_rotate.hex()}, "rotate digest parity mismatch");
    }}

    function test_02_erc165AndConstructorGuards() external {{
        (BridgePqDvnAdapter adapter, MockEvmQuorumVerifier qv,) = _deployBasic();
        require(adapter.supportsInterface(type(IERC165).interfaceId), "missing ERC165");
        require(adapter.supportsInterface(type(IBridgePqDvnAdapter).interfaceId), "missing adapter iface");
        require(type(IBridgePqDvnAdapter).interfaceId == 0x0abfd234, "iface id changed");
        require(!adapter.supportsInterface(0xffffffff), "0xffffffff must be false");
        require(adapter.coaGateActivated(), "disabled CoA gate must start activated");

        // Disabled CoA gate rejects activateCoaGate
        bytes memory initPol = hex"{init_pol_4of5.hex()}";
        vm.expectRevert(BridgePqDvnAdapter.InvalidCoaRotationGate.selector);
        adapter.activateCoaGate(initPol);

        // Always-true, missing-0x01ffc9a7, and dirty/oversized 0xffffffff ERC-165 mocks rejected
        AlwaysTrueErc165Mock bad165 = new AlwaysTrueErc165Mock();
        vm.expectRevert(BridgePqDvnAdapter.InvalidQuorumVerifier.selector);
        new BridgePqDvnAdapter(address(bad165), 16_500_000, address(0), 0, address(0), ROSTER_0, POLICY_0);
        {{
            MissingErc165SelfMock missingSelf = new MissingErc165SelfMock(0xcf61b5e4);
            vm.expectRevert(BridgePqDvnAdapter.InvalidQuorumVerifier.selector);
            new BridgePqDvnAdapter(
                address(missingSelf), 16_500_000, address(0), 0, address(0), ROSTER_0, POLICY_0
            );
            DirtyFalseErc165Mock dirtyWord165 = new DirtyFalseErc165Mock(0);
            vm.expectRevert(BridgePqDvnAdapter.InvalidQuorumVerifier.selector);
            new BridgePqDvnAdapter(
                address(dirtyWord165), 16_500_000, address(0), 0, address(0), ROSTER_0, POLICY_0
            );
            DirtyFalseErc165Mock oversized165 = new DirtyFalseErc165Mock(1);
            vm.expectRevert(BridgePqDvnAdapter.InvalidQuorumVerifier.selector);
            new BridgePqDvnAdapter(
                address(oversized165), 16_500_000, address(0), 0, address(0), ROSTER_0, POLICY_0
            );
        }}

        // 0xef0100 target rejected
        address efTarget = address(0x3000000000000000000000000000000000000003);
        vm.etch(efTarget, hex"ef01001111111111111111111111111111111111111111");
        vm.expectRevert(
            abi.encodeWithSelector(BridgePqDvnAdapter.Banned0xefTarget.selector, efTarget)
        );
        new BridgePqDvnAdapter(efTarget, 16_500_000, address(0), 0, address(0), ROSTER_0, POLICY_0);

        // Positive control: predicted gate deployed AFTER adapter activates cleanly once
        {{
            address predGate = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
            BridgePqDvnAdapter posAdapter = new BridgePqDvnAdapter(
                address(qv), 16_500_000, predGate, 500_000, address(0), ROSTER_0, COA_POLICY_4OF5
            );
            require(!posAdapter.coaGateActivated(), "must start unactivated");
            MockEvmCoaRotationGate posGate = new MockEvmCoaRotationGate(address(posAdapter), address(qv), initPol);
            require(address(posGate) == predGate, "predicted gate mismatch");
            posAdapter.activateCoaGate(initPol);
            require(posAdapter.coaGateActivated(), "positive activate failed");
            require(posAdapter.coaRotationGateCodehash() == address(posGate).codehash, "codehash not pinned");
            vm.expectRevert(BridgePqDvnAdapter.CoaGateAlreadyActivated.selector);
            posAdapter.activateCoaGate(initPol);
        }}

        // Negative activation controls with exact predicted-address assertions:
        // wrong account, dirty account high bits, dirty epoch high bits, wrong activePolicyHash, missing 0x01ffc9a7
        {{
            address predWrong = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
            BridgePqDvnAdapter aWrong = new BridgePqDvnAdapter(
                address(qv), 16_500_000, predWrong, 500_000, address(0), ROSTER_0, COA_POLICY_4OF5
            );
            MockEvmCoaRotationGate wrongAcctGate = new MockEvmCoaRotationGate(address(0xdead), address(qv), initPol);
            require(address(wrongAcctGate) == predWrong, "predWrong mismatch");
            vm.expectRevert(BridgePqDvnAdapter.InvalidCoaRotationGate.selector);
            aWrong.activateCoaGate(initPol);
        }}
        {{
            address predDirtyAcct = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
            BridgePqDvnAdapter aDirtyAcct = new BridgePqDvnAdapter(
                address(qv), 16_500_000, predDirtyAcct, 500_000, address(0), ROSTER_0, COA_POLICY_4OF5
            );
            MockEvmCoaRotationGate dirtyAcctGate =
                new MockEvmCoaRotationGate(address(aDirtyAcct), address(qv), initPol);
            require(address(dirtyAcctGate) == predDirtyAcct, "predDirtyAcct mismatch");
            dirtyAcctGate.setDirtyModes(true, false);
            vm.expectRevert(BridgePqDvnAdapter.InvalidCoaRotationGate.selector);
            aDirtyAcct.activateCoaGate(initPol);
        }}
        {{
            address predDirtyEp = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
            BridgePqDvnAdapter aDirtyEp = new BridgePqDvnAdapter(
                address(qv), 16_500_000, predDirtyEp, 500_000, address(0), ROSTER_0, COA_POLICY_4OF5
            );
            MockEvmCoaRotationGate dirtyEpochGate =
                new MockEvmCoaRotationGate(address(aDirtyEp), address(qv), initPol);
            require(address(dirtyEpochGate) == predDirtyEp, "predDirtyEp mismatch");
            dirtyEpochGate.setDirtyModes(false, true);
            vm.expectRevert(BridgePqDvnAdapter.InvalidCoaRotationGate.selector);
            aDirtyEp.activateCoaGate(initPol);
        }}
        {{
            address predNoSelf = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
            BridgePqDvnAdapter aNoSelf = new BridgePqDvnAdapter(
                address(qv), 16_500_000, predNoSelf, 500_000, address(0), ROSTER_0, COA_POLICY_4OF5
            );
            MissingErc165SelfMock noSelfGate = new MissingErc165SelfMock(0x124b7e98);
            require(address(noSelfGate) == predNoSelf, "predNoSelf mismatch");
            vm.expectRevert(BridgePqDvnAdapter.InvalidCoaRotationGate.selector);
            aNoSelf.activateCoaGate(initPol);
        }}

        // Mismatched _initialPolicy and mismatched activePolicyHash rejected at activateCoaGate
        {{
            address predPol = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
            BridgePqDvnAdapter aBadPol = new BridgePqDvnAdapter(
                address(qv), 16_500_000, predPol, 500_000, address(0), ROSTER_0, (1 << 16) | 5
            );
            MockEvmCoaRotationGate okGate = new MockEvmCoaRotationGate(address(aBadPol), address(qv), initPol);
            require(address(okGate) == predPol, "predPol mismatch");
            vm.expectRevert(BridgePqDvnAdapter.CoaPolicyConfigMismatch.selector);
            aBadPol.activateCoaGate(initPol);
        }}
        {{
            bytes memory altPol = hex"{next_pol_4of5.hex()}";
            address predHash = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
            BridgePqDvnAdapter aBadHash = new BridgePqDvnAdapter(
                address(qv), 16_500_000, predHash, 500_000, address(0), ROSTER_0, COA_POLICY_4OF5
            );
            MockEvmCoaRotationGate wrongHashGate = new MockEvmCoaRotationGate(address(aBadHash), address(qv), altPol);
            require(address(wrongHashGate) == predHash, "predHash mismatch");
            vm.expectRevert(BridgePqDvnAdapter.InvalidCoaRotationGate.selector);
            aBadHash.activateCoaGate(initPol);
        }}
    }}

    function test_03_layerZeroHyperlaneAndCutoffLifecycle() external {{
        (BridgePqDvnAdapter adapter, MockEvmQuorumVerifier qv,) = _deployBasic();
        uint64 dl = uint64(block.timestamp + 3600);

        // LayerZero positive + spoofed roster/policy rejection (even with registered attacker secret!)
        {{
            bytes32 lzDig = adapter.computeLayerZeroActionDigest(42161, 100, PAYLOAD_H, ROSTER_0, POLICY_0, 0);
            bytes memory lzProof = _makePqProof(SECRET_0, ROSTER_0, lzDig, POLICY_0);
            require(
                adapter.verifyLayerZeroDvnAttestation(42161, 100, PAYLOAD_H, ROSTER_0, POLICY_0, lzProof), "lz pass"
            );
            bytes32 attackerRoster = keccak256("EVM_ATTACKER_ROSTER");
            bytes32 attackerSec = keccak256("EVM_ATTACKER_SECRET");
            qv.setSecret(attackerRoster, attackerSec);
            bytes32 badLzDig = adapter.computeLayerZeroActionDigest(42161, 100, PAYLOAD_H, attackerRoster, 1, 0);
            bytes memory badLzProof = _makePqProof(attackerSec, attackerRoster, badLzDig, 1);
            require(
                !adapter.verifyLayerZeroDvnAttestation(42161, 100, PAYLOAD_H, attackerRoster, 1, badLzProof),
                "spoofed roster must fail"
            );
        }}

        // Hyperlane positive + epoch-isolated rotation keeping ROSTER_0 & POLICY_0 identical
        {{
            bytes32 hlDig0 = adapter.computeHyperlaneActionDigest(10, 200, CHECKPOINT_H, ROSTER_0, POLICY_0, 0);
            bytes memory hlProof0 = _makePqProof(SECRET_0, ROSTER_0, hlDig0, POLICY_0);
            require(adapter.verifyHyperlaneIsmMetadata(10, 200, CHECKPOINT_H, hlProof0), "hl epoch0 pass");

            bytes32 rotDig = adapter.computeRotateCommitteeDigest(1, ROSTER_0, POLICY_0, 1, dl, keccak256(""));
            adapter.rotateCommitteeRoster(
                ROSTER_0, POLICY_0, 1, 1, dl, _makePqProof(SECRET_0, ROSTER_0, rotDig, POLICY_0), ""
            );
            require(!adapter.verifyHyperlaneIsmMetadata(10, 200, CHECKPOINT_H, hlProof0), "stale epoch0 must fail");
            bytes32 hlDig1 = adapter.computeHyperlaneActionDigest(10, 200, CHECKPOINT_H, ROSTER_0, POLICY_0, 1);
            require(
                adapter.verifyHyperlaneIsmMetadata(
                    10, 200, CHECKPOINT_H, _makePqProof(SECRET_0, ROSTER_0, hlDig1, POLICY_0)
                ),
                "hl epoch1 pass"
            );
        }}

        // Classical closed while cutoff == 0
        {{
            bytes memory cl1000 = _makeClassicalProof(8453, 1000, MSG_H);
            require(!adapter.verifyMessageAttestation(8453, 1000, MSG_H, true, cl1000), "closed before anchor");

            // Anchor cutoff = 1000, revoke = false -> srcBlock <= 1000 passes, 1001 fails
            bytes32 a1 = adapter.computeAnchorCutoffDigest(8453, 1000, false, 2, dl);
            adapter.anchorDvnCutoffAndRevokeClassical(
                8453, 1000, false, 2, dl, _makePqProof(SECRET_0, ROSTER_0, a1, POLICY_0)
            );
            require(adapter.verifyMessageAttestation(8453, 1000, MSG_H, true, cl1000), "pre-cutoff classical pass");
            require(
                !adapter.verifyMessageAttestation(8453, 1001, MSG_H, true, _makeClassicalProof(8453, 1001, MSG_H)),
                "post-cutoff classical fail"
            );
        }}

        // Tightening to 900 succeeds; loosening to 901 reverts CutoffLooseningForbidden
        {{
            bytes32 a2 = adapter.computeAnchorCutoffDigest(8453, 900, false, 3, dl);
            adapter.anchorDvnCutoffAndRevokeClassical(
                8453, 900, false, 3, dl, _makePqProof(SECRET_0, ROSTER_0, a2, POLICY_0)
            );
            bytes32 aLoose = adapter.computeAnchorCutoffDigest(8453, 901, false, 4, dl);
            vm.expectRevert(
                abi.encodeWithSelector(
                    BridgePqDvnAdapter.CutoffLooseningForbidden.selector, uint64(8453), uint64(900), uint64(901)
                )
            );
            adapter.anchorDvnCutoffAndRevokeClassical(
                8453, 901, false, 4, dl, _makePqProof(SECRET_0, ROSTER_0, aLoose, POLICY_0)
            );
        }}

        // Latch classicalRevokedByPq -> even srcBlock == 500 <= 900 fails, never resurrects
        {{
            bytes32 aRev = adapter.computeAnchorCutoffDigest(8453, 900, true, 5, dl);
            adapter.anchorDvnCutoffAndRevokeClassical(
                8453, 900, true, 5, dl, _makePqProof(SECRET_0, ROSTER_0, aRev, POLICY_0)
            );
            require(
                !adapter.verifyMessageAttestation(8453, 500, MSG_H, true, _makeClassicalProof(8453, 500, MSG_H)),
                "revoked latch rejects pre-cutoff"
            );
            bytes32 aTight = adapter.computeAnchorCutoffDigest(8453, 800, false, 6, dl);
            adapter.anchorDvnCutoffAndRevokeClassical(
                8453, 800, false, 6, dl, _makePqProof(SECRET_0, ROSTER_0, aTight, POLICY_0)
            );
            require(adapter.classicalRevokedByPq(8453), "latch must stay true");
            require(
                !adapter.verifyMessageAttestation(8453, 500, MSG_H, true, _makeClassicalProof(8453, 500, MSG_H)),
                "never resurrects"
            );

            // PQ message continues passing
            bytes32 pqMsgDig = adapter.computeMessageActionDigest(8453, 1005, MSG_H, ROSTER_0, POLICY_0, 1);
            require(
                adapter.verifyMessageAttestation(
                    8453, 1005, MSG_H, false, _makePqProof(SECRET_0, ROSTER_0, pqMsgDig, POLICY_0)
                ),
                "pq pass"
            );
        }}
    }}

    function test_04_nonceBurnReplayAndDeadline() external {{
        (BridgePqDvnAdapter adapter,,) = _deployBasic();
        uint64 dl = uint64(block.timestamp + 60);

        // Expired deadline reverts ProofExpired
        uint64 expired = uint64(block.timestamp - 1);
        bytes32 dExp = adapter.computeAnchorCutoffDigest(10, 500, true, 7, expired);
        vm.expectRevert(
            abi.encodeWithSelector(BridgePqDvnAdapter.ProofExpired.selector, expired, block.timestamp)
        );
        adapter.anchorDvnCutoffAndRevokeClassical(
            10, 500, true, 7, expired, _makePqProof(SECRET_0, ROSTER_0, dExp, POLICY_0)
        );

        // Valid anchor burns nonce 7; replay reverts NonceAlreadyUsed
        bytes32 dOk = adapter.computeAnchorCutoffDigest(10, 500, true, 7, dl);
        adapter.anchorDvnCutoffAndRevokeClassical(
            10, 500, true, 7, dl, _makePqProof(SECRET_0, ROSTER_0, dOk, POLICY_0)
        );
        require(adapter.usedNonces(7), "nonce not burned");

        bytes32 dRep = adapter.computeAnchorCutoffDigest(137, 600, true, 7, dl);
        vm.expectRevert(abi.encodeWithSelector(BridgePqDvnAdapter.NonceAlreadyUsed.selector, uint64(7)));
        adapter.anchorDvnCutoffAndRevokeClassical(
            137, 600, true, 7, dl, _makePqProof(SECRET_0, ROSTER_0, dRep, POLICY_0)
        );

        // Replaying nonce 7 on rotateCommitteeRoster also reverts NonceAlreadyUsed
        bytes32 dRotRep7 = adapter.computeRotateCommitteeDigest(1, ROSTER_1, POLICY_1, 7, dl, keccak256(""));
        vm.expectRevert(abi.encodeWithSelector(BridgePqDvnAdapter.NonceAlreadyUsed.selector, uint64(7)));
        adapter.rotateCommitteeRoster(
            ROSTER_1, POLICY_1, 1, 7, dl, _makePqProof(SECRET_0, ROSTER_0, dRotRep7, POLICY_0), ""
        );

        // Valid rotateCommitteeRoster burns nonce 8 against replay
        bytes32 dRotOk = adapter.computeRotateCommitteeDigest(1, ROSTER_1, POLICY_1, 8, dl, keccak256(""));
        adapter.rotateCommitteeRoster(
            ROSTER_1, POLICY_1, 1, 8, dl, _makePqProof(SECRET_0, ROSTER_0, dRotOk, POLICY_0), ""
        );
        require(adapter.usedNonces(8), "rotate nonce not burned");

        bytes32 dAfterRotRep8 = adapter.computeAnchorCutoffDigest(137, 600, true, 8, dl);
        vm.expectRevert(abi.encodeWithSelector(BridgePqDvnAdapter.NonceAlreadyUsed.selector, uint64(8)));
        adapter.anchorDvnCutoffAndRevokeClassical(
            137, 600, true, 8, dl, _makePqProof(SECRET_1, ROSTER_1, dAfterRotRep8, POLICY_1)
        );
    }}

    function test_05_returnbombAndDirtyBoolRejection() external {{
        (BridgePqDvnAdapter adapter, MockEvmQuorumVerifier qv, MockEvmClassicalVerifier cv) = _deployBasic();
        bytes32 dig = adapter.computeMessageActionDigest(10, 100, MSG_H, ROSTER_0, POLICY_0, 0);
        bytes memory proof = _makePqProof(SECRET_0, ROSTER_0, dig, POLICY_0);
        require(adapter.verifyMessageAttestation(10, 100, MSG_H, false, proof), "baseline pass");

        // Classical verifier dirty bool word (uint256(2)) also fails closed
        {{
            uint64 dl = uint64(block.timestamp + 60);
            bytes32 anc = adapter.computeAnchorCutoffDigest(10, 200, false, 1, dl);
            adapter.anchorDvnCutoffAndRevokeClassical(
                10, 200, false, 1, dl, _makePqProof(SECRET_0, ROSTER_0, anc, POLICY_0)
            );
            bytes memory clProof = _makeClassicalProof(10, 100, MSG_H);
            require(adapter.verifyMessageAttestation(10, 100, MSG_H, true, clProof), "classical baseline pass");
            cv.setMode(1);
            require(!adapter.verifyMessageAttestation(10, 100, MSG_H, true, clProof), "classical dirty bool accepted");
            cv.setMode(0);
        }}

        // mode 1=uint256(2), 2=64-byte return, 3=empty, 4=10KB returnbomb -> all fail closed
        for (uint8 m = 1; m <= 4; ++m) {{
            qv.setMode(m);
            require(!adapter.verifyMessageAttestation(10, 100, MSG_H, false, proof), "malformed return accepted");
        }}
        qv.setMode(0);
        require(adapter.verifyMessageAttestation(10, 100, MSG_H, false, proof), "recovered baseline");

        // Post-deploy 0xef0100 runtime mutation fails closed
        vm.etch(address(qv), hex"ef01001111111111111111111111111111111111111111");
        require(!adapter.verifyMessageAttestation(10, 100, MSG_H, false, proof), "0xef runtime accepted");
    }}

    function _assertCoaRotateReverts(
        BridgePqDvnAdapter adapter,
        uint256 nextPolicy,
        uint64 nonce,
        uint64 dl,
        bytes memory gateData,
        bytes4 expectedErr
    ) private {{
        bytes32 dig = adapter.computeRotateCommitteeDigest(
            1, ROSTER_1, nextPolicy, nonce, dl, keccak256(gateData)
        );
        bytes memory proof = _makePqProof(SECRET_0, ROSTER_0, dig, COA_POLICY_4OF5);
        vm.expectRevert(expectedErr);
        adapter.rotateCommitteeRoster(ROSTER_1, nextPolicy, 1, nonce, dl, proof, gateData);
        require(!adapter.usedNonces(nonce), "rollback failed");
    }}

    function test_06_coaGateBoundRotationAndMismatches() external {{
        vm.chainId(1);
        vm.warp(1_800_000_000);
        vm.etch(FIXED_QV_ADDR, hex"{qv_runtime_hex}");
        MockEvmQuorumVerifier qv = MockEvmQuorumVerifier(FIXED_QV_ADDR);
        qv.setSecret(ROSTER_0, SECRET_0);
        qv.setSecret(ROSTER_1, SECRET_1);

        bytes memory initPol = hex"{init_pol_4of5.hex()}";
        bytes memory nextPol = hex"{next_pol_4of5.hex()}";

        address predictedGate = vm.computeCreateAddress(address(this), vm.getNonce(address(this)) + 1);
        BridgePqDvnAdapter adapter = new BridgePqDvnAdapter(
            address(qv), 16_500_000, predictedGate, 500_000, address(0), ROSTER_0, COA_POLICY_4OF5
        );
        MockEvmCoaRotationGate gate = new MockEvmCoaRotationGate(address(adapter), address(qv), initPol);
        require(address(gate) == predictedGate, "predicted gate mismatch");
        adapter.activateCoaGate(initPol);

        uint64 dl = uint64(block.timestamp + 3600);
        bytes memory witness = abi.encodePacked(dl);
        bytes memory gateData = abi.encode(initPol, nextPol, witness);

        // Mismatched newPolicy (1-of-5, 14-of-19, dirty upper bit) MUST revert CoaPolicyConfigMismatch
        uint256[3] memory badPolicies = [uint256((1 << 16) | 5), POLICY_1, (uint256(1) << 24) | COA_POLICY_4OF5];
        for (uint256 i = 0; i < 3; ++i) {{
            _assertCoaRotateReverts(
                adapter, badPolicies[i], 10, dl, gateData, BridgePqDvnAdapter.CoaPolicyConfigMismatch.selector
            );
        }}

        // Mismatched rosterRoot in newPolicyBytes reverts CoaPolicyRosterMismatch
        _assertCoaRotateReverts(
            adapter,
            COA_POLICY_4OF5,
            11,
            dl,
            abi.encode(initPol, initPol, witness),
            BridgePqDvnAdapter.CoaPolicyRosterMismatch.selector
        );

        // Tampered controlDomainsRoot in newPolicyBytes reverts CoaPolicyConfigMismatch
        {{
            bytes memory tamperedPol = bytes.concat(nextPol);
            tamperedPol[32] = bytes1(uint8(tamperedPol[32]) ^ 0xff);
            _assertCoaRotateReverts(
                adapter,
                COA_POLICY_4OF5,
                12,
                dl,
                abi.encode(initPol, tamperedPol, witness),
                BridgePqDvnAdapter.CoaPolicyConfigMismatch.selector
            );
        }}

        // Tampered execConfigRoot, malformed length, program header, oldPolicy binding, zero digest, and epoch skip
        {{
            bytes memory badExec = bytes.concat(nextPol);
            badExec[0] = bytes1(uint8(badExec[0]) ^ 0xff);
            _assertCoaRotateReverts(
                adapter,
                COA_POLICY_4OF5,
                20,
                dl,
                abi.encode(initPol, badExec, witness),
                BridgePqDvnAdapter.CoaPolicyConfigMismatch.selector
            );

            _assertCoaRotateReverts(
                adapter,
                COA_POLICY_4OF5,
                21,
                dl,
                abi.encode(initPol, new bytes(99), witness),
                BridgePqDvnAdapter.CoaPolicyInvalidLength.selector
            );

            bytes memory badProg = bytes.concat(nextPol);
            badProg[badProg.length - 4] = 0x02;
            _assertCoaRotateReverts(
                adapter,
                COA_POLICY_4OF5,
                22,
                dl,
                abi.encode(initPol, badProg, witness),
                BridgePqDvnAdapter.CoaPolicyConfigMismatch.selector
            );

            gate.setActivePolicyHash(keccak256(nextPol));
            _assertCoaRotateReverts(
                adapter,
                COA_POLICY_4OF5,
                23,
                dl,
                abi.encode(nextPol, nextPol, witness),
                BridgePqDvnAdapter.CoaPolicyRosterMismatch.selector
            );
            gate.setActivePolicyHash(keccak256(initPol));

            gate.setZeroMigrationDigest(true);
            _assertCoaRotateReverts(
                adapter,
                COA_POLICY_4OF5,
                24,
                dl,
                gateData,
                BridgePqDvnAdapter.CoaGateMigrationCheckFailed.selector
            );
            gate.setZeroMigrationDigest(false);

            gate.setSkipEpochIncrement(true);
            _assertCoaRotateReverts(
                adapter,
                COA_POLICY_4OF5,
                25,
                dl,
                gateData,
                BridgePqDvnAdapter.CoaGateMigrationCheckFailed.selector
            );
            gate.setSkipEpochIncrement(false);
        }}

        // Supply VALID proofs for all reentrancy probes and prove baseline passes BEFORE rotation,
        // then assert read-only verify* returns false and write call reverts specifically ReentrancyForbidden!
        {{
            bytes32 reentHash = keccak256("REENT_MSG");
            bytes memory validMsgProof = _makePqProof(
                SECRET_0,
                ROSTER_0,
                adapter.computeMessageActionDigest(10, 500, reentHash, ROSTER_0, COA_POLICY_4OF5, 0),
                COA_POLICY_4OF5
            );
            bytes memory validLzProof = _makePqProof(
                SECRET_0,
                ROSTER_0,
                adapter.computeLayerZeroActionDigest(10, 500, reentHash, ROSTER_0, COA_POLICY_4OF5, 0),
                COA_POLICY_4OF5
            );
            bytes memory validHlProof = _makePqProof(
                SECRET_0,
                ROSTER_0,
                adapter.computeHyperlaneActionDigest(10, 500, reentHash, ROSTER_0, COA_POLICY_4OF5, 0),
                COA_POLICY_4OF5
            );
            uint64 anchorDl = uint64(block.timestamp + 60);
            bytes memory validAnchorProof = _makePqProof(
                SECRET_0,
                ROSTER_0,
                adapter.computeAnchorCutoffDigest(10, 500, true, 999, anchorDl),
                COA_POLICY_4OF5
            );

            require(adapter.verifyMessageAttestation(10, 500, reentHash, false, validMsgProof), "msg baseline");
            require(
                adapter.verifyLayerZeroDvnAttestation(10, 500, reentHash, ROSTER_0, COA_POLICY_4OF5, validLzProof),
                "lz baseline"
            );
            require(adapter.verifyHyperlaneIsmMetadata(10, 500, reentHash, validHlProof), "hl baseline");

            gate.configureReentrancyProbes(
                ROSTER_0, COA_POLICY_4OF5, validMsgProof, validLzProof, validHlProof, validAnchorProof, anchorDl
            );
        }}

        bytes32 okDig = adapter.computeRotateCommitteeDigest(
            1, ROSTER_1, COA_POLICY_4OF5, 13, dl, keccak256(gateData)
        );
        adapter.rotateCommitteeRoster(
            ROSTER_1,
            COA_POLICY_4OF5,
            1,
            13,
            dl,
            _makePqProof(SECRET_0, ROSTER_0, okDig, COA_POLICY_4OF5),
            gateData
        );
        require(!gate.observedRoMsgVerify(), "ro msg reentrancy must return false");
        require(!gate.observedRoLzVerify(), "ro lz reentrancy must return false");
        require(!gate.observedRoHlVerify(), "ro hl reentrancy must return false");
        require(gate.observedWriteReverted(), "write reentrancy must revert");
        require(
            gate.observedWriteRevertSelector() == BridgePqDvnAdapter.ReentrancyForbidden.selector,
            "write reentrancy must revert ReentrancyForbidden"
        );
        require(adapter.committeeEpoch() == 1, "epoch not updated");
        require(adapter.activeRosterRoot() == ROSTER_1, "roster not updated");
        require(adapter.activePolicy() == COA_POLICY_4OF5, "policy not updated");
        require(gate.epoch() == 1, "gate epoch mismatch");
        require(gate.activePolicyHash() == keccak256(nextPol), "gate hash mismatch");
    }}

    function test_07_delegatecallIsolation() external {{
        (BridgePqDvnAdapter adapter, MockEvmQuorumVerifier qv,) = _deployBasic();
        DelegateCallProxy proxy = new DelegateCallProxy();

        // Mirror adapter storage slots (0..7, incl. coaGateActivated, activeRosterRoot, activePolicy,
        // committeeEpoch, _reentrancyLock=1) into proxy so ONLY address(this) != SELF can cause view
        // entrypoints to return false.
        for (uint256 s = 0; s <= 7; ++s) {{
            vm.store(address(proxy), bytes32(s), vm.load(address(adapter), bytes32(s)));
        }}
        bytes32 qvHash = address(qv).codehash;

        {{
            bytes32 proxyMsgDomain = keccak256(
                abi.encode(block.chainid, address(proxy), qvHash, adapter.PURPOSE_MESSAGE_ATTESTATION(), uint64(0))
            );
            bytes32 proxyMsgDig =
                keccak256(abi.encode(proxyMsgDomain, uint64(10), uint64(100), MSG_H, ROSTER_0, POLICY_0));
            bytes memory proxyMsgProof = _makePqProof(SECRET_0, ROSTER_0, proxyMsgDig, POLICY_0);
            require(qv.verifyQuorum(ROSTER_0, proxyMsgDig, POLICY_0, proxyMsgProof), "proxy msg proof must be valid");
            (bool okView, bytes memory retView) = proxy.forwardStatic(
                address(adapter),
                abi.encodeCall(BridgePqDvnAdapter.verifyMessageAttestation, (10, 100, MSG_H, false, proxyMsgProof))
            );
            require(
                okView && retView.length == 32 && !abi.decode(retView, (bool)), "delegatecall view must return false"
            );
        }}
        {{
            bytes32 proxyLzDomain = keccak256(
                abi.encode(block.chainid, address(proxy), qvHash, adapter.PURPOSE_LAYERZERO_DVN(), uint64(0))
            );
            bytes32 proxyLzDig =
                keccak256(abi.encode(proxyLzDomain, uint64(10), uint64(100), PAYLOAD_H, ROSTER_0, POLICY_0));
            bytes memory proxyLzProof = _makePqProof(SECRET_0, ROSTER_0, proxyLzDig, POLICY_0);
            require(qv.verifyQuorum(ROSTER_0, proxyLzDig, POLICY_0, proxyLzProof), "proxy lz proof must be valid");
            (bool okLz, bytes memory retLz) = proxy.forwardStatic(
                address(adapter),
                abi.encodeCall(
                    BridgePqDvnAdapter.verifyLayerZeroDvnAttestation,
                    (10, 100, PAYLOAD_H, ROSTER_0, POLICY_0, proxyLzProof)
                )
            );
            require(okLz && retLz.length == 32 && !abi.decode(retLz, (bool)), "delegatecall lz must return false");
        }}
        {{
            bytes32 proxyHlDomain = keccak256(
                abi.encode(block.chainid, address(proxy), qvHash, adapter.PURPOSE_HYPERLANE_ISM(), uint64(0))
            );
            bytes32 proxyHlDig =
                keccak256(abi.encode(proxyHlDomain, uint64(10), uint64(100), CHECKPOINT_H, ROSTER_0, POLICY_0));
            bytes memory proxyHlProof = _makePqProof(SECRET_0, ROSTER_0, proxyHlDig, POLICY_0);
            require(qv.verifyQuorum(ROSTER_0, proxyHlDig, POLICY_0, proxyHlProof), "proxy hl proof must be valid");
            (bool okHl, bytes memory retHl) = proxy.forwardStatic(
                address(adapter),
                abi.encodeCall(BridgePqDvnAdapter.verifyHyperlaneIsmMetadata, (10, 100, CHECKPOINT_H, proxyHlProof))
            );
            require(okHl && retHl.length == 32 && !abi.decode(retHl, (bool)), "delegatecall hl must return false");
        }}
        {{
            (bool okAct, bytes memory retAct) = proxy.forwardStatic(
                address(adapter), abi.encodeCall(BridgePqDvnAdapter.activateCoaGate, (hex""))
            );
            require(!okAct && retAct.length == 4, "delegatecall activate must revert");
            require(bytes4(retAct) == BridgePqDvnAdapter.DelegatedCallForbidden.selector, "wrong activate err");
        }}
        {{
            (bool okMut, bytes memory retMut) = proxy.forwardStatic(
                address(adapter),
                abi.encodeCall(
                    BridgePqDvnAdapter.anchorDvnCutoffAndRevokeClassical,
                    (10, 500, true, 50, uint64(block.timestamp + 60), hex"1234")
                )
            );
            require(!okMut && retMut.length == 4, "delegatecall mut must revert");
            require(bytes4(retMut) == BridgePqDvnAdapter.DelegatedCallForbidden.selector, "wrong delegatecall error");
        }}
        {{
            (bool okRot, bytes memory retRot) = proxy.forwardStatic(
                address(adapter),
                abi.encodeCall(
                    BridgePqDvnAdapter.rotateCommitteeRoster,
                    (ROSTER_1, POLICY_1, 1, 51, uint64(block.timestamp + 60), hex"1234", "")
                )
            );
            require(!okRot && retRot.length == 4, "delegatecall rot must revert");
            require(
                bytes4(retRot) == BridgePqDvnAdapter.DelegatedCallForbidden.selector, "wrong delegatecall rot error"
            );
        }}
    }}

    function test_08_realSpecCoaRotationGateEndToEnd() external {{
        vm.chainId(1);
        vm.warp(1_800_000_000);
        vm.etch(FIXED_QV_ADDR, hex"{qv_runtime_hex}");
        MockEvmQuorumVerifier qv = MockEvmQuorumVerifier(FIXED_QV_ADDR);
        qv.setSecret(ROSTER_0, SECRET_0);
        qv.setSecret(ROSTER_1, SECRET_1);

        bytes memory initPol = hex"{init_pol_4of5.hex()}";
        bytes memory nextPol = hex"{next_pol_4of5.hex()}";
        bytes memory badConsolidatePol = hex"{bad_consolidate_4of5.hex()}";

        // Step 1: Predict real CoaRotationGateReference CREATE address (nonce 3) and deploy adapter (nonce 1)
        // and CoaPolicyVerifierReference (nonce 2) from FIXED_DEPLOYER for exact Python digest parity.
        vm.setNonce(FIXED_DEPLOYER, 1);
        address predictedGate = vm.computeCreateAddress(FIXED_DEPLOYER, 3);
        vm.prank(FIXED_DEPLOYER);
        BridgePqDvnAdapter adapter = new BridgePqDvnAdapter(
            address(qv), 16_500_000, predictedGate, 500_000, address(0), ROSTER_0, COA_POLICY_4OF5
        );
        vm.prank(FIXED_DEPLOYER);
        CoaPolicyVerifierReference coaVerifier = new CoaPolicyVerifierReference();
        require(!adapter.coaGateActivated(), "must start unactivated");
        require(adapter.coaRotationGate() == predictedGate, "wrong gate addr");
        require(adapter.coaRotationGateCodehash() == bytes32(0), "codehash must start zero");

        uint64 dl = uint64(block.timestamp + 3600);
        bytes memory witness = abi.encodePacked(dl, hex"cafe");
        bytes memory goodGateData = abi.encode(initPol, nextPol, witness);

        // Before activation: ALL operational entrypoints (verify*, anchorDvnCutoff, rotate) fail closed!
        {{
            require(
                !adapter.verifyLayerZeroDvnAttestation(
                    10,
                    500,
                    PAYLOAD_H,
                    ROSTER_0,
                    COA_POLICY_4OF5,
                    _makePqProof(
                        SECRET_0,
                        ROSTER_0,
                        adapter.computeLayerZeroActionDigest(10, 500, PAYLOAD_H, ROSTER_0, COA_POLICY_4OF5, 0),
                        COA_POLICY_4OF5
                    )
                ),
                "unactivated lz must fail closed"
            );
            require(
                !adapter.verifyHyperlaneIsmMetadata(
                    10,
                    500,
                    CHECKPOINT_H,
                    _makePqProof(
                        SECRET_0,
                        ROSTER_0,
                        adapter.computeHyperlaneActionDigest(10, 500, CHECKPOINT_H, ROSTER_0, COA_POLICY_4OF5, 0),
                        COA_POLICY_4OF5
                    )
                ),
                "unactivated hl must fail closed"
            );
            require(
                !adapter.verifyMessageAttestation(
                    10,
                    500,
                    MSG_H,
                    false,
                    _makePqProof(
                        SECRET_0,
                        ROSTER_0,
                        adapter.computeMessageActionDigest(10, 500, MSG_H, ROSTER_0, COA_POLICY_4OF5, 0),
                        COA_POLICY_4OF5
                    )
                ),
                "unactivated msg must fail closed"
            );
            bytes32 preAncDig = adapter.computeAnchorCutoffDigest(10, 1000, false, 98, dl);
            vm.expectRevert(BridgePqDvnAdapter.CoaGateNotActivated.selector);
            adapter.anchorDvnCutoffAndRevokeClassical(
                10, 1000, false, 98, dl, _makePqProof(SECRET_0, ROSTER_0, preAncDig, COA_POLICY_4OF5)
            );
            require(!adapter.usedNonces(98), "unactivated anchor burned nonce");
        }}
        _assertCoaRotateReverts(
            adapter, COA_POLICY_4OF5, 99, dl, goodGateData, BridgePqDvnAdapter.CoaGateNotActivated.selector
        );
        vm.expectRevert(BridgePqDvnAdapter.InvalidCoaRotationGate.selector);
        adapter.activateCoaGate(initPol);

        // Step 2: Deploy REAL CoaRotationGateReference at nonce 3 (constructor enforces account_.code.length > 0!).
        vm.prank(FIXED_DEPLOYER);
        CoaRotationGateReference realGate = new CoaRotationGateReference(
            address(adapter),
            address(coaVerifier),
            keccak256("KIT_K_REAL_DOMAIN_UNIVERSE"),
            5,
            2,
            1, // MODE_SAFETY
            initPol
        );
        require(address(realGate) == predictedGate, "real gate address mismatch");
        require(realGate.account() == address(adapter), "real gate account mismatch");
        require(realGate.epoch() == 0, "real gate initial epoch mismatch");

        // Reject activation if gate.verifier() carries an EIP-7702 0xef0100 prefix
        {{
            bytes memory savedVerCode = address(coaVerifier).code;
            vm.etch(address(coaVerifier), hex"ef01001111111111111111111111111111111111111111");
            vm.expectRevert(
                abi.encodeWithSelector(BridgePqDvnAdapter.Banned0xefTarget.selector, address(coaVerifier))
            );
            adapter.activateCoaGate(initPol);
            vm.etch(address(coaVerifier), savedVerCode);
        }}

        // Step 3: Permissionless one-shot activateCoaGate from an arbitrary external caller
        vm.prank(address(0x000000000000000000000000000000000000bEEF));
        adapter.activateCoaGate(initPol);
        require(adapter.coaGateActivated(), "activation failed");
        require(adapter.coaRotationGateCodehash() == address(realGate).codehash, "codehash pin mismatch");
        require(adapter.coaPolicyVerifier() == address(coaVerifier), "policy verifier addr mismatch");
        require(
            adapter.coaPolicyVerifierCodehash() == address(coaVerifier).codehash,
            "policy verifier codehash mismatch"
        );
        // Once activated, valid attestations pass verification immediately
        {{
            require(
                adapter.verifyLayerZeroDvnAttestation(
                    10,
                    500,
                    PAYLOAD_H,
                    ROSTER_0,
                    COA_POLICY_4OF5,
                    _makePqProof(
                        SECRET_0,
                        ROSTER_0,
                        adapter.computeLayerZeroActionDigest(10, 500, PAYLOAD_H, ROSTER_0, COA_POLICY_4OF5, 0),
                        COA_POLICY_4OF5
                    )
                ),
                "activated lz must pass"
            );
            require(
                adapter.verifyHyperlaneIsmMetadata(
                    10,
                    500,
                    CHECKPOINT_H,
                    _makePqProof(
                        SECRET_0,
                        ROSTER_0,
                        adapter.computeHyperlaneActionDigest(10, 500, CHECKPOINT_H, ROSTER_0, COA_POLICY_4OF5, 0),
                        COA_POLICY_4OF5
                    )
                ),
                "activated hl must pass"
            );
            require(
                adapter.verifyMessageAttestation(
                    10,
                    500,
                    MSG_H,
                    false,
                    _makePqProof(
                        SECRET_0,
                        ROSTER_0,
                        adapter.computeMessageActionDigest(10, 500, MSG_H, ROSTER_0, COA_POLICY_4OF5, 0),
                        COA_POLICY_4OF5
                    )
                ),
                "activated msg must pass"
            );
        }}
        vm.expectRevert(BridgePqDvnAdapter.CoaGateAlreadyActivated.selector);
        adapter.activateCoaGate(initPol);

        // Step 4a: Verify Python 13-field CoA.Static.Migration.v2 parity & prove isValidSignature == 0xffffffff idle
        bytes32 migDigest = realGate.migrationDigest(keccak256(nextPol), dl);
        require(migDigest == 0x{exp_coa_mig_digest.hex()}, "coa migrationDigest python parity mismatch");
        require(adapter.isValidSignature(migDigest, "") == bytes4(0xffffffff), "non-gate 1271 must fail");
        vm.prank(address(realGate));
        require(adapter.isValidSignature(migDigest, "") == bytes4(0xffffffff), "idle gate 1271 must fail");

        // Step 4b: Real consolidating rotation (4 of 5 seats on domain 0) MUST fail with AuthorityConcentrationDetected
        {{
            bytes memory badGateData = abi.encode(initPol, badConsolidatePol, witness);
            bytes32 badDig = adapter.computeRotateCommitteeDigest(
                1, ROSTER_1, COA_POLICY_4OF5, 100, dl, keccak256(badGateData)
            );
            bytes memory badProof = _makePqProof(SECRET_0, ROSTER_0, badDig, COA_POLICY_4OF5);
            vm.expectRevert(
                abi.encodeWithSelector(
                    RefICoaRotationGate.AuthorityConcentrationDetected.selector, uint8(1), uint16(1)
                )
            );
            adapter.rotateCommitteeRoster(
                ROSTER_1, COA_POLICY_4OF5, 1, 100, dl, badProof, badGateData
            );
            require(adapter.committeeEpoch() == 0, "failed coa rotation changed epoch");
            require(!adapter.usedNonces(100), "failed coa rotation burned nonce");
            require(realGate.epoch() == 0, "failed coa rotation changed gate epoch");
        }}

        // Step 4c: Expired authWitness[:8] reverts Expired; short authWitness reverts CoaGateMigrationCheckFailed
        {{
            bytes memory expData = abi.encode(initPol, nextPol, abi.encodePacked(uint64(block.timestamp - 1)));
            _assertCoaRotateReverts(
                adapter, COA_POLICY_4OF5, 101, dl, expData, RefICoaRotationGate.Expired.selector
            );
            bytes memory shortData = abi.encode(initPol, nextPol, hex"1234");
            _assertCoaRotateReverts(
                adapter,
                COA_POLICY_4OF5,
                102,
                dl,
                shortData,
                BridgePqDvnAdapter.CoaGateMigrationCheckFailed.selector
            );
        }}

        // Step 4d: Post-activation mutation of coaVerifier (0xef0100) reverts CoaGateCodehashMismatch;
        // restoring coaVerifier allows valid independence-preserving rotation through REAL CoaRotationGateReference!
        {{
            bytes memory savedVerCode = address(coaVerifier).code;
            vm.etch(address(coaVerifier), hex"ef01001111111111111111111111111111111111111111");
            _assertCoaRotateReverts(
                adapter,
                COA_POLICY_4OF5,
                103,
                dl,
                goodGateData,
                BridgePqDvnAdapter.CoaGateCodehashMismatch.selector
            );
            vm.etch(address(coaVerifier), savedVerCode);

            bytes32 okDig = adapter.computeRotateCommitteeDigest(
                1, ROSTER_1, COA_POLICY_4OF5, 103, dl, keccak256(goodGateData)
            );
            adapter.rotateCommitteeRoster(
                ROSTER_1,
                COA_POLICY_4OF5,
                1,
                103,
                dl,
                _makePqProof(SECRET_0, ROSTER_0, okDig, COA_POLICY_4OF5),
                goodGateData
            );
            require(adapter.committeeEpoch() == 1, "real coa epoch not updated");
            require(adapter.activeRosterRoot() == ROSTER_1, "real coa roster not updated");
            require(realGate.epoch() == 1, "real gate epoch not incremented");
            require(realGate.activePolicyHash() == keccak256(nextPol), "real gate hash mismatch");
        }}

        // Step 4e: Transient ERC-1271 is cleared immediately post-migrate; direct external realGate.migrate reverts
        require(adapter.isValidSignature(migDigest, "") == bytes4(0xffffffff), "post-migrate non-gate 1271");
        vm.prank(address(realGate));
        require(adapter.isValidSignature(migDigest, "") == bytes4(0xffffffff), "post-migrate gate 1271");

        vm.expectRevert(RefICoaRotationGate.Unauthorized.selector);
        realGate.migrate(nextPol, nextPol, witness);
    }}
}}
"""
            (tmp_path / "test" / "BridgePqDvnAdapterEvm.t.sol").write_text(test_sol, encoding="utf-8")

            proc = subprocess.run(
                [forge_bin, "test", "--use", solc_bin, "--offline", "--json"],
                cwd=tmp_path,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"forge test failed:\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
            parsed = json.loads(proc.stdout)
            suite_key = next((k for k in parsed if k.endswith(":BridgePqDvnAdapterEvmTest")), None)
            self.assertIsNotNone(suite_key, f"missing EVM test suite in forge output: {list(parsed.keys())}")
            assert suite_key is not None
            test_results = parsed[suite_key]["test_results"]
            expected_tests = {
                "test_01_digestParityWithPython()",
                "test_02_erc165AndConstructorGuards()",
                "test_03_layerZeroHyperlaneAndCutoffLifecycle()",
                "test_04_nonceBurnReplayAndDeadline()",
                "test_05_returnbombAndDirtyBoolRejection()",
                "test_06_coaGateBoundRotationAndMismatches()",
                "test_07_delegatecallIsolation()",
                "test_08_realSpecCoaRotationGateEndToEnd()",
            }
            self.assertEqual(set(test_results.keys()), expected_tests)
            for tname, tres in test_results.items():
                self.assertEqual(tres.get("status"), "Success", f"EVM test {tname} failed: {tres}")


if __name__ == "__main__":
    unittest.main()
