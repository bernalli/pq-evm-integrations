"""Standalone compile, selector, adversarial state-machine, preset & CLI suite for safe-erc8569-coa-guard.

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

from sim_safe_erc8569_guard import (
    COA_POLICY_MAX_BYTES,
    COA_ROTATION_GATE_INTERFACE_ID,
    EIP170_MAX_RUNTIME_BYTES,
    ERC165_INTERFACE_ID,
    ERC1271_INVALID_VALUE,
    ERC8569_BOUND_INTERFACE_ID,
    ERC8569_INTERFACE_ID,
    OP_GUARD_MIGRATION,
    OP_HIGH_IMPACT,
    OP_OWNER_MUTATION,
    OP_PQ_REQUIRED_ALL,
    OP_STANDARD,
    PURPOSE_GUARD_MIGRATION,
    PURPOSE_OWNER_ROTATION,
    PURPOSE_SAFE_EXEC,
    SAFE_ERC8569_COA_GUARD_INTERFACE_ID,
    SAFE_GUARD_STORAGE_SLOT,
    SAFE_MODULE_GUARD_INTERFACE_ID,
    SAFE_MODULE_GUARD_STORAGE_SLOT,
    SAFE_PRESETS,
    SAFE_TRANSACTION_GUARD_INTERFACE_ID,
    ZERO_ADDR,
    ZERO_BYTES32,
    GuardRevert,
    MockBoundQuorumVerifierTarget,
    MockCoaRotationGateTarget,
    MockSafeTarget,
    SafeErc8569CoaGuardModel,
    StaticCallResult,
    abi_encode_single_bytes,
    abi_encode_three_bytes,
    abi_uint,
    build_coa_policy_bytes,
    compute_domain_tuple_hash,
    compute_enable_pq_required_digest,
    compute_module_call_params_hash,
    compute_module_tx_auth_digest,
    compute_module_tx_hash,
    compute_owner_mutation_coa_digest,
    compute_rotate_council_digest,
    compute_safe_call_params_hash,
    compute_safe_tx_auth_digest,
    decode_coa_policy_bytes,
    encode_coa_auth_witness,
    encode_safe_add_owner,
    encode_safe_change_threshold,
    encode_safe_enable_module,
    encode_safe_set_fallback_handler,
    encode_safe_set_guard,
    encode_safe_set_module_guard,
    keccak256,
    make_bound_pq_proof,
    selector4,
    simulate_preset,
)

KIT_DIR = Path(__file__).resolve().parent
CONTRACT_PATH = KIT_DIR / "SafeErc8569CoaGuard.sol"
SIM_PATH = KIT_DIR / "sim_safe_erc8569_guard.py"

GUARD_ADDR = "0x1111111111111111111111111111111111111111"
ALT_GUARD_ADDR = "0x1212121212121212121212121212121212121212"
SAFE_ADDR = "0x2222222222222222222222222222222222222222"
ALT_SAFE_ADDR = "0x2323232323232323232323232323232323232323"
QV_ADDR = "0x3333333333333333333333333333333333333333"
COA_ADDR = "0x4444444444444444444444444444444444444444"
TARGET_ADDR = "0x5555555555555555555555555555555555555555"
MODULE_ADDR = "0x6666666666666666666666666666666666666666"
ATTACKER_ADDR = "0x7777777777777777777777777777777777777777"
NEW_GUARD_ADDR = "0x8888888888888888888888888888888888888888"

ROSTER_0 = keccak256(b"KIT_M_ROSTER_0")
ROSTER_1 = keccak256(b"KIT_M_ROSTER_1")
SECRET_0 = keccak256(b"KIT_M_SECRET_0")
SECRET_1 = keccak256(b"KIT_M_SECRET_1")
SIGNER_BINDING_A = keccak256(b"KIT_M_SIGNER_BINDING_A")
SIGNER_BINDING_B = keccak256(b"KIT_M_SIGNER_BINDING_B")
POLICY_0 = (9 << 16) | 12
POLICY_1 = (9 << 16) | 12
T0 = 1_800_000_000


def resolve_solc() -> str:
    env_solc = os.environ.get("SOLC")
    if env_solc and Path(env_solc).is_file():
        return env_solc
    found = shutil.which("solc")
    if found:
        return found
    raise RuntimeError("solc 0.8.28 not found; set SOLC=/path/to/solc")


def compile_guard_with_solc() -> tuple[bytes, dict[str, dict[str, str]], str]:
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

    guard_sec = sections["SafeErc8569CoaGuard"]
    bin_match = re.search(r"Binary of the runtime part:\s*\n([0-9a-fA-F]+)", guard_sec)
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


def make_env(
    *,
    with_coa: bool = True,
    activate_coa: bool = True,
    safe_version: str = "1.4.1",
    attach_module_guard: bool = False,
    chain_id: int = 42161,
    guard_addr: str = GUARD_ADDR,
    safe_addr: str = SAFE_ADDR,
    domains: int = 12,
    threshold: int = 9,
    min_blocking: int = 4,
) -> tuple[
    SafeErc8569CoaGuardModel,
    MockSafeTarget,
    MockBoundQuorumVerifierTarget,
    MockCoaRotationGateTarget | None,
    bytes,
]:
    safe = MockSafeTarget(
        address=safe_addr,
        chain_id=chain_id,
        version=safe_version,
        threshold=threshold,
        modules={MODULE_ADDR},
    )
    safe.register_external_contract(
        NEW_GUARD_ADDR,
        code=b"\x60\x80\x60\x40\x52_SUCCESSOR_GUARD",
        supported_interfaces={
            ERC165_INTERFACE_ID,
            SAFE_TRANSACTION_GUARD_INTERFACE_ID,
            SAFE_MODULE_GUARD_INTERFACE_ID,
        },
        pq_required_mode=False,
    )
    qv = MockBoundQuorumVerifierTarget(
        QV_ADDR,
        b"\x60\x80\x60\x40\x52_ERC8569_BOUND_V1",
        {ROSTER_0: SECRET_0, ROSTER_1: SECRET_1},
    )
    coa: MockCoaRotationGateTarget | None = None
    init_pol = b""
    init_policy_word = (threshold << 16) | domains
    if with_coa:
        init_pol = build_coa_policy_bytes(ROSTER_0, list(range(domains)), threshold)
        coa = MockCoaRotationGateTarget(
            COA_ADDR,
            b"\x60\x80\x60\x40\x52_COA_GATE_V1",
            init_pol,
            domain_count=domains,
            min_blocking=min_blocking,
            account=guard_addr,
            chain_id=chain_id,
        )
    guard = SafeErc8569CoaGuardModel(
        guard_address=guard_addr,
        chain_id=chain_id,
        timestamp=T0,
        safe=safe,
        quorum_verifier=qv,
        verifier_gas_cap=16_000_000,
        coa_rotation_gate=coa,
        coa_gate_gas_cap=5_000_000 if coa is not None else 0,
        initial_roster_root=ROSTER_0,
        initial_policy=init_policy_word,
    )
    if coa is not None and activate_coa:
        guard.activate_coa_gate(init_pol)
    safe.attach_guard(guard)
    if attach_module_guard:
        safe.attach_module_guard(guard)
    return guard, safe, qv, coa, init_pol


def sign_and_authorize_safe_tx(
    guard: SafeErc8569CoaGuardModel,
    safe: MockSafeTarget,
    qv: MockBoundQuorumVerifierTarget,
    *,
    to: str,
    value: int,
    data: bytes,
    operation: int,
    purpose_tag: bytes,
    safe_nonce: int | None = None,
    deadline: int = T0 + 600,
    signer_binding: bytes = SIGNER_BINDING_A,
    roster_secret: bytes = SECRET_0,
) -> tuple[bytes, bytes]:
    nonce = safe.nonce if safe_nonce is None else safe_nonce
    tx_hash = safe.get_transaction_hash(to, value, data, operation, 0, 0, 0, ZERO_ADDR, ZERO_ADDR, nonce)
    params_hash = compute_safe_call_params_hash(to, value, data, operation)
    digest = compute_safe_tx_auth_digest(
        guard.chain_id,
        guard.guard_address,
        safe.address,
        qv.codehash,
        guard.council_epoch,
        guard.active_roster_root,
        guard.active_policy,
        tx_hash,
        params_hash,
        nonce,
        purpose_tag,
        deadline,
    )
    proof = make_bound_pq_proof(roster_secret, guard.active_roster_root, digest, guard.active_policy, signer_binding)
    guard.authorize_safe_tx_with_pq_quorum(
        safe_tx_hash=tx_hash,
        call_params_hash=params_hash,
        safe_nonce=nonce,
        purpose_tag=purpose_tag,
        deadline=deadline,
        signer_binding=signer_binding,
        pq_quorum_proof=proof,
    )
    return tx_hash, params_hash


class TestKitMSafeErc8569CoaGuard(unittest.TestCase):
    _compiled: tuple[bytes, dict[str, dict[str, str]], str] | None = None

    @classmethod
    def setUpClass(cls) -> None:
        cls._compiled = compile_guard_with_solc()

    def test_01_solc_compile_zero_warnings_eip170_and_zero_forbidden_opcodes(self) -> None:
        assert self._compiled is not None
        runtime_bytes, _, stderr_text = self._compiled
        self.assertEqual(stderr_text, "", f"unexpected solc warnings: {stderr_text}")
        self.assertGreater(len(runtime_bytes), 0)
        self.assertLess(len(runtime_bytes), EIP170_MAX_RUNTIME_BYTES)
        self.assertEqual(find_forbidden_opcodes(runtime_bytes), [])

        # The raised 1M cap applies only to the owner read; the `getTransactionHash` query keeps 500k
        source = CONTRACT_PATH.read_text(encoding="utf-8")
        for name, value, call_args in (
            ("SAFE_HASH_GAS_LIMIT", "500_000", "safeAddr, ptr, add(0x164, padLen), 0x00, 0x20"),
            ("SAFE_OWNERS_GAS_LIMIT", "1_000_000", "safeAddr, 0x00, 0x04, ptr, maxBytes"),
        ):
            self.assertIn(f"uint256 private constant {name} = {value};", source)
            self.assertIn(f"staticcall({name}, {call_args})", source)
            self.assertEqual(source.count(f"staticcall({name},"), 1)

        forge_bin = shutil.which("forge")
        if forge_bin:
            fmt = subprocess.run(
                [forge_bin, "fmt", "--check", CONTRACT_PATH.name],
                cwd=KIT_DIR,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(fmt.returncode, 0, f"forge fmt diff:\n{fmt.stdout}\n{fmt.stderr}")

    def test_02_erc165_ids_selectors_and_zero_collisions(self) -> None:
        assert self._compiled is not None
        runtime_bytes, hashes, _ = self._compiled

        def xor_interface(sigs: dict[str, str]) -> bytes:
            acc = 0
            for hex_sel in sigs.values():
                acc ^= int(hex_sel, 16)
            return acc.to_bytes(4, "big")

        tx_guard_id = xor_interface(hashes["ISafeTransactionGuard"])
        mod_guard_id = xor_interface(hashes["ISafeModuleGuard"])
        coa_gate_id = xor_interface(hashes["ICoaRotationGate"])
        kit_guard_id = xor_interface(hashes["ISafeErc8569CoaGuard"])
        erc8569_sel = bytes.fromhex(hashes["IQuorumVerifier"]["verifyQuorum(bytes32,bytes32,uint256,bytes)"])
        erc8569_bound_sel = bytes.fromhex(
            hashes["IQuorumVerifierBound"]["verifyQuorumBound(bytes32,bytes32,uint256,bytes32,bytes)"]
        )

        self.assertEqual(tx_guard_id, SAFE_TRANSACTION_GUARD_INTERFACE_ID)
        self.assertEqual(tx_guard_id.hex(), "e6d7a83a")
        self.assertEqual(mod_guard_id, SAFE_MODULE_GUARD_INTERFACE_ID)
        self.assertEqual(mod_guard_id.hex(), "58401ed8")
        self.assertEqual(coa_gate_id, COA_ROTATION_GATE_INTERFACE_ID)
        self.assertEqual(kit_guard_id, SAFE_ERC8569_COA_GUARD_INTERFACE_ID)
        self.assertEqual(erc8569_sel, ERC8569_INTERFACE_ID)
        self.assertEqual(erc8569_bound_sel, ERC8569_BOUND_INTERFACE_ID)

        # Verify all supported ERC-165 IDs are embedded in runtime bytecode and have zero collisions
        for iface in (
            ERC165_INTERFACE_ID,
            SAFE_TRANSACTION_GUARD_INTERFACE_ID,
            SAFE_MODULE_GUARD_INTERFACE_ID,
            SAFE_ERC8569_COA_GUARD_INTERFACE_ID,
        ):
            self.assertIn(iface, runtime_bytes)

        all_ids = [
            ERC165_INTERFACE_ID,
            ERC8569_INTERFACE_ID,
            ERC8569_BOUND_INTERFACE_ID,
            COA_ROTATION_GATE_INTERFACE_ID,
            SAFE_TRANSACTION_GUARD_INTERFACE_ID,
            SAFE_MODULE_GUARD_INTERFACE_ID,
            SAFE_ERC8569_COA_GUARD_INTERFACE_ID,
            bytes.fromhex("ffffffff"),
        ]
        self.assertEqual(len(set(all_ids)), len(all_ids))

        guard_fns = hashes["SafeErc8569CoaGuard"]
        self.assertEqual(len(set(guard_fns.values())), len(guard_fns))
        for forbidden_sel in (
            ERC8569_INTERFACE_ID.hex(),
            ERC8569_BOUND_INTERFACE_ID.hex(),
            COA_ROTATION_GATE_INTERFACE_ID.hex(),
            "ffffffff",
        ):
            self.assertNotIn(forbidden_sel, guard_fns.values())

        # Cross-check pure-Python selector4 against solc --hashes for every contract function
        for sig, expected_hex in guard_fns.items():
            self.assertEqual(selector4(sig).hex(), expected_hex, sig)

        # Verify model supports canonical Safe v1.4.1/v1.5.0 IDs and does NOT claim non-canonical 0x945b8148
        guard, _, _, _, _ = make_env()
        self.assertTrue(guard.supports_interface(ERC165_INTERFACE_ID))
        self.assertTrue(guard.supports_interface(SAFE_TRANSACTION_GUARD_INTERFACE_ID))
        self.assertTrue(guard.supports_interface(SAFE_MODULE_GUARD_INTERFACE_ID))
        self.assertTrue(guard.supports_interface(SAFE_ERC8569_COA_GUARD_INTERFACE_ID))
        self.assertFalse(guard.supports_interface(bytes.fromhex("945b8148")))
        self.assertFalse(guard.supports_interface(bytes.fromhex("ffffffff")))

        # Cross-check zero collision with all 20+1 canonical Glaux ecosystem ERC-165 IDs
        canonical_21_other_ids = {
            "0x85d6406c",
            "0x92530424",
            "0x25eef445",
            "0x024ad318",
            "0x19c16d87",
            "0x8a86acf8",
            "0x15666e5c",
            "0x8f219d79",
            "0x7166affa",
            "0x8d92bc44",
            "0x9478da10",
            "0x4aea6317",
            "0xe3f20028",
            "0xa0c73cce",
            "0x0a243125",
            "0xf1adaf1e",
            "0x0473bdfc",
            "0xe5e33301",
        }
        kit_m_new_ids = {
            "0x" + SAFE_TRANSACTION_GUARD_INTERFACE_ID.hex(),
            "0x" + SAFE_MODULE_GUARD_INTERFACE_ID.hex(),
            "0x" + SAFE_ERC8569_COA_GUARD_INTERFACE_ID.hex(),
        }
        self.assertEqual(canonical_21_other_ids & kit_m_new_ids, set())

    def test_03_keccak256_exact_135_byte_padding_and_safe_slots(self) -> None:
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        # 135 bytes triggers single-byte 0x81 combined pad when rate == 136
        h135 = keccak256(b"a" * 135)
        h136 = keccak256(b"a" * 136)
        self.assertEqual(len(h135), 32)
        self.assertEqual(len(h136), 32)
        self.assertNotEqual(h135, h136)
        self.assertEqual(
            h135.hex(),
            "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446",
        )
        self.assertEqual(
            h136.hex(),
            "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e",
        )
        self.assertEqual(
            SAFE_GUARD_STORAGE_SLOT.hex(),
            "4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8",
        )
        self.assertEqual(
            SAFE_MODULE_GUARD_STORAGE_SLOT.hex(),
            "b104e0b93118902c651344349b610029d694cfdec91c589c91ebafbcd0289947",
        )

    def test_04_constructor_rejects_invalid_safe_verifier_coa_and_0xef(self) -> None:
        _, safe, qv, coa, _ = make_env()
        assert coa is not None

        # EIP-7702 0xef0100 delegated EOA rejected as SAFE
        bad_safe = MockSafeTarget(SAFE_ADDR, 1, code=b"\xef\x01\x00" + b"\x11" * 20)
        with self.assertRaises(GuardRevert) as ctx:
            SafeErc8569CoaGuardModel(
                guard_address=GUARD_ADDR,
                chain_id=1,
                timestamp=T0,
                safe=bad_safe,
                quorum_verifier=qv,
                verifier_gas_cap=16_000_000,
                coa_rotation_gate=None,
                coa_gate_gas_cap=0,
                initial_roster_root=ROSTER_0,
                initial_policy=POLICY_0,
            )
        self.assertEqual(ctx.exception.error_name, "Banned0xefTarget")

        # Verifier supporting only 0xcf61b5e4 (missing IQuorumVerifierBound 0x3228f624) rejected
        partial_qv = MockBoundQuorumVerifierTarget(
            QV_ADDR,
            b"\x60\x80_PARTIAL",
            {ROSTER_0: SECRET_0},
            supported_interfaces={ERC165_INTERFACE_ID, ERC8569_INTERFACE_ID},
        )
        with self.assertRaises(GuardRevert) as ctx:
            SafeErc8569CoaGuardModel(
                guard_address=GUARD_ADDR,
                chain_id=1,
                timestamp=T0,
                safe=safe,
                quorum_verifier=partial_qv,
                verifier_gas_cap=16_000_000,
                coa_rotation_gate=None,
                coa_gate_gas_cap=0,
                initial_roster_root=ROSTER_0,
                initial_policy=POLICY_0,
            )
        self.assertEqual(ctx.exception.error_name, "InvalidQuorumVerifier")

        # CoA gate with undeployed predicted address SUCCEEDS in constructor; CoA ops revert until activated
        init_pol0 = build_coa_policy_bytes(ROSTER_0, list(range(12)), 9)
        undeployed_coa = MockCoaRotationGateTarget(
            COA_ADDR,
            b"",
            init_pol0,
            domain_count=12,
            min_blocking=4,
            account=GUARD_ADDR,
        )
        pending_guard = SafeErc8569CoaGuardModel(
            guard_address=GUARD_ADDR,
            chain_id=1,
            timestamp=T0,
            safe=safe,
            quorum_verifier=qv,
            verifier_gas_cap=16_000_000,
            coa_rotation_gate=undeployed_coa,
            coa_gate_gas_cap=5_000_000,
            initial_roster_root=ROSTER_0,
            initial_policy=POLICY_0,
        )
        self.assertFalse(pending_guard.coa_gate_activated)
        with self.assertRaises(GuardRevert) as ctx:
            pending_guard.activate_coa_gate(init_pol0)
        self.assertEqual(ctx.exception.error_name, "InvalidCoaRotationGate")
        with self.assertRaises(GuardRevert) as ctx:
            pending_guard.rotate_pq_council_policy(
                new_roster_root=ROSTER_1,
                new_policy=POLICY_1,
                new_epoch=1,
                nonce=1,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=b"\x01",
                coa_gate_data=b"\x01",
            )
        self.assertEqual(ctx.exception.error_name, "CoaGateNotActivated")
        with self.assertRaises(GuardRevert) as ctx:
            pending_guard.authorize_owner_mutation_with_coa(
                safe_tx_hash=keccak256(b"PRE_ACT"),
                call_params_hash=keccak256(b"PRE_ACT_P"),
                safe_nonce=0,
                new_roster_root=ROSTER_1,
                new_policy=POLICY_1,
                new_epoch=1,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=b"\x01",
                coa_gate_data=b"\x01",
            )
        self.assertEqual(ctx.exception.error_name, "CoaGateNotActivated")

        # CoA gate with non-zero initial epoch rejected at activate_coa_gate
        bad_coa = MockCoaRotationGateTarget(
            COA_ADDR,
            b"\x60\x80_COA",
            init_pol0,
            domain_count=12,
            min_blocking=4,
            epoch_val=1,
            account=GUARD_ADDR,
        )
        g_bad_ep = SafeErc8569CoaGuardModel(
            guard_address=GUARD_ADDR,
            chain_id=1,
            timestamp=T0,
            safe=safe,
            quorum_verifier=qv,
            verifier_gas_cap=16_000_000,
            coa_rotation_gate=bad_coa,
            coa_gate_gas_cap=5_000_000,
            initial_roster_root=ROSTER_0,
            initial_policy=POLICY_0,
        )
        with self.assertRaises(GuardRevert) as ctx:
            g_bad_ep.activate_coa_gate(init_pol0)
        self.assertEqual(ctx.exception.error_name, "InvalidCoaRotationGate")

        # CoA gate with account != address(guard) (e.g. bound to SAFE classical ECDSA!) rejected
        wrong_acc_coa = MockCoaRotationGateTarget(
            COA_ADDR,
            b"\x60\x80_COA",
            init_pol0,
            domain_count=12,
            min_blocking=4,
            account=SAFE_ADDR,
        )
        g_wrong_acc = SafeErc8569CoaGuardModel(
            guard_address=GUARD_ADDR,
            chain_id=1,
            timestamp=T0,
            safe=safe,
            quorum_verifier=qv,
            verifier_gas_cap=16_000_000,
            coa_rotation_gate=wrong_acc_coa,
            coa_gate_gas_cap=5_000_000,
            initial_roster_root=ROSTER_0,
            initial_policy=POLICY_0,
        )
        with self.assertRaises(GuardRevert) as ctx:
            g_wrong_acc.activate_coa_gate(init_pol0)
        self.assertEqual(ctx.exception.error_name, "InvalidCoaRotationGate")

        # CoA gate whose initial_policy threshold/seats disagrees with initial_coa_policy rejected
        valid_coa = MockCoaRotationGateTarget(
            COA_ADDR,
            b"\x60\x80_COA",
            init_pol0,
            domain_count=12,
            min_blocking=4,
            account=GUARD_ADDR,
        )
        g_mismatch = SafeErc8569CoaGuardModel(
            guard_address=GUARD_ADDR,
            chain_id=1,
            timestamp=T0,
            safe=safe,
            quorum_verifier=qv,
            verifier_gas_cap=16_000_000,
            coa_rotation_gate=valid_coa,
            coa_gate_gas_cap=5_000_000,
            initial_roster_root=ROSTER_0,
            initial_policy=(1 << 16) | 12,
        )
        with self.assertRaises(GuardRevert) as ctx:
            g_mismatch.activate_coa_gate(init_pol0)
        self.assertEqual(ctx.exception.error_name, "CoaPolicyConfigMismatch")

        # CoA gate whose policy verifier is an EIP-7702 0xef0100 target rejected
        ef_ver_coa = MockCoaRotationGateTarget(
            COA_ADDR,
            b"\x60\x80_COA",
            init_pol0,
            domain_count=12,
            min_blocking=4,
            account=GUARD_ADDR,
            verifier_code=b"\xef\x01\x00" + b"\x22" * 20,
        )
        g_ef_ver = SafeErc8569CoaGuardModel(
            guard_address=GUARD_ADDR,
            chain_id=1,
            timestamp=T0,
            safe=safe,
            quorum_verifier=qv,
            verifier_gas_cap=16_000_000,
            coa_rotation_gate=ef_ver_coa,
            coa_gate_gas_cap=5_000_000,
            initial_roster_root=ROSTER_0,
            initial_policy=POLICY_0,
        )
        with self.assertRaises(GuardRevert) as ctx:
            g_ef_ver.activate_coa_gate(init_pol0)
        self.assertEqual(ctx.exception.error_name, "Banned0xefTarget")

        # CoA gate lying about ERC-165 0xffffffff rejected
        lying_erc165_coa = MockCoaRotationGateTarget(
            COA_ADDR,
            b"\x60\x80_COA",
            init_pol0,
            domain_count=12,
            min_blocking=4,
            account=GUARD_ADDR,
            supported_interfaces={ERC165_INTERFACE_ID, COA_ROTATION_GATE_INTERFACE_ID, bytes.fromhex("ffffffff")},
        )
        g_lying = SafeErc8569CoaGuardModel(
            guard_address=GUARD_ADDR,
            chain_id=1,
            timestamp=T0,
            safe=safe,
            quorum_verifier=qv,
            verifier_gas_cap=16_000_000,
            coa_rotation_gate=lying_erc165_coa,
            coa_gate_gas_cap=5_000_000,
            initial_roster_root=ROSTER_0,
            initial_policy=POLICY_0,
        )
        with self.assertRaises(GuardRevert) as ctx:
            g_lying.activate_coa_gate(init_pol0)
        self.assertEqual(ctx.exception.error_name, "InvalidCoaRotationGate")

        # Valid one-shot activation succeeds, and second activation reverts CoaGateAlreadyActivated
        g_ok = SafeErc8569CoaGuardModel(
            guard_address=GUARD_ADDR,
            chain_id=1,
            timestamp=T0,
            safe=safe,
            quorum_verifier=qv,
            verifier_gas_cap=16_000_000,
            coa_rotation_gate=valid_coa,
            coa_gate_gas_cap=5_000_000,
            initial_roster_root=ROSTER_0,
            initial_policy=POLICY_0,
        )
        g_ok.activate_coa_gate(init_pol0)
        self.assertTrue(g_ok.coa_gate_activated)
        with self.assertRaises(GuardRevert) as ctx:
            g_ok.activate_coa_gate(init_pol0)
        self.assertEqual(ctx.exception.error_name, "CoaGateAlreadyActivated")

        # Non-zero coaGateGasCap when coaRotationGate is None rejected
        with self.assertRaises(GuardRevert) as ctx:
            SafeErc8569CoaGuardModel(
                guard_address=GUARD_ADDR,
                chain_id=1,
                timestamp=T0,
                safe=safe,
                quorum_verifier=qv,
                verifier_gas_cap=16_000_000,
                coa_rotation_gate=None,
                coa_gate_gas_cap=100_000,
                initial_roster_root=ROSTER_0,
                initial_policy=POLICY_0,
            )
        self.assertEqual(ctx.exception.error_name, "InvalidGasCap")

        # Zero coaGateGasCap when coaRotationGate is set rejected
        with self.assertRaises(GuardRevert) as ctx:
            SafeErc8569CoaGuardModel(
                guard_address=GUARD_ADDR,
                chain_id=1,
                timestamp=T0,
                safe=safe,
                quorum_verifier=qv,
                verifier_gas_cap=16_000_000,
                coa_rotation_gate=valid_coa,
                coa_gate_gas_cap=0,
                initial_roster_root=ROSTER_0,
                initial_policy=POLICY_0,
            )
        self.assertEqual(ctx.exception.error_name, "InvalidGasCap")

    def test_05_classical_setguard_zero_and_guard_swap_blocked(self) -> None:
        guard, safe, qv, _, _ = make_env()
        for cd in (
            encode_safe_set_guard(ZERO_ADDR),
            encode_safe_set_guard(ATTACKER_ADDR),
            encode_safe_set_module_guard(ZERO_ADDR),
        ):
            self.assertEqual(guard.classify_safe_operation(SAFE_ADDR, cd, 0), OP_GUARD_MIGRATION)
            with self.assertRaises(GuardRevert) as ctx:
                safe.exec_transaction(guard, SAFE_ADDR, 0, cd, operation=0)
            self.assertEqual(ctx.exception.error_name, "PqAuthorizationRequired")
            self.assertEqual(safe.guard_addr, GUARD_ADDR)

        # Even a PURPOSE_SAFE_EXEC PQ ticket cannot authorize setGuard(0)
        cd = encode_safe_set_guard(ZERO_ADDR)
        sign_and_authorize_safe_tx(
            guard, safe, qv, to=SAFE_ADDR, value=0, data=cd, operation=0, purpose_tag=PURPOSE_SAFE_EXEC
        )
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(guard, SAFE_ADDR, 0, cd, operation=0)
        self.assertEqual(ctx.exception.error_name, "PqTicketPurposeMismatch")
        self.assertEqual(safe.guard_addr, GUARD_ADDR)

        # Once the rejected PURPOSE_SAFE_EXEC ticket expires, even a PURPOSE_GUARD_MIGRATION ticket
        # CANNOT detach the guard to address(0) or an EOA
        for bad_target in (ZERO_ADDR, ATTACKER_ADDR):
            guard.timestamp += 700
            bad_cd = encode_safe_set_guard(bad_target)
            sign_and_authorize_safe_tx(
                guard,
                safe,
                qv,
                to=SAFE_ADDR,
                value=0,
                data=bad_cd,
                operation=0,
                purpose_tag=PURPOSE_GUARD_MIGRATION,
                deadline=guard.timestamp + 600,
            )
            with self.assertRaises(GuardRevert) as ctx:
                safe.exec_transaction(guard, SAFE_ADDR, 0, bad_cd, operation=0)
            self.assertEqual(ctx.exception.error_name, "InvalidMigrationTarget")
            self.assertEqual(safe.guard_addr, GUARD_ADDR)

    def test_06_authorized_guard_migration_succeeds_with_dedicated_purpose(self) -> None:
        guard, safe, qv, _, _ = make_env()
        cd = encode_safe_set_guard(NEW_GUARD_ADDR)
        tx_hash, _ = sign_and_authorize_safe_tx(
            guard, safe, qv, to=SAFE_ADDR, value=0, data=cd, operation=0, purpose_tag=PURPOSE_GUARD_MIGRATION
        )
        self.assertTrue(guard.is_safe_tx_authorized(tx_hash))
        safe.exec_transaction(guard, SAFE_ADDR, 0, cd, operation=0)
        self.assertEqual(safe.guard_addr, NEW_GUARD_ADDR)
        self.assertFalse(guard.is_safe_tx_authorized(tx_hash))
        self.assertIn(tx_hash, guard.consumed_tx_hashes)

    def test_07_delegatecall_hijack_and_silent_guard_slot_tampering_blocked(self) -> None:
        guard, safe, qv, _, _ = make_env(safe_version="1.5.0", attach_module_guard=True)

        # Classical DelegateCall blocked
        self.assertEqual(guard.classify_safe_operation(TARGET_ADDR, b"\x01\x02\x03\x04", 1), OP_HIGH_IMPACT)
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(guard, TARGET_ADDR, 0, b"\x01\x02\x03\x04", operation=1)
        self.assertEqual(ctx.exception.error_name, "PqAuthorizationRequired")

        # PQ-authorized PURPOSE_SAFE_EXEC DelegateCall (e.g. MultiSend) that silently clears GUARD_STORAGE_SLOT
        # MUST be caught in checkAfterExecution and atomically rolled back
        sign_and_authorize_safe_tx(
            guard,
            safe,
            qv,
            to=TARGET_ADDR,
            value=0,
            data=b"\x01\x02\x03\x04",
            operation=1,
            purpose_tag=PURPOSE_SAFE_EXEC,
        )

        def sneak_clear_guard(s: MockSafeTarget) -> bool:
            s.guard_addr = ZERO_ADDR
            return True

        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(
                guard, TARGET_ADDR, 0, b"\x01\x02\x03\x04", operation=1, inner_effect=sneak_clear_guard
            )
        self.assertEqual(ctx.exception.error_name, "GuardTamperingDetected")
        self.assertEqual(safe.guard_addr, GUARD_ADDR)

        # Sneak clearing MODULE_GUARD_STORAGE_SLOT on Safe v1.5.0 also caught
        # (reusing unconsumed ticket after rollback)!
        def sneak_clear_mod_guard(s: MockSafeTarget) -> bool:
            s.module_guard_addr = ZERO_ADDR
            return True

        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(
                guard, TARGET_ADDR, 0, b"\x01\x02\x03\x04", operation=1, inner_effect=sneak_clear_mod_guard
            )
        self.assertEqual(ctx.exception.error_name, "GuardTamperingDetected")
        self.assertEqual(safe.module_guard_addr, GUARD_ADDR)

        # Sneak overwriting SafeProxy slot 0 (`singleton`) while leaving guard slots intact ALSO caught!
        def sneak_hijack_singleton(s: MockSafeTarget) -> bool:
            s.singleton_addr = ATTACKER_ADDR
            return True

        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(
                guard, TARGET_ADDR, 0, b"\x01\x02\x03\x04", operation=1, inner_effect=sneak_hijack_singleton
            )
        self.assertEqual(ctx.exception.error_name, "GuardTamperingDetected")

        # Sneak mutating Safe owners or threshold via MultiSend DELEGATECALL under PURPOSE_SAFE_EXEC
        # (attempting to bypass ICoaRotationGate!) MUST revert UnauthorizedOwnerOrThresholdMutation!
        def sneak_multisend_owner_swap(s: MockSafeTarget) -> bool:
            s.owners[0] = ATTACKER_ADDR
            return True

        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(
                guard, TARGET_ADDR, 0, b"\x01\x02\x03\x04", operation=1, inner_effect=sneak_multisend_owner_swap
            )
        self.assertEqual(ctx.exception.error_name, "UnauthorizedOwnerOrThresholdMutation")
        self.assertNotIn(ATTACKER_ADDR, safe.owners)

        def sneak_multisend_threshold_drop(s: MockSafeTarget) -> bool:
            s.threshold = 1
            return True

        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(
                guard, TARGET_ADDR, 0, b"\x01\x02\x03\x04", operation=1, inner_effect=sneak_multisend_threshold_drop
            )
        self.assertEqual(ctx.exception.error_name, "UnauthorizedOwnerOrThresholdMutation")
        self.assertEqual(safe.threshold, 9)

        # Positive baseline: clean DelegateCall with the same PURPOSE_SAFE_EXEC ticket
        # succeeds when slots/owners stay intact
        safe.exec_transaction(guard, TARGET_ADDR, 0, b"\x01\x02\x03\x04", operation=1)
        self.assertEqual(safe.nonce, 1)

    def test_08_high_impact_self_calls_and_unknown_self_fallback_blocked(self) -> None:
        guard, safe, _, _, _ = make_env()
        for cd in (
            encode_safe_enable_module(ATTACKER_ADDR),
            encode_safe_set_fallback_handler(ATTACKER_ADDR),
            b"\xaa",  # short 1-byte self-call
            b"\x12\x34\x56\x78",  # unknown self-call selector
        ):
            self.assertEqual(guard.classify_safe_operation(SAFE_ADDR, cd, 0), OP_HIGH_IMPACT)
            with self.assertRaises(GuardRevert) as ctx:
                safe.exec_transaction(guard, SAFE_ADDR, 0, cd, operation=0)
            self.assertEqual(ctx.exception.error_name, "PqAuthorizationRequired")

        # Calling the guard contract itself OR the pinned CoA rotation gate directly is OP_HIGH_IMPACT
        self.assertEqual(guard.classify_safe_operation(GUARD_ADDR, b"", 0), OP_HIGH_IMPACT)
        self.assertEqual(guard.classify_safe_operation(COA_ADDR, b"", 0), OP_HIGH_IMPACT)
        # Invalid operation enum value (> 1) rejected fail-closed
        with self.assertRaises(GuardRevert) as ctx:
            guard.classify_safe_operation(TARGET_ADDR, b"", 2)
        self.assertEqual(ctx.exception.error_name, "InvalidOperation")

    def test_09_owner_mutation_coa_consolidation_blocked_and_preserving_swap_passes(self) -> None:
        guard, safe, qv, coa, pol0 = make_env(with_coa=True)
        assert coa is not None
        cd = encode_safe_add_owner(ATTACKER_ADDR, 9)
        self.assertEqual(guard.classify_safe_operation(SAFE_ADDR, cd, 0), OP_OWNER_MUTATION)

        # Standard authorizeSafeTxWithPqQuorum MUST reject PURPOSE_OWNER_ROTATION when CoA gate is active
        with self.assertRaises(GuardRevert) as ctx:
            sign_and_authorize_safe_tx(
                guard, safe, qv, to=SAFE_ADDR, value=0, data=cd, operation=0, purpose_tag=PURPOSE_OWNER_ROTATION
            )
        self.assertEqual(ctx.exception.error_name, "CoaGateRequiredForOwnerMutation")

        # Consolidation attack (3 seats collapsed into domain 0 on 9-of-12) blocked by CoA gate
        witness = encode_coa_auth_witness(T0 + 600)
        tx_hash = safe.get_transaction_hash(SAFE_ADDR, 0, cd, 0, 0, 0, 0, ZERO_ADDR, ZERO_ADDR, safe.nonce)
        params_hash = compute_safe_call_params_hash(SAFE_ADDR, 0, cd, 0)
        bad_pol = build_coa_policy_bytes(ROSTER_1, [0, 0, 0] + list(range(3, 12)), 9)
        bad_coa_data = abi_encode_three_bytes(pol0, bad_pol, witness)
        bad_digest = compute_owner_mutation_coa_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            tx_hash,
            params_hash,
            safe.nonce,
            ROSTER_1,
            POLICY_1,
            1,
            T0 + 600,
            keccak256(bad_coa_data),
        )
        bad_proof = make_bound_pq_proof(SECRET_0, ROSTER_0, bad_digest, POLICY_0, SIGNER_BINDING_A)
        with self.assertRaises(GuardRevert) as ctx:
            guard.authorize_owner_mutation_with_coa(
                safe_tx_hash=tx_hash,
                call_params_hash=params_hash,
                safe_nonce=safe.nonce,
                new_roster_root=ROSTER_1,
                new_policy=POLICY_1,
                new_epoch=1,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=bad_proof,
                coa_gate_data=bad_coa_data,
            )
        self.assertEqual(ctx.exception.error_name, "AuthorityConcentrationDetected")
        self.assertEqual(guard.council_epoch, 0)
        self.assertEqual(guard.active_roster_root, ROSTER_0)

        # Threshold smuggling (passing 9-of-12 CoA policy bytes while passing 1-of-12 new_policy!) blocked
        good_pol = build_coa_policy_bytes(ROSTER_1, list(range(12)), 9)
        good_coa_data = abi_encode_three_bytes(pol0, good_pol, witness)
        smuggle_policy = (1 << 16) | 12
        smuggle_digest = compute_owner_mutation_coa_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            tx_hash,
            params_hash,
            safe.nonce,
            ROSTER_1,
            smuggle_policy,
            1,
            T0 + 600,
            keccak256(good_coa_data),
        )
        smuggle_proof = make_bound_pq_proof(SECRET_0, ROSTER_0, smuggle_digest, POLICY_0, SIGNER_BINDING_A)
        with self.assertRaises(GuardRevert) as ctx:
            guard.authorize_owner_mutation_with_coa(
                safe_tx_hash=tx_hash,
                call_params_hash=params_hash,
                safe_nonce=safe.nonce,
                new_roster_root=ROSTER_1,
                new_policy=smuggle_policy,
                new_epoch=1,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=smuggle_proof,
                coa_gate_data=good_coa_data,
            )
        self.assertEqual(ctx.exception.error_name, "CoaPolicyConfigMismatch")

        # Direct external call to coa.migrate outside guard MUST revert Unauthorized (blocks epoch-desync DoS!)
        self.assertEqual(guard.is_valid_signature(keccak256(b"ANY")), ERC1271_INVALID_VALUE)
        with self.assertRaises(GuardRevert) as ctx:
            coa.migrate(pol0, good_pol, witness)
        self.assertEqual(ctx.exception.error_name, "Unauthorized")
        self.assertEqual(coa.epoch_val, 0)

        # Valid 1-for-1 CoA-preserving rotation advances epoch and lets Safe execute owner mutation
        good_digest = compute_owner_mutation_coa_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            tx_hash,
            params_hash,
            safe.nonce,
            ROSTER_1,
            POLICY_1,
            1,
            T0 + 600,
            keccak256(good_coa_data),
        )
        good_proof = make_bound_pq_proof(SECRET_0, ROSTER_0, good_digest, POLICY_0, SIGNER_BINDING_A)
        guard.authorize_owner_mutation_with_coa(
            safe_tx_hash=tx_hash,
            call_params_hash=params_hash,
            safe_nonce=safe.nonce,
            new_roster_root=ROSTER_1,
            new_policy=POLICY_1,
            new_epoch=1,
            deadline=T0 + 600,
            signer_binding=SIGNER_BINDING_A,
            pq_quorum_proof=good_proof,
            coa_gate_data=good_coa_data,
        )
        self.assertEqual(guard.council_epoch, 1)
        self.assertEqual(guard.active_roster_root, ROSTER_1)
        safe.exec_transaction(guard, SAFE_ADDR, 0, cd, operation=0)
        self.assertIn(tx_hash, guard.consumed_tx_hashes)

    def test_10_coa_gate_incumbent_mismatch_epoch_drift_codehash_and_0xef_blocked(self) -> None:
        guard, _, qv, coa, pol0 = make_env(with_coa=True)
        assert coa is not None
        witness = encode_coa_auth_witness(T0 + 600)
        good_pol = build_coa_policy_bytes(ROSTER_1, list(range(12)), 9)
        _, ctrl_canonical, rr_canonical, seats_canonical, thr_canonical = decode_coa_policy_bytes(good_pol)
        self.assertEqual(ctrl_canonical, keccak256(abi_encode_single_bytes(bytes(seats_canonical))))
        self.assertEqual(rr_canonical, ROSTER_1)
        self.assertEqual(thr_canonical, 9)

        # Forged controlDomainsRoot in newPolicyBytes[32:64] rejected by canonical root check
        forged_ctrl_pol = build_coa_policy_bytes(
            ROSTER_1, list(range(12)), 9, control_domains_root_override=keccak256(b"FORGED_CTRL")
        )
        forged_data = abi_encode_three_bytes(pol0, forged_ctrl_pol, witness)
        digest_f = compute_rotate_council_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            1,
            ROSTER_1,
            POLICY_1,
            99,
            T0 + 600,
            keccak256(forged_data),
        )
        proof_f = make_bound_pq_proof(SECRET_0, ROSTER_0, digest_f, POLICY_0, SIGNER_BINDING_A)
        with self.assertRaises(GuardRevert) as ctx:
            guard.rotate_pq_council_policy(
                new_roster_root=ROSTER_1,
                new_policy=POLICY_1,
                new_epoch=1,
                nonce=99,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=proof_f,
                coa_gate_data=forged_data,
            )
        self.assertEqual(ctx.exception.error_name, "CoaPolicyInvalidRoots")

        # Wrong incumbent rosterRoot in oldPolicy[64:96]
        fake_old = build_coa_policy_bytes(keccak256(b"WRONG_OLD"), list(range(12)), 9)
        bad_data = abi_encode_three_bytes(fake_old, good_pol, witness)
        digest = compute_rotate_council_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            1,
            ROSTER_1,
            POLICY_1,
            1,
            T0 + 600,
            keccak256(bad_data),
        )
        proof = make_bound_pq_proof(SECRET_0, ROSTER_0, digest, POLICY_0, SIGNER_BINDING_A)
        with self.assertRaises(GuardRevert) as ctx:
            guard.rotate_pq_council_policy(
                new_roster_root=ROSTER_1,
                new_policy=POLICY_1,
                new_epoch=1,
                nonce=1,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=proof,
                coa_gate_data=bad_data,
            )
        self.assertEqual(ctx.exception.error_name, "CoaPolicyRosterMismatch")

        # Post-call code mutation to 0xef0100 caught & rolled back
        coa_data = abi_encode_three_bytes(pol0, good_pol, witness)
        coa.mutate_code_on_migrate = b"\xef\x01\x00" + b"\x99" * 20
        digest2 = compute_rotate_council_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            1,
            ROSTER_1,
            POLICY_1,
            2,
            T0 + 600,
            keccak256(coa_data),
        )
        proof2 = make_bound_pq_proof(SECRET_0, ROSTER_0, digest2, POLICY_0, SIGNER_BINDING_A)
        with self.assertRaises(GuardRevert) as ctx:
            guard.rotate_pq_council_policy(
                new_roster_root=ROSTER_1,
                new_policy=POLICY_1,
                new_epoch=1,
                nonce=2,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=proof2,
                coa_gate_data=coa_data,
            )
        self.assertEqual(ctx.exception.error_name, "CoaGateCodehashMismatch")
        self.assertEqual(guard.council_epoch, 0)

        # Post-call controlDomainsRoot tamper caught
        guard2, _, qv2, coa2, pol0_2 = make_env(with_coa=True)
        assert coa2 is not None
        coa2.tamper_post_control_root = keccak256(b"TAMPERED_CTRL_ROOT")
        coa_data2 = abi_encode_three_bytes(pol0_2, good_pol, witness)
        digest3 = compute_rotate_council_digest(
            guard2.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv2.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            1,
            ROSTER_1,
            POLICY_1,
            3,
            T0 + 600,
            keccak256(coa_data2),
        )
        proof3 = make_bound_pq_proof(SECRET_0, ROSTER_0, digest3, POLICY_0, SIGNER_BINDING_A)
        with self.assertRaises(GuardRevert) as ctx:
            guard2.rotate_pq_council_policy(
                new_roster_root=ROSTER_1,
                new_policy=POLICY_1,
                new_epoch=1,
                nonce=3,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=proof3,
                coa_gate_data=coa_data2,
            )
        self.assertEqual(ctx.exception.error_name, "CoaGateMigrationCheckFailed")

    def test_11_enable_pq_required_mode_irreversible_one_way_latch(self) -> None:
        guard, safe, qv, _, _ = make_env()
        self.assertFalse(guard.pq_required_mode)
        self.assertEqual(guard.classify_safe_operation(TARGET_ADDR, b"", 0), OP_STANDARD)
        safe.exec_transaction(guard, TARGET_ADDR, 100, b"", operation=0)

        digest = compute_enable_pq_required_digest(
            guard.chain_id, GUARD_ADDR, SAFE_ADDR, qv.codehash, 0, ROSTER_0, POLICY_0, 7, T0 + 600
        )
        proof = make_bound_pq_proof(SECRET_0, ROSTER_0, digest, POLICY_0, SIGNER_BINDING_A)
        guard.enable_pq_required_mode(
            nonce=7, deadline=T0 + 600, signer_binding=SIGNER_BINDING_A, pq_quorum_proof=proof
        )
        self.assertTrue(guard.pq_required_mode)
        self.assertEqual(guard.classify_safe_operation(TARGET_ADDR, b"", 0), OP_PQ_REQUIRED_ALL)

        # Standard external ETH transfer now blocked without PQ ticket
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(guard, TARGET_ADDR, 100, b"", operation=0)
        self.assertEqual(ctx.exception.error_name, "PqAuthorizationRequired")

        # Re-enabling reverts even with a fresh valid nonce=8 proof (order-independent!)
        digest8 = compute_enable_pq_required_digest(
            guard.chain_id, GUARD_ADDR, SAFE_ADDR, qv.codehash, 0, ROSTER_0, POLICY_0, 8, T0 + 600
        )
        proof8 = make_bound_pq_proof(SECRET_0, ROSTER_0, digest8, POLICY_0, SIGNER_BINDING_A)
        with self.assertRaises(GuardRevert) as ctx:
            guard.enable_pq_required_mode(
                nonce=8, deadline=T0 + 600, signer_binding=SIGNER_BINDING_A, pq_quorum_proof=proof8
            )
        self.assertEqual(ctx.exception.error_name, "PqRequiredModeAlreadyEnabled")

        # Post-Q-Day guard migration to an unlatched successor guard MUST revert PqRequiredModeDowngradeForbidden
        mig_cd = encode_safe_set_guard(NEW_GUARD_ADDR)
        sign_and_authorize_safe_tx(
            guard, safe, qv, to=SAFE_ADDR, value=0, data=mig_cd, operation=0, purpose_tag=PURPOSE_GUARD_MIGRATION
        )
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(guard, SAFE_ADDR, 0, mig_cd, operation=0)
        self.assertEqual(ctx.exception.error_name, "PqRequiredModeDowngradeForbidden")
        self.assertEqual(safe.guard_addr, GUARD_ADDR)

        # PQ-authorized standard transfer succeeds
        sign_and_authorize_safe_tx(
            guard, safe, qv, to=TARGET_ADDR, value=100, data=b"", operation=0, purpose_tag=PURPOSE_SAFE_EXEC
        )
        safe.exec_transaction(guard, TARGET_ADDR, 100, b"", operation=0)

        # Post-Q-Day guard migration to an already-latched v2 guard SUCCEEDS
        latched_guard_addr = "0x8989898989898989898989898989898989898989"
        safe.register_external_contract(
            latched_guard_addr,
            supported_interfaces={ERC165_INTERFACE_ID, SAFE_TRANSACTION_GUARD_INTERFACE_ID},
            pq_required_mode=True,
        )
        mig_ok_cd = encode_safe_set_guard(latched_guard_addr)
        sign_and_authorize_safe_tx(
            guard, safe, qv, to=SAFE_ADDR, value=0, data=mig_ok_cd, operation=0, purpose_tag=PURPOSE_GUARD_MIGRATION
        )
        safe.exec_transaction(guard, SAFE_ADDR, 0, mig_ok_cd, operation=0)
        self.assertEqual(safe.guard_addr, latched_guard_addr)

    def test_12_ticket_replay_consumed_txhash_and_action_digest_replay_blocked(self) -> None:
        guard, safe, qv, _, _ = make_env()
        cd = encode_safe_enable_module(TARGET_ADDR)
        sign_and_authorize_safe_tx(
            guard, safe, qv, to=SAFE_ADDR, value=0, data=cd, operation=0, purpose_tag=PURPOSE_SAFE_EXEC
        )
        safe.exec_transaction(guard, SAFE_ADDR, 0, cd, operation=0)

        # Re-authorizing a consumed txHash fails even with fresh deadline
        with self.assertRaises(GuardRevert) as ctx:
            sign_and_authorize_safe_tx(
                guard,
                safe,
                qv,
                to=SAFE_ADDR,
                value=0,
                data=cd,
                operation=0,
                purpose_tag=PURPOSE_SAFE_EXEC,
                safe_nonce=0,
                deadline=T0 + 1200,
            )
        self.assertEqual(ctx.exception.error_name, "TxHashAlreadyConsumed")

        # Replaying an active ticket slot before expiry fails
        cd2 = encode_safe_enable_module(NEW_GUARD_ADDR)
        sign_and_authorize_safe_tx(
            guard, safe, qv, to=SAFE_ADDR, value=0, data=cd2, operation=0, purpose_tag=PURPOSE_SAFE_EXEC
        )
        with self.assertRaises(GuardRevert) as ctx:
            sign_and_authorize_safe_tx(
                guard,
                safe,
                qv,
                to=SAFE_ADDR,
                value=0,
                data=cd2,
                operation=0,
                purpose_tag=PURPOSE_SAFE_EXEC,
                deadline=T0 + 900,
            )
        self.assertEqual(ctx.exception.error_name, "TicketAlreadyActive")

        # Control-plane nonce reuse on rotatePqCouncilPolicy MUST revert NonceAlreadyUsed
        g_rot, _, qv_rot, _, _ = make_env(with_coa=False)
        rot_d1 = compute_rotate_council_digest(
            g_rot.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv_rot.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            1,
            ROSTER_1,
            POLICY_1,
            42,
            T0 + 600,
            keccak256(b""),
        )
        rot_p1 = make_bound_pq_proof(SECRET_0, ROSTER_0, rot_d1, POLICY_0, SIGNER_BINDING_A)
        g_rot.rotate_pq_council_policy(
            new_roster_root=ROSTER_1,
            new_policy=POLICY_1,
            new_epoch=1,
            nonce=42,
            deadline=T0 + 600,
            signer_binding=SIGNER_BINDING_A,
            pq_quorum_proof=rot_p1,
        )
        rot_d2 = compute_rotate_council_digest(
            g_rot.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv_rot.codehash,
            1,
            ROSTER_1,
            POLICY_1,
            2,
            ROSTER_0,
            POLICY_0,
            42,
            T0 + 600,
            keccak256(b""),
        )
        rot_p2 = make_bound_pq_proof(SECRET_1, ROSTER_1, rot_d2, POLICY_1, SIGNER_BINDING_A)
        with self.assertRaises(GuardRevert) as ctx:
            g_rot.rotate_pq_council_policy(
                new_roster_root=ROSTER_0,
                new_policy=POLICY_0,
                new_epoch=2,
                nonce=42,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=rot_p2,
            )
        self.assertEqual(ctx.exception.error_name, "NonceAlreadyUsed")

    def test_13_cross_chain_cross_guard_cross_safe_and_verifier_codehash_isolation(self) -> None:
        guard_a, safe_a, qv_a, _, _ = make_env(chain_id=42161, guard_addr=GUARD_ADDR, safe_addr=SAFE_ADDR)
        guard_b, safe_b, qv_b, _, _ = make_env(chain_id=10, guard_addr=GUARD_ADDR, safe_addr=SAFE_ADDR)
        guard_c, safe_c, qv_c, _, _ = make_env(chain_id=42161, guard_addr=ALT_GUARD_ADDR, safe_addr=SAFE_ADDR)
        guard_d, safe_d, qv_d, _, _ = make_env(chain_id=42161, guard_addr=GUARD_ADDR, safe_addr=ALT_SAFE_ADDR)

        alt_qv = MockBoundQuorumVerifierTarget(
            QV_ADDR,
            b"\x60\x80\x60\x40\x52_ERC8569_BOUND_ALT_CODEHASH",
            {ROSTER_0: SECRET_0, ROSTER_1: SECRET_1},
        )
        safe_e = MockSafeTarget(address=SAFE_ADDR, chain_id=42161, threshold=9)
        guard_e = SafeErc8569CoaGuardModel(
            guard_address=GUARD_ADDR,
            chain_id=42161,
            timestamp=T0,
            safe=safe_e,
            quorum_verifier=alt_qv,
            verifier_gas_cap=16_000_000,
            coa_rotation_gate=None,
            coa_gate_gas_cap=0,
            initial_roster_root=ROSTER_0,
            initial_policy=POLICY_0,
        )
        safe_e.attach_guard(guard_e)

        d_a = compute_domain_tuple_hash(42161, GUARD_ADDR, SAFE_ADDR, qv_a.codehash, PURPOSE_SAFE_EXEC, 0)
        d_b = compute_domain_tuple_hash(10, GUARD_ADDR, SAFE_ADDR, qv_b.codehash, PURPOSE_SAFE_EXEC, 0)
        d_c = compute_domain_tuple_hash(42161, ALT_GUARD_ADDR, SAFE_ADDR, qv_a.codehash, PURPOSE_SAFE_EXEC, 0)
        d_d = compute_domain_tuple_hash(42161, GUARD_ADDR, ALT_SAFE_ADDR, qv_a.codehash, PURPOSE_SAFE_EXEC, 0)
        d_e = compute_domain_tuple_hash(42161, GUARD_ADDR, SAFE_ADDR, alt_qv.codehash, PURPOSE_SAFE_EXEC, 0)
        d_f = compute_domain_tuple_hash(42161, GUARD_ADDR, SAFE_ADDR, qv_a.codehash, PURPOSE_GUARD_MIGRATION, 0)
        self.assertEqual(len({d_a, d_b, d_c, d_d, d_e, d_f}), 6)

        cd = encode_safe_enable_module(TARGET_ADDR)
        tx_hash_a = safe_a.get_transaction_hash(SAFE_ADDR, 0, cd, 0, 0, 0, 0, ZERO_ADDR, ZERO_ADDR, 0)
        params_hash = compute_safe_call_params_hash(SAFE_ADDR, 0, cd, 0)
        digest_a = compute_safe_tx_auth_digest(
            guard_a.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv_a.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            tx_hash_a,
            params_hash,
            0,
            PURPOSE_SAFE_EXEC,
            T0 + 600,
        )
        proof_a = make_bound_pq_proof(SECRET_0, ROSTER_0, digest_a, POLICY_0, SIGNER_BINDING_A)

        # Positive baseline: proof_a MUST succeed on guard_a (prevents ablation-blind negative assertions!)
        guard_a.authorize_safe_tx_with_pq_quorum(
            safe_tx_hash=tx_hash_a,
            call_params_hash=params_hash,
            safe_nonce=0,
            purpose_tag=PURPOSE_SAFE_EXEC,
            deadline=T0 + 600,
            signer_binding=SIGNER_BINDING_A,
            pq_quorum_proof=proof_a,
        )
        self.assertTrue(guard_a.is_safe_tx_authorized(tx_hash_a))

        # Negative cross-domain checks + independent positive baseline on each distinct domain
        for target_guard, target_safe, target_qv in (
            (guard_b, safe_b, qv_b),
            (guard_c, safe_c, qv_c),
            (guard_d, safe_d, qv_d),
            (guard_e, safe_e, alt_qv),
        ):
            with self.assertRaises(GuardRevert) as ctx:
                target_guard.authorize_safe_tx_with_pq_quorum(
                    safe_tx_hash=tx_hash_a,
                    call_params_hash=params_hash,
                    safe_nonce=0,
                    purpose_tag=PURPOSE_SAFE_EXEC,
                    deadline=T0 + 600,
                    signer_binding=SIGNER_BINDING_A,
                    pq_quorum_proof=proof_a,
                )
            self.assertEqual(ctx.exception.error_name, "InvalidQuorumProof")

            own_params = compute_safe_call_params_hash(target_safe.address, 0, cd, 0)
            own_digest = compute_safe_tx_auth_digest(
                target_guard.chain_id,
                target_guard.guard_address,
                target_safe.address,
                target_qv.codehash,
                0,
                ROSTER_0,
                POLICY_0,
                tx_hash_a,
                own_params,
                0,
                PURPOSE_SAFE_EXEC,
                T0 + 600,
            )
            own_proof = make_bound_pq_proof(SECRET_0, ROSTER_0, own_digest, POLICY_0, SIGNER_BINDING_A)
            target_guard.authorize_safe_tx_with_pq_quorum(
                safe_tx_hash=tx_hash_a,
                call_params_hash=own_params,
                safe_nonce=0,
                purpose_tag=PURPOSE_SAFE_EXEC,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=own_proof,
            )
            self.assertTrue(target_guard.is_safe_tx_authorized(tx_hash_a))

    def test_14_expired_deadline_wrong_txhash_wrong_params_and_wrong_nonce_blocked(self) -> None:
        guard, safe, qv, _, _ = make_env()
        cd = encode_safe_enable_module(TARGET_ADDR)

        # Expired at authorize
        with self.assertRaises(GuardRevert) as ctx:
            sign_and_authorize_safe_tx(
                guard,
                safe,
                qv,
                to=SAFE_ADDR,
                value=0,
                data=cd,
                operation=0,
                purpose_tag=PURPOSE_SAFE_EXEC,
                deadline=T0 - 1,
            )
        self.assertEqual(ctx.exception.error_name, "ProofExpired")

        # Expired by the time checkTransaction runs
        sign_and_authorize_safe_tx(
            guard,
            safe,
            qv,
            to=SAFE_ADDR,
            value=0,
            data=cd,
            operation=0,
            purpose_tag=PURPOSE_SAFE_EXEC,
            deadline=T0 + 10,
        )
        guard.timestamp = T0 + 11
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(guard, SAFE_ADDR, 0, cd, operation=0)
        self.assertEqual(ctx.exception.error_name, "PqTicketExpired")

        # Re-authorize fresh ticket after expiry; test mismatched checkAfterExecution txHash
        guard.timestamp = T0 + 12
        sign_and_authorize_safe_tx(
            guard,
            safe,
            qv,
            to=SAFE_ADDR,
            value=0,
            data=cd,
            operation=0,
            purpose_tag=PURPOSE_SAFE_EXEC,
            deadline=T0 + 600,
        )
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(
                guard, SAFE_ADDR, 0, cd, operation=0, after_tx_hash_override=keccak256(b"WRONG_TX_HASH")
            )
        self.assertEqual(ctx.exception.error_name, "ExecutionTxHashMismatch")

        # Stale safeNonce (< SAFE.nonce()) rejected on a fresh unconsumed txHash
        safe.exec_transaction(guard, SAFE_ADDR, 0, cd, operation=0)
        self.assertEqual(safe.nonce, 1)
        cd_fresh = encode_safe_enable_module(NEW_GUARD_ADDR)
        with self.assertRaises(GuardRevert) as ctx:
            sign_and_authorize_safe_tx(
                guard,
                safe,
                qv,
                to=SAFE_ADDR,
                value=0,
                data=cd_fresh,
                operation=0,
                purpose_tag=PURPOSE_SAFE_EXEC,
                safe_nonce=0,
                deadline=T0 + 900,
            )
        self.assertEqual(ctx.exception.error_name, "StaleSafeNonce")

        # Ticket authorized with wrong callParamsHash MUST revert PqTicketParamsMismatch at execution
        tx_hash_m = safe.get_transaction_hash(SAFE_ADDR, 0, cd_fresh, 0, 0, 0, 0, ZERO_ADDR, ZERO_ADDR, 1)
        wrong_params = compute_safe_call_params_hash(SAFE_ADDR, 999, cd_fresh, 0)
        dig_m = compute_safe_tx_auth_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            tx_hash_m,
            wrong_params,
            1,
            PURPOSE_SAFE_EXEC,
            T0 + 900,
        )
        prf_m = make_bound_pq_proof(SECRET_0, ROSTER_0, dig_m, POLICY_0, SIGNER_BINDING_A)
        guard.authorize_safe_tx_with_pq_quorum(
            safe_tx_hash=tx_hash_m,
            call_params_hash=wrong_params,
            safe_nonce=1,
            purpose_tag=PURPOSE_SAFE_EXEC,
            deadline=T0 + 900,
            signer_binding=SIGNER_BINDING_A,
            pq_quorum_proof=prf_m,
        )
        self.assertTrue(guard.is_safe_tx_authorized(tx_hash_m))
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(guard, SAFE_ADDR, 0, cd_fresh, operation=0)
        self.assertEqual(ctx.exception.error_name, "PqTicketParamsMismatch")

        # When an OP_STANDARD tx advances SAFE.nonce past 1 -> 2, is_safe_tx_authorized(tx_hash_m) becomes False!
        safe.exec_transaction(guard, TARGET_ADDR, 1, b"", operation=0)
        self.assertEqual(safe.nonce, 2)
        self.assertFalse(guard.is_safe_tx_authorized(tx_hash_m))

        # Ticket authorized for future safeNonce=3 MUST revert PqTicketNonceMismatch if executed at safeNonce=2
        tx_hash_n2 = safe.get_transaction_hash(SAFE_ADDR, 0, cd_fresh, 0, 0, 0, 0, ZERO_ADDR, ZERO_ADDR, 2)
        ok_params = compute_safe_call_params_hash(SAFE_ADDR, 0, cd_fresh, 0)
        dig_n3 = compute_safe_tx_auth_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            tx_hash_n2,
            ok_params,
            3,
            PURPOSE_SAFE_EXEC,
            T0 + 900,
        )
        prf_n3 = make_bound_pq_proof(SECRET_0, ROSTER_0, dig_n3, POLICY_0, SIGNER_BINDING_A)
        guard.authorize_safe_tx_with_pq_quorum(
            safe_tx_hash=tx_hash_n2,
            call_params_hash=ok_params,
            safe_nonce=3,
            purpose_tag=PURPOSE_SAFE_EXEC,
            deadline=T0 + 900,
            signer_binding=SIGNER_BINDING_A,
            pq_quorum_proof=prf_n3,
        )
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(guard, SAFE_ADDR, 0, cd_fresh, operation=0)
        self.assertEqual(ctx.exception.error_name, "PqTicketNonceMismatch")

    def test_15_council_epoch_rotation_invalidates_prior_epoch_tickets(self) -> None:
        guard, safe, qv, _, pol0 = make_env(with_coa=True)
        cd = encode_safe_enable_module(TARGET_ADDR)
        tx_hash, _ = sign_and_authorize_safe_tx(
            guard, safe, qv, to=SAFE_ADDR, value=0, data=cd, operation=0, purpose_tag=PURPOSE_SAFE_EXEC
        )
        self.assertTrue(guard.is_safe_tx_authorized(tx_hash))

        # Rotate PQ council to epoch 1
        pol1 = build_coa_policy_bytes(ROSTER_1, list(range(12)), 9)
        coa_data = abi_encode_three_bytes(pol0, pol1, encode_coa_auth_witness(T0 + 600))
        rot_digest = compute_rotate_council_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            1,
            ROSTER_1,
            POLICY_1,
            1,
            T0 + 600,
            keccak256(coa_data),
        )
        rot_proof = make_bound_pq_proof(SECRET_0, ROSTER_0, rot_digest, POLICY_0, SIGNER_BINDING_A)
        guard.rotate_pq_council_policy(
            new_roster_root=ROSTER_1,
            new_policy=POLICY_1,
            new_epoch=1,
            nonce=1,
            deadline=T0 + 600,
            signer_binding=SIGNER_BINDING_A,
            pq_quorum_proof=rot_proof,
            coa_gate_data=coa_data,
        )

        # Prior-epoch ticket immediately invalidated!
        self.assertFalse(guard.is_safe_tx_authorized(tx_hash))
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(guard, SAFE_ADDR, 0, cd, operation=0)
        self.assertEqual(ctx.exception.error_name, "PqTicketEpochMismatch")

    def test_16_reentrancy_callback_mutation_and_readonly_reentrancy_blocked(self) -> None:
        guard, safe, qv, _, _ = make_env()
        cd = encode_safe_enable_module(TARGET_ADDR)
        tx_hash_queued, _ = sign_and_authorize_safe_tx(
            guard, safe, qv, to=SAFE_ADDR, value=0, data=cd, operation=0, purpose_tag=PURPOSE_SAFE_EXEC, safe_nonce=1
        )
        self.assertTrue(guard.is_safe_tx_authorized(tx_hash_queued))

        observed_in_callback: dict[str, object] = {}

        def malicious_target_callback(_s: MockSafeTarget) -> bool:
            observed_in_callback["is_in_exec"] = guard.is_in_execution()
            observed_in_callback["readonly_auth"] = guard.is_safe_tx_authorized(tx_hash_queued)
            try:
                guard.check_transaction(caller=SAFE_ADDR, to=TARGET_ADDR, value=0, data=b"", operation=0)
                observed_in_callback["reenter_check"] = "FAILED_TO_BLOCK"
            except GuardRevert as exc:
                observed_in_callback["reenter_check"] = exc.error_name
            try:
                guard.enable_pq_required_mode(
                    nonce=99, deadline=T0 + 600, signer_binding=SIGNER_BINDING_A, pq_quorum_proof=b"\x01"
                )
                observed_in_callback["callback_mutate"] = "FAILED_TO_BLOCK"
            except GuardRevert as exc:
                observed_in_callback["callback_mutate"] = exc.error_name
            return True

        safe.exec_transaction(guard, TARGET_ADDR, 1, b"", operation=0, inner_effect=malicious_target_callback)
        self.assertTrue(observed_in_callback["is_in_exec"])
        self.assertFalse(observed_in_callback["readonly_auth"])
        self.assertEqual(observed_in_callback["reenter_check"], "ReentrancyForbidden")
        self.assertEqual(observed_in_callback["callback_mutate"], "ReentrancyForbidden")
        # After checkAfterExecution completes, lock is released and queued tx ticket is readable again
        self.assertFalse(guard.is_in_execution())
        self.assertTrue(guard.is_safe_tx_authorized(tx_hash_queued))

    def test_17_only_safe_no_delegatecall_and_orphan_check_after_execution_blocked(self) -> None:
        guard, _, _, _, _ = make_env()
        with self.assertRaises(GuardRevert) as ctx:
            guard.check_transaction(caller=ATTACKER_ADDR, to=TARGET_ADDR, value=0, data=b"", operation=0)
        self.assertEqual(ctx.exception.error_name, "OnlySafe")

        with self.assertRaises(GuardRevert) as ctx:
            guard.check_after_execution(caller=SAFE_ADDR, tx_hash=keccak256(b"ORPHAN"), success=True)
        self.assertEqual(ctx.exception.error_name, "NoActiveExecution")

        with self.assertRaises(GuardRevert) as ctx:
            guard.check_transaction(
                caller=SAFE_ADDR, to=TARGET_ADDR, value=0, data=b"", operation=0, exec_context=ATTACKER_ADDR
            )
        self.assertEqual(ctx.exception.error_name, "DelegatedCallForbidden")
        self.assertFalse(guard.is_safe_tx_authorized(keccak256(b"ANY"), exec_context=ATTACKER_ADDR))

    def test_18_returnbomb_dirty_bool_0xef_and_verifier_codehash_drift_blocked(self) -> None:
        guard, safe, qv, _, _ = make_env()
        cd = encode_safe_enable_module(TARGET_ADDR)

        for bad_ret in (
            StaticCallResult(True, abi_uint(2)),  # dirty bool = 2
            StaticCallResult(True, abi_uint(1 << 248)),  # dirty high bit
            StaticCallResult(True, b""),  # empty return
            StaticCallResult(True, abi_uint(1) + abi_uint(0)),  # 64-byte returnbomb
            StaticCallResult(False, abi_uint(1)),  # reverted staticcall
        ):
            qv.return_override = bad_ret
            with self.assertRaises(GuardRevert) as ctx:
                sign_and_authorize_safe_tx(
                    guard, safe, qv, to=SAFE_ADDR, value=0, data=cd, operation=0, purpose_tag=PURPOSE_SAFE_EXEC
                )
            self.assertEqual(ctx.exception.error_name, "InvalidQuorumProof")

        qv.return_override = None
        # Mutating verifier code to 0xef0100 after deploy fails closed
        qv.code = b"\xef\x01\x00" + b"\xaa" * 20
        with self.assertRaises(GuardRevert) as ctx:
            sign_and_authorize_safe_tx(
                guard, safe, qv, to=SAFE_ADDR, value=0, data=cd, operation=0, purpose_tag=PURPOSE_SAFE_EXEC
            )
        self.assertEqual(ctx.exception.error_name, "InvalidQuorumProof")

        # Safe getStorageAt returning dirty upper bits in checkAfterExecution fails closed
        guard2, safe2, _, _, _ = make_env()
        dirty_word = (1 << 200) | int(GUARD_ADDR, 16)
        safe2.storage_read_override = StaticCallResult(True, abi_encode_single_bytes(abi_uint(dirty_word)))
        with self.assertRaises(GuardRevert) as ctx:
            safe2.exec_transaction(guard2, TARGET_ADDR, 1, b"", operation=0)
        self.assertEqual(ctx.exception.error_name, "SafeStateReadFailed")

    def test_19_zero_signer_binding_and_mismatched_signer_binding_rejected(self) -> None:
        guard, safe, qv, _, _ = make_env()
        cd = encode_safe_enable_module(TARGET_ADDR)
        with self.assertRaises(GuardRevert) as ctx:
            sign_and_authorize_safe_tx(
                guard,
                safe,
                qv,
                to=SAFE_ADDR,
                value=0,
                data=cd,
                operation=0,
                purpose_tag=PURPOSE_SAFE_EXEC,
                signer_binding=ZERO_BYTES32,
            )
        self.assertEqual(ctx.exception.error_name, "InvalidSignerBinding")

        # Proof bound to SIGNER_BINDING_A rejected when submitted with SIGNER_BINDING_B
        tx_hash = safe.get_transaction_hash(SAFE_ADDR, 0, cd, 0, 0, 0, 0, ZERO_ADDR, ZERO_ADDR, 0)
        params_hash = compute_safe_call_params_hash(SAFE_ADDR, 0, cd, 0)
        digest = compute_safe_tx_auth_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            tx_hash,
            params_hash,
            0,
            PURPOSE_SAFE_EXEC,
            T0 + 600,
        )
        proof_a = make_bound_pq_proof(SECRET_0, ROSTER_0, digest, POLICY_0, SIGNER_BINDING_A)
        with self.assertRaises(GuardRevert) as ctx:
            guard.authorize_safe_tx_with_pq_quorum(
                safe_tx_hash=tx_hash,
                call_params_hash=params_hash,
                safe_nonce=0,
                purpose_tag=PURPOSE_SAFE_EXEC,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_B,
                pq_quorum_proof=proof_a,
            )
        self.assertEqual(ctx.exception.error_name, "InvalidQuorumProof")

    def test_20_safe_v150_module_guard_and_cross_channel_ticket_isolation(self) -> None:
        guard, safe, qv, _, _ = make_env(safe_version="1.5.0", attach_module_guard=True)

        # Unauthorized module DelegateCall blocked
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction_from_module(guard, MODULE_ADDR, TARGET_ADDR, 0, b"\xde\xad", operation=1)
        self.assertEqual(ctx.exception.error_name, "PqAuthorizationRequired")

        # Valid module PQ ticket authorizes the module DelegateCall
        mod_params = compute_module_call_params_hash(TARGET_ADDR, 0, b"\xde\xad", 1, MODULE_ADDR)
        mod_tx_hash = compute_module_tx_hash(guard.chain_id, GUARD_ADDR, SAFE_ADDR, mod_params, MODULE_ADDR, 0)
        mod_digest = compute_module_tx_auth_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            mod_tx_hash,
            mod_params,
            0,
            PURPOSE_SAFE_EXEC,
            T0 + 600,
        )
        mod_proof = make_bound_pq_proof(SECRET_0, ROSTER_0, mod_digest, POLICY_0, SIGNER_BINDING_A)
        guard.authorize_module_tx_with_pq_quorum(
            module_tx_hash=mod_tx_hash,
            call_params_hash=mod_params,
            module_nonce=0,
            purpose_tag=PURPOSE_SAFE_EXEC,
            deadline=T0 + 600,
            signer_binding=SIGNER_BINDING_A,
            pq_quorum_proof=mod_proof,
        )

        # Module silently clearing MODULE_GUARD_STORAGE_SLOT caught in checkAfterModuleExecution
        def sneak_mod_clear(s: MockSafeTarget) -> bool:
            s.module_guard_addr = ZERO_ADDR
            return True

        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction_from_module(
                guard, MODULE_ADDR, TARGET_ADDR, 0, b"\xde\xad", operation=1, inner_effect=sneak_mod_clear
            )
        self.assertEqual(ctx.exception.error_name, "GuardTamperingDetected")
        self.assertEqual(safe.module_guard_addr, GUARD_ADDR)

        # Clean execution succeeds and advances moduleTxNonce
        safe.exec_transaction_from_module(guard, MODULE_ADDR, TARGET_ADDR, 0, b"\xde\xad", operation=1)
        self.assertEqual(guard.module_tx_nonce, 1)

        # Cross-channel isolation: a Safe-tx ticket minted under mod_tx_hash_1 CANNOT authorize a module tx
        mod_params_1 = compute_module_call_params_hash(TARGET_ADDR, 0, b"\xbe\xef", 1, MODULE_ADDR)
        mod_tx_hash_1 = compute_module_tx_hash(guard.chain_id, GUARD_ADDR, SAFE_ADDR, mod_params_1, MODULE_ADDR, 1)
        cross_safe_dig = compute_safe_tx_auth_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            mod_tx_hash_1,
            mod_params_1,
            0,
            PURPOSE_SAFE_EXEC,
            T0 + 600,
        )
        cross_safe_prf = make_bound_pq_proof(SECRET_0, ROSTER_0, cross_safe_dig, POLICY_0, SIGNER_BINDING_A)
        guard.authorize_safe_tx_with_pq_quorum(
            safe_tx_hash=mod_tx_hash_1,
            call_params_hash=mod_params_1,
            safe_nonce=0,
            purpose_tag=PURPOSE_SAFE_EXEC,
            deadline=T0 + 600,
            signer_binding=SIGNER_BINDING_A,
            pq_quorum_proof=cross_safe_prf,
        )
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction_from_module(guard, MODULE_ADDR, TARGET_ADDR, 0, b"\xbe\xef", operation=1)
        self.assertEqual(ctx.exception.error_name, "PqAuthorizationRequired")

        # Converse cross-channel isolation: a Module-tx ticket minted under safe_tx_hash CANNOT authorize a Safe tx
        safe_cd = encode_safe_enable_module(NEW_GUARD_ADDR)
        safe_tx_h = safe.get_transaction_hash(SAFE_ADDR, 0, safe_cd, 0, 0, 0, 0, ZERO_ADDR, ZERO_ADDR, 0)
        safe_p_h = compute_safe_call_params_hash(SAFE_ADDR, 0, safe_cd, 0)
        cross_mod_dig = compute_module_tx_auth_digest(
            guard.chain_id,
            GUARD_ADDR,
            SAFE_ADDR,
            qv.codehash,
            0,
            ROSTER_0,
            POLICY_0,
            safe_tx_h,
            safe_p_h,
            1,
            PURPOSE_SAFE_EXEC,
            T0 + 600,
        )
        cross_mod_prf = make_bound_pq_proof(SECRET_0, ROSTER_0, cross_mod_dig, POLICY_0, SIGNER_BINDING_A)
        guard.authorize_module_tx_with_pq_quorum(
            module_tx_hash=safe_tx_h,
            call_params_hash=safe_p_h,
            module_nonce=1,
            purpose_tag=PURPOSE_SAFE_EXEC,
            deadline=T0 + 600,
            signer_binding=SIGNER_BINDING_A,
            pq_quorum_proof=cross_mod_prf,
        )
        with self.assertRaises(GuardRevert) as ctx:
            safe.exec_transaction(guard, SAFE_ADDR, 0, safe_cd, operation=0)
        self.assertEqual(ctx.exception.error_name, "PqAuthorizationRequired")

    def test_21_failed_inner_safe_tx_does_not_brick_guard_lock(self) -> None:
        guard, safe, qv, _, _ = make_env()
        cd = encode_safe_enable_module(TARGET_ADDR)
        tx_hash, _ = sign_and_authorize_safe_tx(
            guard, safe, qv, to=SAFE_ADDR, value=0, data=cd, operation=0, purpose_tag=PURPOSE_SAFE_EXEC
        )
        _, ok = safe.exec_transaction(guard, SAFE_ADDR, 0, cd, operation=0, inner_effect=lambda _s: False)
        self.assertFalse(ok)
        self.assertFalse(guard.is_in_execution())
        self.assertIn(tx_hash, guard.consumed_tx_hashes)
        # Subsequent Safe tx works normally (guard is NOT bricked)
        safe.exec_transaction(guard, TARGET_ADDR, 5, b"", operation=0)
        self.assertEqual(safe.nonce, 2)

    def test_22_no_coa_gate_mode_allows_standard_owner_rotation_and_rejects_coa_data(self) -> None:
        guard, safe, qv, _, _ = make_env(with_coa=False)
        cd = encode_safe_change_threshold(8)
        sign_and_authorize_safe_tx(
            guard, safe, qv, to=SAFE_ADDR, value=0, data=cd, operation=0, purpose_tag=PURPOSE_OWNER_ROTATION
        )
        safe.exec_transaction(guard, SAFE_ADDR, 0, cd, operation=0)
        self.assertEqual(safe.threshold, 8)

        # authorizeOwnerMutationWithCoa reverts CoaGateNotConfigured
        with self.assertRaises(GuardRevert) as ctx:
            guard.authorize_owner_mutation_with_coa(
                safe_tx_hash=keccak256(b"X"),
                call_params_hash=keccak256(b"Y"),
                safe_nonce=1,
                new_roster_root=ROSTER_1,
                new_policy=POLICY_1,
                new_epoch=1,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=b"\x01",
                coa_gate_data=b"\x01",
            )
        self.assertEqual(ctx.exception.error_name, "CoaGateNotConfigured")

        # rotatePqCouncilPolicy with unexpected coaGateData reverts UnexpectedCoaGateData
        with self.assertRaises(GuardRevert) as ctx:
            guard.rotate_pq_council_policy(
                new_roster_root=ROSTER_1,
                new_policy=POLICY_1,
                new_epoch=1,
                nonce=1,
                deadline=T0 + 600,
                signer_binding=SIGNER_BINDING_A,
                pq_quorum_proof=b"\x01",
                coa_gate_data=b"\xaa",
            )
        self.assertEqual(ctx.exception.error_name, "UnexpectedCoaGateData")

    def test_23_all_five_presets_and_cli_allow_abbrev_false(self) -> None:
        self.assertEqual(
            set(SAFE_PRESETS.keys()),
            {"arbitrum-9of12", "optimism-10of13", "base-sc-8of11", "defi-treasury-safe", "safe-v1.5.0"},
        )
        for key in SAFE_PRESETS:
            res = simulate_preset(key)
            self.assertEqual(res["preset"], key)
            self.assertTrue(res["pq_required_mode"])
            self.assertEqual(res["checks"]["classical_setGuard_zero_blocked"], "PqAuthorizationRequired")
            self.assertEqual(res["checks"]["classical_delegatecall_blocked"], "PqAuthorizationRequired")
            self.assertEqual(res["checks"]["coa_consolidation_blocked"], "AuthorityConcentrationDetected")
            self.assertEqual(res["checks"]["post_qday_classical_blocked"], "PqAuthorizationRequired")
            self.assertEqual(res["checks"]["post_qday_pq_authorized_tx"], "PASS")

        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        proc_self = subprocess.run(
            [sys.executable, "-B", str(SIM_PATH), "--self-test", "--json"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc_self.returncode, 0, proc_self.stderr)
        parsed = json.loads(proc_self.stdout)
        self.assertEqual(parsed["self_test"], "PASS")
        self.assertEqual(parsed["presets_verified"], 5)

        proc_preset = subprocess.run(
            [sys.executable, "-B", str(SIM_PATH), "--preset", "safe-v1.5.0", "--json"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertEqual(proc_preset.returncode, 0, proc_preset.stderr)
        parsed_p = json.loads(proc_preset.stdout)
        self.assertEqual(parsed_p["result"]["safe_version"], "1.5.0")
        self.assertEqual(
            parsed_p["result"]["checks"]["v150_module_delegatecall_blocked"],
            "PqAuthorizationRequired",
        )

        # allow_abbrev=False MUST reject abbreviated --pres
        proc_abbrev = subprocess.run(
            [sys.executable, "-B", str(SIM_PATH), "--pres", "safe-v1.5.0"],
            capture_output=True,
            text=True,
            env=env,
            check=False,
        )
        self.assertNotEqual(proc_abbrev.returncode, 0)

    def test_24_repo_hygiene_zero_forbidden_markers_and_disclosure(self) -> None:
        forbidden_oz = "Open" + "Zeppelin"
        forbidden_users = "/Users" + "/"
        internal_id_re = re.compile(r"\bD-\d{2,}\b")
        expected_files = {
            "SafeErc8569CoaGuard.sol",
            "sim_safe_erc8569_guard.py",
            "test_kit_m_safe_guard.py",
            "README.md",
            "LICENSE",
            ".gitignore",
            "test",
        }
        actual_files = {p.name for p in KIT_DIR.iterdir() if p.name != "__pycache__"}
        self.assertEqual(actual_files, expected_files)
        self.assertFalse((KIT_DIR / "__pycache__").exists(), "__pycache__ must not be left in kit dir")

        for path in sorted(p for p in KIT_DIR.rglob("*") if p.is_file()):
            content = path.read_text(encoding="utf-8")
            self.assertNotIn(forbidden_oz.lower(), content.lower(), str(path.relative_to(KIT_DIR)))
            self.assertNotIn(forbidden_users, content, str(path.relative_to(KIT_DIR)))
            self.assertIsNone(internal_id_re.search(content), f"internal ID leaked in {path.relative_to(KIT_DIR)}")

        readme = (KIT_DIR / "README.md").read_text(encoding="utf-8").lower()
        self.assertIn("unaudited", readme)
        self.assertIn("real funds", readme)
        self.assertIn("0xe6d7a83a", readme)
        self.assertIn("0x58401ed8", readme)
        self.assertIn("0x3228f624", readme)

    def test_25_real_evm_solidity_bytecode_digest_parity_and_adversarial_reverts(self) -> None:
        """Execute compiled SafeErc8569CoaGuard.sol + real CoaRotationGateReference.sol on Foundry EVM."""
        forge_bin = shutil.which("forge")
        if not forge_bin:
            raise AssertionError("forge binary required for real EVM execution parity test")
        solc_bin = resolve_solc()

        coa_ref_dir = KIT_DIR / "test" / "fixtures"
        coa_gate_ref_path = coa_ref_dir / "CoaRotationGateReference.sol"
        coa_iface_ref_path = coa_ref_dir / "ICoaRotationGate.sol"
        self.assertTrue(coa_gate_ref_path.is_file(), f"missing {coa_gate_ref_path}")
        self.assertTrue(coa_iface_ref_path.is_file(), f"missing {coa_iface_ref_path}")

        pol0_hex = build_coa_policy_bytes(ROSTER_0, list(range(12)), 9).hex()
        pol1_good_hex = build_coa_policy_bytes(ROSTER_1, list(range(12)), 9).hex()
        pol1_bad_hex = build_coa_policy_bytes(ROSTER_1, [0, 0, 0] + list(range(3, 12)), 9).hex()
        witness_hex = encode_coa_auth_witness(4_000_000_000).hex()
        pol_13_seats_hex = build_coa_policy_bytes(ROSTER_0, [min(i, 11) for i in range(13)], 10).hex()
        pol_13_domains_hex = build_coa_policy_bytes(ROSTER_0, list(range(13)), 10).hex()
        exp_safe_params = compute_safe_call_params_hash(
            TARGET_ADDR, 123, b"\xde\xad\xbe\xef", 1, 50_000, 21_000, 7, ALT_SAFE_ADDR, NEW_GUARD_ADDR
        ).hex()

        solidity_test_src = f"""// SPDX-License-Identifier: MIT
pragma solidity =0.8.28;

import {{
    IERC165,
    IQuorumVerifier,
    IQuorumVerifierBound,
    ICoaRotationGate,
    ISafeTransactionGuard,
    ISafeModuleGuard,
    ISafeErc8569CoaGuard,
    SafeErc8569CoaGuard
}} from "../src/SafeErc8569CoaGuard.sol";
import {{CoaPolicyVerifierReference, CoaRotationGateReference}} from "../src/CoaRotationGateReference.sol";

interface IERC1271View {{
    function isValidSignature(bytes32 hash, bytes calldata sig) external view returns (bytes4);
}}

contract EvmBoundVerifier is IQuorumVerifierBound {{
    mapping(bytes32 => bytes32) public rosterSeeds;

    constructor(bytes32 r0, bytes32 s0, bytes32 r1, bytes32 s1) {{
        rosterSeeds[r0] = s0;
        rosterSeeds[r1] = s1;
    }}

    function supportsInterface(bytes4 id) external pure override returns (bool) {{
        return id == type(IERC165).interfaceId
            || id == type(IQuorumVerifier).interfaceId
            || id == type(IQuorumVerifierBound).interfaceId;
    }}

    function verifyQuorum(bytes32, bytes32, uint256, bytes calldata) external pure override returns (bool) {{
        return false;
    }}

    function verifyQuorumBound(
        bytes32 rosterRoot,
        bytes32 actionDigest,
        uint256 policy,
        bytes32 signerBinding,
        bytes calldata proof
    ) external view override returns (bool) {{
        bytes32 seed = rosterSeeds[rosterRoot];
        if (seed == bytes32(0) || signerBinding == bytes32(0) || proof.length != 32) return false;
        bytes32 expected = keccak256(
            abi.encodePacked("BOUND_ERC8569_PROOF:", seed, rosterRoot, actionDigest, policy, signerBinding)
        );
        return bytes32(proof) == expected;
    }}
}}

contract SingletonStub {{
    function ping() external pure returns (uint256) {{
        return 1;
    }}
}}

/// @dev Delegates CoA policy checks to real `CoaPolicyVerifierReference` while probing `guard.isValidSignature`
///      from a non-gate `msg.sender` at the exact instant `_transientCoaDigest` is armed inside `migrate`.
contract SpyCoaPolicyVerifier {{
    CoaPolicyVerifierReference public immutable inner;
    address public immutable guard;
    address public immutable gate;
    uint64 public immutable probedValidUntil;

    constructor(CoaPolicyVerifierReference inner_, address guard_, address gate_, uint64 validUntil_) {{
        inner = inner_;
        guard = guard_;
        gate = gate_;
        probedValidUntil = validUntil_;
    }}

    function checkSmallPolicy(
        uint8 domainCount,
        bytes calldata oldPolicy,
        bytes calldata newPolicy,
        uint8 minBlocking
    ) external view returns (bool, uint8, uint16) {{
        if (gate.code.length > 0) {{
            bytes32 inFlightDigest = ICoaRotationGate(gate).migrationDigest(keccak256(newPolicy), probedValidUntil);
            bytes4 spyResp = IERC1271View(guard).isValidSignature(inFlightDigest, "");
            require(spyResp == bytes4(0xffffffff), "NON_GATE_ERC1271_LEAK");
        }}
        return inner.checkSmallPolicy(domainCount, oldPolicy, newPolicy, minBlocking);
    }}

    function checkSmallPolicyExact(
        uint8 domainCount,
        bytes calldata oldPolicy,
        bytes calldata newPolicy,
        uint8 minBlocking
    ) external view returns (bool, uint8, uint16) {{
        return inner.checkSmallPolicyExact(domainCount, oldPolicy, newPolicy, minBlocking);
    }}
}}

contract EvmSuccessorGuard is IERC165 {{
    bool public immutable pqRequiredMode;

    constructor(bool latched) {{
        pqRequiredMode = latched;
    }}

    function supportsInterface(bytes4 id) external pure override returns (bool) {{
        return id == type(IERC165).interfaceId
            || id == bytes4(0xe6d7a83a)
            || id == bytes4(0x58401ed8);
    }}
}}

contract EvmMockSafe {{
    bytes32 private constant GUARD_SLOT = 0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8;
    bytes32 private constant MOD_GUARD_SLOT = 0xb104e0b93118902c651344349b610029d694cfdec91c589c91ebafbcd0289947;

    uint256 public nonce;
    uint256 public threshold;
    address public singletonAddr;
    address public guardAddr;
    address public moduleGuardAddr;
    address[] private _owners;
    uint8 public tamperMode;

    constructor(address singleton_, uint256 threshold_, uint256 seatCount_) {{
        singletonAddr = singleton_;
        threshold = threshold_;
        for (uint256 i = 0; i < seatCount_; ++i) {{
            _owners.push(address(uint160(0x9001 + i)));
        }}
    }}

    function setGuardsRaw(address g, address mg) external {{
        guardAddr = g;
        moduleGuardAddr = mg;
    }}

    function setTamperMode(uint8 mode) external {{
        tamperMode = mode;
    }}

    function getThreshold() external view returns (uint256) {{
        return threshold;
    }}

    function getOwners() external view returns (address[] memory) {{
        return _owners;
    }}

    function getStorageAt(uint256 offset, uint256) external view returns (bytes memory) {{
        bytes32 slot = bytes32(offset);
        address val = address(0);
        if (slot == bytes32(0)) val = singletonAddr;
        else if (slot == GUARD_SLOT) val = guardAddr;
        else if (slot == MOD_GUARD_SLOT) val = moduleGuardAddr;
        return abi.encodePacked(uint256(uint160(val)));
    }}

    function getTransactionHash(
        address to,
        uint256 value,
        bytes calldata data,
        uint8 operation,
        uint256 safeTxGas,
        uint256 baseGas,
        uint256 gasPrice,
        address gasToken,
        address refundReceiver,
        uint256 _nonce
    ) public view returns (bytes32) {{
        bytes32 dom = keccak256(abi.encodePacked("SAFE_DOMAIN_V1:", block.chainid, uint256(uint160(address(this)))));
        bytes32 st = keccak256(
            abi.encodePacked(
                "SAFE_TX_TYPE:",
                uint256(uint160(to)),
                value,
                keccak256(data),
                uint256(operation),
                safeTxGas,
                baseGas,
                gasPrice,
                uint256(uint160(gasToken)),
                uint256(uint160(refundReceiver)),
                _nonce
            )
        );
        return keccak256(abi.encodePacked(bytes2(0x1901), dom, st));
    }}

    function execTransaction(address to, uint256 value, bytes calldata data, uint8 operation) external {{
        uint256 used = nonce++;
        bytes32 txH = getTransactionHash(to, value, data, operation, 0, 0, 0, address(0), address(0), used);
        address g = guardAddr;
        if (g != address(0)) {{
            ISafeTransactionGuard(g).checkTransaction(
                to, value, data, operation, 0, 0, 0, address(0), payable(address(0)), "", msg.sender
            );
        }}
        if (tamperMode == 1) guardAddr = address(0);
        else if (tamperMode == 2) moduleGuardAddr = address(0);
        else if (tamperMode == 3) singletonAddr = address(0xdead);
        else if (tamperMode == 4) _owners[0] = address(0xbeef);
        else if (tamperMode == 5) threshold = 1;
        if (to == address(this) && operation == 0 && data.length >= 4) {{
            bytes4 sel = bytes4(data[:4]);
            if (sel == bytes4(0xe19a9dd9) || sel == bytes4(0xe068df37)) {{
                address targetG = abi.decode(data[4:], (address));
                if (sel == bytes4(0xe19a9dd9)) guardAddr = targetG;
                else moduleGuardAddr = targetG;
            }} else if (sel == bytes4(0xe318b52b)) {{
                (, , address newO) = abi.decode(data[4:], (address, address, address));
                _owners[0] = newO;
            }} else if (sel == bytes4(0x694e80c3)) {{
                threshold = abi.decode(data[4:], (uint256));
            }}
        }}
        if (g != address(0)) {{
            ISafeTransactionGuard(g).checkAfterExecution(txH, true);
        }}
    }}

    function execTransactionFromModule(address module, address to, uint256 value, bytes calldata data, uint8 operation)
        external
    {{
        address mg = moduleGuardAddr;
        bytes32 modH = bytes32(0);
        if (mg != address(0)) {{
            modH = ISafeModuleGuard(mg).checkModuleTransaction(to, value, data, operation, module);
        }}
        if (tamperMode == 2) moduleGuardAddr = address(0);
        if (mg != address(0)) {{
            ISafeModuleGuard(mg).checkAfterModuleExecution(modH, true);
        }}
    }}
}}

/// @dev Executes the real 3-step deployment sequence resolving the spec-conformant `ICoaRotationGate` deadlock:
///      1. Predict `CoaRotationGateReference` address (nonce 3) -> deploy `SafeErc8569CoaGuard` (nonce 2)
///      2. Deploy real `CoaRotationGateReference` bound to `guard` (passing `account_.code.length > 0`)
///      3. Call `guard.activateCoaGate(initCoaPolicy)` one-shot
contract RealCoaPairDeployer {{
    CoaPolicyVerifierReference public ver;
    SafeErc8569CoaGuard public guard;
    address public predictedGate;

    function step1DeployGuard(
        address safe,
        address qv,
        bytes32 roster0,
        uint256 policy0
    ) external returns (SafeErc8569CoaGuard g, address predGate) {{
        // Nonce 1: real CoaPolicyVerifierReference
        ver = new CoaPolicyVerifierReference();
        // Nonce 3 will be real CoaRotationGateReference
        predGate = address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xd6), bytes1(0x94), address(this), bytes1(0x03)))))
        );
        predictedGate = predGate;
        // Nonce 2: SafeErc8569CoaGuard referencing predicted gate before gate has code
        g = new SafeErc8569CoaGuard(safe, qv, 16_000_000, predGate, 10_000_000, roster0, policy0);
        guard = g;
    }}

    function step2DeployRealGate(bytes memory initCoaPolicy) external returns (CoaRotationGateReference gate) {{
        // Nonce 3: real CoaRotationGateReference enforcing account_.code.length > 0
        gate = new CoaRotationGateReference(
            address(guard),
            address(ver),
            keccak256("COA_DOMAIN_UNIVERSE_V1"),
            12,
            4,
            1,
            initCoaPolicy
        );
        require(address(gate) == predictedGate, "PREDICTED_GATE_MISMATCH");
    }}
}}

contract SpyCoaPairDeployer {{
    function deployAndActivate(
        address safe,
        address qv,
        bytes32 roster0,
        uint256 policy0,
        bytes memory initCoaPolicy,
        uint64 probedValidUntil
    ) external returns (SafeErc8569CoaGuard guard, CoaRotationGateReference gate) {{
        // Nonce 1: real CoaPolicyVerifierReference
        CoaPolicyVerifierReference inner = new CoaPolicyVerifierReference();
        // Nonce 4 will be CoaRotationGateReference
        address predGate = address(
            uint160(uint256(keccak256(abi.encodePacked(bytes1(0xd6), bytes1(0x94), address(this), bytes1(0x04)))))
        );
        // Nonce 2: SafeErc8569CoaGuard
        guard = new SafeErc8569CoaGuard(safe, qv, 16_000_000, predGate, 10_000_000, roster0, policy0);
        // Nonce 3: SpyCoaPolicyVerifier delegating to real inner + probing non-gate ERC-1271 during migrate
        SpyCoaPolicyVerifier spy = new SpyCoaPolicyVerifier(inner, address(guard), predGate, probedValidUntil);
        // Nonce 4: real CoaRotationGateReference bound to guard + spy verifier
        gate = new CoaRotationGateReference(
            address(guard),
            address(spy),
            keccak256("COA_DOMAIN_UNIVERSE_V1"),
            12,
            4,
            1,
            initCoaPolicy
        );
        require(address(gate) == predGate, "SPY_GATE_MISMATCH");
        guard.activateCoaGate(initCoaPolicy);
    }}
}}

contract KitMEvmParityTest {{
    bytes32 private constant ROSTER_0 = keccak256("KIT_M_ROSTER_0");
    bytes32 private constant ROSTER_1 = keccak256("KIT_M_ROSTER_1");
    bytes32 private constant SEED_0 = keccak256("KIT_M_SECRET_0");
    bytes32 private constant SEED_1 = keccak256("KIT_M_SECRET_1");
    bytes32 private constant BINDING_A = keccak256("KIT_M_SIGNER_BINDING_A");
    uint256 private constant POLICY_0 = (uint256(9) << 16) | uint256(12);
    uint256 private constant POLICY_1 = (uint256(9) << 16) | uint256(12);

    function _makeProof(bytes32 seed, bytes32 roster, bytes32 digest, uint256 pol, bytes32 bind)
        private
        pure
        returns (bytes memory)
    {{
        return abi.encodePacked(
            keccak256(abi.encodePacked("BOUND_ERC8569_PROOF:", seed, roster, digest, pol, bind))
        );
    }}

    function _expectRevertSelector(address target, bytes memory callData, bytes4 expectedSel) private {{
        (bool ok, bytes memory ret) = target.call(callData);
        require(!ok, "EXPECTED_REVERT_DID_NOT_HAPPEN");
        require(ret.length >= 4 && bytes4(ret) == expectedSel, "WRONG_REVERT_SELECTOR");
    }}

    function _setup()
        private
        returns (EvmMockSafe safe, EvmBoundVerifier qv, CoaRotationGateReference gate, SafeErc8569CoaGuard guard)
    {{
        SingletonStub singletonStub = new SingletonStub();
        safe = new EvmMockSafe(address(singletonStub), 9, 12);
        qv = new EvmBoundVerifier(ROSTER_0, SEED_0, ROSTER_1, SEED_1);
        RealCoaPairDeployer deployer = new RealCoaPairDeployer();
        (guard, ) = deployer.step1DeployGuard(address(safe), address(qv), ROSTER_0, POLICY_0);
        gate = deployer.step2DeployRealGate(hex"{pol0_hex}");
        guard.activateCoaGate(hex"{pol0_hex}");
        safe.setGuardsRaw(address(guard), address(guard));
    }}

    function test_evm_01_all_eight_digests_erc165_and_eip170() external {{
        (EvmMockSafe safe, EvmBoundVerifier qv, , SafeErc8569CoaGuard guard) = _setup();
        require(address(guard).code.length <= 24576, "EIP170_EXCEEDED");
        require(guard.coaGateActivated(), "COA_ACTIVATED");
        require(guard.supportsInterface(0x01ffc9a7), "ERC165");
        require(guard.supportsInterface(0xe6d7a83a), "TX_GUARD");
        require(guard.supportsInterface(0x58401ed8), "MOD_GUARD");
        require(guard.supportsInterface(0x607b43f7), "KIT_M_IFACE");
        require(!guard.supportsInterface(0x945b8148), "NON_CANONICAL");
        require(!guard.supportsInterface(0xffffffff), "ERC165_INV");

        bytes32 pHash = guard.computeSafeCallParamsHash(
            {TARGET_ADDR},
            123,
            keccak256(hex"deadbeef"),
            1,
            50000,
            21000,
            7,
            {ALT_SAFE_ADDR},
            {NEW_GUARD_ADDR}
        );
        require(pHash == bytes32(hex"{exp_safe_params}"), "SAFE_PARAMS_HASH_PARITY");

        bytes32 qvHash = address(qv).codehash;
        bytes32 pExec = guard.PURPOSE_SAFE_EXEC();
        bytes32 dom = guard.computeDomainTupleHash(pExec, 5);
        require(
            dom == keccak256(abi.encode(block.chainid, address(guard), address(safe), qvHash, pExec, uint64(5))),
            "DOMAIN_TUPLE_PARITY"
        );
        bytes32 comm = keccak256(abi.encode(uint64(0), ROSTER_0, POLICY_0));
        bytes32 txH = keccak256("TX_H");
        require(
            guard.computeSafeTxAuthDigest(txH, pHash, 5, pExec, 999)
                == keccak256(abi.encode(dom, txH, pHash, uint64(999), comm)),
            "SAFE_AUTH_DIGEST_PARITY"
        );
        bytes32 mHash = guard.computeModuleTxHash(pHash, {MODULE_ADDR}, 3);
        require(
            mHash == keccak256(
                abi.encode(
                    guard.PURPOSE_MODULE_EXEC(),
                    block.chainid,
                    address(guard),
                    address(safe),
                    {MODULE_ADDR},
                    uint64(3),
                    pHash
                )
            ),
            "MOD_TX_HASH_PARITY"
        );
        bytes32 domMod = guard.computeDomainTupleHash(guard.PURPOSE_MODULE_EXEC(), 3);
        require(
            guard.computeModuleTxAuthDigest(mHash, pHash, 3, pExec, 999)
                == keccak256(abi.encode(domMod, pExec, mHash, pHash, uint64(999), comm)),
            "MOD_AUTH_DIGEST_PARITY"
        );
        bytes32 trans = keccak256(abi.encode(uint64(0), uint64(1), ROSTER_0, POLICY_0, ROSTER_1, POLICY_1));
        bytes32 coaH = keccak256("COA_DATA");
        bytes32 domOwn = guard.computeDomainTupleHash(guard.PURPOSE_OWNER_ROTATION(), 5);
        require(
            guard.computeOwnerMutationCoaDigest(txH, pHash, 5, ROSTER_1, POLICY_1, 1, 999, coaH)
                == keccak256(abi.encode(domOwn, txH, pHash, trans, uint64(999), coaH)),
            "OWNER_COA_DIGEST_PARITY"
        );
        bytes32 domRot = guard.computeDomainTupleHash(guard.PURPOSE_ROTATE_COUNCIL(), 7);
        require(
            guard.computeRotateCouncilDigest(1, ROSTER_1, POLICY_1, 7, 999, coaH)
                == keccak256(abi.encode(domRot, trans, uint64(999), coaH)),
            "ROTATE_DIGEST_PARITY"
        );
        bytes32 domLat = guard.computeDomainTupleHash(guard.PURPOSE_ENABLE_PQ_ONLY(), 9);
        require(
            guard.computeEnablePqRequiredDigest(9, 999) == keccak256(abi.encode(domLat, uint64(999), comm)),
            "ENABLE_PQ_DIGEST_PARITY"
        );
    }}

    function test_evm_02_only_safe_and_delegatecall_blocked() external {{
        (, , , SafeErc8569CoaGuard guard) = _setup();
        _expectRevertSelector(
            address(guard),
            abi.encodeCall(
                ISafeTransactionGuard.checkTransaction,
                (address(1), 0, "", 0, 0, 0, 0, address(0), payable(address(0)), "", address(this))
            ),
            SafeErc8569CoaGuard.OnlySafe.selector
        );
        (bool okDel, bytes memory retDel) = address(guard).delegatecall(
            abi.encodeCall(SafeErc8569CoaGuard.classifySafeOperation, (address(1), "", 0))
        );
        require(!okDel && bytes4(retDel) == SafeErc8569CoaGuard.DelegatedCallForbidden.selector, "DELEGATECALL");
    }}

    function test_evm_03_setguard_zero_singleton_tamper_and_multisend_owner_bypass_blocked() external {{
        (EvmMockSafe safe, , , SafeErc8569CoaGuard guard) = _setup();
        uint64 dl = uint64(block.timestamp + 600);

        bytes memory setZeroCd = abi.encodeWithSelector(bytes4(0xe19a9dd9), address(0));
        _expectRevertSelector(
            address(safe),
            abi.encodeCall(EvmMockSafe.execTransaction, (address(safe), 0, setZeroCd, 0)),
            SafeErc8569CoaGuard.PqAuthorizationRequired.selector
        );

        bytes32 txH0 = safe.getTransactionHash(address(safe), 0, setZeroCd, 0, 0, 0, 0, address(0), address(0), 0);
        bytes32 cpH0 = guard.computeSafeCallParamsHash(
            address(safe), 0, keccak256(setZeroCd), 0, 0, 0, 0, address(0), address(0)
        );
        bytes32 dig0 = guard.computeSafeTxAuthDigest(txH0, cpH0, 0, guard.PURPOSE_GUARD_MIGRATION(), dl);
        guard.authorizeSafeTxWithPqQuorum(
            txH0,
            cpH0,
            0,
            guard.PURPOSE_GUARD_MIGRATION(),
            dl,
            BINDING_A,
            _makeProof(SEED_0, ROSTER_0, dig0, POLICY_0, BINDING_A)
        );
        _expectRevertSelector(
            address(safe),
            abi.encodeCall(EvmMockSafe.execTransaction, (address(safe), 0, setZeroCd, 0)),
            SafeErc8569CoaGuard.InvalidMigrationTarget.selector
        );

        bytes memory dcData = hex"deadbeef";
        bytes32 txH1 = safe.getTransactionHash(address(0x5555), 0, dcData, 1, 0, 0, 0, address(0), address(0), 0);
        bytes32 cpH1 = guard.computeSafeCallParamsHash(
            address(0x5555), 0, keccak256(dcData), 1, 0, 0, 0, address(0), address(0)
        );
        bytes32 dig1 = guard.computeSafeTxAuthDigest(txH1, cpH1, 0, guard.PURPOSE_SAFE_EXEC(), dl);
        guard.authorizeSafeTxWithPqQuorum(
            txH1,
            cpH1,
            0,
            guard.PURPOSE_SAFE_EXEC(),
            dl,
            BINDING_A,
            _makeProof(SEED_0, ROSTER_0, dig1, POLICY_0, BINDING_A)
        );

        for (uint8 mode = 1; mode <= 3; ++mode) {{
            safe.setTamperMode(mode);
            _expectRevertSelector(
                address(safe),
                abi.encodeCall(EvmMockSafe.execTransaction, (address(0x5555), 0, dcData, 1)),
                SafeErc8569CoaGuard.GuardTamperingDetected.selector
            );
        }}
        for (uint8 mode = 4; mode <= 5; ++mode) {{
            safe.setTamperMode(mode);
            _expectRevertSelector(
                address(safe),
                abi.encodeCall(EvmMockSafe.execTransaction, (address(0x5555), 0, dcData, 1)),
                SafeErc8569CoaGuard.UnauthorizedOwnerOrThresholdMutation.selector
            );
        }}
        safe.setTamperMode(0);
        safe.execTransaction(address(0x5555), 0, dcData, 1);
        require(safe.nonce() == 1, "CLEAN_DC_EXEC_FAILED");
    }}

    function _deployActivateAndAssertPreActivation(bytes memory swapCd, uint64 dl)
        private
        returns (
            EvmMockSafe safe,
            CoaRotationGateReference gate,
            SafeErc8569CoaGuard guard,
            bytes32 txH,
            bytes32 cpH
        )
    {{
        safe = new EvmMockSafe(address(new SingletonStub()), 9, 12);
        RealCoaPairDeployer deployer = new RealCoaPairDeployer();

        // Step 1: Deploy guard with predicted gate address BEFORE gate exists
        address predGate;
        (guard, predGate) = deployer.step1DeployGuard(
            address(safe), address(new EvmBoundVerifier(ROSTER_0, SEED_0, ROSTER_1, SEED_1)), ROSTER_0, POLICY_0
        );
        require(predGate.code.length == 0, "GATE_SHOULD_NOT_EXIST_YET");
        require(!guard.coaGateActivated(), "SHOULD_NOT_BE_ACTIVATED");

        // Before gate exists, activateCoaGate reverts InvalidCoaRotationGate
        _expectRevertSelector(
            address(guard),
            abi.encodeCall(SafeErc8569CoaGuard.activateCoaGate, (hex"{pol0_hex}")),
            SafeErc8569CoaGuard.InvalidCoaRotationGate.selector
        );

        // Before activation, CoA-gated operations revert CoaGateNotActivated
        txH = safe.getTransactionHash(address(safe), 0, swapCd, 0, 0, 0, 0, address(0), address(0), 0);
        cpH = guard.computeSafeCallParamsHash(
            address(safe), 0, keccak256(swapCd), 0, 0, 0, 0, address(0), address(0)
        );
        {{
            ISafeErc8569CoaGuard.OwnerMutationRequest memory preReq = ISafeErc8569CoaGuard.OwnerMutationRequest({{
                safeTxHash: txH,
                callParamsHash: cpH,
                safeNonce: 0,
                newRosterRoot: ROSTER_1,
                newPolicy: POLICY_1,
                newEpoch: 1,
                deadline: dl,
                signerBinding: BINDING_A
            }});
            _expectRevertSelector(
                address(guard),
                abi.encodeCall(ISafeErc8569CoaGuard.authorizeOwnerMutationWithCoa, (preReq, hex"01", hex"01")),
                SafeErc8569CoaGuard.CoaGateNotActivated.selector
            );
        }}
        _expectRevertSelector(
            address(guard),
            abi.encodeCall(
                ISafeErc8569CoaGuard.rotatePqCouncilPolicy,
                (ROSTER_1, POLICY_1, 1, 1, dl, BINDING_A, hex"01", hex"01")
            ),
            SafeErc8569CoaGuard.CoaGateNotActivated.selector
        );

        // Step 2: Deploy REAL CoaRotationGateReference bound to deployed guard (passing account_.code.length > 0!)
        gate = deployer.step2DeployRealGate(hex"{pol0_hex}");
        require(address(gate) == predGate && gate.account() == address(guard), "REAL_GATE_BOUND");

        // Step 3: Permissionless one-shot activateCoaGate succeeds once, then reverts CoaGateAlreadyActivated
        guard.activateCoaGate(hex"{pol0_hex}");
        require(guard.coaGateActivated(), "COA_GATE_ACTIVATED");
        require(guard.coaRotationGateCodehash() == address(gate).codehash, "CODEHASH_PINNED");
        _expectRevertSelector(
            address(guard),
            abi.encodeCall(SafeErc8569CoaGuard.activateCoaGate, (hex"{pol0_hex}")),
            SafeErc8569CoaGuard.CoaGateAlreadyActivated.selector
        );
        safe.setGuardsRaw(address(guard), address(guard));
    }}

    function _buildOwnerMutCall(
        SafeErc8569CoaGuard guard,
        bytes32 txH,
        bytes32 cpH,
        uint256 newPol,
        uint64 dl,
        bytes memory coaData
    ) private view returns (bytes memory) {{
        ISafeErc8569CoaGuard.OwnerMutationRequest memory req = ISafeErc8569CoaGuard.OwnerMutationRequest({{
            safeTxHash: txH,
            callParamsHash: cpH,
            safeNonce: 0,
            newRosterRoot: ROSTER_1,
            newPolicy: newPol,
            newEpoch: 1,
            deadline: dl,
            signerBinding: BINDING_A
        }});
        bytes32 dig = guard.computeOwnerMutationCoaDigest(
            txH, cpH, 0, ROSTER_1, newPol, 1, dl, keccak256(coaData)
        );
        return abi.encodeCall(
            ISafeErc8569CoaGuard.authorizeOwnerMutationWithCoa,
            (req, _makeProof(SEED_0, ROSTER_0, dig, POLICY_0, BINDING_A), coaData)
        );
    }}

    function test_evm_04_real_coa_reference_three_step_deploy_activate_and_migrate() external {{
        uint64 dl = uint64(block.timestamp + 600);
        bytes memory swapCd = abi.encodeWithSelector(
            bytes4(0xe318b52b), address(1), address(0x9001), address(0x7777)
        );
        (
            EvmMockSafe safe,
            CoaRotationGateReference gate,
            SafeErc8569CoaGuard guard,
            bytes32 txH,
            bytes32 cpH
        ) = _deployActivateAndAssertPreActivation(swapCd, dl);

        // Outside migrate, isValidSignature MUST return 0xffffffff and direct gate.migrate MUST revert Unauthorized
        require(guard.isValidSignature(keccak256("ANY"), "") == bytes4(0xffffffff), "ERC1271_OUTSIDE_MIGRATE");
        _expectRevertSelector(
            address(gate),
            abi.encodeCall(ICoaRotationGate.migrate, (hex"{pol0_hex}", hex"{pol1_good_hex}", hex"{witness_hex}")),
            ICoaRotationGate.Unauthorized.selector
        );

        bytes memory goodCoaData = abi.encode(hex"{pol0_hex}", hex"{pol1_good_hex}", hex"{witness_hex}");
        bytes memory badCoaData = abi.encode(hex"{pol0_hex}", hex"{pol1_bad_hex}", hex"{witness_hex}");

        // 1. Threshold smuggling (1-of-12 newPolicy against 9-of-12 CoA policy bytes) reverts CoaPolicyConfigMismatch
        _expectRevertSelector(
            address(guard),
            _buildOwnerMutCall(guard, txH, cpH, (uint256(1) << 16) | uint256(12), dl, goodCoaData),
            SafeErc8569CoaGuard.CoaPolicyConfigMismatch.selector
        );

        // 2. Seat consolidation (3 seats in domain 0) rejected by REAL CoaPolicyVerifierReference!
        _expectRevertSelector(
            address(guard),
            _buildOwnerMutCall(guard, txH, cpH, POLICY_1, dl, badCoaData),
            ICoaRotationGate.AuthorityConcentrationDetected.selector
        );

        // 3. Valid 1-for-1 CoA-preserving rotation SUCCEEDS end-to-end through REAL CoaRotationGateReference
        //    -> guard.isValidSignature -> REAL CoaPolicyVerifierReference.checkSmallPolicy!
        (bool okRot, ) = address(guard).call(_buildOwnerMutCall(guard, txH, cpH, POLICY_1, dl, goodCoaData));
        require(okRot, "VALID_COA_ROTATION_FAILED");
        require(guard.councilEpoch() == 1 && gate.epoch() == 1, "EPOCH_ADVANCE");
        safe.execTransaction(address(safe), 0, swapCd, 0);
        require(safe.nonce() == 1, "COA_SWAP_EXEC");
    }}

    function test_evm_05_pq_required_latch_and_downgrade_blocked() external {{
        (EvmMockSafe safe, , , SafeErc8569CoaGuard guard) = _setup();
        uint64 dl = uint64(block.timestamp + 600);

        bytes32 latDig = guard.computeEnablePqRequiredDigest(1, dl);
        guard.enablePqRequiredMode(1, dl, BINDING_A, _makeProof(SEED_0, ROSTER_0, latDig, POLICY_0, BINDING_A));
        require(guard.pqRequiredMode(), "PQ_LATCH");

        _expectRevertSelector(
            address(safe),
            abi.encodeCall(EvmMockSafe.execTransaction, (address(0x5555), 1, "", 0)),
            SafeErc8569CoaGuard.PqAuthorizationRequired.selector
        );

        // Post-Q-Day migration to unlatched guard reverts PqRequiredModeDowngradeForbidden
        EvmSuccessorGuard unlatched = new EvmSuccessorGuard(false);
        bytes memory migBadCd = abi.encodeWithSelector(bytes4(0xe19a9dd9), address(unlatched));
        bytes32 txHm = safe.getTransactionHash(address(safe), 0, migBadCd, 0, 0, 0, 0, address(0), address(0), 0);
        bytes32 cpHm = guard.computeSafeCallParamsHash(
            address(safe), 0, keccak256(migBadCd), 0, 0, 0, 0, address(0), address(0)
        );
        bytes32 digM = guard.computeSafeTxAuthDigest(txHm, cpHm, 0, guard.PURPOSE_GUARD_MIGRATION(), dl);
        guard.authorizeSafeTxWithPqQuorum(
            txHm,
            cpHm,
            0,
            guard.PURPOSE_GUARD_MIGRATION(),
            dl,
            BINDING_A,
            _makeProof(SEED_0, ROSTER_0, digM, POLICY_0, BINDING_A)
        );
        _expectRevertSelector(
            address(safe),
            abi.encodeCall(EvmMockSafe.execTransaction, (address(safe), 0, migBadCd, 0)),
            SafeErc8569CoaGuard.PqRequiredModeDowngradeForbidden.selector
        );
    }}

    function test_evm_06_safe_v150_module_guard() external {{
        (EvmMockSafe safe, , , SafeErc8569CoaGuard guard) = _setup();
        uint64 dl = uint64(block.timestamp + 600);
        address mod = {MODULE_ADDR};
        bytes memory mData = hex"cafe";

        _expectRevertSelector(
            address(safe),
            abi.encodeCall(EvmMockSafe.execTransactionFromModule, (mod, address(0x5555), 0, mData, 1)),
            SafeErc8569CoaGuard.PqAuthorizationRequired.selector
        );

        bytes32 mCp = keccak256(abi.encode(address(0x5555), uint256(0), keccak256(mData), uint8(1), mod));
        bytes32 mTxH = guard.computeModuleTxHash(mCp, mod, 0);
        bytes32 mDig = guard.computeModuleTxAuthDigest(mTxH, mCp, 0, guard.PURPOSE_SAFE_EXEC(), dl);
        guard.authorizeModuleTxWithPqQuorum(
            mTxH,
            mCp,
            0,
            guard.PURPOSE_SAFE_EXEC(),
            dl,
            BINDING_A,
            _makeProof(SEED_0, ROSTER_0, mDig, POLICY_0, BINDING_A)
        );

        safe.setTamperMode(2);
        _expectRevertSelector(
            address(safe),
            abi.encodeCall(EvmMockSafe.execTransactionFromModule, (mod, address(0x5555), 0, mData, 1)),
            SafeErc8569CoaGuard.GuardTamperingDetected.selector
        );

        safe.setTamperMode(0);
        safe.execTransactionFromModule(mod, address(0x5555), 0, mData, 1);
        require(guard.moduleTxNonce() == 1, "MOD_NONCE");
    }}

    function test_evm_07_transient_erc1271_rejects_non_gate_caller_during_migrate() external {{
        SingletonStub singletonStub = new SingletonStub();
        EvmMockSafe safe = new EvmMockSafe(address(singletonStub), 9, 12);
        EvmBoundVerifier qv = new EvmBoundVerifier(ROSTER_0, SEED_0, ROSTER_1, SEED_1);
        SpyCoaPairDeployer spyDeployer = new SpyCoaPairDeployer();
        (SafeErc8569CoaGuard guard, CoaRotationGateReference gate) = spyDeployer.deployAndActivate(
            address(safe), address(qv), ROSTER_0, POLICY_0, hex"{pol0_hex}", 4_000_000_000
        );
        uint64 dl = uint64(block.timestamp + 600);
        bytes memory goodCoaData = abi.encode(hex"{pol0_hex}", hex"{pol1_good_hex}", hex"{witness_hex}");
        bytes32 rotDig = guard.computeRotateCouncilDigest(1, ROSTER_1, POLICY_1, 1, dl, keccak256(goodCoaData));
        // Inside gate.migrate: gate itself gets 0x1626ba7e, then SpyCoaPolicyVerifier probes guard.isValidSignature
        // with the EXACT in-flight digest from msg.sender == spy != gate and asserts 0xffffffff!
        guard.rotatePqCouncilPolicy(
            ROSTER_1,
            POLICY_1,
            1,
            1,
            dl,
            BINDING_A,
            _makeProof(SEED_0, ROSTER_0, rotDig, POLICY_0, BINDING_A),
            goodCoaData
        );
        require(guard.councilEpoch() == 1 && gate.epoch() == 1, "SPY_VERIFIED_ROTATION");
        require(guard.isValidSignature(keccak256("POST"), "") == bytes4(0xffffffff), "ERC1271_POST_MIGRATE");
    }}
}}

/// @dev `setUp` stores 256 owners in its own transaction, so the guard's first `getOwners()` read is fully cold.
contract KitMReferenceLimitsTest {{
    CoaPolicyVerifierReference private _ver;
    EvmMockSafe private _safe;

    function setUp() public {{
        bytes32 roster = keccak256("KIT_M_ROSTER_0");
        _ver = new CoaPolicyVerifierReference();
        _safe = new EvmMockSafe(address(new SingletonStub()), 9, 256);
        EvmBoundVerifier qv = new EvmBoundVerifier(roster, roster, roster, roster);
        SafeErc8569CoaGuard guard = new SafeErc8569CoaGuard(
            address(_safe), address(qv), 16_000_000, address(0), 0, roster, (uint256(9) << 16) | uint256(12)
        );
        _safe.setGuardsRaw(address(guard), address(guard));
    }}

    function deployGate(uint8 domains, uint8 minBlocking, bytes calldata pol) external returns (address) {{
        return address(
            new CoaRotationGateReference(
                address(this), address(_ver), keccak256("UNIVERSE"), domains, minBlocking, 1, pol
            )
        );
    }}

    function _expectDeployRevert(uint8 domains, uint8 minBlocking, bytes memory pol, bytes4 expectedSel) private {{
        (bool ok, bytes memory ret) =
            address(this).call(abi.encodeCall(this.deployGate, (domains, minBlocking, pol)));
        require(!ok && ret.length >= 4 && bytes4(ret) == expectedSel, "WRONG_DEPLOY_RESULT");
    }}

    function test_evm_08_cold_owner_read_at_max_safe_owners() external {{
        uint256 gasBefore = gasleft();
        _safe.execTransaction(address(0x5555), 1, "", 0);
        require(gasBefore - gasleft() > 537_600, "OWNER_READ_WAS_NOT_COLD");
        require(_safe.nonce() == 1, "COLD_256_OWNER_EXEC");
    }}

    function test_evm_09_reference_gate_domain_cap_and_blocking_floor() external {{
        require(this.deployGate(12, 3, hex"{pol_13_seats_hex}") != address(0), "13_SEATS_12_DOMAINS");
        _expectDeployRevert(13, 3, hex"{pol_13_domains_hex}", bytes4(keccak256("InvalidDomainCount()")));
        _expectDeployRevert(
            12, 4, hex"{pol_13_seats_hex}", ICoaRotationGate.AuthorityConcentrationDetected.selector
        );
    }}
}}
"""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            (tmp / "foundry.toml").write_text(
                '[profile.default]\n'
                'src = "src"\n'
                'test = "test"\n'
                'out = "out"\n'
                'cache_path = "cache"\n'
                'evm_version = "prague"\n'
                'optimizer = true\n'
                'optimizer_runs = 10000\n'
                'bytecode_hash = "none"\n',
                encoding="utf-8",
            )
            (tmp / "src").mkdir()
            (tmp / "test").mkdir()
            shutil.copy2(CONTRACT_PATH, tmp / "src" / "SafeErc8569CoaGuard.sol")
            shutil.copy2(coa_gate_ref_path, tmp / "src" / "CoaRotationGateReference.sol")
            shutil.copy2(coa_iface_ref_path, tmp / "src" / "ICoaRotationGate.sol")
            (tmp / "test" / "KitMEvmParity.t.sol").write_text(solidity_test_src, encoding="utf-8")

            proc = subprocess.run(
                [forge_bin, "test", "--offline", "--use", solc_bin, "-vv"],
                cwd=tmpdir,
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(
                proc.returncode,
                0,
                f"real EVM forge test failed (rc={proc.returncode}):\n{proc.stdout}\n{proc.stderr}",
            )
            self.assertIn("9 tests passed, 0 failed", proc.stdout)

    def test_26_coa_domain_cap_floor_and_epoch_order_match_solidity(self) -> None:
        def make_gate(seat_domains: list[int], domain_count: int, min_blocking: int) -> MockCoaRotationGateTarget:
            return MockCoaRotationGateTarget(
                COA_ADDR,
                b"\x60\x80_COA",
                build_coa_policy_bytes(ROSTER_0, seat_domains, 10),
                domain_count=domain_count,
                min_blocking=min_blocking,
                account=GUARD_ADDR,
            )

        # Same three outcomes as the real reference gate in test_evm_09
        shared = [min(i, 11) for i in range(13)]
        self.assertEqual(make_gate(shared, 12, 3).active_seat_domains, shared)
        for seat_domains, domain_count, min_blocking, expected in (
            (list(range(13)), 13, 3, "InvalidDomainCount"),
            (list(range(13)), 12, 3, "InvalidPolicy"),
            (shared, 12, 4, "AuthorityConcentrationDetected"),
        ):
            with self.assertRaises(GuardRevert) as ctx:
                make_gate(seat_domains, domain_count, min_blocking)
            self.assertEqual(ctx.exception.error_name, expected)

        # An oversized policy is reported before an out-of-range domain count, as incumbent or as proposal
        valid_policy = build_coa_policy_bytes(ROSTER_0, shared, 10)
        oversized_policy = valid_policy + bytes(COA_POLICY_MAX_BYTES + 1 - len(valid_policy))
        with self.assertRaises(GuardRevert) as ctx:
            MockCoaRotationGateTarget(
                COA_ADDR,
                b"\x60\x80_COA",
                oversized_policy,
                domain_count=13,
                min_blocking=3,
                account=GUARD_ADDR,
            )
        self.assertEqual(ctx.exception.error_name, "InvalidPolicy")
        gate = make_gate(shared, 12, 3)
        gate.domain_count = 13
        for new_policy, expected in ((oversized_policy, "InvalidPolicy"), (valid_policy, "InvalidDomainCount")):
            with self.assertRaises(GuardRevert) as ctx:
                gate._require_conserved(valid_policy, new_policy)
            self.assertEqual(ctx.exception.error_name, expected)

        for key, preset in SAFE_PRESETS.items():
            self.assertLessEqual(preset.domains, 12, key)

        # `_validateNewCouncilTransition` checks the epoch before the signer binding on both rotation paths
        guard, _, _, _, _ = make_env()
        with self.assertRaises(GuardRevert) as ctx:
            guard.rotate_pq_council_policy(
                new_roster_root=ROSTER_1,
                new_policy=POLICY_1,
                new_epoch=2,
                nonce=1,
                deadline=T0 + 600,
                signer_binding=ZERO_BYTES32,
                pq_quorum_proof=b"\x01",
                coa_gate_data=b"\x01",
            )
        self.assertEqual(ctx.exception.error_name, "InvalidEpoch")
        with self.assertRaises(GuardRevert) as ctx:
            guard.authorize_owner_mutation_with_coa(
                safe_tx_hash=keccak256(b"EPOCH_ORDER"),
                call_params_hash=keccak256(b"EPOCH_ORDER_PARAMS"),
                safe_nonce=0,
                new_roster_root=ROSTER_1,
                new_policy=POLICY_1,
                new_epoch=2,
                deadline=T0 + 600,
                signer_binding=ZERO_BYTES32,
                pq_quorum_proof=b"\x01",
                coa_gate_data=b"\x01",
            )
        self.assertEqual(ctx.exception.error_name, "InvalidEpoch")


if __name__ == "__main__":
    unittest.main()
