# SPDX-License-Identifier: MIT
"""Unit & parity test suite for Drop-In erc4337-paymaster-pq-sim (`erc4337-paymaster-pq-sim`)."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True

KIT_DIR = Path(__file__).resolve().parent
SIM_PY = KIT_DIR / "paymaster_pq_sim.py"
SIM_MJS = KIT_DIR / "paymaster_pq_sim.mjs"

sim = sys.modules.get("paymaster_pq_sim")
if sim is None:
    _SPEC = importlib.util.spec_from_file_location("paymaster_pq_sim", SIM_PY)
    assert _SPEC is not None and _SPEC.loader is not None
    sim = importlib.util.module_from_spec(_SPEC)
    sys.modules["paymaster_pq_sim"] = sim
    _SPEC.loader.exec_module(sim)

# Base64-encoded lowercase forbidden tokens so the test file never embeds them literally.
_FORBIDDEN_TOKENS_B64 = (
    "b3BlbnplcHBlbGlu",  # embargoed vendor
    "Z2VtaW5p",
    "Y2xhdWRl",
    "Y29kZXg=",
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_INTERNAL_ID_RE = re.compile(r"\b[DF]-\d{1,4}\b")
_MJS_IMPORT_RE = re.compile(r'^\s*import\s+[\s\S]*?\s+from\s+["\']([^"\']+)["\']', re.MULTILINE)


def _run_py(*args: str) -> subprocess.CompletedProcess[str]:
    env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
    return subprocess.run(
        [sys.executable, "-B", str(SIM_PY), *args],
        cwd=str(KIT_DIR),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _run_node(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["node", str(SIM_MJS), *args],
        cwd=str(KIT_DIR),
        capture_output=True,
        text=True,
        check=False,
    )


class TestKitLProtocolAndEconomics(unittest.TestCase):
    def test_protocol_constants_match_spec(self) -> None:
        self.assertEqual(sim.PAYMASTER_SIG_MAGIC, "0x22e325a297439656")
        self.assertEqual(sim.UNUSED_GAS_PENALTY_PERCENT, 10)
        self.assertEqual(sim.UNUSED_GAS_PENALTY_THRESHOLD, 40_000)
        self.assertEqual(sim.EIP_7825_TX_GAS_CAP, 16_777_216)
        self.assertEqual(sim.GETH_TX_MAX_SIZE_BYTES, 131_072)
        self.assertEqual(sim.ARBITRUM_TX_SIZE_CAP_BYTES, 95_000)
        self.assertEqual(sim.LINEA_TX_SIZE_CAP_BYTES, 60_000)
        self.assertEqual(sim.ERC_7562_MAX_USEROP_SIZE_BYTES, 8_192)
        self.assertEqual(sim.ERC_7562_MAX_VERIFICATION_GAS, 500_000)
        self.assertEqual(sim.EIP_8141_PUBLIC_MAX_VERIFY_GAS, 100_000)
        self.assertEqual(len(sim.WORKLOADS), 10)
        self.assertEqual(len(sim.PROVIDERS), 6)
        self.assertEqual(len(sim.NETWORKS), 5)

    def test_calldata_floors_eip7623_and_eip7976(self) -> None:
        # All non-zero conservative upper bound for 7,856 B SLH-DSA sig
        f_all_nz = sim.compute_calldata_floors(7_856)
        self.assertEqual(f_all_nz["zero_bytes"], 0)
        self.assertEqual(f_all_nz["nonzero_bytes"], 7_856)
        self.assertEqual(f_all_nz["calldata_tokens"], 4 * 7_856)
        self.assertEqual(f_all_nz["eip7623_floor_gas"], 21_000 + 40 * 7_856)
        self.assertEqual(f_all_nz["eip7976_floor_gas"], 15_000 + 64 * 7_856)

        # Exact zero / non-zero split
        f_split = sim.compute_calldata_floors(1_000, zero_bytes=250)
        self.assertEqual(f_split["zero_bytes"], 250)
        self.assertEqual(f_split["nonzero_bytes"], 750)
        self.assertEqual(f_split["calldata_tokens"], 250 + 4 * 750)
        self.assertEqual(f_split["std_calldata_gas"], 4 * 250 + 16 * 750)
        self.assertEqual(f_split["eip7623_floor_gas"], 21_000 + 10 * 250 + 40 * 750)
        self.assertEqual(f_split["eip7976_floor_gas"], 15_000 + 16 * 250 + 64 * 750)

        # Monotonicity regression: increasing zero_bytes must strictly lower gas without inflating callGasLimit
        r_z0 = sim.plan_migration_funding(workload_id="slh_dsa_single", zero_bytes=0)
        r_z4k = sim.plan_migration_funding(workload_id="slh_dsa_single", zero_bytes=4_000)
        self.assertEqual(r_z4k["gas"]["call_gas_limit"], r_z0["gas"]["call_gas_limit"])
        self.assertEqual(r_z0["gas"]["direct_tx_gas"] - r_z4k["gas"]["direct_tx_gas"], 12 * 4_000)
        self.assertEqual(r_z0["gas"]["userop_max_gas"] - r_z4k["gas"]["userop_max_gas"], 12 * 4_000)

    def test_unused_gas_penalty_across_ep_versions_and_threshold(self) -> None:
        # EP v0.7: 10% on pooled (callGasLimit + paymasterPostOpGasLimit) with zero threshold
        p_v07_30k = sim.compute_unused_gas_penalty("v0.7", 30_000, 0)
        self.assertTrue(p_v07_30k["penalty_active"])
        self.assertEqual(p_v07_30k["threshold_gas"], 0)
        self.assertEqual(p_v07_30k["penalty_percent"], 10)
        self.assertEqual(p_v07_30k["call_unused_penalty_gas"], 3_000)
        self.assertEqual(p_v07_30k["post_op_unused_penalty_gas"], 0)
        self.assertEqual(p_v07_30k["total_unused_penalty_gas"], 3_000)

        # Pooled 25k + 25k = 50k: v0.7 charges 5,000; v0.8/v0.9 charge 0 (each leg < 40,000)
        p_v07_pool = sim.compute_unused_gas_penalty("v0.7", 25_000, 25_000)
        self.assertEqual(p_v07_pool["call_unused_penalty_gas"], 2_500)
        self.assertEqual(p_v07_pool["post_op_unused_penalty_gas"], 2_500)
        self.assertEqual(p_v07_pool["total_unused_penalty_gas"], 5_000)

        # Fractional pooling invariant: 15 + 15 = 30 -> floor(30*10/100) == 3 == 1 + 2
        p_v07_frac = sim.compute_unused_gas_penalty("v0.7", 15, 15)
        self.assertEqual(p_v07_frac["total_unused_penalty_gas"], 3)
        self.assertEqual(
            p_v07_frac["call_unused_penalty_gas"] + p_v07_frac["post_op_unused_penalty_gas"],
            p_v07_frac["total_unused_penalty_gas"],
        )

        # 1,000,000 unused CGL burns 100,000 penalty gas on v0.7, v0.8, and v0.9 alike
        for ep in ("v0.7", "v0.8", "v0.9"):
            p_1m = sim.compute_unused_gas_penalty(ep, 1_000_000, 0)
            self.assertTrue(p_1m["penalty_active"])
            self.assertEqual(p_1m["penalty_percent"], 10)
            self.assertEqual(p_1m["total_unused_penalty_gas"], 100_000)

        # EP v0.8 & v0.9: per-leg strict > 40,000 threshold (30k, 25k+25k, 40,000 -> 0; 40,001 -> 4,000)
        for ep in ("v0.8", "v0.9"):
            p_30k = sim.compute_unused_gas_penalty(ep, 30_000, 0)
            self.assertEqual(p_30k["threshold_gas"], 40_000)
            self.assertEqual(p_30k["total_unused_penalty_gas"], 0)

            p_25k_pool = sim.compute_unused_gas_penalty(ep, 25_000, 25_000)
            self.assertEqual(p_25k_pool["total_unused_penalty_gas"], 0)

            p_exact = sim.compute_unused_gas_penalty(ep, 40_000, 40_000)
            self.assertTrue(p_exact["penalty_active"])
            self.assertEqual(p_exact["call_unused_penalty_gas"], 0)
            self.assertEqual(p_exact["post_op_unused_penalty_gas"], 0)
            self.assertEqual(p_exact["total_unused_penalty_gas"], 0)

            p_above = sim.compute_unused_gas_penalty(ep, 40_001, 40_001)
            self.assertEqual(p_above["call_unused_penalty_gas"], 4_000)
            self.assertEqual(p_above["post_op_unused_penalty_gas"], 4_000)
            self.assertEqual(p_above["total_unused_penalty_gas"], 8_000)

        # CLI unsigned ASCII-only safe-integer parity across Python and Node (incl. --list-presets)
        for bad_int in ("\u0661\u0660", "+10", "-0", "-1", "9007199254740992", "0" * 40 + "1"):
            self.assertEqual(_run_py("--unused-call-gas", bad_int).returncode, 2, bad_int)
            self.assertEqual(_run_node("--unused-call-gas", bad_int).returncode, 2, bad_int)
        self.assertEqual(_run_py("--list-presets", "--unused-call-gas=-1").returncode, 2)
        self.assertEqual(_run_node("--list-presets", "--unused-call-gas=-1").returncode, 2)
        self.assertEqual(_run_py("--list-presets", "--unused-call-gas=9007199254740992").returncode, 2)
        self.assertEqual(_run_node("--list-presets", "--unused-call-gas=9007199254740992").returncode, 2)
        self.assertEqual(_run_py("--help", "--unused-call-gas=-1").returncode, 0)
        self.assertEqual(_run_node("--help", "--unused-call-gas=-1").returncode, 0)
        self.assertEqual(_run_py("--unused-call-gas=-1", "--help").returncode, 2)
        self.assertEqual(_run_node("--unused-call-gas=-1", "--help").returncode, 2)

    def test_migra_native_eip1559_relay_and_forced_4337_comparison(self) -> None:
        res_native = sim.plan_migration_funding(
            workload_id="migra_0_0",
            provider_id="pimlico",
            ep_version="v0.9",
            gas_price_gwei="10",
            eth_price_usd="3000",
        )
        self.assertEqual(res_native["routing"]["primary_route"], "NATIVE_EIP1559_RELAY")
        self.assertEqual(res_native["gas"]["direct_tx_gas"], 2_043_765)
        self.assertEqual(res_native["economics"]["direct_tx_cost_usd"], "61.31")
        self.assertTrue(res_native["policy"]["flags"]["erc7562_lim010_blocked"])
        self.assertTrue(res_native["policy"]["flags"]["erc7562_lim060_blocked"])

        # At 1 gwei, MIGRA (0,0) direct tx is $6.13
        res_1gwei = sim.plan_migration_funding(
            workload_id="migra_0_0",
            provider_id="alchemy",
            ep_version="v0.9",
            gas_price_gwei="1",
            eth_price_usd="3000",
        )
        self.assertEqual(res_1gwei["economics"]["direct_tx_cost_usd"], "6.13")

        # Deep MIGRA (2,8) & (3,8) on L1 fit native relay, but Arbitrum 95 KB blocks both
        for wid, expected_usd in (("migra_deferred_2_8", "416.10"), ("migra_deferred_3_8", "475.20")):
            res_l1 = sim.plan_migration_funding(workload_id=wid, network_id="ethereum_l1")
            self.assertEqual(res_l1["routing"]["primary_route"], "NATIVE_EIP1559_RELAY")
            self.assertEqual(res_l1["economics"]["direct_tx_cost_usd"], expected_usd)

            res_arb = sim.plan_migration_funding(workload_id=wid, network_id="arbitrum")
            self.assertTrue(res_arb["policy"]["flags"]["l2_sequencer_cap_blocked"])
            self.assertEqual(res_arb["routing"]["primary_route"], "SPLIT_OR_DIRECT_TX")

        # Forcing 4337 mode on MIGRA (0,0) with Pimlico v0.9 routes to VERIFYING_PAYMASTER_V09
        res_4337 = sim.plan_migration_funding(
            workload_id="migra_0_0",
            provider_id="pimlico",
            ep_version="v0.9",
            prefer_native_relay=False,
        )
        self.assertEqual(res_4337["routing"]["primary_route"], "VERIFYING_PAYMASTER_V09")
        self.assertTrue(res_4337["routing"]["requires_private_bundler"])

    def test_verifying_v09_vs_serial_aa34_and_candide_signing_phase(self) -> None:
        r_v09 = sim.plan_migration_funding(
            workload_id="slh_dsa_single",
            provider_id="pimlico",
            ep_version="v0.9",
        )
        self.assertEqual(r_v09["routing"]["primary_route"], "VERIFYING_PAYMASTER_V09")
        self.assertTrue(r_v09["signing"]["parallel_signing_supported"])
        self.assertEqual(r_v09["signing"]["paymaster_sig_magic"], sim.PAYMASTER_SIG_MAGIC)
        self.assertFalse(r_v09["signing"]["serial_signing_aa34_risk"])
        self.assertTrue(r_v09["paymaster_deposit_sizing"]["empty_context"])
        self.assertFalse(r_v09["paymaster_deposit_sizing"]["requires_stake"])
        self.assertEqual(r_v09["paymaster_deposit_sizing"]["staking_rules"], [])

        r_v08 = sim.plan_migration_funding(
            workload_id="slh_dsa_single",
            provider_id="pimlico",
            ep_version="v0.8",
        )
        self.assertFalse(r_v08["signing"]["parallel_signing_supported"])
        self.assertIsNone(r_v08["signing"]["paymaster_sig_magic"])
        self.assertTrue(r_v08["signing"]["serial_signing_aa34_risk"])
        self.assertEqual(r_v08["routing"]["primary_route"], "PRIVATE_BUNDLER_REQUIRED")

        r_candide = sim.plan_migration_funding(
            workload_id="calendar_shrincs_fast",
            provider_id="candide",
            ep_version="v0.9",
            signing_phase="finalize",
        )
        self.assertEqual(r_candide["signing"]["candide_signing_phase"], "finalize")
        self.assertEqual(r_candide["routing"]["primary_route"], "VERIFYING_PAYMASTER_V09")
        self.assertTrue(r_candide["provider"]["eip7702_opt_in"])

        # EP v0.7/v0.8 must never route to VERIFYING_PAYMASTER_V09 even on compact ERC-7562 workloads
        r_cdp_v07 = sim.plan_migration_funding(
            workload_id="calendar_shrincs_fast",
            provider_id="coinbase_cdp",
            ep_version="v0.7",
        )
        self.assertEqual(r_cdp_v07["routing"]["primary_route"], "PRIVATE_BUNDLER_REQUIRED")
        self.assertIn("EP_SERIAL_SIGNING_AA34", r_cdp_v07["policy"]["active_blockers"])

        r_candide_v08 = sim.plan_migration_funding(
            workload_id="calendar_shrincs_fast",
            provider_id="candide",
            ep_version="v0.8",
        )
        self.assertEqual(r_candide_v08["signing"]["candide_signing_phase"], "none")
        self.assertEqual(r_candide_v08["routing"]["primary_route"], "PRIVATE_BUNDLER_REQUIRED")

    def test_erc20_paymaster_staking_markup_and_enterprise_gate(self) -> None:
        # Staked Pimlico ERC-20 on compact workload -> ERC20_PAYMASTER with 10% markup
        r_ok = sim.plan_migration_funding(
            workload_id="leansphincs_160",
            provider_id="pimlico",
            ep_version="v0.9",
            payment_mode="erc20",
            staked_paymaster=True,
        )
        self.assertEqual(r_ok["routing"]["primary_route"], "ERC20_PAYMASTER")
        self.assertEqual(r_ok["economics"]["fee_or_markup_bps"], 1_000)
        self.assertFalse(r_ok["paymaster_deposit_sizing"]["empty_context"])
        self.assertTrue(r_ok["paymaster_deposit_sizing"]["requires_stake"])
        self.assertIn("SREP-010", r_ok["paymaster_deposit_sizing"]["staking_rules"])
        self.assertGreater(
            int(r_ok["economics"]["userop_effective_max_cost_wei"]),
            int(r_ok["economics"]["userop_max_cost_wei"]),
        )

        # Unstaked ERC-20 blocked by ERC20_STAKE_REQUIRED
        r_unstaked = sim.plan_migration_funding(
            workload_id="leansphincs_160",
            provider_id="pimlico",
            ep_version="v0.9",
            payment_mode="erc20",
            staked_paymaster=False,
        )
        self.assertTrue(r_unstaked["policy"]["flags"]["erc20_stake_required_unmet"])
        self.assertIn("ERC20_STAKE_REQUIRED", r_unstaked["policy"]["active_blockers"])
        self.assertEqual(r_unstaked["routing"]["primary_route"], "PRIVATE_BUNDLER_REQUIRED")

        # Alchemy mainnet ERC-20 gated to Enterprise (at 5 gwei so under $20 default cap)
        r_alc_no_ent = sim.plan_migration_funding(
            workload_id="calendar_shrincs_fast",
            provider_id="alchemy",
            ep_version="v0.9",
            payment_mode="erc20",
            staked_paymaster=True,
            enterprise_tier=False,
            gas_price_gwei="5",
        )
        self.assertTrue(r_alc_no_ent["policy"]["flags"]["erc20_enterprise_gated"])
        self.assertEqual(r_alc_no_ent["routing"]["primary_route"], "PRIVATE_BUNDLER_REQUIRED")

        r_alc_ent = sim.plan_migration_funding(
            workload_id="calendar_shrincs_fast",
            provider_id="alchemy",
            ep_version="v0.9",
            payment_mode="erc20",
            staked_paymaster=True,
            enterprise_tier=True,
            gas_price_gwei="5",
        )
        self.assertFalse(r_alc_ent["policy"]["flags"]["erc20_enterprise_gated"])
        self.assertFalse(r_alc_ent["policy"]["flags"]["alchemy_20usd_cap_blocked"])
        self.assertEqual(r_alc_ent["routing"]["primary_route"], "ERC20_PAYMASTER")

    def test_stark_eip7825_geth_128kib_and_l2_sequencer_blockers(self) -> None:
        # Fp4Compact128V2 C64 & C128 fit EIP-7825 directly, overflow under handleOps
        for wid in ("fp4_compact128_v2_c64", "fp4_compact128_v2_c128"):
            r = sim.plan_migration_funding(workload_id=wid, provider_id="pimlico", ep_version="v0.9")
            self.assertFalse(r["policy"]["flags"]["eip7825_direct_blocked"])
            self.assertTrue(r["policy"]["flags"]["eip7825_handleops_blocked"])
            self.assertEqual(r["routing"]["primary_route"], "SPLIT_OR_DIRECT_TX")

        # stark_v090_l2 exceeds Geth 128 KiB and hits EIP-7976 floor
        r_v090 = sim.plan_migration_funding(
            workload_id="stark_v090_l2",
            provider_id="pimlico",
            ep_version="v0.9",
            calldata_regime="eip7976",
        )
        self.assertTrue(r_v090["policy"]["flags"]["geth_128kib_blocked"])
        self.assertTrue(r_v090["gas"]["calldata_floor_binding"])
        self.assertEqual(r_v090["routing"]["primary_route"], "SPLIT_OR_DIRECT_TX")

        # stark_v031_l1 fits L1 EIP-7825 & 128 KiB, hits EIP-7976 floor (~6.79M), blocked on Linea 60 KB
        r_v031_7976 = sim.plan_migration_funding(
            workload_id="stark_v031_l1",
            provider_id="pimlico",
            ep_version="v0.9",
            calldata_regime="eip7976",
        )
        self.assertTrue(r_v031_7976["gas"]["calldata_floor_binding"])
        self.assertEqual(r_v031_7976["gas"]["direct_tx_gas"], 15_000 + 64 * 105_800)

        r_v031_linea = sim.plan_migration_funding(
            workload_id="stark_v031_l1",
            provider_id="pimlico",
            ep_version="v0.9",
            network_id="linea",
        )
        self.assertTrue(r_v031_linea["policy"]["flags"]["l2_sequencer_cap_blocked"])
        self.assertEqual(r_v031_linea["routing"]["primary_route"], "SPLIT_OR_DIRECT_TX")

    def test_burst_deposit_sizing_aa31_erep010(self) -> None:
        r = sim.plan_migration_funding(
            workload_id="migra_0_0",
            provider_id="pimlico",
            ep_version="v0.9",
            concurrent_ops=10,
            safety_headroom_bps=0,
            gas_price_gwei="10",
        )
        max_cost_wei = int(r["economics"]["userop_max_cost_wei"])
        self.assertEqual(int(r["paymaster_deposit_sizing"]["burst_base_wei"]), 10 * max_cost_wei)
        self.assertEqual(int(r["paymaster_deposit_sizing"]["burst_deposit_wei"]), 10 * max_cost_wei)

        r_20pct = sim.plan_migration_funding(
            workload_id="migra_0_0",
            provider_id="pimlico",
            ep_version="v0.9",
            concurrent_ops=10,
            safety_headroom_bps=2_000,
            gas_price_gwei="10",
        )
        expected_20pct = (10 * max_cost_wei * 12_000 + 9_999) // 10_000
        self.assertEqual(int(r_20pct["paymaster_deposit_sizing"]["burst_deposit_wei"]), expected_20pct)

    def test_alchemy_20usd_cap_at_10gwei_vs_1gwei(self) -> None:
        # At 10 gwei, single SLH-DSA exceeds Alchemy $20 per-UO cap
        r_10 = sim.plan_migration_funding(
            workload_id="slh_dsa_single",
            provider_id="alchemy",
            ep_version="v0.9",
            gas_price_gwei="10",
        )
        self.assertTrue(r_10["policy"]["flags"]["alchemy_20usd_cap_blocked"])
        self.assertIn("ALCHEMY_20USD_CAP", r_10["policy"]["active_blockers"])

        # At 1 gwei, Calendar-SHRINCS is well under $20 cap and passes Alchemy
        r_1 = sim.plan_migration_funding(
            workload_id="calendar_shrincs_fast",
            provider_id="alchemy",
            ep_version="v0.9",
            gas_price_gwei="1",
        )
        self.assertFalse(r_1["policy"]["flags"]["alchemy_20usd_cap_blocked"])
        self.assertEqual(r_1["routing"]["primary_route"], "VERIFYING_PAYMASTER_V09")


class TestKitLNegativeAndValidation(unittest.TestCase):
    def test_python_api_rejects_invalid_inputs(self) -> None:
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(workload_id="unknown_workload")
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(provider_id="unknown_provider")
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(ep_version="v0.6")
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(network_id="solana")
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(calldata_regime="eip9999")
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(payment_mode="credit_card")
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(signing_phase="invalid")
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(gas_price_gwei="-1")
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(gas_price_gwei="NaN")
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(gas_price_gwei=float("inf"))
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(eth_price_usd="1.234")  # > 2 decimal places
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(eth_price_usd=1.234)  # float > 2 decimal places
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(gas_price_gwei=1e-10)  # float > 9 decimal places (no silent 0 wei)
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(eth_price_usd=-0.0)
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(provider_id="pimlico", ep_version="v0.9", signing_phase="finalize")
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(provider_id="candide", ep_version="v0.8", signing_phase="finalize")
        with self.assertRaises(ValueError):
            sim.wei_to_usd_cents(10**40, 10**10)
        with self.assertRaises(TypeError):
            sim.div_round_half_up(True, 2)  # type: ignore[arg-type]
        with self.assertRaises(ValueError):
            sim.format_wei_as_eth(10**18, decimals=19)
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(concurrent_ops=0)
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(safety_headroom_bps=-1)
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(unused_call_gas=-5)
        with self.assertRaises(ValueError):
            sim.plan_migration_funding(workload_id="calendar_shrincs_fast", zero_bytes=999_999)
        with self.assertRaises(TypeError):
            sim.plan_migration_funding(concurrent_ops=True)  # type: ignore[arg-type]
        with self.assertRaises(TypeError):
            sim.plan_migration_funding(staked_paymaster="yes")  # type: ignore[arg-type]

    def test_node_api_hardening_and_prototype_pollution_safety(self) -> None:
        script = """
import * as sim from "./paymaster_pq_sim.mjs";
import assert from "node:assert/strict";

// 1. Prototype-inherited options must be ignored (Object.hasOwn enforcement)
const proto = {
  staked_paymaster: true,
  enterprise_tier: true,
  workload_id: "calendar_shrincs_fast",
  provider_id: "alchemy",
  payment_mode: "erc20",
  gas_price_gwei: "5",
};
const inheritedOpts = Object.create(proto);
const res = sim.planMigrationFunding(inheritedOpts);
assert.equal(res.inputs.workload_id, "migra_0_0");
assert.equal(res.inputs.staked_paymaster, false);
assert.equal(res.inputs.enterprise_tier, false);

// 2. Non-plain-object, unknown keys, array property-key coercion, floats, -0, NaN/Infinity, bools
assert.throws(() => sim.planMigrationFunding(null));
assert.throws(() => sim.planMigrationFunding([]));
assert.throws(() => sim.planMigrationFunding("migra_0_0"));
assert.throws(() => sim.planMigrationFunding({ unknown_option: 1 }));
assert.throws(() => sim.planMigrationFunding({ workload_id: ["migra_0_0"] }));
assert.throws(() => sim.planMigrationFunding({ concurrent_ops: 1.5 }));
assert.throws(() => sim.planMigrationFunding({ concurrent_ops: NaN }));
assert.throws(() => sim.planMigrationFunding({ concurrent_ops: Infinity }));
assert.throws(() => sim.planMigrationFunding({ unused_call_gas: -0 }));
assert.throws(() => sim.planMigrationFunding({ eth_price_usd: -0 }));
assert.throws(() => sim.planMigrationFunding({ eth_price_usd: 1.234 }));
assert.throws(() => sim.planMigrationFunding({ gas_price_gwei: 1e-10 }));
assert.throws(() => sim.planMigrationFunding({ provider_id: "pimlico", signing_phase: "finalize" }));
assert.throws(() => sim.planMigrationFunding({ provider_id: "candide", ep_version: "v0.8", signing_phase: "commit" }));
assert.throws(() => sim.divRoundHalfUp(true, 2n));
assert.throws(() => sim.formatWeiAsEth(10n ** 18n, 19));
assert.throws(() => sim.weiToUsdCents(10n ** 40n, 10n ** 10n));
"""
        proc = subprocess.run(
            ["node", "--input-type=module", "-e", script],
            cwd=str(KIT_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"Node API hardening test failed: {proc.stderr}")

    def test_cli_negative_inputs_exit_nonzero_in_both_py_and_node(self) -> None:
        bad_invocations = [
            ["--workload", "nope"],
            ["--provider", "nope"],
            ["--ep-version", "v0.6"],
            ["--gas-price-gwei", "-5"],
            ["--concurrent-ops", "0"],
            ["--zero-bytes", "9999999"],
            ["--staked-paymaster=false"],
            ["--enterprise-tier=false"],
            ["--provider", "pimlico", "--signing-phase", "finalize"],
            ["--work", "migra_0_0"],
            ["--unknown-flag"],
        ]
        for args in bad_invocations:
            py_res = _run_py(*args)
            js_res = _run_node(*args)
            self.assertNotEqual(py_res.returncode, 0, f"Python unexpectedly succeeded on {args}")
            self.assertNotEqual(js_res.returncode, 0, f"Node unexpectedly succeeded on {args}")


class TestKitLPythonNodeParity(unittest.TestCase):
    def test_node_syntax_check_passes(self) -> None:
        proc = subprocess.run(
            ["node", "--check", str(SIM_MJS)],
            cwd=str(KIT_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"node --check failed: {proc.stderr}")

    def test_self_test_identical_between_python_and_node(self) -> None:
        py_res = _run_py("--self-test")
        js_res = _run_node("--self-test")
        self.assertEqual(py_res.returncode, 0, py_res.stderr)
        self.assertEqual(js_res.returncode, 0, js_res.stderr)
        self.assertEqual(py_res.stdout, js_res.stdout)
        parsed = json.loads(py_res.stdout)
        self.assertTrue(parsed["ok"])
        self.assertGreaterEqual(parsed["passed"], 20)
        self.assertEqual(parsed["passed"], parsed["total"])

    def test_list_presets_identical_between_python_and_node(self) -> None:
        py_res = _run_py("--list-presets")
        js_res = _run_node("--list-presets")
        self.assertEqual(py_res.returncode, 0, py_res.stderr)
        self.assertEqual(js_res.returncode, 0, js_res.stderr)
        self.assertEqual(py_res.stdout, js_res.stdout)

    def test_full_vectors_exact_byte_for_byte_parity(self) -> None:
        py_res = _run_py("--vectors")
        js_res = _run_node("--vectors")
        self.assertEqual(py_res.returncode, 0, py_res.stderr)
        self.assertEqual(js_res.returncode, 0, js_res.stderr)
        self.assertEqual(py_res.stdout, js_res.stdout, "Python and Node --vectors JSON diverged!")
        payload = json.loads(py_res.stdout)
        # 10 workloads * 6 providers * 3 EP versions * 5 gas regimes = 900 matrix vectors
        self.assertEqual(payload["matrix_count"], 900)
        self.assertEqual(len(payload["matrix_vectors"]), 900)
        self.assertEqual(payload["edge_count"], 12)
        self.assertEqual(len(payload["edge_vectors"]), 12)
        edges_by_id = {v["case_id"]: v["result"] for v in payload["edge_vectors"]}
        self.assertEqual(
            edges_by_id["penalty_v08_boundary_40000"]["unused_gas_penalty"]["total_unused_penalty_gas"],
            0,
        )
        self.assertEqual(
            edges_by_id["penalty_v08_boundary_40001"]["unused_gas_penalty"]["total_unused_penalty_gas"],
            4_000,
        )
        # Confirm every single one of the 5 canonical routes is exercised across the vectors
        matrix_routes = {v["primary_route"] for v in payload["matrix_vectors"]}
        edge_routes = {v["result"]["routing"]["primary_route"] for v in payload["edge_vectors"]}
        all_routes = matrix_routes | edge_routes
        self.assertEqual(all_routes, set(sim.ROUTES))

    def test_cli_single_queries_exact_parity(self) -> None:
        cli_cases = [
            ["--workload", "migra_0_0", "--provider", "pimlico", "--ep-version", "v0.9"],
            [
                "--workload",
                "slh_dsa_single",
                "--provider",
                "alchemy",
                "--ep-version",
                "v0.8",
                "--unused-call-gas",
                "1000000",
            ],
            [
                "--workload",
                "leansphincs_160",
                "--provider",
                "pimlico",
                "--ep-version",
                "v0.9",
                "--payment-mode",
                "erc20",
                "--staked-paymaster",
                "--unused-post-op-gas",
                "40000",
            ],
            [
                "--workload",
                "stark_v031_l1",
                "--provider",
                "candide",
                "--ep-version",
                "v0.9",
                "--network",
                "arbitrum",
                "--calldata-regime",
                "eip7976",
                "--gas-price-gwei",
                "0.02",
                "--zero-bytes",
                "12000",
                "--signing-phase",
                "finalize",
            ],
            [
                "--workload",
                "fp4_compact128_v2_c128",
                "--provider",
                "coinbase_cdp",
                "--ep-version",
                "v0.7",
                "--concurrent-ops",
                "25",
                "--safety-headroom-bps",
                "1500",
            ],
        ]
        for args in cli_cases:
            py_res = _run_py(*args)
            js_res = _run_node(*args)
            self.assertEqual(py_res.returncode, 0, f"Py failed on {args}: {py_res.stderr}")
            self.assertEqual(js_res.returncode, 0, f"Node failed on {args}: {js_res.stderr}")
            self.assertEqual(py_res.stdout, js_res.stdout, f"Parity mismatch on {args}")


class TestKitLHygieneAndPurity(unittest.TestCase):
    def test_zero_forbidden_tokens_emails_internal_ids_and_external_deps(self) -> None:
        forbidden = [base64.b64decode(tok).decode("ascii") for tok in _FORBIDDEN_TOKENS_B64]
        forbidden_user_prefix = "/" + "Users" + "/"
        kit_files = sorted(p for p in KIT_DIR.iterdir() if p.is_file())
        self.assertGreaterEqual(len(kit_files), 4)

        for file_path in kit_files:
            content = file_path.read_text(encoding="utf-8")
            lower = content.lower()
            for token in forbidden:
                self.assertNotIn(token, lower, f"Forbidden token in {file_path.name}")
            self.assertNotIn(forbidden_user_prefix, content, f"Local user path leak in {file_path.name}")
            self.assertIsNone(_EMAIL_RE.search(content), f"Email found in {file_path.name}")
            self.assertIsNone(_INTERNAL_ID_RE.search(content), f"Internal ID found in {file_path.name}")

        # Verify zero external imports in paymaster_pq_sim.mjs
        mjs_src = SIM_MJS.read_text(encoding="utf-8")
        for match in _MJS_IMPORT_RE.finditer(mjs_src):
            specifier = match.group(1)
            self.assertTrue(
                specifier.startswith("node:"),
                f"Non-stdlib import {specifier!r} in {SIM_MJS.name}",
            )

        # Verify README preserves [NEEDS_VERIFY] tags
        readme_text = (KIT_DIR / "README.md").read_text(encoding="utf-8")
        self.assertIn("[NEEDS_VERIFY]", readme_text)


if __name__ == "__main__":
    unittest.main()
