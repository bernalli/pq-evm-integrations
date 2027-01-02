"""Unit tests for L2 Security Council PQ Shadow Simulator.

Validates:
- All 6 primary L2 Security Council presets (plus optional Starknet 7th)
- Dual L2BEAT Stage-2 pass/fail boundaries (0.25 blocking vs 0.50 external seats)
- Quorum-Atlas covering designs C(12,3,2)=24 and C(10,3,2)=17 & offline gap
- Hard rejection of retired 101-bit Fp3 STARK profiles (RETIRED_SECURITY_TIER) and retired Calendar-SHRINCS (RETIRED_SCHEME, 0x05 reserved; 5 active schemes)
- Arbitrum 95,000 B & Linea 60,000 B sequencer size rejections
- Fp4Compact128V2Erc8569Adapter v2.0.0 QuorumFp4WindowEval (C64 15,895,440 / C128 16,043,730 & ERC-1271 15,951,939 / 16,100,107 PASS < 16,777,216; live Sepolia t=1 16,232,380 / 16,381,483; Safe 1.5.0 16,507,888 / 16,654,254 FAILS EIP-150 4-hop)
- v2.0.0 128-bit Fp4 Single-L2 floor, private-builder EIP-7934 fallback, t>=12 crossover
- Exact Python <-> Node.js engine parity across all 6 councils x 4 rails
- Zero external CDN <script>/<link> tags and proper HTML escaping in index.html
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import unittest
from pathlib import Path

import sim_l2_council_pq as sim

KIT_DIR = Path(__file__).resolve().parent
INDEX_HTML = KIT_DIR / "index.html"


def _extract_js_engine() -> str:
    html = INDEX_HTML.read_text(encoding="utf-8")
    m = re.search(r"// === ENGINE_START ===(.*?)// === ENGINE_END ===", html, re.DOTALL)
    if not m:
        raise AssertionError("Could not locate ENGINE_START..ENGINE_END block in index.html")
    return m.group(1)


def _run_node_eval(js_snippet: str) -> object:
    engine = _extract_js_engine()
    script = engine + "\n" + js_snippet + "\n"
    proc = subprocess.run(
        ["node", "-e", script],
        capture_output=True,
        text=True,
        check=True,
        timeout=15,
    )
    return json.loads(proc.stdout)


class TestKitIL2CouncilSimulator(unittest.TestCase):
    def test_01_all_six_primary_presets_present_and_well_formed(self) -> None:
        expected = {
            "arbitrum-emergency-9of12",
            "arbitrum-non-emergency-7of12",
            "base-nested-council",
            "optimism-bicameral-2of2",
            "zksync-zip21-council",
            "polygon-pip93-council",
        }
        self.assertTrue(expected.issubset(set(sim.COUNCIL_PRESETS.keys())))
        results = sim.evaluate_all_presets(include_optional=False, eip7976=True)
        self.assertEqual(len(results), 6)
        for res in results:
            self.assertEqual(set(res["rails"].keys()), set(sim.RAIL_IDS))

    def test_02_optional_starknet_seventh_preset(self) -> None:
        res = sim.evaluate_preset("starknet-council", eip7976=True)
        self.assertEqual(res["l2beat_stage2"]["total_seats"], 12)
        self.assertEqual(res["l2beat_stage2"]["threshold"], 9)
        self.assertTrue(res["l2beat_stage2"]["stage2_pass"])
        self.assertEqual(res["quorum_atlas"]["design_notation"], "C(12,3,2)=24")

    def test_03_preset_stage2_honest_verdicts(self) -> None:
        arb_em = sim.evaluate_preset("arbitrum-emergency-9of12")
        arb_non = sim.evaluate_preset("arbitrum-non-emergency-7of12")
        base = sim.evaluate_preset("base-nested-council")
        op = sim.evaluate_preset("optimism-bicameral-2of2")
        zksync = sim.evaluate_preset("zksync-zip21-council")
        poly = sim.evaluate_preset("polygon-pip93-council")

        self.assertTrue(arb_em["l2beat_stage2"]["stage2_pass"])
        self.assertFalse(arb_non["l2beat_stage2"]["stage2_pass"])
        self.assertIn("THRESHOLD_LT_75_PCT", arb_non["l2beat_stage2"]["failures"])

        # Nested/bicameral presets with core_veto_present=True MUST FAIL Stage-2
        self.assertFalse(base["l2beat_stage2"]["stage2_pass"])
        self.assertTrue(base["metadata"]["core_veto_present"])
        self.assertTrue(base["l2beat_stage2"]["core_veto_present"])
        self.assertFalse(base["l2beat_stage2"]["no_nested_core_veto"])
        self.assertIn("NESTED_CORE_VETO_PRESENT", base["l2beat_stage2"]["failures"])

        self.assertFalse(op["l2beat_stage2"]["stage2_pass"])
        self.assertTrue(op["metadata"]["core_veto_present"])
        self.assertIn("NESTED_CORE_VETO_PRESENT", op["l2beat_stage2"]["failures"])

        self.assertFalse(zksync["l2beat_stage2"]["stage2_pass"])
        self.assertIn("THRESHOLD_LT_75_PCT", zksync["l2beat_stage2"]["failures"])
        self.assertIn("NESTED_CORE_VETO_PRESENT", zksync["l2beat_stage2"]["failures"])

        # Polygon PIP-93 8/11 = 72.73% < 75% threshold cliff
        self.assertFalse(poly["l2beat_stage2"]["stage2_pass"])
        self.assertIn("THRESHOLD_LT_75_PCT", poly["l2beat_stage2"]["failures"])

    def test_04_stage2_dual_check_blocking_boundary_025(self) -> None:
        # Exactly 25.0% external blocking weight MUST FAIL (> 0.25 required)
        at_25 = sim.evaluate_l2beat_stage2(total_seats=12, threshold=9, external_seats=3)
        self.assertFalse(at_25["external_blocking_ok"])
        self.assertFalse(at_25["external_seat_share_ok"])
        self.assertFalse(at_25["stage2_pass"])
        self.assertIn("EXTERNAL_BLOCKING_WEIGHT_LE_25_PCT", at_25["failures"])
        self.assertIn("CORE_CAN_FORCE_QUORUM", at_25["failures"])

        # Weighted case: external_seat_share = 50% (PASS) but external_weight = 2500 bps (FAIL)
        weighted_fail = sim.evaluate_l2beat_stage2(
            total_seats=12, threshold=9, external_seats=6, external_weight_bps=2500
        )
        self.assertTrue(weighted_fail["external_seat_share_ok"])
        self.assertFalse(weighted_fail["external_blocking_ok"])
        self.assertFalse(weighted_fail["stage2_pass"])

        # Weighted case: 2501 bps (>25%) + 6/12 (50% seats) PASSES dual check
        weighted_pass = sim.evaluate_l2beat_stage2(
            total_seats=12, threshold=9, external_seats=6, external_weight_bps=2501
        )
        self.assertTrue(weighted_pass["external_blocking_ok"])
        self.assertTrue(weighted_pass["external_seat_share_ok"])
        self.assertTrue(weighted_pass["stage2_pass"])

    def test_05_stage2_dual_check_external_seat_share_boundary_050(self) -> None:
        # 5/12 = 41.67%: clears >25% blocking weight, but FAILS >=50% seat share
        below_50 = sim.evaluate_l2beat_stage2(total_seats=12, threshold=9, external_seats=5)
        self.assertTrue(below_50["external_blocking_ok"])
        self.assertFalse(below_50["external_seat_share_ok"])
        self.assertFalse(below_50["dual_external_ok"])
        self.assertFalse(below_50["stage2_pass"])
        self.assertIn("EXTERNAL_SEAT_SHARE_LT_50_PCT", below_50["failures"])

        # 6/12 = 50.0%: clears both >25% blocking and >=50% seat share
        at_50 = sim.evaluate_l2beat_stage2(total_seats=12, threshold=9, external_seats=6)
        self.assertTrue(at_50["external_blocking_ok"])
        self.assertTrue(at_50["external_seat_share_ok"])
        self.assertTrue(at_50["stage2_pass"])

        # Fewer than 8 seats must fail Stage-2 minimum size
        small = sim.evaluate_l2beat_stage2(total_seats=7, threshold=6, external_seats=7)
        self.assertFalse(small["min_seats_ok"])
        self.assertFalse(small["stage2_pass"])

    def test_06_quorum_atlas_covering_designs_and_offline_gap(self) -> None:
        atlas_12 = sim.evaluate_quorum_atlas(total_seats=12, threshold=9)
        self.assertEqual(atlas_12["proof_count"], 24)
        self.assertEqual(atlas_12["design_notation"], "C(12,3,2)=24")
        self.assertEqual(atlas_12["base_offline_tolerance"], 3)
        self.assertEqual(atlas_12["atlas_offline_tolerance"], 2)
        self.assertEqual(atlas_12["offline_tolerance_gap"], 1)
        self.assertTrue(atlas_12["pause_only"])
        self.assertTrue(atlas_12["requires_expiry_and_epoch_nonce"])

        atlas_10 = sim.evaluate_quorum_atlas(total_seats=10, threshold=7)
        self.assertEqual(atlas_10["proof_count"], 17)
        self.assertEqual(atlas_10["design_notation"], "C(10,3,2)=17")
        self.assertEqual(atlas_10["base_offline_tolerance"], 3)
        self.assertEqual(atlas_10["atlas_offline_tolerance"], 2)

    def test_07_retired_101bit_fp3_hard_rejection(self) -> None:
        for retired_id in (
            "fp3_101bit",
            "blinded_fp3",
            "v031_fp3",
            "v090_fp3_leansphincs",
            "v090_fp3_mldsa65",
            "custom-fp3-profile",
            "101bit-stark",
        ):
            with self.assertRaises(sim.RetiredSecurityTierError) as ctx:
                sim.validate_security_tier(retired_id)
            self.assertEqual(ctx.exception.code, "RETIRED_SECURITY_TIER")
            self.assertIn("RETIRED_SECURITY_TIER", str(ctx.exception))

        # Direct call via evaluate_rail also hard-rejects retired Fp3
        with self.assertRaises(sim.RetiredSecurityTierError):
            sim.evaluate_rail("blinded_fp3", 12, 9)

    def test_08_direct_leansphincs_eip7976_floor_and_size_caps(self) -> None:
        # t=9 on L1 under EIP-7976: floor-bound >= 4.11M, passes L1 128 KiB, FAILS Linea 60 KB
        r9 = sim.evaluate_rail("direct_leansphincs_160", 12, 9, network="l1_op_base", eip7976=True)
        self.assertEqual(r9["gas_regime"], "FLOOR_BOUND")
        self.assertGreaterEqual(r9["gas_used"], 4_110_000)
        self.assertTrue(r9["sequencer_fit"]["l1_op_base"]["fits"])
        self.assertTrue(r9["sequencer_fit"]["arbitrum"]["fits"])
        self.assertFalse(r9["sequencer_fit"]["linea"]["fits"])
        self.assertEqual(r9["max_t_l1_128kib"], 18)
        self.assertEqual(r9["max_t_linea_60kb"], 8)

        # Linea boundary: t=8 PASS, t=9 FAIL
        r8_linea = sim.evaluate_rail("direct_leansphincs_160", 12, 8, network="linea", eip7976=True)
        r9_linea = sim.evaluate_rail("direct_leansphincs_160", 12, 9, network="linea", eip7976=True)
        self.assertEqual(r8_linea["verdict"], "PASS_PUBLIC_MEMPOOL")
        self.assertEqual(r9_linea["verdict"], "SIZE_FAIL_SEQUENCER_CAP")

        # Geth 128 KiB boundary: t=18 PASS, t=19 FAIL
        r18 = sim.evaluate_rail("direct_leansphincs_160", 24, 18, network="l1_op_base", eip7976=True)
        r19 = sim.evaluate_rail("direct_leansphincs_160", 24, 19, network="l1_op_base", eip7976=True)
        self.assertTrue(r18["sequencer_fit"]["l1_op_base"]["fits"])
        self.assertFalse(r19["sequencer_fit"]["l1_op_base"]["fits"])

    def test_09_compact128_v200_adapter_and_erc1271_pass_while_safe150_fails_eip150(self) -> None:
        rail = sim.evaluate_rail("fp4_compact128_v2_adapter", 12, 9, network="l1_op_base", eip7976=True)
        c64 = rail["variants"]["C64"]
        c128 = rail["variants"]["C128"]

        # Live Sepolia v1.0.0 direct receipts (t=1 fixtures)
        self.assertEqual(c64["sepolia_live_gas_used"], 16_232_380)
        self.assertEqual(c64["rlp_bytes"], 121_113)
        self.assertEqual(c128["sepolia_live_gas_used"], 16_381_483)
        self.assertEqual(c128["rlp_bytes"], 120_729)

        # C64 v2.0.0 QuorumFp4WindowEval (Prague=Osaka): adapter & standalone ERC-1271 PASS < 16,777,216
        self.assertEqual(c64["adapter_gas_used"], 15_895_440)
        self.assertEqual(c64["erc1271_gas_used"], 15_951_939)
        self.assertLessEqual(c64["outer_gas_limit"], sim.EIP_7825_TX_GAS_CAP)
        self.assertTrue(c64["eip7825_pass"])
        self.assertTrue(c64["erc1271_eip7825_pass"])
        self.assertEqual(c64["verdict"], "PASS_ADAPTER_PENDING_SEPOLIA_REDEPLOY")
        # Safe 1.5.0 execTransaction fails EIP-150 4-hop cap
        self.assertEqual(c64["safe_v15_gas_used"], 16_507_888)
        self.assertGreater(c64["safe_v15_outer_gas_limit"], sim.EIP_7825_TX_GAS_CAP)
        self.assertFalse(c64["safe_v15_eip7825_pass"])
        self.assertEqual(c64["safe_v15_verdict"], "REJECTED_SAFE_V15_EIP150_4HOP")

        # C128 v2.0.0 QuorumFp4WindowEval (Prague=Osaka): adapter & standalone ERC-1271 PASS < 16,777,216
        self.assertEqual(c128["adapter_gas_used"], 16_043_730)
        self.assertEqual(c128["erc1271_gas_used"], 16_100_107)
        self.assertLessEqual(c128["outer_gas_limit"], sim.EIP_7825_TX_GAS_CAP)
        self.assertTrue(c128["eip7825_pass"])
        self.assertTrue(c128["erc1271_eip7825_pass"])
        self.assertEqual(c128["verdict"], "PASS_ADAPTER_PENDING_SEPOLIA_REDEPLOY")
        # Safe 1.5.0 execTransaction fails EIP-150 4-hop cap
        self.assertEqual(c128["safe_v15_gas_used"], 16_654_254)
        self.assertGreater(c128["safe_v15_outer_gas_limit"], sim.EIP_7825_TX_GAS_CAP)
        self.assertFalse(c128["safe_v15_eip7825_pass"])
        self.assertEqual(c128["safe_v15_verdict"], "REJECTED_SAFE_V15_EIP150_4HOP")

        # Large council (N=100 > 64) selects C128 adapter, which passes EIP-7825 under v2.0.0
        large = sim.evaluate_rail("fp4_compact128_v2_adapter", 100, 64, network="l1_op_base", eip7976=True)
        self.assertEqual(large["selected_variant"], "C128")
        self.assertEqual(large["verdict"], "PASS_ADAPTER_PENDING_SEPOLIA_REDEPLOY")
        self.assertFalse(large["variants"]["C128"]["safe_v15_eip7825_pass"])

    def test_10_arbitrum_95kb_and_linea_60kb_reject_compact128_and_require_dcfs(self) -> None:
        arb_rail = sim.evaluate_rail("fp4_compact128_v2_adapter", 12, 9, network="arbitrum", eip7976=True)
        self.assertFalse(arb_rail["sequencer_fit"]["arbitrum"]["fits"])
        self.assertFalse(arb_rail["active_network_size_pass"])
        self.assertEqual(arb_rail["verdict"], "SIZE_FAIL_USE_2TX_DCFS")
        self.assertEqual(arb_rail["sequencer_fit"]["arbitrum"]["dcfs_chunks_required"], 2)

        linea_rail = sim.evaluate_rail("fp4_compact128_v2_adapter", 12, 9, network="linea", eip7976=True)
        self.assertFalse(linea_rail["sequencer_fit"]["linea"]["fits"])
        self.assertFalse(linea_rail["active_network_size_pass"])
        self.assertIn("DCFS", linea_rail["verdict"])
        self.assertEqual(linea_rail["sequencer_fit"]["linea"]["dcfs_chunks_required"], 3)

    def test_11_v090_fp4_single_l2_eip7976_floor_and_crossover_t12(self) -> None:
        # At t=9: Direct SLH-DSA (~8.86M) beats v2.0.0 Fp4 Single-L2 (~11.02M post-7976)
        slh9 = sim.evaluate_rail("direct_slh_dsa_128s", 12, 9, network="l1_op_base", eip7976=True)
        l2_9 = sim.evaluate_rail("v090_fp4_single_l2", 12, 9, network="l1_op_base", eip7976=True)
        self.assertEqual(l2_9["gas_regime"], "FLOOR_BOUND")
        self.assertGreaterEqual(l2_9["calldata_floor_excl_base_gas"], 10_980_000)
        self.assertLessEqual(l2_9["calldata_floor_excl_base_gas"], 11_010_000)
        self.assertLess(slh9["gas_used"], l2_9["gas_used"])
        self.assertFalse(l2_9["beats_direct_slh_dsa"])
        self.assertEqual(l2_9["verdict"], "SIZE_FAIL_PRIVATE_BUILDER_EIP7934")

        # At t=11: Direct still wins; at t=12: Single-L2 wins
        l2_11 = sim.evaluate_rail("v090_fp4_single_l2", 16, 11, network="l1_op_base", eip7976=True)
        l2_12 = sim.evaluate_rail("v090_fp4_single_l2", 16, 12, network="l1_op_base", eip7976=True)
        self.assertFalse(l2_11["beats_direct_slh_dsa"])
        self.assertTrue(l2_12["beats_direct_slh_dsa"])

    def test_12_direct_slh_dsa_arbitrum_and_linea_size_bounds(self) -> None:
        # 9-of-12 SLH-DSA (~71 KB) fits Arbitrum 95 KB but FAILS Linea 60 KB
        r9 = sim.evaluate_rail("direct_slh_dsa_128s", 12, 9, network="arbitrum", eip7976=True)
        self.assertTrue(r9["sequencer_fit"]["arbitrum"]["fits"])
        self.assertFalse(r9["sequencer_fit"]["linea"]["fits"])
        self.assertEqual(r9["gas_regime"], "EXEC_BOUND")
        self.assertEqual(r9["verdict"], "PASS_PUBLIC_MEMPOOL")

        # 13 SLH-DSA sigs (~102 KB) FAILS Arbitrum 95 KB
        r13 = sim.evaluate_rail("direct_slh_dsa_128s", 16, 13, network="arbitrum", eip7976=True)
        self.assertFalse(r13["sequencer_fit"]["arbitrum"]["fits"])
        self.assertEqual(r13["verdict"], "SIZE_FAIL_SEQUENCER_CAP")

    def test_13_cli_json_markdown_and_retired_profile_exit_code(self) -> None:
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        proc_json = subprocess.run(
            ["python3", str(KIT_DIR / "sim_l2_council_pq.py"), "--primary-six", "--json"],
            capture_output=True,
            text=True,
            check=True,
            env=env,
            timeout=15,
        )
        data = json.loads(proc_json.stdout)
        self.assertEqual(len(data), 6)

        proc_md = subprocess.run(
            [
                "python3",
                str(KIT_DIR / "sim_l2_council_pq.py"),
                "--council",
                "arbitrum-emergency-9of12",
                "--markdown",
            ],
            capture_output=True,
            text=True,
            check=True,
            env=env,
            timeout=15,
        )
        self.assertIn("C(12,3,2)=24", proc_md.stdout)
        self.assertIn("RETIRED_SECURITY_TIER", proc_md.stdout)

        proc_ret = subprocess.run(
            ["python3", str(KIT_DIR / "sim_l2_council_pq.py"), "--check-profile", "fp3_101bit", "--json"],
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=15,
        )
        self.assertEqual(proc_ret.returncode, 2)
        ret_data = json.loads(proc_ret.stdout)
        self.assertEqual(ret_data["status"], "RETIRED_SECURITY_TIER")
        self.assertFalse(ret_data["allowed"])

    def test_14_exact_python_node_js_parity_all_6_councils_x_4_rails_eip7976_on_and_off(self) -> None:
        for eip7976 in (True, False):
            py_results = sim.evaluate_all_presets(include_optional=False, eip7976=eip7976)
            js_flag = "true" if eip7976 else "false"
            ids_json = json.dumps(list(sim.PRIMARY_SIX_COUNCIL_IDS))
            js_results = _run_node_eval(
                f"const ids = {ids_json};\n"
                f"const out = ids.map(id => evaluatePreset(id, null, {js_flag}));\n"
                "console.log(JSON.stringify(out));"
            )
            self.assertEqual(py_results, js_results, f"Parity mismatch for eip7976={eip7976}")

    def test_15_exact_python_node_js_parity_custom_boundaries_and_retired_guard(self) -> None:
        cases = [
            (12, 9, 3, "l1_op_base", True),
            (12, 9, 5, "arbitrum", True),
            (12, 9, 6, "linea", True),
            (10, 7, 6, "linea", False),
            (100, 64, 80, "l1_op_base", True),
        ]
        py_out = [sim.evaluate_council(n, t, e, net, f7976) for (n, t, e, net, f7976) in cases]
        cases_json = json.dumps(cases)
        js_out = _run_node_eval(
            f"const cases = {cases_json};\n"
            "const out = cases.map(([n, t, e, net, f]) => evaluateCouncil(n, t, e, net, f));\n"
            "console.log(JSON.stringify(out));"
        )
        self.assertEqual(py_out, js_out)

        js_retired = _run_node_eval(
            "let caught = null;\n"
            "try { validateSecurityTier('fp3_101bit'); } catch (e) { caught = e.code; }\n"
            "console.log(JSON.stringify({ code: caught }));"
        )
        self.assertEqual(js_retired, {"code": "RETIRED_SECURITY_TIER"})

    def test_16_index_html_zero_external_cdn_and_proper_escaping(self) -> None:
        html = INDEX_HTML.read_text(encoding="utf-8")
        # No external <script src=...> or <link ... href=http...>
        self.assertIsNone(re.search(r"<script\b[^>]*\bsrc\s*=", html, re.IGNORECASE))
        self.assertIsNone(re.search(r"<link\b[^>]*\bhref\s*=", html, re.IGNORECASE))
        self.assertNotIn("http://", html)
        self.assertNotIn("https://", html)
        # Escaping helper present and used
        self.assertIn("function escapeHtml(", html)
        self.assertGreaterEqual(html.count("escapeHtml("), 10)
        self.assertIn('maxlength="128"', html)
        # Dark/light toggle and EIP-7976 toggle present
        self.assertIn("themeToggle", html)
        self.assertIn("toggleEip7976", html)

    def test_17_fail_closed_security_tier_guard_direct_only_starks_v031_and_unknown(self) -> None:
        # Historical v0.3.x Fp3 and STARK requests for direct-only schemes must raise RETIRED_SECURITY_TIER
        retired_cases = (
            "v0.3.1",
            "v0.3.0",
            "v031",
            "blinded_stark",
            "v090_fp4_leansphincs",
            "v090_fp4_mldsa65",
            "v0.9.0-ml-dsa-65",
            "stark_calendar_shrincs",
            "fp4_compact128_mldsa65",
        )
        for profile in retired_cases:
            with self.assertRaises(sim.RetiredSecurityTierError, msg=profile) as ctx:
                sim.validate_security_tier(profile)
            self.assertEqual(ctx.exception.code, "RETIRED_SECURITY_TIER")

        # Allowed active 128-bit Fp4 schemes (SLH-DSA, Falcon-512, leanXMSS) and direct profiles pass
        # Calendar-SHRINCS is retired in pq-stark-prover v2.0.0 (scheme ID 0x05 reserved).
        active_cases = (
            "direct_slh_dsa_128s",
            "direct_leansphincs_160",
            "direct_ml_dsa_65",
            "v090_fp4_single_l2",
            "v200_fp4_single_l2",
            "v090_fp4_slh_dsa_128s",
            "v200_fp4_slh_dsa_128s",
            "v090_fp4_falcon_512",
            "v200_fp4_falcon_512",
            "v090_fp4_leanxmss",
            "v200_fp4_leanxmss",
            "fp4_compact128_v2_adapter",
            "fp4_compact128_v2_c128",
        )
        for profile in active_cases:
            res = sim.validate_security_tier(profile)
            self.assertTrue(res["allowed"])
            self.assertEqual(res["status"], "ACTIVE_TIER")

        # Retired Calendar-SHRINCS (0x05 reserved) must fail closed with RETIRED_SCHEME
        retired_scheme_cases = ("direct_calendar_shrincs", "calendar_shrincs")
        for profile in retired_scheme_cases:
            with self.assertRaises(sim.RetiredSchemeError, msg=profile) as ctx:
                sim.validate_security_tier(profile)
            self.assertEqual(ctx.exception.code, "RETIRED_SCHEME")

        # Active council schemes list has exactly the 5 pq-stark-prover v2.0.0 active schemes
        self.assertEqual(len(sim.ACTIVE_COUNCIL_SCHEMES), 5)
        self.assertNotIn("Calendar-SHRINCS", sim.ACTIVE_COUNCIL_SCHEMES)
        self.assertNotIn("Calendar-SHRINCS", sim.DIRECT_ONLY_COUNCIL_SCHEMES)
        self.assertIn("Calendar-SHRINCS", sim.RETIRED_SCHEMES)

        # Empty, oversized, or unrecognized profiles fail closed with UNKNOWN_PROFILE
        for bad in ("", "   ", "unknown_garbage_profile", "x" * 129):
            with self.assertRaises(sim.UnknownSecurityProfileError, msg=repr(bad)) as ctx:
                sim.validate_security_tier(bad)
            self.assertEqual(ctx.exception.code, "UNKNOWN_PROFILE")

        # Exact Node.js parity on retired, retired-scheme, active, and unknown profile checks
        js_checks = _run_node_eval(
            f"const retired = {json.dumps(list(retired_cases))};\n"
            f"const retiredSchemes = {json.dumps(list(retired_scheme_cases))};\n"
            f"const active = {json.dumps(list(active_cases))};\n"
            "const rCodes = retired.map((p) => {\n"
            "  try { validateSecurityTier(p); return 'OK'; } catch (e) { return e.code; }\n"
            "});\n"
            "const rsCodes = retiredSchemes.map((p) => {\n"
            "  try { validateSecurityTier(p); return 'OK'; } catch (e) { return e.code; }\n"
            "});\n"
            "const aCodes = active.map(p => validateSecurityTier(p).status);\n"
            "let uCode = 'OK';\n"
            "try { validateSecurityTier('unknown_garbage_profile'); } catch (e) { uCode = e.code; }\n"
            "let eCode = 'OK';\n"
            "try { validateSecurityTier(''); } catch (e) { eCode = e.code; }\n"
            "console.log(JSON.stringify({ rCodes, rsCodes, aCodes, uCode, eCode }));"
        )
        self.assertEqual(
            js_checks,
            {
                "rCodes": ["RETIRED_SECURITY_TIER"] * len(retired_cases),
                "rsCodes": ["RETIRED_SCHEME"] * len(retired_scheme_cases),
                "aCodes": ["ACTIVE_TIER"] * len(active_cases),
                "uCode": "UNKNOWN_PROFILE",
                "eCode": "UNKNOWN_PROFILE",
            },
        )

    def test_18_python_node_js_parity_all_7_presets_all_networks_and_n128_rounding(self) -> None:
        # Full matrix: all 7 presets (incl. Starknet) x 3 networks x EIP-7976 on/off
        all_ids = list(sim.COUNCIL_PRESETS.keys())
        self.assertEqual(len(all_ids), 7)
        for net in ("l1_op_base", "arbitrum", "linea"):
            for eip7976 in (True, False):
                py_res = sim.evaluate_all_presets(
                    include_optional=True, network_override=net, eip7976=eip7976
                )
                js_flag = "true" if eip7976 else "false"
                js_res = _run_node_eval(
                    f"const ids = {json.dumps(all_ids)};\n"
                    f"const out = ids.map(id => evaluatePreset(id, {json.dumps(net)}, {js_flag}));\n"
                    "console.log(JSON.stringify(out));"
                )
                self.assertEqual(py_res, js_res, f"Mismatch on net={net}, eip7976={eip7976}")

        # N=128 midpoint rounding cases (e.g. 97/128 = 0.7578125) and weighted Stage-2 parity
        edge_cases = [
            (128, 97, 65, "l1_op_base", True, None),
            (128, 96, 64, "arbitrum", False, 2500),
            (128, 96, 64, "linea", True, 2501),
            (16, 12, 12, "arbitrum", True, None),
            (100, 15, 80, "l1_op_base", True, None),
        ]
        py_edge = [
            sim.evaluate_council(n, t, e, net, f7976, wbps)
            for (n, t, e, net, f7976, wbps) in edge_cases
        ]
        js_edge = _run_node_eval(
            f"const cases = {json.dumps(edge_cases)};\n"
            "const out = cases.map(([n, t, e, net, f, w]) => evaluateCouncil(n, t, e, net, f, w));\n"
            "console.log(JSON.stringify(out));"
        )
        self.assertEqual(py_edge, js_edge)
        # Verify t=12 on Arbitrum and N=100,t=15 on L1 keep direct_slh_dsa_128s as 1-tx FIPS fallback
        self.assertEqual(py_edge[3]["recommendation"]["stateless_fips_fallback"], "direct_slh_dsa_128s")
        self.assertEqual(py_edge[4]["recommendation"]["stateless_fips_fallback"], "direct_slh_dsa_128s")

    def test_19_geometry_bounds_js_nan_rejection_and_cli_error_handling(self) -> None:
        # Direct calls to evaluate_l2beat_stage2, evaluate_quorum_atlas, evaluate_rail reject out-of-bounds
        for bad_args in ((0, 0), (12, 0), (12, 13), (129, 97), (-5, -3), (True, 1)):
            with self.assertRaises((ValueError, TypeError)):
                sim.evaluate_quorum_atlas(*bad_args)  # type: ignore[arg-type]
            with self.assertRaises((ValueError, TypeError)):
                sim.evaluate_rail("direct_slh_dsa_128s", *bad_args)  # type: ignore[arg-type]

        # JS NaN / float / >128 rejection
        js_bad = _run_node_eval(
            "const inputs = [[NaN, 9, 9], [12.5, 9, 9], [129, 97, 80], [12, 15, 9], [12, 9, -1]];\n"
            "const caught = inputs.map(([n, t, e]) => {\n"
            "  try { evaluateL2BeatStage2(n, t, e); return false; } catch (_) { return true; }\n"
            "});\n"
            "console.log(JSON.stringify(caught));"
        )
        self.assertEqual(js_bad, [True, True, True, True, True])

        # CLI clean error handling (no Python traceback, exit code 2)
        env = {**os.environ, "PYTHONDONTWRITEBYTECODE": "1"}
        for cli_args in (
            ["--custom", "12", "15", "9", "--json"],
            ["--custom", "200", "150", "150", "--json"],
            ["--check-profile", "unknown_foo", "--json"],
            ["--external-weight-bps", "3000", "--json"],
        ):
            proc = subprocess.run(
                ["python3", str(KIT_DIR / "sim_l2_council_pq.py"), *cli_args],
                capture_output=True,
                text=True,
                check=False,
                env=env,
                timeout=15,
            )
            self.assertEqual(proc.returncode, 2, msg=f"args={cli_args}")
            self.assertNotIn("Traceback", proc.stderr)
            payload = json.loads(proc.stdout)
            self.assertTrue("error" in payload or payload.get("allowed") is False)

        # Mutually exclusive mode flags rejected cleanly by argparse with code 2
        proc_conflict = subprocess.run(
            [
                "python3",
                str(KIT_DIR / "sim_l2_council_pq.py"),
                "--council",
                "arbitrum-emergency-9of12",
                "--primary-six",
            ],
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=15,
        )
        self.assertEqual(proc_conflict.returncode, 2)

        # EIP-7623 (--no-eip7976) crossover_vs_direct_slh_t consistency with beats_direct_slh_dsa
        r_no7976 = sim.evaluate_rail("v090_fp4_single_l2", 12, 9, network="l1_op_base", eip7976=False)
        self.assertEqual(r_no7976["crossover_vs_direct_slh_t"], 9)
        self.assertTrue(r_no7976["beats_direct_slh_dsa"])

    def test_20_nested_core_veto_dynamic_crossover_and_schoenheim_bound_notation(self) -> None:
        # P1-I1: nested/bicameral presets with core_veto_present=True must fail Stage-2
        for preset_id in ("base-nested-council", "optimism-bicameral-2of2"):
            res = sim.evaluate_preset(preset_id, eip7976=True)
            self.assertFalse(res["l2beat_stage2"]["stage2_pass"], preset_id)
            self.assertIn("NESTED_CORE_VETO_PRESENT", res["l2beat_stage2"]["failures"], preset_id)

        # Direct call with core_veto_present=True fails even when flat seats/threshold pass
        direct_veto = sim.evaluate_l2beat_stage2(12, 9, 12, core_veto_present=True)
        self.assertFalse(direct_veto["stage2_pass"])
        self.assertIn("NESTED_CORE_VETO_PRESENT", direct_veto["failures"])

        # P2-I1: dynamic EIP-7623 crossover (t=9) drives recommend_rail and rail notes
        council_7623 = sim.evaluate_council(12, 8, 12, network="l1_op_base", eip7976=False)
        self.assertEqual(council_7623["rails"]["v090_fp4_single_l2"]["crossover_vs_direct_slh_t"], 9)
        self.assertIn("(<9)", council_7623["recommendation"]["rationale"])
        self.assertIn("t < 9", council_7623["rails"]["direct_slh_dsa_128s"]["notes"])
        self.assertIn("t >= 9", council_7623["rails"]["v090_fp4_single_l2"]["notes"])

        # At t=9 under EIP-7623, threshold >= crossover (9), so rationale does not claim (<12)
        council_7623_t9 = sim.evaluate_council(12, 9, 12, network="l1_op_base", eip7976=False)
        self.assertNotIn("(<12)", council_7623_t9["recommendation"]["rationale"])

        # P2-I2: unverified Schoenheim lower bounds use '>=' while verified coverings use '='
        atlas_7of12 = sim.evaluate_quorum_atlas(12, 7)
        self.assertFalse(atlas_7of12["is_exact_bound"])
        self.assertEqual(atlas_7of12["design_notation"], "C(12,5,2)>=8")
        atlas_9of12 = sim.evaluate_quorum_atlas(12, 9)
        self.assertTrue(atlas_9of12["is_exact_bound"])
        self.assertEqual(atlas_9of12["design_notation"], "C(12,3,2)=24")

        # v2.0.0 C128 adapter fits <128 KiB / <16.78M on L1/OP/Base while flagging Safe 1.5.0 EIP-150 fail;
        # on Arbitrum 95 KB cap, all 1-tx rails exceed the sequencer byte cap and require 2-tx DCFS or L1 Single-L2.
        large_l1_7623 = sim.evaluate_council(100, 64, 80, network="l1_op_base", eip7976=False)
        self.assertEqual(large_l1_7623["recommendation"]["recommended_rail"], "fp4_compact128_v2_adapter")
        self.assertEqual(large_l1_7623["recommendation"]["stateless_fips_fallback"], "v090_fp4_single_l2")
        self.assertIn("Safe 1.5.0", large_l1_7623["recommendation"]["rationale"])
        self.assertIn("v2.0.0", large_l1_7623["rails"]["v090_fp4_single_l2"]["name"])

        large_arb = sim.evaluate_council(100, 64, 80, network="arbitrum", eip7976=True)
        self.assertEqual(large_arb["recommendation"]["recommended_rail"], "fp4_compact128_v2_adapter")
        self.assertEqual(large_arb["recommendation"]["stateless_fips_fallback"], "v090_fp4_single_l2")
        self.assertIn("2-tx+ DCFS", large_arb["recommendation"]["rationale"])


if __name__ == "__main__":
    unittest.main()
