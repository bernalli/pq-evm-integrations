# SPDX-License-Identifier: MIT
"""Unit tests for Drop-In mcp-agentguard-firewall (`mcp-agentguard-firewall`)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path
from typing import Any

sys.dont_write_bytecode = True

KIT_DIR = Path(__file__).resolve().parent
GUARD_MJS = KIT_DIR / "agentguard_mcp_guard.mjs"
TEST_MJS = KIT_DIR / "agentguard_mcp_guard.test.mjs"

# Encoded lowercase tokens checked against all kit files so the scanner itself never embeds them.
_FORBIDDEN_TOKENS_B64 = (
    "Z2VtaW5p",
    "Y2xhdWRl",
    "Y29kZXg=",
    "Y2FyYm9u",
    "bmVvbg==",
    "aGVsaXVt",
    "b3B1cw==",
    "b3BlbnplcHBlbGlu",
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_INTERNAL_ID_RE = re.compile(r"\b[DF]-\d{3,4}\b")
_IMPORT_RE = re.compile(r'^\s*import\s+[\s\S]*?\s+from\s+["\']([^"\']+)["\']', re.MULTILINE)
_HEX_RE = re.compile(r"^0x(?:[0-9a-fA-F]{2})*$")


def _norm_digest_val(val: Any) -> Any:
    if isinstance(val, bool) or val is None:
        return val
    if isinstance(val, int):
        return str(val) if val >= 0 else val
    if isinstance(val, str):
        if _HEX_RE.match(val):
            return val.lower()
        return val
    if isinstance(val, list):
        return [_norm_digest_val(item) for item in val]
    if isinstance(val, dict):
        return {k: _norm_digest_val(val[k]) for k in sorted(val.keys()) if val[k] is not None}
    return str(val)


def _canonical_json(val: Any) -> str:
    return json.dumps(val, separators=(",", ":"), sort_keys=True)


def _sign_hmac_request(req: dict[str, Any], mac_key: str, host_nonce: str) -> dict[str, Any]:
    stripped = {k: _norm_digest_val(v) for k, v in sorted(req.items()) if k != "authProof" and v is not None}
    req_digest = "0x" + hashlib.sha256(
        ("AGENTGUARD-MCP-REQ-V1:" + _canonical_json(stripped)).encode("utf-8")
    ).hexdigest()
    pop_msg = "AGENTGUARD-FRAGMENT-POP-V1:" + _canonical_json(
        {
            "fragmentId": str(req["fragmentId"]),
            "hostNonce": host_nonce,
            "requestDigest": req_digest,
            "sessionRevision": str(req["sessionRevision"]),
        }
    )
    mac_hex = hmac.new(mac_key.encode("utf-8"), pop_msg.encode("utf-8"), hashlib.sha256).hexdigest()
    return {
        **req,
        "authProof": {
            "scheme": "hmac-sha256",
            "hostNonce": host_nonce,
            "proof": f"0x{mac_hex}",
        },
    }


class TestKitGMcpAgentGuardMiddleware(unittest.TestCase):
    def test_node_unit_suite_passes(self) -> None:
        proc = subprocess.run(
            ["node", "--test", str(TEST_MJS)],
            cwd=str(KIT_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        combined = f"{proc.stdout}\n{proc.stderr}"
        self.assertEqual(proc.returncode, 0, f"node --test failed:\n{combined}")
        match = re.search(r"(?:[#ℹ])\s*pass\s+(\d+)", combined)
        self.assertIsNotNone(match, f"Expected pass summary in node --test output:\n{combined}")
        self.assertGreaterEqual(int(match.group(1)), 29)
        self.assertRegex(combined, r"(?:[#ℹ])\s*fail\s+0\b")

    def test_cli_self_test_passes(self) -> None:
        proc = subprocess.run(
            ["node", str(GUARD_MJS), "--self-test"],
            cwd=str(KIT_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 0, f"--self-test failed:\n{proc.stdout}\n{proc.stderr}")
        payload = json.loads(proc.stdout)
        self.assertTrue(payload["ok"])
        self.assertGreaterEqual(payload["passed"], 7)
        self.assertEqual(payload["passed"], payload["total"])

    def test_cli_eval_json_allow_and_block(self) -> None:
        usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48"
        spender = "0x2222222222222222222222222222222222222222"
        frag_hash = "0x" + "11" * 32
        mac_key = "host-cli-test-mac-key-fragment-1"
        policy = {
            "sessionRevision": "1",
            "targetCodeMap": {usdc: "0x6080604052"},
            "fragments": [
                {
                    "fragmentId": "1",
                    "fragmentKeyHash": frag_hash,
                    "authMacKey": mac_key,
                    "assetCaps": [
                        {
                            "asset": usdc,
                            "perCallCap": "50000000",
                            "periodCap": "100000000",
                        }
                    ],
                }
            ],
        }
        base_state = {"sessionRevision": "1"}

        # Bounded transfer (25 USDC) with valid HMAC PoP & hostNow -> ALLOW
        transfer_data = (
            "0xa9059cbb"
            + spender[2:].rjust(64, "0")
            + hex(25_000_000)[2:].rjust(64, "0")
        )
        allow_req = _sign_hmac_request(
            {
                "kind": "evm_call",
                "method": "eth_sendTransaction",
                "fragmentId": "1",
                "sessionRevision": "1",
                "timestamp": "1000000",
                "target": usdc,
                "calldata": transfer_data,
            },
            mac_key,
            "cli-nonce-1",
        )
        allow_payload = json.dumps(
            {
                "policy": policy,
                "state": base_state,
                "req": allow_req,
                "options": {"hostNow": "1000000"},
            }
        )
        proc_allow = subprocess.run(
            ["node", str(GUARD_MJS), "--eval-json", allow_payload],
            cwd=str(KIT_DIR),
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_allow.returncode, 0, proc_allow.stderr)
        allow_res = json.loads(proc_allow.stdout)
        self.assertTrue(allow_res["allowed"])
        self.assertEqual(allow_res["reason"], "ALLOW_EVM_CALL")

        # Prompt-injected infinite approve(uint256.max) -> BLOCK with updatedState=None
        infinite_approve_data = "0x095ea7b3" + spender[2:].rjust(64, "0") + ("f" * 64)
        block_req = _sign_hmac_request(
            {
                "kind": "evm_call",
                "method": "eth_sendTransaction",
                "fragmentId": "1",
                "sessionRevision": "1",
                "timestamp": "1000005",
                "target": usdc,
                "calldata": infinite_approve_data,
            },
            mac_key,
            "cli-nonce-2",
        )
        block_payload = json.dumps(
            {
                "policy": policy,
                "state": base_state,
                "req": block_req,
                "options": {"hostNow": "1000005"},
            }
        )
        proc_block = subprocess.run(
            ["node", str(GUARD_MJS), "--eval-json", "-"],
            cwd=str(KIT_DIR),
            input=block_payload,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_block.returncode, 0, proc_block.stderr)
        block_res = json.loads(proc_block.stdout)
        self.assertFalse(block_res["allowed"])
        self.assertEqual(block_res["reason"], "INFINITE_APPROVAL_BLOCKED")
        self.assertIsNone(block_res["updatedState"])

        # Negative CLI regressions: clock skew jump, fragmentKeyHash auth, blind sign, DELEGATECALL
        neg_cases: list[tuple[dict[str, Any], dict[str, Any], str]] = [
            (
                _sign_hmac_request(
                    {
                        "kind": "evm_call",
                        "method": "eth_sendTransaction",
                        "fragmentId": "1",
                        "sessionRevision": "1",
                        "timestamp": "1090000",
                        "target": usdc,
                        "calldata": transfer_data,
                    },
                    mac_key,
                    "cli-nonce-3",
                ),
                {"hostNow": "1000006"},
                "CLOCK_SKEW_EXCEEDED",
            ),
            (
                {
                    "kind": "evm_call",
                    "method": "eth_sendTransaction",
                    "fragmentId": "1",
                    "fragmentKeyHash": frag_hash,
                    "sessionRevision": "1",
                    "timestamp": "1000006",
                    "target": usdc,
                    "calldata": transfer_data,
                },
                {"hostNow": "1000006"},
                "FRAGMENT_KEY_HASH_AUTH_FORBIDDEN",
            ),
            (
                _sign_hmac_request(
                    {
                        "kind": "evm_call",
                        "method": "personal_sign",
                        "fragmentId": "1",
                        "sessionRevision": "1",
                        "timestamp": "1000006",
                        "target": usdc,
                        "calldata": "0x",
                    },
                    mac_key,
                    "cli-nonce-4",
                ),
                {"hostNow": "1000006"},
                "BLIND_SIGN_BLOCKED",
            ),
            (
                _sign_hmac_request(
                    {
                        "kind": "evm_call",
                        "method": "eth_sendTransaction",
                        "fragmentId": "1",
                        "sessionRevision": "1",
                        "timestamp": "1000006",
                        "target": usdc,
                        "operation": "1",
                        "calldata": "0x",
                    },
                    mac_key,
                    "cli-nonce-5",
                ),
                {"hostNow": "1000006"},
                "DELEGATECALL_BLOCKED",
            ),
        ]
        for req_obj, opts, expected_reason in neg_cases:
            payload = json.dumps(
                {
                    "policy": policy,
                    "state": base_state,
                    "req": req_obj,
                    "options": opts,
                }
            )
            proc = subprocess.run(
                ["node", str(GUARD_MJS), "--eval-json", payload],
                cwd=str(KIT_DIR),
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            res = json.loads(proc.stdout)
            self.assertFalse(res["allowed"], f"expected block for {expected_reason}")
            self.assertEqual(res["reason"], expected_reason)
            self.assertIsNone(res["updatedState"])

    def test_zero_external_dependencies(self) -> None:
        source = GUARD_MJS.read_text(encoding="utf-8")
        imports = _IMPORT_RE.findall(source)
        self.assertEqual(imports, ["node:crypto"])
        self.assertNotIn("require(", source)

    def test_hygiene_and_leak_scan(self) -> None:
        forbidden_prefix = "/" + "Users" + "/"
        decoded_tokens = [
            base64.b64decode(item).decode("ascii") for item in _FORBIDDEN_TOKENS_B64
        ]
        for path in sorted(KIT_DIR.iterdir()):
            if not path.is_file():
                continue
            text = path.read_text(encoding="utf-8")
            lower = text.lower()
            self.assertNotIn(forbidden_prefix, text, f"Local user path leak in {path.name}")
            self.assertIsNone(_EMAIL_RE.search(text), f"Email leak in {path.name}")
            self.assertIsNone(_INTERNAL_ID_RE.search(text), f"Internal ID leak in {path.name}")
            for token in decoded_tokens:
                self.assertNotIn(token, lower, f"Forbidden token in {path.name}")

        pycache_hits = list(KIT_DIR.rglob("__pycache__")) + list(KIT_DIR.rglob("*.pyc"))
        self.assertEqual(pycache_hits, [], f"Bytecode artifacts found: {pycache_hits}")


if __name__ == "__main__":
    unittest.main()
