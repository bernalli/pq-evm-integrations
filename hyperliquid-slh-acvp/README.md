# Hyperliquid SLH-DSA-SHA2-128s ACVP & Clear-Signing Verification Kit

Standalone offline verification kit for `hyperliquid-dex/slh-auth-example` (`@9b0e4fff`, issues `#2`
and `#3`). Runs with Python 3 stdlib + OpenSSL 3.5+ (zero external Python packages, zero network calls).

## What It Checks

1. **NIST FIPS 205 ACVP `SLH-DSA-SHA2-128s` pure-mode cross-check** (`vectors/acvp_slh_128s_pure.json`,
   exported verbatim from `usnistgov/ACVP-Server` @ `975de31eb83d`):
   - 5 positive pure-mode vectors (including empty-context and up to 255-byte context strings).
   - 12 official NIST negative vectors (tampered `R`, `SIGFORS`, `SIGHT`, modified message,
     undersized 7,855 B and oversized 7,857 B signatures) — all 12 invoke OpenSSL `pkeyutl -verify -rawin`
     directly without Python-side signature-length short-circuiting.
2. **Hyperliquid domain separation (`SLH_CONTEXT = b"Hyperliquid"`)**:
   - Live OpenSSL sign/verify round-trip over canonical MessagePack payloads.
   - Negative proofs: 1-bit signature flips (R / FORS / HT), empty-context confusion, and wrong
     signature length all fail verification.
3. **Clear-signing canonical MessagePack guard (`9b0e4fff`, `#2`)**:
   - Enforces single-key top-level envelope (`a` | `k` | `e`), exact `/core` action sequence
     `c, k, u, a, n, [e]`, exact post-Dec-24 key-message sequence `{"k": {"c", "u"}}` (verified
     byte-for-byte against `src/signing/tests.rs:69`), capitalized chain (`Testnet` | `Mainnet`),
     lowercase `0x[0-9a-f]{40}` user addresses, inner `action["nonce"] == n` parity, recursion depth
     cap, duplicate-key rejection, and byte-identical canonical re-encoding.
4. **Third-party `setAuthState` lock-out guard (`9b0e4fff`, `#2`)**:
   - Verifies the post-Dec-24 SLH-DSA possession proof (`MessagePack({"k": {"c", "u"}})` under
     `b"Hyperliquid"`; legacy pre-Dec-24 `0x01 0x02 || address` binary framing is supported only
     behind an explicit `legacy_prefix` opt-in), then rejects any `proposed_slh_pk` not attested in
     the user's local/hardware key set (`THIRD_PARTY_LOCKOUT_RISK`).

## One-Command Proof

```bash
make acvp-crosscheck
```

Override the OpenSSL 3.5+ binary path if needed (`Makefile` auto-detects Homebrew OpenSSL 3 on
macOS and falls back to `openssl` on `PATH` on Linux):

```bash
OPENSSL=/path/to/openssl make acvp-crosscheck
```

---

## Draft Reply for `hyperliquid-dex/slh-auth-example#3`

> Ran an offline NIST FIPS 205 ACVP cross-check on the `SLH-DSA-SHA2-128s` pure-mode parameters used
> here (`SLH_CONTEXT = b"Hyperliquid"`, 7,856-byte signatures, OpenSSL 3.5+):
>
> - All 17 pure-mode vectors from `usnistgov/ACVP-Server` (`sigver-tg19` + empty-context `siggen`)
>   match OpenSSL 3.6.4 verdicts via `pkeyutl -verify -rawin` (5/5 positive pass, 12/12 negative
>   reject, including 7,855 B / 7,857 B length boundary checks and 1-bit `R`/`FORS`/`HT` mutations).
> - Live signing with `hexcontext-string` set to `b"Hyperliquid"` rejects both empty-context replay
>   and 1-bit signature flips across all three signature sections.
>
> On the UX gaps raised in this thread, two small wire-level changes would prevent silent footguns
> before wider wallet adoption:
> 1. Add an explicit envelope version field (or domain tag byte) to the signed payload so schema
>    changes return an explicit version mismatch instead of a generic ECDSA signer error.
> 2. When clearing an SLH key, distinguish "disabled on-chain" from "safe to delete PEM" and warn
>    before writing unencrypted `slh-<address>.pem` files to disk.
>
> If useful, happy to share the standalone `make acvp-crosscheck` harness (Python stdlib + OpenSSL
> 3.5+, zero deps) as a small conformance check for CI.

## Draft Reply for `hyperliquid-dex/slh-auth-example#2`

> Note that `9b0e4fff` already replaced the pre-Dec-24 `0x01 0x02 || address` possession-proof
> framing with the MessagePack `"k"` key-message envelope `{"k": {"c": "Testnet"|"Mainnet", "u": "0x<lowercase-40-hex>"}}`
> (resolving the missing mainnet binary prefix question), while the third-party ownership/lock-out
> hazard remains unchanged.
>
> For hardware/clear-signing wallets, two concrete constraints close both gaps without app-side trust:
>
> 1. **Strict canonical parser:** require a single-key top-level map (`a` | `k` | `e`), reject
>    duplicate map keys, non-minimal encodings, and mixed-case `u` hex, enforce exact field order
>    `c, k, u, a, n, [e]` on `"a"` actions (with inner `action["nonce"] == n`) and exact `c, u` on
>    `"k"` key messages, and fail closed before hashing on any mismatch.
> 2. **`setAuthState` ownership attestation:** verifying `{"k": {"c", "u"}}` under
>    `SLH_CONTEXT = b"Hyperliquid"` still proves only that *some* party holds the SLH private key,
>    not the account owner. A signer should refuse to sign the ECDSA half of `setAuthState` unless
>    the proposed 32-byte SLH public key matches a key derived on-device or explicitly attested in
>    the user's local key store. Publishing a fixed allowlist of valid `k` kinds on `"a"` envelopes
>    would also let hardware signers validate actions offline.
