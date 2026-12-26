# Polygon Bor `0x0115` (`SLHDSASHA2128SVERIFY`) EVM Differential Test Kit (Go)

Zero-dependency standalone Go differential test harness targeting `0xPolygon/bor#2516`
(`core/vm/contracts_pq.go`, precompile `0x0115`), designed as an on-chain `GlauxSlhVerifier`
(`2,058 B` pure-Solidity EVM bytecode) and cross-chain EVM precompile conformance harness
(Polygon Bor `0x0115`, **Monad `MIP-24`**, and **OKX X Layer**).

## Relationship to `0xPolygon/bor#2516`'s Existing `pqsig` Corpus

`0xPolygon/bor#2516` (`core/vm/testdata/precompiles/pqsig` @ `133a55d9`) already ships a strong
precompile corpus covering `sigGen tc162`, `tc474`, and `sigVer tc255` from `usnistgov/ACVP-Server`
(`975de31eb83d`), 76 cross-verified `circl v1.6.5` / `OpenSSL 3.6.1` / `trailofbits/go-slh-dsa v0.1.0`
vectors (`0 B`–`64 KiB`), and FORS/WOTS+/XMSS bit-flip tests.

go-precompile-acvp complements that suite with three net-new differential checks:
1. **Pure-Solidity EVM differential parity:** plug in an EVM `eth_call` / `GlauxSlhVerifier`
   (`2,058 B` bytecode) or live precompile wrapper alongside `(&slhdsaSha2128sVerify{}).Run` and
   OpenSSL 3.5+ (`pkeyutl` + `libcrypto` `EVP_DigestVerify` for `0`-byte messages).
2. **Non-empty-context NIST ACVP `sigVer` domain-separation matrix:** verifies that `tc258` and
   `tc266` reject on `0x0115` (empty context) while passing under their real NIST context string,
   alongside same-length (`7,856 B`) `R`/`SIGHT`/`SIGFORS`/message tampering vectors (`tc253`,
   `tc254`, `tc259`, `tc262`).
3. **Full `7,888 B` (`0`-byte message) OpenSSL `libcrypto` oracle:** bypasses OpenSSL CLI
   `pkeyutl`'s 0-byte allocation failure so `Run(input)` strictly upholds `0x0115`'s never-error
   contract (`true32Byte` / `false32Byte`, `nil`) across `len(input) == 7888`.

## Precompile Spec Verified

- **Address:** `0x0000000000000000000000000000000000000115` (`SLHDSASHA2128SVERIFY`)
- **Input layout:** `pk (32 B) || sig (7856 B) || msg` (FIPS 205 pure mode, empty/nil context,
  no algorithm ID prefix byte; `prefix = 7888 B`)
- **Output:** always 32 bytes (`uint256(1)` if valid, `uint256(0)` if invalid/malformed/short),
  never returns a non-nil error.
- **Gas formula:** `41000 + 12 * ((len(msg) + 31) / 32)` (`41000` base for `len(input) <= 7888`).

## Corpus (`vectors/acvp_slh_128s.json`)

11 real NIST FIPS 205 `SLH-DSA-SHA2-128s` vectors from `usnistgov/ACVP-Server` (`975de31eb83d`):
- 2 positive empty-context pure-mode vectors (`siggen-tg19-tc162`, `siggen-tg55-tc474`).
- 1 official NIST negative empty-context vector (`sigver-tg19-tc255`, modified `R`).
- 6 non-empty-context `7,856 B` vectors (`tc258`, `tc266` valid with context; `tc253` `R`,
  `tc254` `SIGHT`, `tc259` `SIGFORS`, `tc262` modified message) exercised on both `0x0115`
  empty-context framing and `VerifyPure` with their NIST context.
- 2 length-invalid NIST vectors (`tc256` `7,855 B`, `tc257` `7,857 B`) routed directly to OpenSSL
  via `VerifyPure` (never mis-framed into flat unframed `pk || sig || msg`).
- Explicit `7,888 B` (`0`-byte message) positive, tampered, and wrong-context tests plus 12
  adversarial precompile negative mutations (`0 B`, `32 B`, `7887 B`, `7888 B` all-zero sig,
  1-bit flips in `R`/`FORS`/`HT`/message/pubkey, all-zero pubkey, swapped order, algo-ID prefix).

## One-Command Proof

```bash
go test -count=1 -v ./...
```

## One-Line Drop-In for `0xPolygon/bor#2516` (`core/vm/contracts_pq.go`)

```go
func TestBorSlhPrecompileACVP(t *testing.T) {
    corpus := loadACVPCorpus(t)
    RunDifferentialHarness(t, (&slhdsaSha2128sVerify{}).Run, corpus)
}
```

## Reuse Across Targets

- **On-chain `GlauxSlhVerifier` (`2,058 B` pure-Solidity EVM bytecode) & Polygon Bor (`#2516`):**
  cross-checks `cloudflare/circl v1.6.5` (`sign/slhdsa`) against independent pure-Solidity EVM
  verification and OpenSSL 3.5+ FIPS 205 output across every framed NIST ACVP vector.
- **Monad (`MIP-24`):** plug the `MIP-24` `SLH-DSA-SHA2-128s` verifier function into `VerifyFunc`
  (adapting only the wire offset if `MIP-24` uses a different `pk/sig/msg` framing).
- **OKX X Layer:** pass `eth_call` to the live `SLH-DSA-SHA2-128s` precompile inside a thin
  `VerifyFunc` wrapper to run the exact same NIST ACVP positive + negative conformance matrix.

---

## Draft PR Comment (bor#2516)

> Checked the existing `core/vm/testdata/precompiles/pqsig` corpus (`sigGen tc162`/`tc474`, `sigVer tc255`, 76 cross-verified `circl`/`OpenSSL`/`go-slh-dsa` vectors, and FORS/WOTS+/XMSS bit-flips).
> Built a small zero-dependency Go differential harness (`go test -count=1 ./...`) that plugs directly into `(&slhdsaSha2128sVerify{}).Run` to add three complementary checks:
> 1. EVM differential parity against a pure-Solidity FIPS 205 `SLH-DSA-SHA2-128s` verifier (`GlauxSlhVerifier`, `2,058 B` runtime) alongside `circl` and OpenSSL 3.5+.
> 2. Non-empty-context NIST ACVP `sigVer` domain-separation checks (`tc258`/`tc266` return `0` on `0x0115` empty-context framing while passing under their NIST context) plus `tc253`/`tc254`/`tc259`/`tc262` tampering vectors.
> 3. Explicit `7,888 B` (`0`-byte message) OpenSSL `libcrypto` `EVP_DigestVerify` oracle coverage (bypassing the CLI `pkeyutl` 0-byte allocation failure) to confirm `0x0115` returns `true32Byte`/`false32Byte` with `nil` error at the exact boundary.
> Happy to share the harness or open a small follow-up test PR if helpful.
