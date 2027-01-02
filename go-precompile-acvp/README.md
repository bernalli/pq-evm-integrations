# EVM `SLH-DSA-SHA2-128s` Precompile Differential Test Kit (Go)

Zero-dependency standalone Go differential test harness targeting two EVM `SLH-DSA-SHA2-128s`
precompile profiles — **Polygon Bor `0x0115`** (`0xPolygon/bor#2516`, `core/vm/contracts_pq.go`) and
**OKX X Layer `0x786c617965720000000000000000000000000101`** (`okx/xlayer-reth v0.0.8.2`) —
alongside pure-Solidity `GlauxSlhVerifier` (`2,058 B` runtime, `glaux-eth/slh-dsa-verifier` `v0.2.0`
/ `glaux-eth/glaux` `v0.15.0`) and post-merge **Monad `MIP-24`** (`category-labs/monad#2966`).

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

## Precompile Profiles Verified

### Profile 1 — Polygon Bor `0x0115` (`SLHDSASHA2128SVERIFY`)

- **Address:** `0x0000000000000000000000000000000000000115` (`SLHDSASHA2128SVERIFY`)
- **Input layout (`EncodeInput`):** `pk (32 B) || sig (7856 B) || msg` (variable message length,
  FIPS 205 pure mode, empty/nil context, no algorithm ID prefix byte; `prefix = 7888 B`)
- **Output:** always 32 bytes (`uint256(1)` if valid, `uint256(0)` if invalid/malformed/short),
  never returns a non-nil error.
- **Gas formula (`RequiredGas`):** `41000 + 12 * ((len(msg) + 31) / 32)` (`41000` base for
  `len(input) <= 7888`).

### Profile 2 — OKX X Layer `0x786c617965720000000000000000000000000101` (`XLAYER_SLHDSASHA2128SVERIFY`)

- **Address:** `0x786c617965720000000000000000000000000101` (ASCII prefix `xlayer`, `okx/xlayer-reth v0.0.8.2`)
- **Live activations:** Testnet `chainId 1952` at block `48,577,000` (`2026-12-12`); Mainnet
  `chainId 196` at block `79,227,000` (`2026-12-23`).
- **Input layout (`EncodeXLayerInput`):** `pk (32 B) || msg (32 B) || sig (7856 B)` = **`7,920 B`
  exact** (fixed 32-byte message, FIPS 205 pure mode, empty context). Variable-length NIST ACVP
  messages (`len(msg) != 32`) do not match this layout and return `uint256(0)`.
- **Output:** always 32 bytes (`uint256(1)` if valid, `uint256(0)` on invalid signature,
  non-empty context, wrong wire order, or any length `!= 7920`), zero-revert (`nil` error).
- **Gas formula (`RequiredGasXLayer`):** flat **`30,000`** precompile gas.

## Corpora

### 1. Variable-Length NIST ACVP Corpus (`vectors/acvp_slh_128s.json` — Polygon Bor `0x0115`)

11 real NIST FIPS 205 `SLH-DSA-SHA2-128s` vectors from `usnistgov/ACVP-Server` (`975de31eb83d`,
message lengths `24 B`–`7,880 B`):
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

### 2. Fixed `32 B`-Message Corpus (`vectors/xlayer_slh_128s_32b.json` — OKX X Layer `0x..0101`)

4 deterministic OpenSSL 3.6.4 FIPS 205 `SLH-DSA-SHA2-128s` vectors with exact `32 B` messages
(`7,920 B` wire `pk(32) || msg(32) || sig(7856)`):
- 2 independent valid empty-context `32 B`-message vectors (`xlayer-32b-valid-01`, `xlayer-32b-valid-02`),
  cross-checked for parity against Polygon Bor `0x0115` (`pk || sig || msg`).
- 1 valid non-empty-context vector (`xlayer-32b-nonempty-ctx`, context `"xlayer-ctx"`): rejected on
  X Layer empty-context framing (`uint256(0)`) while passing `VerifyPure` with its context.
- 1 single-bit tampered signature (`xlayer-32b-bitflip-sig`) plus 12 adversarial negative checks
  (`0 B`, `64 B`, `7,919 B`, `7,921 B`, Bor wire order `pk||sig||msg`, all-zero `7,920 B`,
  non-empty context, 1-bit flips in `pk`/`msg`/`R`/`HT`, and variable-length ACVP rejection).

## One-Command Proof

```bash
go test -count=1 -v ./...
```

## Drop-In Harness Usage

Polygon Bor `0x0115` (`core/vm/contracts_pq.go`):

```go
func TestBorSlhPrecompileACVP(t *testing.T) {
    corpus := loadACVPCorpus(t)
    RunDifferentialHarness(t, (&slhdsaSha2128sVerify{}).Run, corpus)
}
```

OKX X Layer `0x786c617965720000000000000000000000000101`:

```go
func TestXLayerSlhPrecompile32B(t *testing.T) {
    corpus := loadXLayerCorpus(t)
    RunXLayerDifferentialHarness(t, xlayerEthCallVerifyFunc, corpus)
}
```

## Reuse Across Targets

- **On-chain `GlauxSlhVerifier` (`2,058 B`, `glaux-eth/slh-dsa-verifier` `v0.2.0` / `glaux` `v0.15.0`)
  & Polygon Bor (`#2516`):** cross-checks `cloudflare/circl v1.6.5` (`sign/slhdsa`) against
  independent pure-Solidity EVM verification and OpenSSL 3.5+ FIPS 205 output across every framed
  NIST ACVP vector.
- **OKX X Layer (`okx/xlayer-reth v0.0.8.2`):** plug an `eth_call` wrapper targeting
  `0x786c617965720000000000000000000000000101` (Testnet `1952` / Mainnet `196`) into
  `RunXLayerDifferentialHarness` using the exact `7,920 B` `pk(32)||msg(32)||sig(7856)` wire layout.
- **Monad (`MIP-24`, merged in `category-labs/monad#2966`):** plug the merged `MIP-24` verifier
  into `VerifyFunc` with the matching wire framing (`EncodeInput` or `EncodeXLayerInput`).

---

## Draft PR Comment (bor#2516)

> Checked the existing `core/vm/testdata/precompiles/pqsig` corpus (`sigGen tc162`/`tc474`, `sigVer tc255`, 76 cross-verified `circl`/`OpenSSL`/`go-slh-dsa` vectors, and FORS/WOTS+/XMSS bit-flips).
> Built a small zero-dependency Go differential harness (`go test -count=1 ./...`) that plugs directly into `(&slhdsaSha2128sVerify{}).Run` to add three complementary checks:
> 1. EVM differential parity against a pure-Solidity FIPS 205 `SLH-DSA-SHA2-128s` verifier (`GlauxSlhVerifier`, `2,058 B` runtime) alongside `circl` and OpenSSL 3.5+.
> 2. Non-empty-context NIST ACVP `sigVer` domain-separation checks (`tc258`/`tc266` return `0` on `0x0115` empty-context framing while passing under their NIST context) plus `tc253`/`tc254`/`tc259`/`tc262` tampering vectors.
> 3. Explicit `7,888 B` (`0`-byte message) OpenSSL `libcrypto` `EVP_DigestVerify` oracle coverage (bypassing the CLI `pkeyutl` 0-byte allocation failure) to confirm `0x0115` returns `true32Byte`/`false32Byte` with `nil` error at the exact boundary.
> Happy to share the harness or open a small follow-up test PR if helpful.
