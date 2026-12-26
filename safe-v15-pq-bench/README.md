# Safe 1.5.0 Post-Quantum Owner Benchmark (FIPS 205 `SLH-DSA-SHA2-128s` vs `leanSPHINCS`)

> **Status.** Unaudited local benchmark and integration kit for testnets and evaluation only. Do not use with real funds.

Standalone offline Foundry benchmark evaluating a FIPS 205 `SLH-DSA-SHA2-128s` contract owner (`SafeErc7913SlhOwner` + `Erc7913SlhVerifier` + frozen `GlauxSlhVerifier`, `2,058 B`) on canonical Safe `v1.5.0`, alongside a side-by-side comparison against the `leanSPHINCS` Safe PRs (`safe-fndn/safe-modules#569`, `#570`, `safe-fndn/safe-smart-account#1195`, and `glaux-eth/leansphincs-verifier` `v0.1.0`).

## One-Command Proof

```sh
forge test --match-contract SafeSlhOwnerBench -vv
```

To include EVM intrinsic and calldata gas (`EIP-7623` / full transaction accounting) on `Safe.execTransaction`:

```sh
forge test --match-contract SafeSlhOwnerBench --isolate -vv
```

Build settings (`foundry.toml`): `solc 0.8.28`, `evm_version = "prague"`, `via_ir = false`, `optimizer_runs = 10000`, `bytecode_hash = "none"`, `cbor_metadata = false`. Zero external dependencies.

## Measured Comparison (`Prague`, Foundry 1.7.1)

| Implementation / Reference | Spec | Public Key | Signature | Verifier Runtime | Gas |
| --- | --- | ---: | ---: | ---: | --- |
| `safe-fndn/safe-modules#569/#570` | `leanSPHINCS` (legacy) | 36 B | 5,646 B | n/a | `290k` / `390k` 4337 `verificationGasLimit` (Cancun / Amsterdam, 1-of-1 deployed); `170k` / `290k` `preVerificationGas` |
| `safe-fndn/safe-smart-account#1195` | `leanSPHINCS-160` | 40 B | 6,772 B | 85 B EIP-1167 signer proxy | `76,293` factory deploy gas (`94 B` initcode) |
| `glaux-eth/leansphincs-verifier` `v0.1.0` | `leanSPHINCS-160` | 40 B | 6,772 B | 5,692 B | `93,140` standalone `verify` exec gas |
| `glaux-eth/slh-dsa-verifier` (this kit) | NIST FIPS 205 `SLH-DSA-SHA2-128s` | 32 B | 7,856 B | 2,058 B | `816,407` owner ERC-1271 · `851,022` (`870,022` isolated) Safe ERC-1271 · `936,958` exec / `1,105,830` full tx Safe `1.5.0` `execTransaction` |

Additional measured figures from this kit:
- `GlauxSlhVerifier` runtime: `2,058 B` (pinned Keccak-256 `0xe12f569992d5fe0c2c122e12f661ee1af45c14df882f3c4f37258f42b4207039`)
- `Erc7913SlhVerifier` runtime: `1,987 B`
- `SafeErc7913SlhOwner` runtime: `3,040 B` (zero storage slots, pinned verifier codehash, rejects delegatecall and EIP-7702 delegated verifiers)
- NIST FIPS 205 ACVP `sigGen-tg19` case 162 (`0xa2`, 5,746 B message) `verifyPure` gas: `841,367`
- `SafeErc7913SlhOwner` ERC-1271 gas on ACVP case 162 derived `keccak256(message)`: `806,412` (`811,412` isolated)

## Test Coverage (`7 / 7` Passing)

1. `test_acvpPureAndSafeOwnerVerification` — verifies NIST FIPS 205 ACVP `sigGen-tg19` case 162 directly on `GlauxSlhVerifier` and verifies its `keccak256(message)` signature via `SafeErc7913SlhOwner` (both `0x1626ba7e` and legacy `0x20c13b0b`).
2. `test_safe150ExecAndComparisonTable` — executes a real 1-of-1 ETH transfer via canonical Safe `1.5.0` `execTransaction`, verifies Safe ERC-1271 via `CompatibilityFallbackHandler`, and prints the comparison table.
3. `test_negative_tamperedSignatureBitflip` — 1-bit flips across randomizer, FORS, hypertree, and final signature byte return `0xffffffff` on `isValidSignature` and revert `Safe.execTransaction`.
4. `test_negative_wrongMessageHash` — 1-bit altered hash and modified Safe transaction value return `0xffffffff` and revert `Safe.execTransaction`.
5. `test_negative_wrongPubkey` — mutated envelope public key, mismatched owner contract, and forged envelope claiming a different public key all return `0xffffffff` and revert `Safe.execTransaction`.
6. `test_negative_acvpTamperedVector` — 1-bit flips in ACVP case 162 signature, message, public key, and derived signature all fail verification.
7. `test_negative_guardsAndConstructor` — delegatecall returns `0xffffffff`, mutated verifier codehash returns `0xffffffff`, and constructor reverts on zero address, EOA, EIP-7702 `0xef0100` delegation, or zero public key.

---

## Draft Feedback Comment for `safe-fndn/safe-modules#569`

> Posting two concrete data points from testing post-quantum contract owners on Safe `v1.5.0` ahead of the feedback window:
>
> 1. **Parameter set drift between `#569/#570` and `safe-smart-account#1195`:** `modules/4337/test/utils/leanSphincs.ts` in `#569/#570` still uses the older `leanSPHINCS` sizing (`36 B` public key, `36 B` message, `5,646 B` signature), while `safe-smart-account#1195` moved to the `40 B` public key / `40 B` message (`hash || bytes8(0)`) / `6,772 B` signature layout. Updating the 4337 gas suite to the `6,772 B` signature size will move Amsterdam EIP-7976 calldata floor numbers noticeably upward (`+1,126 B` per signer). For reference, an independent pure-Solidity/Yul `leanSPHINCS-160` (`40 B` pk / `6,772 B` sig) verifier (`glaux-eth/leansphincs-verifier` `v0.1.0`) compiles to `5,692 B` runtime and verifies in `93,140` execution gas on Prague and Osaka.
>
> 2. **NIST FIPS 205 (`SLH-DSA-SHA2-128s`) benchmark data point on Safe `1.5.0`:** Using a stateless `2,058 B` pure-Solidity SHA-256 precompile verifier paired with a `3,040 B` ERC-1271/ERC-7913 Safe contract owner (`32 B` public key, `7,856 B` pure-mode empty-context signature):
>    - Owner `isValidSignature(bytes32,bytes)`: `816,407` execution gas
>    - Safe `1.5.0` `isValidSignature(bytes32,bytes)` via `CompatibilityFallbackHandler`: `851,022` execution gas (`870,022` isolated)
>    - Safe `1.5.0` 1-of-1 `execTransaction`: `936,958` execution gas / `1,105,830` full isolated transaction gas (including calldata)
>
> Both verifiers are stateless and sit behind the same contract-owner ERC-1271 boundary, so keeping the 4337/Safe signer tests verifier-agnostic allows comparing `leanSPHINCS-160` and FIPS 205 `SLH-DSA-SHA2-128s` without changing Safe's signing flow.

## Licenses

Kit sources are MIT. Vendored Safe `v1.5.0` bytecode fixtures under `test/fixtures/safe-1.5.0/` are `LGPL-3.0-only` (see `test/fixtures/safe-1.5.0/LICENSE`). NIST ACVP vector `test/fixtures/acvp-case162.json` is public domain.
