# Circle `PQRegistry` & Arc Dual-Path Post-Quantum Verifier Bridge (`ArcPqRegistryVerifierBridge`)

> **Status.** Unaudited offline prototype for evaluation and testnets only. Do not use with real funds.

Standalone, zero-dependency Solidity + Python drop-in kit bridging Circle's passive multi-EVM `PQRegistry` / Arc `PQSignatureLog` model to active on-chain `SLH-DSA-SHA2-128s` verification, Proof-of-Possession enrollment, irrevocable post-cutoff locking, and zero-admin upgrade from pure-EVM verification to Arc's native PQ precompile (`0x1800000000000000000000000000000000000004`, target activation `2027-03-31`).

## Problem: Passive Registry Gap vs Active Post-Quantum Custody

Circle's immutable `PQRegistry` (multi-EVM mainnets incl. Ethereum and Arc `5042`; testnets incl. Arc Testnet `5042002`, Cancun `MCOPY`, `MAX_BYTES = 8_192`) and Arc-only `PQSignatureLog` (`MAX_COMBINED_BYTES = 65_536`) share the exact `32 B` `SLH-DSA-SHA2-128s` pure-mode public key encoding (`PK.seed || PK.root`), but are intentionally passive recordkeeping logs:

- **Zero on-chain Proof-of-Possession (PoP):** Any caller can register malformed or un-owned key bytes without proving control of the corresponding post-quantum private key.
- **Classical overwrite vulnerability:** A compromised classical EOA or delegated account can overwrite or revoke a previously recorded PQ key via `msg.sender`.
- **Zero on-chain signature verification:** Downstream custody modules, ERC-1271 wrappers, and ERC-7913 consumers still require an active verifier before and after Arc's native PQ precompile activates.

## Architecture & Dual-Path Upgrade (`ArcPqRegistryVerifierBridge.sol`)

1. **Mandatory Proof-of-Possession Enrollment (`enrollVerifiedPqKey`):**
   - Rejects zero keys, re-enrollment of the caller's own currently active key (`SamePqPublicKey`; per-caller duplicate check, while Proof-of-Possession prevents unauthorized claiming across accounts), and low/precompile sender addresses (`uint160(msg.sender) <= 0xFFFF`).
   - Verifies a `7,856 B` FIPS 205 `SLH-DSA-SHA2-128s` pure-mode signature over `keccak256(abi.encode("GLAUX_ARC_POP_V1", block.chainid, address(this), msg.sender, pqPubKey32))` before recording the active key.
2. **Irrevocable Post-Cutoff Lock & PQ-Signed Rotation (`lockClassicalOverwrite`, `setAccountCutoffBlock`, `rotatePqKey`):**
   - Before cutoff/lock, an account may update its key classically (requiring fresh PoP and monotonically advancing `rotationNonce` so discarded pre-signed rotations cannot be replayed across `A -> B -> A` updates).
   - Once `lockClassicalOverwrite()` is called or `block.number >= effectiveCutoffBlock(account)` (minimum of non-zero per-account and global cutoffs, monotonically tightening only), all classical `enrollVerifiedPqKey` calls are permanently disabled—including first-time classical enrollment once `globalCutoffBlock` has passed, so accounts must enroll before the global cutoff. On Arbitrum / Arb-stack chains `block.number` reflects L1 block height rather than L2 sequencer height; use L1 block height for `cutoffBlock` / `globalCutoffBlock` or call `lockClassicalOverwrite()` for immediate chain-agnostic locking.
   - Post-cutoff rotation is permissionless via `rotatePqKey(account, newPqPubKey32, currentKeySignature, newKeyPopSignature)`, requiring an `SLH-DSA` signature from the enrolled key over `keccak256(abi.encode("GLAUX_ARC_ROTATE_V1", block.chainid, address(this), account, newPqPubKey32, rotationNonce))` plus fresh PoP from the replacement key, incrementing `rotationNonce` to prevent replay.
3. **Zero-Admin Fail-Closed Dual-Path Verification (`activateArcPrecompile`, `verifySignature`, `verifyAccountSignature`, `IERC7913SignatureVerifier`):**
   - **Zero governance / zero admin backdoors & mandatory probe-before-activation:** `arcPrecompile` is strictly pinned at construction to `address(0)` (non-Arc chains) or canonical `ARC_SLH_PRECOMPILE` (`0x1800000000000000000000000000000000000004`), with zero admin addresses or privileged roles. `arcPrecompileEnabled` ALWAYS starts `false` at deployment (cannot be bypassed in the constructor).
   - **Pre-`2027-03-31` (`arcPrecompileEnabled == false`):** Routes to the deployed stateless pure-EVM `GlauxSlhVerifier` (`2,058 B`, `verifyPure(pk, "", digest, sig)`), pinned by deployment `codehash`, checking `code.length > 0` and rejecting EIP-7702 (`0xef01`) delegated targets.
   - **Post-`2027-03-31` (`arcPrecompileEnabled == true`):** Permissionlessly latched via `activateArcPrecompile(probePubKey32, probeDigest, probeSignature)` only after `GlauxSlhVerifier` validates the probe signature and `0x1800000000000000000000000000000000000004` (`0xbf4db8ba` `verifySlhDsaSha2128s(vk, message, sig)`) accepts the positive probe (`uint256(1)`) and rejects all three 1-bit mutated negative probes (flipped digest, flipped public key, and flipped signature byte -> `uint256(0)`). Because both paths verify FIPS 205 pure-mode empty-context signatures over the same `32 B` digest, enrolled keys and offline-staged signatures remain bit-for-bit compatible across the upgrade.
   - **Returnbomb & empty-return hardening:** Every `STATICCALL` caps copied output at `32` bytes, requires `ok == true`, `returndatasize() == 32`, and exact `uint256(1)` return value. Unactivated precompiles (empty return), oversized returns, dirty non-zero words, and reverts all fail closed (`false` / `0xffffffff`).
   - **Standard interfaces & context isolation:** Implements `IERC7913SignatureVerifier` (`0x024ad318` / `0xffffffff`, non-reverting on invalid key/signature lengths), `IERC165` (`0x01ffc9a7`), and `SELF` `DELEGATECALL` isolation across all state-mutating and state-reading entry points.

## Compile & Test Commands

Standalone Solidity compilation (`solc 0.8.28`, zero warnings, zero external imports):

```sh
solc --optimize --optimize-runs 10000 --evm-version prague --metadata-hash none \
  --bin-runtime --hashes ArcPqRegistryVerifierBridge.sol
```

Format check:

```sh
forge fmt --check ArcPqRegistryVerifierBridge.sol
```

Python verification suite (`22` tests, stdlib only; pass `SOLC=/path/to/solc` if `solc` is not on `PATH`):

```sh
PYTHONDONTWRITEBYTECODE=1 SOLC=/path/to/solc \
  python3 -m unittest discover -s . -v
```

Lint check:

```sh
ruff check --no-cache .
```

## License

MIT
