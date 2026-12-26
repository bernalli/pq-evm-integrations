# Cross-Chain Bridge & DVN Post-Quantum Verification + Cutoff Adapter (`BridgePqDvnAdapter`)

> **Status.** Unaudited offline prototype for evaluation and testnets only. Do not use with real funds. `pq-stark-prover` is unaudited and testnet-only (no Lean 4 formal proofs), `v0.9.0` L2 wire profiles (`136.6–198.8 KB`) exceed Geth's `128 KiB` (`131,072 B`) public mempool cap, and `dvnAnchoredRegistryCutoffBlock` is an informational per-chain anchor rather than an L1 finality guarantee.

Standalone, zero-dependency Solidity (`=0.8.28`) + Python 3 stdlib drop-in kit bringing zero-admin `ERC-8569` (`0xcf61b5e4`) post-quantum quorum verification, per-source-chain monotonic `dvnAnchoredRegistryCutoffBlock` tightening, irreversible `classicalRevokedByPq` (`revoked_by_pq`) non-resurrection, and optional `ICoaRotationGate` (`0x124b7e98`) organizational-independence enforcement to modular cross-chain bridges and DVNs — without forking core messaging endpoints.

## Problem: Staggered Bridge Migration & Classical Single Points of Failure

Even when L1s or individual rollups deploy post-quantum signatures, cross-chain messaging committees remain Shor-vulnerable single points of failure:

- **Wormhole (`13-of-19` Guardians):** `secp256k1` VAA signatures (`13 × 65 B` over `keccak256(keccak256(body))` on EVM) with no shipped PQ Guardian migration and no cryptographic organizational-independence proof across Guardian-set rotations.
- **LayerZero v2 (`ULN302`):** Immutable `EndpointV2` + `ULN302` (Mandatory + OptionalThreshold); default DVNs use `secp256k1` multisig, while Polyhedra's `zkBridge` DVN wraps `deVirgo` in Groth16/BN254 (`~220k` gas, Shor-vulnerable). Custom `ILayerZeroDVN` plugins allow drop-in PQ verification with zero endpoint forks.
- **Hyperlane (`Aggregation ISM`):** Default `MultisigISM` relies on `secp256k1` (`ecrecover`) and existing ZKISMs (e.g., Celestia `x/zkism`, CIP-46 Hibiscus V7) rely on SP1 + Groth16/BN254 (`~260 B`, Shor-vulnerable). Modular Aggregation ISMs allow pairing a legacy `MultisigISM` with an `ERC-8569` PQ ISM during rollout.
- **Axelar (`Amplifier` `ampd` + `tofnd`):** Already uses **non-interactive weighted multisig** (legacy GG20 threshold-ECDSA MPC was removed in 2022–2023). Raw `64-of-100` `SLH-DSA-SHA2-128s` exceeds `52M` frame execution gas (`52,919,040` gas; `503,040 B` wire); `ERC-8569` compresses `O(t)` PQ signature bloat into a single STARK proof while preserving Axelar's non-interactive signer model.
- **Circle CCTP v2 (`MessageTransmitterV2`):** Enforces on-chain `2/2` (`signatureThreshold`, `130 B` = `2 × 65 B`), with both keys operated by Circle (`secp256k1`). Circle's Dec 14, 2026 roadmap targets **March 31, 2027** via staggered per-chain migration; per-source-chain `dvnAnchoredRegistryCutoffBlock` blocks post-cutoff heights when `srcBlock` is authenticated independently of the classical key, while latching irreversible `classicalRevokedByPq` (`revoked_by_pq`) unconditionally stops Shor-forged or back-dated classical replays from lagging chains into upgraded destination chains.

## Architecture (`BridgePqDvnAdapter.sol`)

- **Zero Admin Keys (Strictly PQ-Quorum-Governed):** All state transitions (`anchorDvnCutoffAndRevokeClassical`, `rotateCommitteeRoster`) require an `ERC-8569` (`IQuorumVerifier`, `0xcf61b5e4`) proof from the active PQ committee roster over a 5-tuple domain-separated `actionDigest` binding `(block.chainid, address(this), quorumVerifierCodehash, PURPOSE_TAG, nonceOrEpoch)` plus exact action fields, single-use `usedNonces`, and `block.timestamp <= deadline`.
- **Fail-Closed External Target Hardening:** Every external target (`quorumVerifier`, optional `coaRotationGate` and its fixed `coaRotationGate.verifier()`, optional `classicalVerifier`) is pinned by runtime `codehash`, rejects empty code and ANY `0xef...` runtime prefix (blocking both EIP-3541 and EIP-7702 `0xef0100` delegations), and verifies ERC-165 targets with full three-probe compliance (`0x01ffc9a7 == true`, `0xffffffff == false`, and target interface ID `== true`). Verifier `verify*` checks use returnbomb-safe bounded `STATICCALL`s requiring exact `returndatasize() == 32` and canonical `uint256(1)`; gate state reads (`account()`, `verifier()`, `epoch()`, `activePolicyHash()`, `controlDomainsRoot()`, `migrationDigest(...)`) use returnbomb-safe bounded `STATICCALL`s decoding canonical 32-byte `address`/`uint64`/`bytes32`; `ICoaRotationGate.migrate(...)` is a codehash-pinned bounded-gas `CALL`. Set `verifierGasCap` high enough for the pinned verifier (e.g., `>= 16_500_000` for `Fp4Compact128V2` or `>= 9_000_000` for `v0.9.0` STARK profiles) and `coaGateGasCap` high enough for `migrate(...)` + `CoaPolicyVerifierReference` evaluation (e.g., `>= 500_000` for 5–8 domains; `>= 1_500_000` for 12-domain policies), because caps are immutable once deployed.
- **Modular Entrypoints (Zero Endpoint Fork):**
  - `verifyLayerZeroDvnAttestation(srcChainId, srcBlock, payloadHash, rosterRoot, policy, pqProof)` — plugin entrypoint for custom `ILayerZeroDVN` contracts (rejects mismatched `rosterRoot` / `policy`).
  - `verifyHyperlaneIsmMetadata(srcChainId, srcBlock, checkpointRoot, pqProof)` — plugin entrypoint for Hyperlane custom / Aggregation ISMs verifying the PQ quorum attestation over `checkpointRoot` (proving a specific message's inclusion in `checkpointRoot` remains the responsibility of the calling ISM/Mailbox).
  - `verifyMessageAttestation(srcChainId, srcBlock, messageHash, isClassical, proof)` — enforces `classicalRevokedByPq[srcChainId]` (unconditional stop against Shor-forged or back-dated classical attestations) and `srcBlock <= dvnAnchoredRegistryCutoffBlock[srcChainId]` fail-closed on classical messages (note: before `classicalRevokedByPq` is latched, cutoff enforcement against back-dating requires `classicalVerifier` to authenticate `srcBlock` independently of any Shor-compromised classical key), and 5-tuple `ERC-8569` verification on PQ messages.
  - `anchorDvnCutoffAndRevokeClassical(srcChainId, cutoffBlock, revokeClassical, nonce, deadline, pqQuorumProof)` — monotonic per-chain cutoff tightening and irreversible one-way `classicalRevokedByPq` latch (never resurrects legacy classical verification once set).
  - `activateCoaGate(initialCoaPolicy)` & `isValidSignature(hash, signature)` — 3-step post-deploy CoA activation and transient ERC-1271 (`0x1626ba7e`) hook for spec-conformant `ICoaRotationGate` (`0x124b7e98`) deployments (whose constructors require `account.code.length > 0`):
    1. Predict the `ICoaRotationGate` CREATE/CREATE2 address and deploy `BridgePqDvnAdapter` with `_coaRotationGate = predictedGate` (`coaGateActivated` starts `false`; all `verify*` entrypoints return `false` and both `anchorDvnCutoffAndRevokeClassical` and `rotateCommitteeRoster` revert `CoaGateNotActivated` until activated).
    2. Deploy the spec-conformant `ICoaRotationGate` (e.g., `CoaRotationGateReference` + `CoaPolicyVerifierReference`) pointing `account` to `address(adapter)`.
    3. Call permissionless one-shot `activateCoaGate(initialCoaPolicy)` to verify full ERC-165 compliance, non-`0xef` code on both `gate` and `gate.verifier()`, `gate.account() == address(this)`, `epoch() == 0`, policy binding, `activePolicyHash()`, and `controlDomainsRoot()`, permanently pinning `coaRotationGateCodehash`, `coaPolicyVerifier`, and `coaPolicyVerifierCodehash` and setting `coaGateActivated = true`.
  - `rotateCommitteeRoster(newRosterRoot, newPolicy, newEpoch, nonce, deadline, pqQuorumProof, coaGateData)` — incumbent-quorum committee rotation with optional `ICoaRotationGate` (`0x124b7e98`) verification: binds both `oldPolicy` and `newPolicyBytes` (`executionConfigRoot`, `controlDomainsRoot`, `rosterRoot`, and `[1, 3, threshold, seatCount]` threshold program), reads `gate.migrationDigest(keccak256(newPolicyBytes), validUntil)` from `authWitness[0:8]`, exposes transient ERC-1271 `isValidSignature == 0x1626ba7e` strictly while `msg.sender == coaRotationGate` and `_reentrancyLock == 2` for that exact digest, immediately clears the transient digest after `migrate(...)` returns, and post-verifies `epoch()`, `activePolicyHash()`, and `controlDomainsRoot()` via bounded `STATICCALL`s. **CoA Policy Word Convention:** `ERC-8569` treats `uint256 policy` as verifier-opaque; when CoA mode is enabled, `BridgePqDvnAdapter` enforces `policy == ((uint256(threshold) << 16) | uint256(seatCount))`, so the pinned `IQuorumVerifier` MUST use that exact packed policy layout and matching seat order for CoA-mode deployments.
- **Standard Interfaces & Isolation:** Implements `IERC165` (`0x01ffc9a7`) + invariant `IBridgePqDvnAdapter` (`0x0abfd234`), transient ERC-1271 `isValidSignature` (`0x1626ba7e`, scoped exclusively to active `coaRotationGate.migrate(...)`), `SELF` `address(this)` `DELEGATECALL` isolation, and write + read-only (`verify*`) reentrancy protection. Compiled runtime bytecode (`solc 0.8.28`, `--optimize --optimize-runs 10000 --evm-version prague --metadata-hash none`): **`17,022 B`** (`< 24,576 B` EIP-170 ceiling, `0` warnings).

## PQ Wire-Size & Gas Reality Check

| Rail | Wire Size | Gas / Cap Constraints | Public L1 (`128 KiB` / `16.78M`) | Arbitrum (`95 KB`) / Linea (`60 KB`) |
| --- | --- | --- | --- | --- |
| **Raw `SLH-DSA-128s`** | `256 + t × 7,856 B` | `~826.9k` frame exec / `~982.5k` tx gas per sig (`>52M` frame gas at `t=64`) | Fits for small `t` (`<= 16` under `128 KiB`); blows EIP-7825 for large committees | Fails Arbitrum for `t >= 13`, Linea for `t >= 8` |
| **`Fp4Compact128V2 C64`** | `121,113 B` (`< 128 KiB`) | `16,232,380` live direct / `16.29M` direct `ERC-8569` adapter (`<= 64` seats); nested `BridgePqDvnAdapter -> ERC-8569` call (`~16.68M+` outer EIP-150 `63/64` gasLimit) unmeasured end-to-end | Direct fits; nested consumer requires `2-tx` DCFS unless measured under Osaka cap | Exceeds `95 KB` / `60 KB` (requires `2-tx` DCFS) |
| **`Fp4Compact128V2 C128`** | `120,729 B` (`< 128 KiB`) | `~16.83M` outer gasLimit (`> 16,777,216` EIP-7825 rejected on public mempool) | Rejected (gas cap) | Exceeds `95 KB` / `60 KB` |
| **`v0.9.0 Fp4 Single-L2`** | `136.6–198.8 KB` (`~171.8 KB` nom.) | `8.365M` (EIP-7623) / `11.02M` (EIP-7976 floor); max `128` seats | Exceeds Geth `128 KiB` (requires private builder / EIP-7934) | Exceeds `95 KB` / `60 KB` |

## Compile, Simulate & Verify

```sh
# Standalone Solidity compile (solc 0.8.28, zero warnings, 17,022 B < 24,576 B runtime)
solc --optimize --optimize-runs 10000 --evm-version prague --metadata-hash none \
  --bin-runtime --hashes BridgePqDvnAdapter.sol

# Format check
forge fmt --check BridgePqDvnAdapter.sol

# Simulator CLI (5 real bridge/DVN presets)
PYTHONDONTWRITEBYTECODE=1 python3 -B sim_bridge_dvn_cutoff.py --all
PYTHONDONTWRITEBYTECODE=1 python3 -B sim_bridge_dvn_cutoff.py --preset circle-cctp-v2 --json
PYTHONDONTWRITEBYTECODE=1 python3 -B sim_bridge_dvn_cutoff.py --self-test --json

# Verification test suite (26 tests incl. 8 Forge EVM bytecode tests against real CoaRotationGateReference)
SOLC=/path/to/solc PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -v

# Lint checks
ruff check --no-cache .
ruff check --no-cache --line-length 120 --select E501 .
```

## License

MIT
