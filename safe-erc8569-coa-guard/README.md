# Safe v1.4.1 / v1.5.0 ERC-8569 + CoA Guard (`SafeErc8569CoaGuard`)

> **Status.** Unaudited offline research prototype for evaluation and testnets only. Do not use with real funds. `ERC-8569` (`0xcf61b5e4`), `IQuorumVerifierBound` (`0x3228f624`), and `ICoaRotationGate` (`0x124b7e98`) are draft interfaces, and `pq-stark-prover` is unaudited and testnet-only.

Standalone, zero-dependency Solidity (`=0.8.28`) + Python 3 stdlib drop-in **Safe v1.4.1 / v1.5.0 Transaction & Module Guard** designed for **L2 Security Councils** (Arbitrum `9-of-12`, OP Mainnet / Superchain `10-of-13`, Base `8-of-11` paired `2-of-2` with `3/6`) and **DeFi Protocol / Emergency Guardian Safes** (Aave `4-of-7` / `5-of-9`, Compound `5-of-9`, Morpho `6-of-10`, EigenLayer `3-of-5` / `1-of-8`). Compatible alongside ongoing Safe PQ signer work (`safe-fndn/safe-smart-account#1195`, `safe-fndn/safe-modules#569` & `#570`).

## Problem: Classical Safe Control Planes & Guard Detachment Risk

Almost every live L2 Security Council and DeFi emergency pause multisig runs on a classical `secp256k1` Safe whose owner public keys become exposed on-chain after their first signature. Simply attaching a classical guard or adding a PQ signer later leaves three critical gaps:

1. **Silent Guard Detachment or Mastercopy Hijack (`setGuard(address(0))` / `slot 0`):** If classical `secp256k1` owner keys are compromised by Shor's algorithm (or key exfiltration), the attacker quorum can call `setGuard(address(0))`, `setModuleGuard(address(0))`, or run a `DELEGATECALL` (`MultiSend`) that overwrites Safe's guard storage slots or `SafeProxy` `slot 0` (`singleton` mastercopy) directly.
2. **Covert Organizational Consolidation on Owner Rotations:** Standard Safe `addOwnerWithThreshold` / `removeOwner` / `swapOwner` / `changeThreshold` calls (including self-calls batched inside `MultiSend` `DELEGATECALL`) verify only a signature threshold — never whether multiple seats silently collapsed under a single legal/operational entity (violating L2BEAT Stage-1/2 organizational-independence invariants).
3. **Module Bypass & Q-Day Transition:** Safe v1.3.0 / v1.4.1 transaction guards do not intercept `execTransactionFromModule` (requiring the Safe's module list `getModulesPaginated(0x1, ...)` to be verified empty prior to attaching `setGuard`, after which `enableModule` is PQ-gated), while Safe v1.5.0 introduces `IModuleGuard` (`0x58401ed8`) so both `setGuard` and `setModuleGuard` can point to the guard. Protocols also need an irreversible one-way Q-Day switch that cannot be downgraded via a later guard migration.

## Architecture (`SafeErc8569CoaGuard.sol`)

- **Immutable Zero-Admin Binding (7-arg constructor + 3-step CoA activation):**
  - Pinned `SAFE` address (`SAFE.code.length > 0`, `!0xef` EIP-3541 / EIP-7702 check), `SELF = address(this)` (`DELEGATECALL` forbidden across all entrypoints).
  - Pinned `quorumVerifier` verified at deploy via full EIP-165 probes (positive `0x01ffc9a7`, negative `0xffffffff`, positive `IQuorumVerifier` `0xcf61b5e4` and `IQuorumVerifierBound` `0x3228f624`), pinned by `codehash`, rejecting empty code and ANY `0xef...` prefix, called via returnbomb-safe bounded `STATICCALL` requiring exact `returndatasize() == 32` and canonical `uint256(1)`.
  - Optional pinned `coaRotationGate` (`ICoaRotationGate`, `0x124b7e98`) activated via a **3-step deployment flow** that resolves the spec-conformant `ICoaRotationGate` circular dependency (`account_.code.length > 0`):
    1. Predict the `ICoaRotationGate` `CREATE`/`CREATE2` address and deploy `SafeErc8569CoaGuard` (constructor accepts the predicted address with zero external calls to it; `coaGateActivated == false` and all CoA-gated rotations revert `CoaGateNotActivated()` until activated).
    2. Deploy the spec-conformant `ICoaRotationGate` (`CoaRotationGateReference` + `CoaPolicyVerifierReference`) bound to `account() == address(guard)`.
    3. Call permissionless one-shot `activateCoaGate(initialCoaPolicy)` (defined directly on `SafeErc8569CoaGuard`, leaving `ISafeErc8569CoaGuard` `0x607b43f7` invariant). Activation verifies full EIP-165 (`0x01ffc9a7`, `!0xffffffff`, `0x124b7e98`), `account() == address(this)`, `epoch() == 0`, `activePolicyHash() == keccak256(initialCoaPolicy)`, matching `controlDomainsRoot()`, non-zero `domainUniverseRoot()`, `conservationMode() in {1, 2}`, canonical `(threshold << 16) | seatCount` policy-to-CoA config binding, `!0xef`, and pins the runtime `codehash` of both `coaRotationGate` and `coaRotationGate.verifier()`.
  - *Policy encoding note:* CoA mode binds the guard's `activePolicy` word using the packed `(threshold << 16) | seatCount` convention (with `1 <= threshold <= seatCount <= 255` and zero upper bits); verifiers used in CoA mode must interpret `policy` with this exact packed layout and matching seat order.
  - *Domain cap note:* `ICoaRotationGate` supports at most 12 control domains. A council with more independent seats, such as `10-of-13`, must place some seats in a shared domain. The `optimism-10of13` preset puts its last two seats in one domain, which lowers the enforceable blocking floor from 4 to 3.
  - *Owner limit note:* the guard reads at most 256 Safe owners and caps that read at `1,000,000` gas.
  - Because `ICoaRotationGate.migrate` is permissionless, binding `account() == address(this)` with a transient ERC-1271 `isValidSignature(bytes32,bytes)` that checks `address(this) == SELF && msg.sender == coaRotationGate && _inExecution == 2 && _transientCoaDigest != 0 && hash == _transientCoaDigest` (`0x1626ba7e` only to the pinned gate during synchronous `migrate`, `0xffffffff` otherwise) blocks external callers, non-gate contracts, and compromised classical Safe keys from advancing `gate.epoch()` directly.
- **Governance Action Classification (`checkTransaction` & `checkModuleTransaction`):**
  - Strictly `msg.sender == SAFE`, active `_inExecution` lock (`1` idle / `2` locked) blocking nested reentrancy, callback state mutations, and read-only reentrancy (`isSafeTxAuthorized` returns `false` while locked or if `SAFE.nonce()` / `moduleTxNonce` already advanced past the ticket).
  - **Guard Migration (`OP_GUARD_MIGRATION = 4`):** `setGuard` (`0xe19a9dd9`) and `setModuleGuard` (`0xe068df37`) strictly require a single-use PQ Quorum Ticket carrying `PURPOSE_GUARD_MIGRATION` (rejecting `PURPOSE_SAFE_EXEC`), reject `address(0)`, EOA, `0xef`, or non-ERC-165 successor targets (`InvalidMigrationTarget`), and — once `pqRequiredMode` is latched — require the successor guard to implement `ISafeErc8569CoaGuard` with `pqRequiredMode() == true` (`PqRequiredModeDowngradeForbidden`).
  - **Owner / Threshold Mutation (`OP_OWNER_MUTATION = 3`):** `addOwnerWithThreshold` (`0x0d582f13`), `removeOwner` (`0xf8dc5dd9`), `swapOwner` (`0xe318b52b`), and `changeThreshold` (`0x694e80c3`) require `PURPOSE_OWNER_ROTATION`. When `coaRotationGate != address(0)`, tickets MUST be minted through `authorizeOwnerMutationWithCoa(...)`, which validates canonical CoA policy bytes against `(rosterRoot, threshold, seatCount, controlDomainsRoot, executionConfigRoot)` and enforces `ICoaRotationGate.migrate(...)` before exposing the new roster/epoch in storage.
  - **High-Impact / Privileged Operations (`OP_HIGH_IMPACT = 2`):** `enableModule`, `disableModule`, `setFallbackHandler`, any other non-empty self-call (`to == SAFE && data.length > 0`), any call targeting the guard (`to == SELF`) or `coaRotationGate`, and ANY `DelegateCall` (`operation == 1`) to any target require a pre-approved, single-use, unexpired, current-epoch PQ Quorum Ticket.
  - **Irreversible One-Way `enablePqRequiredMode` Latch (`OP_PQ_REQUIRED_ALL = 1`):** Triggered strictly via `PURPOSE_ENABLE_PQ_ONLY` PQ quorum proof. Once enabled, ALL Safe and module transactions (including standard transfers and external calls) require PQ quorum pre-authorization; neither a disable path nor a downgrade migration exists.
- **6-Field Domain Separation & `IQuorumVerifierBound` (`0x3228f624`):**
  Every PQ action digest commits `(block.chainid, address(this), SAFE, quorumVerifierCodehash, purposeTag, nonceOrEpoch)` alongside exact transaction/transition fields, `deadline`, and active `(councilEpoch, activeRosterRoot, activePolicy)`, and requires a non-zero `signerBinding` forwarded to `verifyQuorumBound`.
- **Post-Execution Slot, Mastercopy & Owner-Set Integrity (`checkAfterExecution` & `checkAfterModuleExecution`):**
  Enforces `msg.sender == SAFE`, matches exact `_activeTxHash`, releases `_inExecution` (even when the inner Safe call returns `success == false`, preventing guard bricking), verifies via returnbomb-safe `SAFE.getStorageAt` that `SafeProxy` `slot 0` (`singleton`), `SAFE_GUARD_STORAGE_SLOT` (`0x4a204f620c8c5ccdca3fd54d003badd85ba500436a431f0cbda4f558c93c34c8`), and `SAFE_MODULE_GUARD_STORAGE_SLOT` (`0xb104e0b93118902c651344349b610029d694cfdec91c589c91ebafbcd0289947`) were not tampered with unless `PURPOSE_GUARD_MIGRATION` was explicitly authorized, and verifies `(SAFE.getThreshold(), SAFE.getOwners())` was not mutated inside `MultiSend` / `DELEGATECALL` without a `PURPOSE_OWNER_ROTATION` (and `coaVerified` when `coaRotationGate != address(0)`) ticket.

## Verified ERC-165 Interface ID Matrix (`solc 0.8.28 --hashes`)

| Interface | Function Selectors XORed | Verified ERC-165 ID | Supported by Guard |
| --- | --- | --- | --- |
| `IERC165` | `supportsInterface(bytes4)` (`0x01ffc9a7`) | `0x01ffc9a7` | Yes |
| `ISafeTransactionGuard` (Safe v1.3.0 / v1.4.1 `Guard` & Safe v1.5.0 `ITransactionGuard`) | `checkTransaction` (`0x75f0bb52`) ^ `checkAfterExecution` (`0x93271368`) | `0xe6d7a83a` | Yes |
| `ISafeModuleGuard` (Safe v1.5.0 `IModuleGuard`) | `checkModuleTransaction` (`0x728c2972`) ^ `checkAfterModuleExecution` (`0x2acc37aa`) | `0x58401ed8` | Yes |
| `ISafeErc8569CoaGuard` | 7 control-plane methods (verified zero collisions) | `0x607b43f7` | Yes |
| `IERC1271` (transient CoA gate migration authorizer) | `isValidSignature(bytes32,bytes)` (`0x1626ba7e`) | `0x1626ba7e` | Transient during `migrate` |
| `IQuorumVerifier` (`ERC-8569`, external target) | `verifyQuorum(bytes32,bytes32,uint256,bytes)` | `0xcf61b5e4` | Checked on `quorumVerifier` |
| `IQuorumVerifierBound` (external target) | `verifyQuorumBound(bytes32,bytes32,uint256,bytes32,bytes)` | `0x3228f624` | Checked on `quorumVerifier` |
| `ICoaRotationGate` (optional external target) | 11 rotation-gate methods | `0x124b7e98` | Checked on `coaRotationGate` |

*Safe v1.4.1 vs v1.5.0 note:* Both Safe v1.4.1 (`Guard`) and Safe v1.5.0 (`ITransactionGuard`) check `0xe6d7a83a` inside `GuardManager.setGuard`, while Safe v1.5.0 adds `IModuleGuard` (`0x58401ed8`) checked inside `ModuleManager.setModuleGuard`. Non-canonical `0x945b8148` (`0xe6d7a83a ^ 0x728c2972`, missing `checkAfterModuleExecution`) is intentionally not advertised.

## Compile, Simulate & Verify

```sh
# Standalone Solidity compile (solc 0.8.28, zero warnings, 23,863 B runtime < 24,576 B EIP-170)
solc --optimize --optimize-runs 10000 --evm-version prague --metadata-hash none \
  --bin-runtime --hashes SafeErc8569CoaGuard.sol

# Format check
forge fmt --check SafeErc8569CoaGuard.sol

# Simulator CLI (5 real Safe governance presets)
PYTHONDONTWRITEBYTECODE=1 python3 -B sim_safe_erc8569_guard.py --all
PYTHONDONTWRITEBYTECODE=1 python3 -B sim_safe_erc8569_guard.py --preset arbitrum-9of12 --json
PYTHONDONTWRITEBYTECODE=1 python3 -B sim_safe_erc8569_guard.py --preset safe-v1.5.0 --json
PYTHONDONTWRITEBYTECODE=1 python3 -B sim_safe_erc8569_guard.py --self-test --json

# Adversarial verification suite (26 tests incl. real Foundry EVM execution against CoaRotationGateReference)
SOLC=/path/to/solc PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -v

# Lint checks
ruff check --no-cache .
ruff check --no-cache --line-length 120 --select E501 .
```

## License

MIT
