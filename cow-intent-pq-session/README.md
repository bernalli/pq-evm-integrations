# Bounded ERC-1271 DEX Intent Session Adapter (`GlauxIntent1271SessionAdapter`)

> **Status.** Unaudited offline prototype for evaluation and testnets only. Do not use with real funds.

Standalone, zero-dependency Solidity + Python verification kit addressing the DEX intent solver `ERC-1271` gas cap bottleneck for post-quantum smart accounts.

## Problem: Solver `ERC-1271` Gas Caps vs Direct Post-Quantum Verification

Intent-based DEX protocols settle off-chain user orders through solvers and fillers that simulate `ERC-1271` (`isValidSignature(bytes32,bytes)`) via `eth_call` and subsidize settlement gas upfront:

- **CoW Protocol (`GPv2Settlement` / `cow_rs`):** `cow_rs` defaults `GAS_LIMIT_DEFAULT = 150_000` for `ERC-1271` verification, and off-chain services (`cowprotocol/services`) enforce configurable dry-run caps.
- **UniswapX (`Permit2` + Reactors) & 1inch Fusion+ (`fillContractOrderArgs`) & Across (`ERC-7683` `openFor`):** Fillers bear settlement gas and L2-to-L1 calldata costs; direct `SLH-DSA-SHA2-128s` verification (`~832k` median verifier frame, `~851k–870k` via Safe `ERC-1271`, `~983k` raw+calldata, `7,856 B` signatures) exceeds off-chain solver caps and erodes swap profitability.
- **Session validator boundary:** `GlauxDefiSessionValidator` operates on ERC-4337 `validateUserOp` + ERC-7579 execution hooks and explicitly returns `0xffffffff` on `ERC-1271`.

## Architecture & Security Boundaries

`GlauxIntent1271SessionAdapter.sol` decouples high-frequency DEX intent signing from post-quantum root authority:

1. **Bounded EIP-712 / `ERC-1271` Verification (estimated `~35k–50k` gas, unmeasured on-chain):**
   - `isValidSignature(bytes32 hash, bytes calldata signature)` validates a canonical 448-byte ABI-encoded `(IntentOrder, bytes32 r, bytes32 s, uint8 v)` payload via non-reverting calldata word slicing (rejecting dirty high-bit padding without reverting on well-formed outer ABI calldata) and returns `0x1626ba7e` on success or `0xffffffff` on any context, policy, quarantine, epoch, receiver, key-expiry, encoding, or signature failure.
   - Enforces `address(this) == SELF` (`DELEGATECALL` context isolation), binds `hash` to the exact EIP-712 digest (`domainSeparator()` + `hashIntentOrder(order)` including `receiver` and `nonce`), and enforces `order.chainId == block.chainid`, `block.timestamp <= order.deadline`, `order.intentEpoch == currentIntentEpoch`, allowlisted `order.settlementContract`, `order.receiver == account || allowedReceivers[order.receiver]`, per-key `validUntil` (`block.timestamp <= keyInfo.validUntil` and `order.deadline <= keyInfo.validUntil`), and per-pair/per-token bounds (`maxSellAmount`, `minBuyAmount`, optional `maxSessionExpiry` and `minRateWad`).
   - Enforces strict low-`s` ECDSA canonicality (`0 < r < secp256k1n`, `0 < s <= secp256k1n / 2`, `v in {27, 28}`, non-zero signer matching `order.sessionKey`).
2. **O(1) 1-Tx Post-Quantum Kill-Switch (`bumpIntentEpoch` & `bumpIntentEpochWithPqProof`):**
   - Active classical session keys are keyed by `(sessionKeyGeneration, sessionKey)` with a mandatory bounded `validUntil` (`<= block.timestamp + maxSessionDuration`, default `7 days`).
   - `bumpIntentEpoch()` (`onlyAccountOrPqEscape`) atomically increments both `currentIntentEpoch` and `sessionKeyGeneration`, instantly invalidating all outstanding intents and all existing classical session keys in O(1); when invoked by `pqEscapeAuthority`, it also latches `localQuarantinePaused = true` and `pqQuarantineLocked = true`.
   - `bumpIntentEpochWithPqProof(...)` provides a direct codehash-pinned `ERC-7913` (`0x024ad318`) PQ-authenticated kill-switch rejecting EIP-7702 (`0xef01`) delegated verifiers, enforcing single-use `pqNonce` anti-replay and exact `pqRootKeyHash` binding, and atomically: (1) incrementing `currentIntentEpoch`, (2) incrementing `sessionKeyGeneration` so compromised session keys cannot re-sign under the new epoch, and (3) latching `localQuarantinePaused = true` and `pqQuarantineLocked = true`.
   - Once `pqQuarantineLocked` is latched (via `bumpIntentEpochWithPqProof` or `pqEscapeAuthority`), classical `account` authority cannot unpause via `setLocalQuarantinePaused(false)` or stage new session keys / policy mutations (`onlyAccount` reverts with `PqQuarantineUnpauseRequired`); resuming requires a fresh PQ proof via `unpauseWithPqProof(...)`.
3. **Fail-Closed Quarantine Compatibility (`pausedByQuarantine`):**
   - Halts all classical `ERC-1271` approvals whenever invoked via `DELEGATECALL`, when local quarantine pause is latched, when a bound CanaryMesh `IPqMigrationGuard` reports `quarantineState(account) != 0` (`SOFT_QUARANTINE` / `PQ_ONLY`), or when a bound AgentGuard `IAgentGuardHook` (`ERC-165` `0x15666e5c`) reports `isGlobalFrozen() == true`.
   - Uses gas-capped (`50,000` gas), bounded 32-byte `STATICCALL`s and rejects empty or EIP-7702 (`0xef01`) targets so any external revert, cleared code, malformed return data, or returnbomb fails closed (`returns true` -> `isValidSignature` returns `0xffffffff`) without reverting.
4. **Non-Reusable PQ Root Key & Revocation Guards:**
   - `registerSessionKey(sessionKey, sessionKeyMaterialHash, validUntil)` forbids registering `account`, `pqEscapeAuthority`, or any key matching `pqRootKeyHash`, enforces `block.timestamp < validUntil <= block.timestamp + maxSessionDuration`, and rejects permanently revoked keys.
   - Once revoked via `revokeSessionKey`, a classical session key is permanently burned and cannot be re-registered in any generation.

## Scope & Limitations

- **Per-order bounds, not rolling multi-order spend accounting:** `ERC-1271` `isValidSignature` is `view`-only, so this adapter enforces per-order receiver binding, nonces, per-key `validUntil`, token/pair ceilings, slippage floors, deadlines, and O(1) epoch/generation revocation. Rolling 24-hour multi-order notional caps belong in execution-phase hooks (`IAgentGuardHook` `0x15666e5c`).
- **Verifier immutability:** `pqVerifierCodehash` pins only the deployed bytecode at `pqVerifier`. Deploy `pqVerifier` as a non-upgradeable contract (pinning an upgradeable proxy pins only proxy bytecode, not its implementation).
- **Domain integration:** Settlement contracts passing a protocol-specific `orderUid`/digest must wrap or route through an adapter/composable order whose signed `ERC-1271` hash binds `computeIntentDigest(order)` (or use on-chain `setPreSignature` for high-value PQ-authorized orders).

## Compile & Test Commands

Standalone Solidity compilation (`solc 0.8.28`, zero warnings, zero external imports):

```sh
solc --optimize --optimize-runs 10000 --evm-version prague --metadata-hash none \
  --bin --bin-runtime --abi --hashes GlauxIntent1271SessionAdapter.sol
```

Python test suite (`22` tests, stdlib only; pass `SOLC=/path/to/solc` if `solc` is not on `PATH`):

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
