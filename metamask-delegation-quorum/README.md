# MetaMask Delegation Framework — Post-Quantum Quorum Caveat Enforcer (ERC-8569)

> **Status.** Unaudited local integration kit for testnets and evaluation only. Do not use with real funds.

Standalone offline Foundry kit implementing `MetaMask/delegation-framework`'s `ICaveatEnforcer` (`beforeAllHook`, `beforeHook`, `afterHook`, `afterAllHook`, `ModeCode`) backed by an ERC-8569 `IQuorumVerifier` (selector & ERC-165 ID `0xcf61b5e4`).

`SlhQuorumCaveatEnforcer` gates delegated single-call execution in `beforeHook` with a post-quantum quorum proof and tracks single-use anti-replay nullifiers.

## One-Command Proof

```sh
forge test --match-contract SlhQuorumCaveatEnforcerTest -vv
```

To include EVM intrinsic and calldata gas (`--isolate`):

```sh
forge test --match-contract SlhQuorumCaveatEnforcerTest --isolate -vv
```

Build settings (`foundry.toml`): `solc 0.8.28`, `evm_version = "prague"`, `via_ir = false`, `optimizer_runs = 10000`, `bytecode_hash = "none"`, `cbor_metadata = false`. Zero external dependencies.

## Architecture & Security Properties

- **Exact upstream `ICaveatEnforcer` compatibility:** implements all four hooks from `MetaMask/delegation-framework` (`src/interfaces/ICaveatEnforcer.sol`) with ERC-7579 `ModeCode`. `beforeAllHook`, `afterHook`, and `afterAllHook` are clean no-ops; enforcement runs in `beforeHook`.
- **Canonical domain separation:**
  ```solidity
  actionHash   = keccak256(abi.encode(block.chainid, address(this), delegationHash, target, value, callData));
  actionDigest = keccak256(abi.encode(ACTION_TAG, rosterRoot, policy, actionHash));
  ```
  where `ACTION_TAG = keccak256("glaux.quorum.direct.action.v1")`, `_terms = abi.encode(rosterRoot, policy)` (64 bytes), and `_args` carries the raw ERC-8569 quorum proof bytes.
- **Strict single default-mode execution (`ModeCode == bytes32(0)`):** `beforeHook` requires `ModeCode.unwrap(_mode) == bytes32(0)` (`CALLTYPE_SINGLE | EXECTYPE_DEFAULT` with zero selector/payload), rejecting both non-single call types and `EXECTYPE_TRY` (`0x0001...`) so a downstream target revert inside `DelegationManager` cannot be swallowed and silently burn `usedDigests[actionDigest]`.
- **Anti-replay nullifiers & single-use semantics:** `usedDigests[actionDigest]` prevents replaying a consumed quorum proof. Because `beforeHook` restricts `msg.sender == DELEGATION_MANAGER` and rejects `EXECTYPE_TRY`, third parties cannot front-run or grief nullifiers, and any downstream execution revert rolls back the nullifier write atomically. Note that `actionHash` intentionally omits a per-approval salt/nonce or expiry window, so a given `delegationHash` authorizes each exact `(target, value, callData)` tuple at most once (repeating an identical call requires a fresh delegation hash).
- **Pinned ERC-8569 verifier:** the constructor verifies ERC-165 support for `0xcf61b5e4`, rejects EOAs and EIP-7702 (`0xef01`) delegation designators, pins `QUORUM_VERIFIER_CODEHASH`, and rejects delegatecalls into the enforcer (`address(this) != SELF`).
- **Direct SLH-DSA ERC-8569 domain (`glaux.quorum.direct.action.v1`, `k <= 4`):** tests verify a real 2-of-3 FIPS 205 `SLH-DSA-SHA2-128s` quorum proof through the vendored `DirectSlhQuorumErc8569Verifier` + frozen `GlauxSlhVerifier` (`2,058 B`). Any ERC-8569 `IQuorumVerifier` (`0xcf61b5e4`) implementing the same `glaux.quorum.direct.action.v1` action-digest domain plugs directly into this enforcer; recursive STARK ERC-8569 verifiers for larger thresholds plug into the same `IQuorumVerifier` (`0xcf61b5e4`) interface when paired with an enforcer variant whose `ACTION_TAG` / typed `Action` preimage matches the verifier's domain.

## Measured Results (`Prague`, Foundry 1.7.1)

| Metric | Measured Value |
| --- | ---: |
| `SlhQuorumCaveatEnforcer` runtime size | 3,262 B |
| `DirectSlhQuorumErc8569Verifier` runtime size | 3,352 B |
| `GlauxSlhVerifier` runtime size | 2,058 B |
| 2-of-3 FIPS 205 quorum proof wire size (`test/fixtures/quorum-2of3-fips205.json`) | 16,258 B |
| `beforeHook` 2-of-3 FIPS 205 `SLH-DSA-SHA2-128s` execution gas | 1,730,721 |
| `beforeHook` 2-of-3 FIPS 205 `SLH-DSA-SHA2-128s` isolated full tx gas | 2,017,029 |

## Test Coverage (`9 / 9` Passing)

1. `test_interfaceAndDomainBinding` — checks `IQuorumVerifier.verifyQuorum.selector == 0xcf61b5e4`, ERC-165 support, `computeActionHash` / `computeActionDigest`, and companion lifecycle hooks.
2. `test_positive_realFips205Quorum2of3Enforced` — verifies a real OpenSSL 3.6.4 FIPS 205 `SLH-DSA-SHA2-128s` 2-of-3 quorum proof (signers 0 and 2) on `beforeHook` and confirms `usedDigests[actionDigest] == true`.
3. `test_negative_tamperedProofBitflip` — 1-bit flips in actionHash header, Merkle sibling, signer 0 signature, and signer 2 final byte all revert with `InvalidQuorumProof` and leave `usedDigests` false.
4. `test_negative_wrongDelegationHash` — 1-bit altered `_delegationHash` reverts with `InvalidQuorumProof` and leaves `usedDigests` false.
5. `test_negative_wrongExecutionPayload` — altered `target`, `value`, or `callData` in ERC-7579 `_executionCalldata` reverts with `InvalidQuorumProof`.
6. `test_negative_replayOfUsedQuorumProof` — second invocation with the same valid proof reverts with `QuorumProofAlreadyUsed(actionDigest)`.
7. `test_negative_unauthorizedCallerAndWrongRosterRoot` — unauthorized caller reverts with `UnauthorizedCaller` without burning the nullifier; 1-bit altered `rosterRoot` reverts with `InvalidQuorumProof`; the legitimate `DELEGATION_MANAGER` call succeeds afterward.
8. `test_negative_execTypeTryRejected` — `CALLTYPE_SINGLE | EXECTYPE_TRY` (`0x0001...`) and non-zero `ModeCode` payload bytes revert with `UnsupportedExecutionMode` without burning `usedDigests[actionDigest]`; canonical `MODE_SINGLE` succeeds afterward.
9. `test_negative_guardsAndConstructor` — checks `UnsupportedExecutionMode`, `InvalidExecutionCalldata`, `InvalidTerms`, `DelegatedCallNotAllowed`, `VerifierCodehashMismatch`, and constructor validation (zero manager, zero/EOA/EIP-7702/non-ERC-8569 verifier).

---

## Draft Warm DM (MetaMask Delegation Framework)

> Built a standalone `ICaveatEnforcer` prototype (`SlhQuorumCaveatEnforcer`, `3,262 B` runtime, `9/9` Foundry tests) implementing all four `MetaMask/delegation-framework` hooks with ERC-7579 `ModeCode` enforcement.
> In `beforeHook`, it verifies an ERC-8569 `IQuorumVerifier` (`0xcf61b5e4`) proof over `(chainid, enforcer, delegationHash, target, value, callData)` and tracks single-use anti-replay nullifiers (`usedDigests`).
> Tested end-to-end on Prague with a real 2-of-3 NIST FIPS 205 `SLH-DSA-SHA2-128s` proof (`16,258 B`, `1,730,721` exec / `2,017,029` isolated full tx gas) via a `2,058 B` pure-Solidity verifier.
> Restricting `beforeHook` to canonical `MODE_SINGLE` (`EXECTYPE_DEFAULT`) prevents `EXECTYPE_TRY` reverts from silently burning nullifiers while pinning the verifier codehash against EIP-7702 swaps.
> Sharing in case post-quantum caveat enforcers or ERC-8569 quorum hooks are on the Delegation Framework radar—happy to send the repo/repro if useful.

## License

MIT (with `ICaveatEnforcer.sol` dual-licensed `MIT AND Apache-2.0` matching `MetaMask/delegation-framework`).
