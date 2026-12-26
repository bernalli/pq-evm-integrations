# Drop-In AgentGuard MCP Pre-Signing Firewall

Zero-dependency Node ESM middleware (`node:crypto` only) implementing a fail-closed
pre-signing firewall for Model Context Protocol (MCP) agent wallet tool calls.

## Threat Model & On-Chain Alignment

Autonomous agent wallets exposed to untrusted web pages, token metadata, or poisoned MCP
tool descriptions (*MCPTox*, `arXiv:2508.14925`: up to `72.8%` prompt-injection attack
success rate) fail when an LLM is steered into issuing unbounded `approve(uint256.max)`
calls, mis-scaled multi-decimal transfers, blind raw-hash signatures, or unbounded HTTP
`402` (`x402`) payment loops without stealing the signing key.

`agentguard_mcp_guard.mjs` enforces the exact off-chain pre-signing mirror of three
on-chain smart-account safety layers:

1. **ERC-AgentGuard (`IAgentGuardHook` `0x15666e5c`, `IAgentFragmentExecutor` `0x8f219d79`)**
   - **Cryptographic Proof-of-Possession (PoP) & fragment isolation:** every capability
     fragment (`fragmentId >= 1`, with `0` reserved strictly for root operations) binds a
     unique `fragmentKeyHash` plus a host-side verification key (`authPublicKey` Ed25519
     public key or `authMacKey` HMAC-SHA256 key held exclusively inside the host policy
     boundary). Requests MUST carry a fresh `authProof` (`{ scheme, hostNonce, proof }`)
     over `(fragmentId, sessionRevision, hostNonce, requestDigest)` with single-use
     `hostNonce` anti-replay; public `fragmentKeyHash` and raw `signerKeyMaterial` are
     hard-rejected as request credentials.
   - **Authoritative host clock (`options.hostNow`):** rolling windows, fragment expiry,
     x402 channel expiry, and voucher deadlines ALWAYS use the authoritative host clock
     (`options.hostNow`, defaulting to `BigInt(Math.floor(Date.now() / 1000))`), NEVER
     untrusted `req.timestamp`. If `req.timestamp` is present, `|req.timestamp - hostNow|`
     must stay within `maxClockSkewSeconds` (default `60n`), blocking forward-jump rolling
     window resets.
   - **Strict request shape & method allowlist:** requires explicit `req.kind`
     (`"evm_call"` or `"x402_voucher"`) and explicit `req.method` matching
     `ALLOWED_SIGNING_METHODS` (`eth_sendTransaction`, `wallet_sendCalls`,
     `x402_signVoucher`), rejects kind/payload mixing, rejects mixing `calls` with top-level
     call fields, rejects unknown keys, and binds both `method` and canonical
     `requestDigest` into `auditDigest`.
   - **Multi-decimal rolling `AssetCap[]` accounting & canonical `erc20Action` encoding:**
     exact `BigInt` base-unit accounting across native ETH (`address(0)`), ERC-20 `transfer`
     (`0xa9059cbb`), `approve` (`0x095ea7b3`), `transferFrom` (`0x23b872dd`),
     `increaseAllowance` (`0x39509351`), Permit2 `approve` (`0x87517c45`) / `transferFrom`
     (`0x36c78516`), and EIP-2612 `permit` (`0xd505accf`). Structured `erc20Action` inputs
     require all address fields (`to`/`spender`/`from`) and are re-encoded into canonical
     calldata before evaluation. Empty calldata uses non-hex sentinel `"EMPTY_CALLDATA"`,
     so allowlisting `"0x"` never allowlists 4-byte selector `0x00000000`.
   - **Hard blocks:** infinite token approvals (`amount >= 2^255` on `uint256` allowances,
     `amount >= 2^159` on Permit2 `uint160` allowances, DAI boolean `permit`, and
     `setApprovalForAll(..., true)`), all blind/unallowlisted signing methods and fields,
     opaque wrapper selectors (Safe `execTransaction`, Multicall3, Universal Router,
     MultiSend, ERC-7579 `execute`/`executeFromExecutor`), and all `DELEGATECALL` encodings.
2. **Session-Validator Target Exclusions (`GlauxDefiSessionValidator`)**
   - `requireTargetCode` defaults to `true` (fail-closed `MISSING_TARGET_CODE` whenever
     `policy.targetCodeMap` lacks the target, even if the caller supplies `req.targetCode`).
   - Rejects EIP-7702 delegated targets (`0xef0100`), ANY EIP-3541/EOF `0xef...` bytecode
     prefix, EOA targets (`0x`), installed smart-account modules, zero address, and
     self-targeting (`account`, `entryPoint`, `adapter`, `validator`).
   - Instant fail-closed halt on `quarantined`, `globalFrozen`, revoked fragments, or
     `sessionRevision` mismatch.
3. **Cumulative PQ HTTP 402 Channels (`IPqX402ChannelEscrow` `0x9478da10`)**
   - Requires `token` on every configured channel (accepting `NATIVE_ASSET` mapped to the
     native ETH cap) and ALWAYS enforces incremental delta accounting through
     `applyRollingAssetCaps`, alongside `cumulativeAmount <= channelDeposit`, strict
     monotonicity, `nonce > lastNonce`, `validUntil > hostNow`, and pinned `recipient` /
     `resourceUrl`.

## API & Integrator Requirements

```js
import {
  createFragmentAuthProof,
  createInitialState,
  evaluateToolCall,
} from "./agentguard_mcp_guard.mjs";

  const { allowed, reason, updatedState, evaluatedCalls, auditDigest } = evaluateToolCall(
  policy,
  state,
  req,
  { hostNow: BigInt(Math.floor(Date.now() / 1000)) },
);
if (allowed) {
  // Persist `updatedState` ONLY when `allowed === true`, and dispatch the exact
  // canonical `evaluatedCalls` bytes (`[{ target, value, calldata }]`) to the EVM signer.
  // On any rejected evaluation (including `INVALID_STATE`), `updatedState` is `null`.
  state = updatedState;
}
```

- **State persistence rule:** Persist `updatedState` **ONLY when `allowed === true`**. On
  every rejected call (including `INVALID_STATE`), `evaluateToolCall` returns
  `updatedState: null` so malformed inputs can never overwrite or strip `spendLog`,
  `x402Channels`, `usedAuthNonces`, or `lastTimestamp`.
- **Concurrency:** Serialize `evaluateToolCall` + state persistence per account (mutex or
  transactional compare-and-swap) so concurrent tool calls cannot race rolling caps.
- CLI modes:
  - `node agentguard_mcp_guard.mjs --self-test`
  - `node agentguard_mcp_guard.mjs --eval-json '<json>'` (or `--eval-json -` reading stdin)

## Verification

Run the Node unit test suite (`34` tests):

```bash
node --test agentguard_mcp_guard.test.mjs
```

Run the Python unittest wrapper (exercises `node --test`, `--self-test`, `--eval-json`,
zero-dependency check, and hygiene checks):

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s . -v
```
