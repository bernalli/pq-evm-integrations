# Coinbase AgentKit x402 Fail-Closed `beforePayment` Gate

Zero-dependency ESM module (`node:crypto` only) implementing a fail-closed `beforePayment` hook
and full `@x402/core` `x402Client` lifecycle binding for `coinbase/agentkit#1576`
(`X402ActionProvider.createX402Client`), with cross-reference notes for `x402-foundation/x402#2357`.

## Design

- **Fail-closed confirmation gate:** binds every authorizing field (`domain`, `account`,
  `resource`, `scheme`, `network`, `asset`, `payTo`, `amount`, `maxTimeoutSeconds`, `extra`) into
  a domain-separated SHA-256 request digest with strict canonical JSON serialization, supporting
  both x402 v1 string `resource` and x402 v2 `ResourceInfo` (`{ url, description?, mimeType? }`),
  and case-normalizing EVM `0x[0-9a-fA-F]{40}` `payTo`/`asset` addresses while preserving
  case-sensitive SVM base58 addresses. Single-use HMAC-SHA256 receipts are verified in constant
  time (`timingSafeEqual`); any mutation burns the receipt and returns `{ abort: true, reason }`.
- **Exact `@x402/core` `x402Client` lifecycle correlation:** `attachToX402Client(client)` wires
  `onBeforePaymentCreation`, `onAfterPaymentCreation`, `onPaymentCreationFailure`, and
  `onPaymentResponse`. Reservations correlate through `WeakMap(paymentPayload)`, context markers,
  and deterministic FIFO request queues without requiring custom `paymentId` fields.
- **Fail-closed atomic rolling 24h `BigInt` budget guard:** per-`(account, network, asset)`
  serialized Promise queue with `reserve -> commit` (`settleResponse.success === true` / HTTP 2xx).
  Only a local creation/signing failure rolls back immediately, because no signed authorization has
  left the client. Expired uncommitted holds promote fail-closed into `spent24h` (never silently
  refunding to `0n`), closing 24h cap bypasses even when only `beforePayment` is wired. Clock
  sampling executes inside the serialized queue after async `resolveReceipt` so concurrent
  completions never trigger `CLOCK_REGRESSION`.
- **Fail-closed post-sign hold:** once the signed authorization has been sent, a server-reported
  failure (`settleResponse.success === false`, `error`, `paymentRequired`, or non-2xx HTTP status)
  does not refund the budget, since the server could still settle that authorization. The hold
  returns `HELD_UNTIL_EXPIRY` and lasts `max(holdTtlMs, maxTimeoutSeconds * 1000)` from the
  reservation. It is then charged to `spent24h` for the full rolling window unless non-settlement is
  proven.
- **Proven release only:** `confirmNonSettlement({ reservationId, proof, validBeforeMs? })` refunds
  a hold once, and only at/after `max(authorizationExpiresAt, validBeforeMs)` with
  `verifyNonSettlementProof` returning exactly `true`. It throws `AUTHORIZATION_NOT_EXPIRED`,
  `INVALID_EXPIRY`, or `NON_SETTLEMENT_UNPROVEN` otherwise. `onAfterPaymentCreation` automatically
  extends `authorizationExpiresAt` (and the underlying hold) across slow signing and any signed
  EIP-3009 `validBefore` / Permit2 `deadline` carried in `paymentPayload`, and locks out immediate
  `onPaymentCreationFailure` rollbacks once a signed payload exists. Callers without
  `onAfterPaymentCreation` can pass `validBeforeMs` directly. The verifier must still use
  independent evidence (such as unused on-chain authorization state at a finalized block past the
  signed `validBefore`), never the resource server's own claim. With no verifier configured (the
  default), held budget is never released early.

## One-Command Proof

```bash
node --test test/beforePaymentGate.test.mjs
```

## Wiring Into `X402ActionProvider` (`coinbase/agentkit#1576`)

```ts
import { createX402BeforePaymentGate } from "./src/beforePaymentGate.mjs";

const gate = createX402BeforePaymentGate({
  rolling24hCap: 50_000_000n,      // 50 USDC (6 decimals)
  perPaymentMaxAmount: 10_000_000n, // 10 USDC max per request
  allowedNetworks: ["eip155:8453"],
  resolveReceipt: async (ctx, requestDigest) => promptHumanApproval(ctx, requestDigest),
  // Optional: independent on-chain check that the expired authorization was never used.
  verifyNonSettlementProof: async (claim, record) => checkAuthorizationUnused(claim, record),
});

// Inside X402ActionProvider.createX402Client():
gate.attachToX402Client(client);
// Or pass `beforePayment: gate.beforePayment` in X402Config (holds promote fail-closed on TTL expiry).

// Later, at/after authorizationExpiresAt (both values are in the HELD_UNTIL_EXPIRY audit event):
await gate.confirmNonSettlement({ reservationId, proof });
```

---

## Draft Comment for `coinbase/agentkit#1576`

> Supporting `beforePayment` (and forwarding `@x402/core`'s `onAfterPaymentCreation`,
> `onPaymentCreationFailure`, and `onPaymentResponse` hooks) closes two practical agent-wallet
> failure modes that a static `maxPaymentUsdc` check alone cannot catch:
>
> 1. **Tamper-evident human confirmation:** bind `network`, `asset`, `payTo`, `amount`, and
>    x402 v2 `PaymentRequired.resource.url` into a canonical SHA-256 request digest and require a
>    single-use HMAC receipt inside `beforePayment`. Returning `{ abort: true, reason }` on any
>    exception or mismatch keeps the hook strictly fail-closed.
> 2. **Fail-closed transactional rolling 24h `BigInt` caps:** reserve budget in
>    `onBeforePaymentCreation`, correlate `paymentPayload` via `WeakMap` in
>    `onAfterPaymentCreation`, commit on `settleResponse.success === true`, and roll back
>    immediately only when local payment creation fails. A server-reported failure should not
>    refund the cap: the signed authorization has already left the client, so a malicious server
>    could return HTTP 500 and still settle it. Those holds stay charged until the authorization
>    expires, then count toward `spent24h` unless non-settlement is independently proven.
>
> Put together a small zero-dependency ESM reference implementation (`beforePaymentGate.mjs` +
> `types.d.ts` + 24 unit/adversarial tests under `node --test`, including `@x402/core` hook
> shapes, x402 v2 `ResourceInfo`, tampered `payTo`/amount, receipt replay, concurrent race, async
> `resolveReceipt`, fail-closed hold expiry, false-failure drain attempts, and single-use proven
> release) ready to share or open as a PR once the hook surface in `X402Config` is agreed on.

## Draft Comment for `x402-foundation/x402#2357`

> Useful direction on opt-in post-quantum `receipt_format` extensions in `PAYMENT-REQUIRED` /
> `PAYMENT-RESPONSE` for EU AI Act and MiCA audit trails.
>
> Two practical implementation notes around the ~100 KB STARK proof size concern raised here:
> 1. **Measured on-chain-verifiable STARK proof sizes:** Measured EVM-verifiable STARK quorum
>    proofs (`pq-stark-prover`) sit at `103,993 B` wire / `104,504 B` RLP (`~104.5 KB`, 101.58-bit
>    soundness) up to `120,473 B`–`120,833 B` wire / `120,729 B`–`121,113 B` RLP
>    (`~120.7 KB`–`121.1 KB`, 129.16-bit soundness), fitting inside Ethereum's `128 KiB`
>    (`131,072 B`) txpool RLP limit while binding `paymentRequired.resource.url`, `payTo`,
>    `amount`, `network`, `asset`, and the settlement tx hash into public inputs. Because those
>    measured payloads still exceed typical HTTP header caps, supporting an out-of-band or
>    content-addressed proof reference alongside inline `PAYMENT-RESPONSE` headers is practical.
> 2. **Separation from pre-payment authorization:** keeping the `PAYMENT-RESPONSE` STARK receipt
>    extension strictly orthogonal to client-side `onBeforePaymentCreation` policy/approval gates
>    lets facilitators attach verifiable PQ settlement receipts independently of how the payer
>    authorized the spend.
