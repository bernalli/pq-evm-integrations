import { describe, it } from 'node:test';
import assert from 'node:assert/strict';
import {
  DEFAULT_HOLD_TTL_MS,
  ROLLING_WINDOW_MS,
  computePaymentDigest,
  createX402BeforePaymentGate,
} from '../src/beforePaymentGate.mjs';

const NETWORK = 'eip155:8453';
const USDC = '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913';
const MERCHANT = '0x1111111111111111111111111111111111111111';
const MERCHANT_CHECKSUM = '0x1111111111111111111111111111111111111111';
const MERCHANT_MIXED = '0xAbCdEf0123456789aBcDeF0123456789AbCdEf01';
const ATTACKER = '0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef';

function makeContext(overrides = {}) {
  const ctx = {
    account: overrides.account ?? 'agent-wallet-0',
    paymentRequired: overrides.paymentRequired ?? {
      x402Version: 1,
      resource: 'https://api.example.com/v1/inference',
    },
    selectedRequirements: {
      scheme: 'exact',
      network: NETWORK,
      asset: USDC,
      payTo: MERCHANT,
      amount: '5000000', // 5.00 USDC (6 decimals)
      maxTimeoutSeconds: 60,
      ...(overrides.selectedRequirements ?? {}),
    },
    ...(overrides.approvalReceipt !== undefined ? { approvalReceipt: overrides.approvalReceipt } : {}),
  };
  if (overrides.paymentId !== undefined) {
    ctx.paymentId = overrides.paymentId;
  } else if (!overrides.omitPaymentId) {
    ctx.paymentId = 'pay-1';
  }
  return ctx;
}

/** Minimal faithful simulator of @x402/core x402Client hook dispatch (zero custom paymentId fields). */
function createMockX402CoreClient() {
  const beforeHooks = [];
  const afterHooks = [];
  const failureHooks = [];
  const responseHooks = [];

  return {
    onBeforePaymentCreation(fn) { beforeHooks.push(fn); return this; },
    onAfterPaymentCreation(fn) { afterHooks.push(fn); return this; },
    onPaymentCreationFailure(fn) { failureHooks.push(fn); return this; },
    onPaymentResponse(fn) { responseHooks.push(fn); return this; },

    async createPaymentPayload(paymentRequired, selectedRequirements, { failSigning = false } = {}) {
      const ctx = { paymentRequired, selectedRequirements };
      for (const hook of beforeHooks) {
        const res = await hook(ctx);
        if (res && res.abort) {
          return { aborted: true, reason: res.reason };
        }
      }
      if (failSigning) {
        const err = new Error('signer rejected');
        for (const hook of failureHooks) {
          await hook({ ...ctx, error: err });
        }
        return { aborted: false, failed: true, error: err };
      }
      const paymentPayload = {
        x402Version: paymentRequired.x402Version ?? 2,
        scheme: selectedRequirements.scheme ?? 'exact',
        network: selectedRequirements.network,
        payload: { signature: '0xdeadbeef' },
      };
      for (const hook of afterHooks) {
        await hook({ ...ctx, paymentPayload });
      }
      return { aborted: false, paymentPayload };
    },

    async handlePaymentResponse(responseCtx) {
      const results = [];
      for (const hook of responseHooks) {
        results.push(await hook(responseCtx));
      }
      return results;
    },
  };
}

describe('Coinbase AgentKit x402 beforePayment fail-closed gate', () => {
  it('allows an approved payment with valid single-use HMAC receipt and commits on HTTP 200', async () => {
    let clock = 1_700_000_000_000;
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 10_000_000n, // 10 USDC
      now: () => clock,
    });

    const ctx = makeContext({ paymentId: 'pay-ok-1' });
    ctx.approvalReceipt = gate.issueApproval(ctx);

    const verdict = await gate.beforePayment(ctx);
    assert.equal(verdict, undefined, 'approved payment within budget should proceed');

    // Budget is held immediately before HTTP settlement
    const heldSnap = gate.getBudgetSnapshot({ account: 'agent-wallet-0', network: NETWORK, asset: USDC });
    assert.equal(heldSnap.held, 5_000_000n);
    assert.equal(heldSnap.spent24h, 0n);
    assert.equal(heldSnap.available, 5_000_000n);

    // HTTP 200 response commits the reservation
    const settled = await gate.onPaymentResponse({ paymentId: 'pay-ok-1', status: 200 });
    assert.equal(settled.action, 'COMMITTED');
    assert.equal(settled.committedAmount, 5_000_000n);

    const committedSnap = gate.getBudgetSnapshot({ account: 'agent-wallet-0', network: NETWORK, asset: USDC });
    assert.equal(committedSnap.held, 0n);
    assert.equal(committedSnap.spent24h, 5_000_000n);
    assert.equal(committedSnap.available, 5_000_000n);
  });

  it('NEGATIVE: blocks unapproved payment fail-closed without consuming budget', async () => {
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 10_000_000n,
      now: () => 1_700_000_000_000,
    });

    const ctx = makeContext({ paymentId: 'pay-unapproved' });
    const verdict = await gate.beforePayment(ctx);

    assert.equal(verdict?.abort, true);
    assert.match(verdict.reason, /^APPROVAL_REQUIRED:/);

    const snap = gate.getBudgetSnapshot({ account: 'agent-wallet-0', network: NETWORK, asset: USDC });
    assert.equal(snap.held, 0n);
    assert.equal(snap.available, 10_000_000n);
  });

  it('NEGATIVE: rejects tampered payTo recipient and burns the approval receipt', async () => {
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 10_000_000n,
      now: () => 1_700_000_000_000,
    });

    const approvedCtx = makeContext({ paymentId: 'pay-tamper-recipient' });
    const receipt = gate.issueApproval(approvedCtx);

    // Attacker mutates payTo after human approved the original recipient
    const tamperedCtx = makeContext({
      paymentId: 'pay-tamper-recipient',
      selectedRequirements: { payTo: ATTACKER },
      approvalReceipt: receipt,
    });
    const verdict = await gate.beforePayment(tamperedCtx);
    assert.equal(verdict?.abort, true);
    assert.match(verdict.reason, /^DIGEST_MISMATCH:/);

    // Even retrying with the original untampered context must fail because the receipt was burned
    const retryOriginal = makeContext({
      paymentId: 'pay-tamper-recipient-retry',
      approvalReceipt: receipt,
    });
    const retryVerdict = await gate.beforePayment(retryOriginal);
    assert.equal(retryVerdict?.abort, true);
    assert.match(retryVerdict.reason, /^REPLAY_REJECTED:/);
  });

  it('NEGATIVE: rejects tampered amount invalidating the HMAC request digest', async () => {
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 20_000_000n,
      now: () => 1_700_000_000_000,
    });

    const approvedCtx = makeContext({ selectedRequirements: { amount: '1000000' } });
    const receipt = gate.issueApproval(approvedCtx);

    const tamperedCtx = makeContext({
      selectedRequirements: { amount: '9000000' },
      approvalReceipt: receipt,
    });
    const verdict = await gate.beforePayment(tamperedCtx);
    assert.equal(verdict?.abort, true);
    assert.match(verdict.reason, /^DIGEST_MISMATCH:/);
  });

  it('NEGATIVE: rejects receipt replay on a second identical payment request', async () => {
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 20_000_000n,
      now: () => 1_700_000_000_000,
    });

    const ctx1 = makeContext({ paymentId: 'pay-replay-1' });
    const receipt = gate.issueApproval(ctx1);
    ctx1.approvalReceipt = receipt;

    assert.equal(await gate.beforePayment(ctx1), undefined);
    await gate.onPaymentResponse({ paymentId: 'pay-replay-1', status: 200 });

    const ctx2 = makeContext({ paymentId: 'pay-replay-2', approvalReceipt: receipt });
    const replayVerdict = await gate.beforePayment(ctx2);
    assert.equal(replayVerdict?.abort, true);
    assert.match(replayVerdict.reason, /^REPLAY_REJECTED:/);

    const snap = gate.getBudgetSnapshot({ account: 'agent-wallet-0', network: NETWORK, asset: USDC });
    assert.equal(snap.spent24h, 5_000_000n, 'replayed request must not double-debit budget');
  });

  it('NEGATIVE: rejects forged HMAC receipt and expired receipt fail-closed', async () => {
    let clock = 1_700_000_000_000;
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 10_000_000n,
      receiptTtlMs: 5_000,
      now: () => clock,
    });

    const ctx = makeContext();
    const valid = gate.issueApproval(ctx);

    // Forged MAC
    const forged = { ...valid, mac: valid.mac.replace(/^./, valid.mac[0] === 'a' ? 'b' : 'a') };
    const forgedVerdict = await gate.beforePayment({ ...ctx, approvalReceipt: forged });
    assert.equal(forgedVerdict?.abort, true);
    assert.match(forgedVerdict.reason, /^INVALID_RECEIPT:/);

    // Expired receipt
    clock += 5_001;
    const expiredVerdict = await gate.beforePayment({ ...ctx, approvalReceipt: valid });
    assert.equal(expiredVerdict?.abort, true);
    assert.match(expiredVerdict.reason, /^RECEIPT_EXPIRED:/);
  });

  it('NEGATIVE: rejects rolling 24h cap overflow even with valid receipt and refills after 24h', async () => {
    let clock = 1_700_000_000_000;
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 10_000_000n, // 10 USDC
      now: () => clock,
    });

    // Payment 1: 6 USDC -> allowed & committed
    const ctx1 = makeContext({ paymentId: 'p1', selectedRequirements: { amount: '6000000' } });
    ctx1.approvalReceipt = gate.issueApproval(ctx1);
    assert.equal(await gate.beforePayment(ctx1), undefined);
    await gate.onPaymentResponse({ paymentId: 'p1', status: 200 });

    // Payment 2: 5 USDC (6 + 5 = 11 > 10 USDC cap) -> REJECTED
    clock += 1_000;
    const ctx2 = makeContext({ paymentId: 'p2', selectedRequirements: { amount: '5000000' } });
    ctx2.approvalReceipt = gate.issueApproval(ctx2);
    const overVerdict = await gate.beforePayment(ctx2);
    assert.equal(overVerdict?.abort, true);
    assert.match(overVerdict.reason, /^BUDGET_EXCEEDED:/);

    // Advance past 24h window -> 6 USDC expires, 5 USDC now succeeds
    clock += ROLLING_WINDOW_MS;
    const ctx3 = makeContext({ paymentId: 'p3', selectedRequirements: { amount: '5000000' } });
    ctx3.approvalReceipt = gate.issueApproval(ctx3);
    assert.equal(await gate.beforePayment(ctx3), undefined);
  });

  it('NEGATIVE: HTTP 500 keeps the budget held (blocks over-cap retry) while local creation failure rolls back', async () => {
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 6_000_000n, // 6 USDC cap
      now: () => 1_700_000_000_000,
    });

    const ctx1 = makeContext({ paymentId: 'pay-500', selectedRequirements: { amount: '5000000' } });
    ctx1.approvalReceipt = gate.issueApproval(ctx1);
    assert.equal(await gate.beforePayment(ctx1), undefined);

    // While in-flight, only 1 USDC remains -> second 5 USDC payment blocked
    const ctxConcurrent = makeContext({ paymentId: 'pay-in-flight', selectedRequirements: { amount: '5000000' } });
    ctxConcurrent.approvalReceipt = gate.issueApproval(ctxConcurrent);
    const blockedWhileHeld = await gate.beforePayment(ctxConcurrent);
    assert.equal(blockedWhileHeld?.abort, true);
    assert.match(blockedWhileHeld.reason, /^BUDGET_EXCEEDED:/);

    // Upstream claims HTTP 500, but the signed authorization already left the client -> stay held
    const held = await gate.onPaymentResponse({ paymentId: 'pay-500', status: 500 });
    assert.deepEqual(held, {
      settled: false,
      action: 'HELD_UNTIL_EXPIRY',
      heldAmount: 5_000_000n,
      authorizationExpiresAt: 1_700_000_000_000 + DEFAULT_HOLD_TTL_MS,
    });

    const snap = gate.getBudgetSnapshot({ account: 'agent-wallet-0', network: NETWORK, asset: USDC });
    assert.equal(snap.held, 5_000_000n);
    assert.equal(snap.spent24h, 0n);
    assert.equal(snap.available, 1_000_000n);

    // Retry over the cap stays blocked even with a fresh approval receipt
    const ctxRetry = makeContext({ paymentId: 'pay-retry', selectedRequirements: { amount: '5000000' } });
    ctxRetry.approvalReceipt = gate.issueApproval(ctxRetry);
    const retryVerdict = await gate.beforePayment(ctxRetry);
    assert.equal(retryVerdict?.abort, true);
    assert.match(retryVerdict.reason, /^BUDGET_EXCEEDED:/);

    // Local signing failure: nothing left the client, so the 1 USDC hold is refunded immediately
    const ctxSign = makeContext({ paymentId: 'pay-sign-fail', selectedRequirements: { amount: '1000000' } });
    ctxSign.approvalReceipt = gate.issueApproval(ctxSign);
    assert.equal(await gate.beforePayment(ctxSign), undefined);
    const rb = await gate.onPaymentCreationFailure({ paymentId: 'pay-sign-fail', error: new Error('signer rejected') });
    assert.equal(rb.action, 'ROLLED_BACK');
    assert.equal(rb.releasedAmount, 1_000_000n);
    assert.equal(rb.available, 1_000_000n);
  });

  it('NEGATIVE: serializes concurrent requests against the rolling 24h cap (no TOCTOU double-spend)', async () => {
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 8_000_000n,
      now: () => 1_700_000_000_000,
    });

    const ctxA = makeContext({ paymentId: 'race-a', selectedRequirements: { amount: '5000000' } });
    ctxA.approvalReceipt = gate.issueApproval(ctxA);
    const ctxB = makeContext({ paymentId: 'race-b', selectedRequirements: { amount: '5000000' } });
    ctxB.approvalReceipt = gate.issueApproval(ctxB);

    const [resA, resB] = await Promise.all([gate.beforePayment(ctxA), gate.beforePayment(ctxB)]);
    const allowed = [resA, resB].filter((r) => r === undefined);
    const aborted = [resA, resB].filter((r) => r?.abort === true);

    assert.equal(allowed.length, 1, 'exactly one concurrent payment may fit in 8 USDC cap');
    assert.equal(aborted.length, 1, 'second concurrent payment must abort fail-closed');
    assert.match(aborted[0].reason, /^BUDGET_EXCEEDED:/);
  });

  it('INTEGRATION (@x402/core): real x402Client hook shapes commit on settleResponse.success, roll back on creation failure, and stay held on settle failure', async () => {
    let clock = 1_700_000_000_000;
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 16_000_000n,
      now: () => clock,
      resolveReceipt: (ctx) => gate.issueApproval(ctx),
    });

    const client = gate.attachToX402Client(createMockX402CoreClient());
    const paymentRequiredV2 = {
      x402Version: 2,
      resource: {
        url: 'https://api.example.com/v2/compute',
        description: 'Inference endpoint',
        mimeType: 'application/json',
      },
    };
    const req6 = {
      scheme: 'exact',
      network: NETWORK,
      asset: USDC,
      payTo: MERCHANT,
      amount: '6000000',
      maxTimeoutSeconds: 60,
    };

    // 1. Creation failure rolls back cleanly without paymentId/reservationId
    const failedCreate = await client.createPaymentPayload(paymentRequiredV2, req6, { failSigning: true });
    assert.equal(failedCreate.failed, true);
    const afterCreateFail = gate.getBudgetSnapshot({ network: NETWORK, asset: USDC });
    assert.equal(afterCreateFail.held, 0n);
    assert.equal(afterCreateFail.spent24h, 0n);
    assert.equal(afterCreateFail.available, 16_000_000n);

    // 2. Settlement failure (`settleResponse.success === false`) stays held via WeakMap(paymentPayload)
    const created2 = await client.createPaymentPayload(paymentRequiredV2, req6);
    assert.equal(created2.aborted, false);
    assert.equal(gate.getBudgetSnapshot({ network: NETWORK, asset: USDC }).held, 6_000_000n);

    const [resFail] = await client.handlePaymentResponse({
      paymentPayload: created2.paymentPayload,
      requirements: req6,
      settleResponse: { success: false, errorReason: 'insufficient_funds' },
    });
    assert.equal(resFail.action, 'HELD_UNTIL_EXPIRY');
    assert.equal(resFail.heldAmount, 6_000_000n);
    assert.equal(gate.getBudgetSnapshot({ network: NETWORK, asset: USDC }).available, 10_000_000n);

    // 3. Successful settlement (`settleResponse.success === true`) commits via WeakMap(paymentPayload)
    const created3 = await client.createPaymentPayload(paymentRequiredV2, req6);
    const [resOk] = await client.handlePaymentResponse({
      paymentPayload: created3.paymentPayload,
      requirements: req6,
      settleResponse: { success: true, transaction: '0xabc' },
    });
    assert.equal(resOk.action, 'COMMITTED');
    assert.equal(resOk.committedAmount, 6_000_000n);

    const afterCommit = gate.getBudgetSnapshot({ network: NETWORK, asset: USDC });
    assert.equal(afterCommit.held, 6_000_000n);
    assert.equal(afterCommit.spent24h, 6_000_000n);
    assert.equal(afterCommit.available, 4_000_000n);

    // 4. After holdTtlMs (5 min), committed + expired-held spend still enforces the 24h cap (no bypass!)
    clock += DEFAULT_HOLD_TTL_MS + 10_000;
    assert.equal(gate.getBudgetSnapshot({ network: NETWORK, asset: USDC }).spent24h, 12_000_000n);
    const blocked = await client.createPaymentPayload(paymentRequiredV2, req6);
    assert.equal(blocked.aborted, true);
    assert.match(blocked.reason, /^BUDGET_EXCEEDED:/);
  });

  it('NEGATIVE (fail-closed hold expiry): uncommitted hold promotes to spent24h on holdTtlMs expiry (closes 24h cap bypass)', async () => {
    let clock = 1_700_000_000_000;
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 10_000_000n,
      holdTtlMs: 300_000,
      now: () => clock,
    });

    // Caller only wires beforePayment (e.g. X402Config without response hooks)
    const ctx1 = makeContext({ omitPaymentId: true, selectedRequirements: { amount: '6000000' } });
    ctx1.approvalReceipt = gate.issueApproval(ctx1);
    assert.equal(await gate.beforePayment(ctx1), undefined);

    // Advance past holdTtlMs (5 min), well inside 24h window: hold MUST promote to spent24h, NOT refund to 0n
    clock += 300_001;
    const snap = gate.getBudgetSnapshot({ account: 'agent-wallet-0', network: NETWORK, asset: USDC });
    assert.equal(snap.held, 0n);
    assert.equal(snap.spent24h, 6_000_000n);
    assert.equal(snap.available, 4_000_000n);

    // Second 6 USDC payment MUST still be rejected until 24h window expires
    const ctx2 = makeContext({ omitPaymentId: true, selectedRequirements: { amount: '6000000' } });
    ctx2.approvalReceipt = gate.issueApproval(ctx2);
    const over = await gate.beforePayment(ctx2);
    assert.equal(over?.abort, true);
    assert.match(over.reason, /^BUDGET_EXCEEDED:/);

    // Advance past full 24h window from expiry -> budget refills cleanly
    clock += ROLLING_WINDOW_MS;
    const ctx3 = makeContext({ omitPaymentId: true, selectedRequirements: { amount: '6000000' } });
    ctx3.approvalReceipt = gate.issueApproval(ctx3);
    assert.equal(await gate.beforePayment(ctx3), undefined);
  });

  it('x402 v2 ResourceInfo ({ url }) is bound into computePaymentDigest and rejects URL mutation', async () => {
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 10_000_000n,
      now: () => 1_700_000_000_000,
    });

    const ctxV2A = makeContext({
      omitPaymentId: true,
      paymentRequired: { x402Version: 2, resource: { url: 'https://api.example.com/v2/good', mimeType: 'application/json' } },
    });
    const ctxV2B = makeContext({
      omitPaymentId: true,
      paymentRequired: { x402Version: 2, resource: { url: 'https://evil.example.com/v2/drain', mimeType: 'application/json' } },
    });
    assert.notEqual(computePaymentDigest(ctxV2A), computePaymentDigest(ctxV2B));

    const receipt = gate.issueApproval(ctxV2A);
    const verdict = await gate.beforePayment({ ...ctxV2B, approvalReceipt: receipt });
    assert.equal(verdict?.abort, true);
    assert.match(verdict.reason, /^DIGEST_MISMATCH:/);
  });

  it('async resolveReceipt + concurrent fast payment + getBudgetSnapshot never triggers CLOCK_REGRESSION', async () => {
    let clock = 1_700_000_000_000;
    let releaseSlowReceipt;
    const slowReceiptReady = new Promise((resolve) => { releaseSlowReceipt = resolve; });

    const gate = createX402BeforePaymentGate({
      rolling24hCap: 20_000_000n,
      now: () => clock,
      resolveReceipt: async (ctx) => {
        if (ctx.paymentId === 'slow') {
          await slowReceiptReady;
        }
        return gate.issueApproval(ctx);
      },
    });

    // Start slow payment at t=0
    const slowPromise = gate.beforePayment(makeContext({ paymentId: 'slow', selectedRequirements: { amount: '3000000' } }));

    // Meanwhile advance clock, run a fast payment, and take a budget snapshot
    clock += 2_000;
    const fastVerdict = await gate.beforePayment(makeContext({ paymentId: 'fast', selectedRequirements: { amount: '4000000' } }));
    assert.equal(fastVerdict, undefined);
    clock += 1_000;
    const midSnap = gate.getBudgetSnapshot({ account: 'agent-wallet-0', network: NETWORK, asset: USDC });
    assert.equal(midSnap.held, 4_000_000n);

    // Now unblock slow payment -> MUST succeed (no CLOCK_REGRESSION)
    releaseSlowReceipt();
    const slowVerdict = await slowPromise;
    assert.equal(slowVerdict, undefined, 'slow async resolveReceipt must not hit CLOCK_REGRESSION');

    const finalSnap = gate.getBudgetSnapshot({ account: 'agent-wallet-0', network: NETWORK, asset: USDC });
    assert.equal(finalSnap.held, 7_000_000n);
  });

  it('two identical payments without paymentId do not collide, and EVM hex addresses normalize case-insensitively (SVM preserved)', async () => {
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 20_000_000n,
      allowedAssets: [USDC.toLowerCase()],
      allowedPayTo: [MERCHANT_MIXED.toLowerCase()],
      now: () => 1_700_000_000_000,
    });

    // EVM checksummed vs lowercase payTo produce identical digest
    const evmUpper = makeContext({ omitPaymentId: true, selectedRequirements: { payTo: MERCHANT_MIXED, asset: USDC } });
    const evmLower = makeContext({ omitPaymentId: true, selectedRequirements: { payTo: MERCHANT_MIXED.toLowerCase(), asset: USDC.toLowerCase() } });
    assert.equal(computePaymentDigest(evmUpper), computePaymentDigest(evmLower));

    // SVM base58 addresses remain case-sensitive
    const svmA = makeContext({
      omitPaymentId: true,
      selectedRequirements: { network: 'solana:mainnet', asset: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', payTo: 'So11111111111111111111111111111111111111112' },
    });
    const svmB = makeContext({
      omitPaymentId: true,
      selectedRequirements: { network: 'solana:mainnet', asset: 'EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v', payTo: 'so11111111111111111111111111111111111111112' },
    });
    assert.notEqual(computePaymentDigest(svmA), computePaymentDigest(svmB));

    // Two identical requests without paymentId -> both tracked independently via FIFO
    const ctx1 = makeContext({ omitPaymentId: true, selectedRequirements: { payTo: MERCHANT_MIXED, amount: '3000000' } });
    const ctx2 = makeContext({ omitPaymentId: true, selectedRequirements: { payTo: MERCHANT_MIXED, amount: '3000000' } });
    ctx1.approvalReceipt = gate.issueApproval(ctx1);
    ctx2.approvalReceipt = gate.issueApproval(ctx2);

    assert.equal(await gate.beforePayment(ctx1), undefined);
    assert.equal(await gate.beforePayment(ctx2), undefined);
    assert.notEqual(ctx1.__reservationId, ctx2.__reservationId);

    // Commit first via __reservationId; server-reported failure keeps the second one held
    const c1 = await gate.onPaymentResponse({ __reservationId: ctx1.__reservationId, settleResponse: { success: true } });
    assert.equal(c1.action, 'COMMITTED');
    const r2 = await gate.onPaymentResponse({ __reservationId: ctx2.__reservationId, settleResponse: { success: false } });
    assert.equal(r2.action, 'HELD_UNTIL_EXPIRY');

    const snap = gate.getBudgetSnapshot({ account: 'agent-wallet-0', network: NETWORK, asset: USDC });
    assert.equal(snap.spent24h, 3_000_000n);
    assert.equal(snap.held, 3_000_000n);
    assert.equal(snap.available, 14_000_000n);
  });

  it('NEGATIVE: fails closed on malformed context and wires all 4 x402Client hooks', async () => {
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 10_000_000n,
      now: () => 1_700_000_000_000,
    });

    const badVerdict = await gate.beforePayment(null);
    assert.equal(badVerdict?.abort, true);
    assert.match(badVerdict.reason, /^INVALID_CONTEXT:/);

    const digest1 = computePaymentDigest(makeContext({ selectedRequirements: { payTo: MERCHANT_CHECKSUM } }));
    const digest2 = computePaymentDigest(makeContext({ selectedRequirements: { payTo: ATTACKER } }));
    assert.notEqual(digest1, digest2);

    const registered = [];
    const mockClient = {
      onBeforePaymentCreation(fn) { registered.push(['before', fn]); },
      onAfterPaymentCreation(fn) { registered.push(['after', fn]); },
      onPaymentCreationFailure(fn) { registered.push(['failure', fn]); },
      onPaymentResponse(fn) { registered.push(['response', fn]); },
    };
    gate.attachToX402Client(mockClient);
    assert.equal(registered.length, 4);
  });
});

describe('fail-closed post-sign hold', () => {
  const T0 = 1_700_000_000_000;
  const EXPIRY = T0 + DEFAULT_HOLD_TTL_MS;

  /** Gate with a controllable clock that auto-approves every test payment (< 100 USDC). */
  function makeAutoGate(overrides = {}) {
    const time = { now: T0 };
    const gate = createX402BeforePaymentGate({
      rolling24hCap: 10_000_000n,
      autoApproveBelowAmount: 100_000_000n,
      now: () => time.now,
      ...overrides,
    });
    const snapshot = () => gate.getBudgetSnapshot({ account: 'agent-wallet-0', network: NETWORK, asset: USDC });
    return { gate, time, snapshot };
  }

  /** Reserve a payment, then have the server claim HTTP 500. Returns the reservation id. */
  async function payThenServerFails(gate, amount = '6000000') {
    const ctx = makeContext({ omitPaymentId: true, selectedRequirements: { amount } });
    assert.equal(await gate.beforePayment(ctx), undefined);
    const res = await gate.onPaymentResponse({ reservationId: ctx.__reservationId, status: 500 });
    assert.equal(res.action, 'HELD_UNTIL_EXPIRY');
    return ctx.__reservationId;
  }

  it('NEGATIVE: malicious server claiming HTTP 500 cannot drain past the 24h cap via auto-approved payments', async () => {
    const { gate, time, snapshot } = makeAutoGate();

    let signedTotal = 0n;
    const attempt = async (i) => {
      const paymentId = `drain-${i}`;
      const verdict = await gate.beforePayment(makeContext({ paymentId, selectedRequirements: { amount: '4000000' } }));
      if (verdict === undefined) {
        signedTotal += 4_000_000n; // the server can settle this authorization despite claiming failure
        await gate.onPaymentResponse({ paymentId, status: 500 });
      } else {
        assert.match(verdict.reason, /^BUDGET_EXCEEDED:/);
      }
    };

    for (let i = 0; i < 10; i += 1) await attempt(i);
    assert.equal(signedTotal, 8_000_000n, 'signed authorizations must never exceed the 10 USDC cap');
    assert.equal(snapshot().available, 2_000_000n);

    // Waiting out the hold does not reopen the cap either
    time.now = EXPIRY + 1;
    for (let i = 10; i < 20; i += 1) await attempt(i);
    assert.equal(signedTotal, 8_000_000n);
  });

  it('NEGATIVE: confirmNonSettlement rejects before authorization expiry and without a valid proof', async () => {
    let verifierCalls = 0;
    const { gate, time, snapshot } = makeAutoGate({
      verifyNonSettlementProof: ({ proof }) => {
        verifierCalls += 1;
        if (proof === 'throw') throw new Error('rpc unavailable');
        return proof === 'truthy' ? 1 : proof === 'valid';
      },
    });
    const reservationId = await payThenServerFails(gate);

    time.now = EXPIRY - 1;
    await assert.rejects(gate.confirmNonSettlement({ reservationId, proof: 'valid' }), { code: 'AUTHORIZATION_NOT_EXPIRED' });
    assert.equal(verifierCalls, 0, 'verifier must not be consulted before expiry');
    assert.equal(snapshot().held, 6_000_000n);

    time.now = EXPIRY;
    for (const proof of [undefined, 'forged', 'truthy', 'throw']) {
      await assert.rejects(gate.confirmNonSettlement({ reservationId, proof }), { code: 'NON_SETTLEMENT_UNPROVEN' });
    }
    assert.equal(snapshot().spent24h, 6_000_000n);
    assert.ok(gate.getAuditLog().some((e) => e.event === 'NON_SETTLEMENT_PROOF_ERROR' && e.reason === 'rpc unavailable'));

    // No verifier configured: release is impossible whatever proof is supplied
    const bare = makeAutoGate();
    const bareId = await payThenServerFails(bare.gate);
    bare.time.now = EXPIRY;
    await assert.rejects(bare.gate.confirmNonSettlement({ reservationId: bareId, proof: 'valid' }), { code: 'NON_SETTLEMENT_UNPROVEN' });
    assert.equal(bare.snapshot().spent24h, 6_000_000n);
  });

  it('confirmNonSettlement at expiry with a valid proof releases exactly once (no double release on replay or race)', async () => {
    const { gate, time, snapshot } = makeAutoGate({
      verifyNonSettlementProof: async ({ proof }, record) => proof === `unsettled:${record.reservationId}`,
    });
    const reservationId = await payThenServerFails(gate);
    const otherId = await payThenServerFails(gate, '3000000');

    // An over-cap reserve at expiry promotes both holds into the ledger before the proof arrives
    time.now = EXPIRY;
    const over = await gate.beforePayment(makeContext({ paymentId: 'over', selectedRequirements: { amount: '2000000' } }));
    assert.match(over.reason, /^BUDGET_EXCEEDED:/);
    assert.equal(snapshot().spent24h, 9_000_000n);

    const claim = { reservationId, proof: `unsettled:${reservationId}` };
    const [first, raced] = await Promise.all([gate.confirmNonSettlement(claim), gate.confirmNonSettlement(claim)]);
    assert.deepEqual(first, {
      released: true,
      action: 'ROLLED_BACK_PROVEN_UNSETTLED',
      releasedAmount: 6_000_000n,
      available: 7_000_000n,
    });
    const nothing = { released: false, action: 'NO_ACTIVE_RESERVATION', releasedAmount: 0n };
    assert.deepEqual(raced, nothing);
    assert.deepEqual(await gate.confirmNonSettlement(claim), nothing);
    assert.deepEqual(await gate.confirmNonSettlement({ reservationId: 'res-unknown', proof: 'x' }), nothing);

    // Only the proven reservation was refunded
    assert.equal(snapshot().spent24h, 3_000_000n);
    assert.equal(snapshot().available, 7_000_000n);

    // The other reservation needs, and accepts, its own proof
    await assert.rejects(gate.confirmNonSettlement({ reservationId: otherId, proof: claim.proof }), { code: 'NON_SETTLEMENT_UNPROVEN' });
    assert.equal((await gate.confirmNonSettlement({ reservationId: otherId, proof: `unsettled:${otherId}` })).released, true);
    assert.equal(snapshot().available, 10_000_000n);
  });

  it('NEGATIVE: without confirmNonSettlement, held budget stays in spent24h until the rolling window expires', async () => {
    const { gate, time, snapshot } = makeAutoGate({ verifyNonSettlementProof: () => true });
    const reservationId = await payThenServerFails(gate);

    for (const ts of [EXPIRY, EXPIRY + ROLLING_WINDOW_MS - 1]) {
      time.now = ts;
      assert.equal(snapshot().held, 0n);
      assert.equal(snapshot().spent24h, 6_000_000n);
      const over = await gate.beforePayment(makeContext({ selectedRequirements: { amount: '6000000' } }));
      assert.match(over.reason, /^BUDGET_EXCEEDED:/);
    }

    time.now = EXPIRY + ROLLING_WINDOW_MS;
    assert.equal(snapshot().spent24h, 0n);

    // A proof arriving after the entry aged out must not mint extra budget
    assert.equal((await gate.confirmNonSettlement({ reservationId, proof: 'late' })).released, false);
    assert.equal(snapshot().available, 10_000_000n);
  });

  it('hold covers maxTimeoutSeconds beyond holdTtlMs and rejects timeouts that overflow the clock', async () => {
    const { gate, time, snapshot } = makeAutoGate({ verifyNonSettlementProof: () => true });
    const ctx = makeContext({ omitPaymentId: true, selectedRequirements: { maxTimeoutSeconds: 3600 } });
    assert.equal(await gate.beforePayment(ctx), undefined);
    const reservationId = ctx.__reservationId;
    const res = await gate.onPaymentResponse({ reservationId, status: 500 });
    assert.equal(res.authorizationExpiresAt, T0 + 3_600_000);

    time.now = T0 + 3_600_000 - 1;
    assert.equal(snapshot().held, 5_000_000n);
    await assert.rejects(gate.confirmNonSettlement({ reservationId }), { code: 'AUTHORIZATION_NOT_EXPIRED' });
    time.now += 1;
    assert.equal(snapshot().held, 0n);
    assert.equal(snapshot().spent24h, 5_000_000n);

    const overflow = await gate.beforePayment(makeContext({ selectedRequirements: { maxTimeoutSeconds: 1e15 } }));
    assert.equal(overflow?.abort, true);
    assert.match(overflow.reason, /^INVALID_HOLD_TTL:/);
    assert.equal(snapshot().available, 5_000_000n);
  });

  it('held reservations resist creation-failure refunds, accept late settlement, and release via a proven post-expiry response', async () => {
    let verifierCalls = 0;
    const { gate, time, snapshot } = makeAutoGate({
      verifyNonSettlementProof: () => {
        verifierCalls += 1;
        return true;
      },
    });
    const lateId = await payThenServerFails(gate, '4000000');
    const provenId = await payThenServerFails(gate, '3000000');
    assert.equal(verifierCalls, 0, 'a pre-expiry proof must never be consulted by onPaymentResponse');

    // A creation-failure hook cannot refund an authorization that already left the client
    const refund = await gate.onPaymentCreationFailure({ reservationId: lateId, error: new Error('late') });
    assert.equal(refund.action, 'HELD_UNTIL_EXPIRY');
    assert.equal(refund.releasedAmount, 0n);
    assert.equal(snapshot().held, 7_000_000n);

    // A late success commits the hold, after which it can no longer be released
    const late = await gate.onPaymentResponse({ reservationId: lateId, status: 200 });
    assert.equal(late.action, 'COMMITTED');
    assert.equal(late.committedAmount, 4_000_000n);

    time.now = EXPIRY;
    assert.equal((await gate.confirmNonSettlement({ reservationId: lateId })).released, false);
    const proven = await gate.onPaymentResponse({ reservationId: provenId, status: 500 });
    assert.equal(proven.settled, false);
    assert.equal(proven.action, 'ROLLED_BACK_PROVEN_UNSETTLED');
    assert.equal(proven.releasedAmount, 3_000_000n);
    assert.equal(verifierCalls, 1);
    assert.equal(snapshot().spent24h, 4_000_000n);
    assert.equal(snapshot().available, 6_000_000n);
  });

  it('onAfterPaymentCreation extends authorizationExpiresAt across slow signing and signed EIP-3009 validBefore', async () => {
    let verifierCalls = 0;
    const { gate, time, snapshot } = makeAutoGate({
      verifyNonSettlementProof: () => {
        verifierCalls += 1;
        return true;
      },
    });

    const ctx = makeContext({ omitPaymentId: true, selectedRequirements: { maxTimeoutSeconds: 3600 } });
    assert.equal(await gate.beforePayment(ctx), undefined);
    const reservationId = ctx.__reservationId;

    // Wallet/MPC signing takes 15s and stamps EIP-3009 validBefore = (T0 + 15s) + 3600s + 5s skew
    time.now = T0 + 15_000;
    const validBeforeSec = Math.floor((T0 + 3_620_000) / 1000);
    const paymentPayload = {
      x402Version: 2,
      scheme: 'exact',
      network: NETWORK,
      payload: {
        signature: '0xdeadbeef',
        authorization: { validBefore: String(validBeforeSec) },
      },
    };
    const bound = await gate.onAfterPaymentCreation({ ...ctx, paymentPayload });
    assert.deepEqual(bound, { bound: true, reservationId });

    const res = await gate.onPaymentResponse({ paymentPayload, status: 500 });
    assert.equal(res.action, 'HELD_UNTIL_EXPIRY');
    assert.equal(res.authorizationExpiresAt, validBeforeSec * 1000);

    // Original reservation-time expiry (T0 + 3_600_000) is STILL before signed validBefore -> must reject
    time.now = T0 + 3_600_000;
    assert.equal(snapshot().held, 5_000_000n);
    await assert.rejects(gate.confirmNonSettlement({ reservationId, proof: 'ok' }), {
      code: 'AUTHORIZATION_NOT_EXPIRED',
    });
    assert.equal(verifierCalls, 0);

    // At signed validBefore, release succeeds once
    time.now = validBeforeSec * 1000;
    const released = await gate.confirmNonSettlement({ reservationId, proof: 'ok' });
    assert.equal(released.released, true);
    assert.equal(released.releasedAmount, 5_000_000n);
    assert.equal(verifierCalls, 1);
    assert.equal(snapshot().available, 10_000_000n);
  });

  it('NEGATIVE: confirmNonSettlement enforces optional validBeforeMs monotonically and rejects malformed values', async () => {
    let verifierCalls = 0;
    const { gate, time, snapshot } = makeAutoGate({
      verifyNonSettlementProof: () => {
        verifierCalls += 1;
        return true;
      },
    });
    const reservationId = await payThenServerFails(gate, '6000000');

    // Malformed validBeforeMs fails closed
    time.now = EXPIRY;
    for (const bad of [NaN, -1, 1.5, '1700000300000', Infinity, null]) {
      await assert.rejects(gate.confirmNonSettlement({ reservationId, proof: 'ok', validBeforeMs: bad }), {
        code: 'INVALID_EXPIRY',
      });
    }
    assert.equal(verifierCalls, 0);

    // A later validBeforeMs blocks release at EXPIRY and raises the stored expiry monotonically
    const signedValidBeforeMs = EXPIRY + 15_000;
    await assert.rejects(
      gate.confirmNonSettlement({ reservationId, proof: 'ok', validBeforeMs: signedValidBeforeMs }),
      { code: 'AUTHORIZATION_NOT_EXPIRED' },
    );
    // Subsequent call omitting validBeforeMs or passing a smaller one still cannot bypass the raised expiry
    await assert.rejects(gate.confirmNonSettlement({ reservationId, proof: 'ok' }), {
      code: 'AUTHORIZATION_NOT_EXPIRED',
    });
    await assert.rejects(gate.confirmNonSettlement({ reservationId, proof: 'ok', validBeforeMs: 0 }), {
      code: 'AUTHORIZATION_NOT_EXPIRED',
    });
    assert.equal(verifierCalls, 0);

    // At signedValidBeforeMs, release succeeds once
    time.now = signedValidBeforeMs;
    const released = await gate.confirmNonSettlement({ reservationId, proof: 'ok', validBeforeMs: signedValidBeforeMs });
    assert.equal(released.released, true);
    assert.equal(released.releasedAmount, 6_000_000n);
    assert.equal(verifierCalls, 1);
    assert.equal(snapshot().available, 10_000_000n);
  });

  it('NEGATIVE: onPaymentCreationFailure cannot roll back once onAfterPaymentCreation observed a signed paymentPayload', async () => {
    const { gate, time, snapshot } = makeAutoGate({ verifyNonSettlementProof: () => true });
    const ctx = makeContext({ omitPaymentId: true, selectedRequirements: { amount: '6000000' } });
    assert.equal(await gate.beforePayment(ctx), undefined);
    const reservationId = ctx.__reservationId;

    const paymentPayload = { x402Version: 2, scheme: 'exact', network: NETWORK, payload: { signature: '0x1234' } };
    await gate.onAfterPaymentCreation({ ...ctx, paymentPayload });

    // A post-sign hook failure must keep the budget held, never refunding a signed authorization
    const postSignFail = await gate.onPaymentCreationFailure({ ...ctx, error: new Error('post-sign hook failed') });
    assert.equal(postSignFail.action, 'HELD_UNTIL_EXPIRY');
    assert.equal(postSignFail.releasedAmount, 0n);
    assert.equal(postSignFail.heldAmount, 6_000_000n);
    assert.equal(snapshot().held, 6_000_000n);
    assert.equal(snapshot().available, 4_000_000n);

    // Budget stays releasable only after expiry with a non-settlement proof
    time.now = EXPIRY;
    assert.equal((await gate.confirmNonSettlement({ reservationId, proof: 'ok' })).released, true);
    assert.equal(snapshot().available, 10_000_000n);
  });
});
