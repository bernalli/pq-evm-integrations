import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const DEFAULT_DOMAIN = 'x402-before-payment-gate/v1';
export const ROLLING_WINDOW_MS = 86_400_000; // 24 hours
export const DEFAULT_RECEIPT_TTL_MS = 60_000;
export const DEFAULT_HOLD_TTL_MS = 300_000;

const DIGEST_TAG = 'x402-before-payment-gate/request-digest';
const RECEIPT_TAG = 'x402-before-payment-gate/receipt';
const BIGINT_TAG = '$bigint';
const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const HEX_32 = /^[0-9a-f]{32}$/;
const HEX_64 = /^[0-9a-f]{64}$/;
const EVM_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const CANONICAL_LIMITS = Object.freeze({ maxDepth: 24, maxNodes: 4096, maxLength: 131_072 });

const defaultClock = () =>
  Math.floor(Math.max(Date.now(), performance.timeOrigin + performance.now()));

export class GateError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = 'GateError';
    this.code = code;
  }
}

/**
 * Deterministic canonical JSON snapshot rejecting prototype pollution, non-plain objects,
 * circular references, non-finite numbers, and unsafe integers.
 */
export function canonicalizeValue(input) {
  const ancestors = new Set();
  let nodes = 0;
  let length = 0;

  const emit = (text) => {
    length += text.length;
    if (length > CANONICAL_LIMITS.maxLength) {
      throw new GateError('CANONICAL_ERROR', 'payload exceeds maximum canonical size');
    }
    return text;
  };

  const readOwn = (obj, key) => {
    const desc = Object.getOwnPropertyDescriptor(obj, key);
    if (!desc || !('value' in desc) || !desc.enumerable) {
      throw new GateError('CANONICAL_ERROR', 'only enumerable data properties are allowed');
    }
    return desc.value;
  };

  const visit = (value, depth) => {
    nodes += 1;
    if (nodes > CANONICAL_LIMITS.maxNodes) {
      throw new GateError('CANONICAL_ERROR', 'payload has too many nodes');
    }
    if (depth > CANONICAL_LIMITS.maxDepth) {
      throw new GateError('CANONICAL_ERROR', 'payload nesting too deep');
    }
    if (value === null || typeof value === 'boolean') return emit(String(value));
    if (typeof value === 'string') return emit(JSON.stringify(value));
    if (typeof value === 'number') {
      if (!Number.isFinite(value)) {
        throw new GateError('CANONICAL_ERROR', 'NaN and Infinity are not allowed');
      }
      if (Number.isInteger(value) && !Number.isSafeInteger(value)) {
        throw new GateError('CANONICAL_ERROR', 'unsafe integer: use BigInt or decimal string');
      }
      return emit(JSON.stringify(value === 0 ? 0 : value));
    }
    if (typeof value === 'bigint') {
      return emit(`{"${BIGINT_TAG}":"${value.toString(10)}"}`);
    }
    if (typeof value !== 'object' || ArrayBuffer.isView(value) || value instanceof ArrayBuffer) {
      throw new GateError('CANONICAL_ERROR', `unsupported value type: ${typeof value}`);
    }
    if (ancestors.has(value)) {
      throw new GateError('CANONICAL_ERROR', 'circular reference detected');
    }
    ancestors.add(value);
    try {
      if (Array.isArray(value)) {
        if (Object.getPrototypeOf(value) !== Array.prototype || Reflect.ownKeys(value).length !== value.length + 1) {
          throw new GateError('CANONICAL_ERROR', 'sparse or decorated arrays are not allowed');
        }
        emit('[');
        const parts = [];
        for (let i = 0; i < value.length; i += 1) {
          if (i > 0) emit(',');
          parts.push(visit(readOwn(value, String(i)), depth + 1));
        }
        emit(']');
        return `[${parts.join(',')}]`;
      }
      const proto = Object.getPrototypeOf(value);
      if (proto !== Object.prototype && proto !== null) {
        throw new GateError('CANONICAL_ERROR', 'only plain objects are allowed');
      }
      const keys = Reflect.ownKeys(value);
      if (keys.some((k) => typeof k !== 'string')) {
        throw new GateError('CANONICAL_ERROR', 'symbol keys are not allowed');
      }
      keys.sort();
      emit('{');
      const parts = [];
      for (const key of keys) {
        if (FORBIDDEN_KEYS.has(key) || key === BIGINT_TAG) {
          throw new GateError('CANONICAL_ERROR', `forbidden key: ${key}`);
        }
        const rawVal = readOwn(value, key);
        if (rawVal === undefined) continue;
        if (parts.length > 0) emit(',');
        const encKey = emit(JSON.stringify(key));
        emit(':');
        parts.push(`${encKey}:${visit(rawVal, depth + 1)}`);
      }
      emit('}');
      return `{${parts.join(',')}}`;
    } finally {
      ancestors.delete(value);
    }
  };

  return visit(input, 0);
}

/** Parse x402 payment amount (maxAmountRequired / amount) strictly into non-negative BigInt. */
export function parseAmountBigInt(raw, label = 'amount') {
  if (typeof raw === 'bigint') {
    if (raw < 0n) throw new GateError('INVALID_AMOUNT', `${label} must be non-negative`);
    return raw;
  }
  if (typeof raw === 'string' && /^(0|[1-9][0-9]*)$/.test(raw)) {
    return BigInt(raw);
  }
  if (typeof raw === 'number' && Number.isSafeInteger(raw) && raw >= 0) {
    return BigInt(raw);
  }
  throw new GateError('INVALID_AMOUNT', `${label} must be a non-negative integer string or BigInt`);
}

function assertNonEmptyString(value, field) {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new GateError('INVALID_CONTEXT', `${field} must be a non-empty string`);
  }
  return value;
}

/** Lowercase 20-byte EVM hex addresses while preserving case-sensitive addresses (e.g. SVM base58). */
function normalizeAddress(addr) {
  return EVM_ADDRESS_RE.test(addr) ? addr.toLowerCase() : addr;
}

/**
 * Convert a Unix timestamp in seconds (EIP-3009 `validBefore` or Permit2 `deadline`) into ms.
 * Fail-closed: malformed, negative, or overflowing values map to MAX_SAFE_INTEGER so a signed
 * authorization with an unparseable deadline can never be released early.
 */
function parseUnixSecondsToMs(raw, { inclusive = false } = {}) {
  let seconds;
  if (typeof raw === 'number') {
    if (!Number.isSafeInteger(raw) || raw < 0) return Number.MAX_SAFE_INTEGER;
    seconds = raw;
  } else if (typeof raw === 'string' && /^(0|[1-9][0-9]*)$/.test(raw)) {
    const big = BigInt(raw);
    if (big > BigInt(Number.MAX_SAFE_INTEGER)) return Number.MAX_SAFE_INTEGER;
    seconds = Number(big);
  } else if (typeof raw === 'bigint') {
    if (raw < 0n || raw > BigInt(Number.MAX_SAFE_INTEGER)) return Number.MAX_SAFE_INTEGER;
    seconds = Number(raw);
  } else {
    return Number.MAX_SAFE_INTEGER;
  }
  const adjusted = inclusive ? seconds + 1 : seconds;
  const ms = adjusted * 1000;
  return Number.isSafeInteger(ms) ? ms : Number.MAX_SAFE_INTEGER;
}

/** Extract the latest signed on-chain expiry (ms) carried by an x402 paymentPayload, if present. */
function extractSignedExpiryMs(paymentPayload) {
  if (!paymentPayload || typeof paymentPayload !== 'object') return 0;
  const payload = paymentPayload.payload;
  if (!payload || typeof payload !== 'object') return 0;
  let maxExpiry = 0;
  const auth = payload.authorization;
  if (auth && typeof auth === 'object') {
    if (auth.validBefore !== undefined && auth.validBefore !== null) {
      maxExpiry = Math.max(maxExpiry, parseUnixSecondsToMs(auth.validBefore, { inclusive: false }));
    }
    if (auth.deadline !== undefined && auth.deadline !== null) {
      maxExpiry = Math.max(maxExpiry, parseUnixSecondsToMs(auth.deadline, { inclusive: true }));
    }
  }
  const permit2 = payload.permit2Authorization;
  if (permit2 && typeof permit2 === 'object' && permit2.deadline !== undefined && permit2.deadline !== null) {
    maxExpiry = Math.max(maxExpiry, parseUnixSecondsToMs(permit2.deadline, { inclusive: true }));
  }
  return maxExpiry;
}

/** Extract resource URL from either x402 v1 string or x402 v2 ResourceInfo ({ url }). */
function extractResourceUrl(raw) {
  if (typeof raw === 'string') return raw;
  if (raw && typeof raw === 'object' && !Array.isArray(raw) && typeof raw.url === 'string') {
    return raw.url;
  }
  return '';
}

/**
 * Normalize an x402 beforePayment context ({ paymentRequired, selectedRequirements }) into the
 * exact security-relevant payment tuple bound by the SHA-256 request digest.
 */
export function normalizeX402Payment(context) {
  if (!context || typeof context !== 'object' || Array.isArray(context)) {
    throw new GateError('INVALID_CONTEXT', 'beforePayment context must be an object');
  }
  const req = context.selectedRequirements;
  if (!req || typeof req !== 'object' || Array.isArray(req)) {
    throw new GateError('INVALID_CONTEXT', 'selectedRequirements is required');
  }

  const pr = context.paymentRequired && typeof context.paymentRequired === 'object'
    ? context.paymentRequired
    : {};

  const rawAmount = req.amount !== undefined ? req.amount : req.maxAmountRequired;
  const amount = parseAmountBigInt(rawAmount, 'selectedRequirements.amount');
  const network = assertNonEmptyString(req.network, 'selectedRequirements.network');
  const asset = normalizeAddress(assertNonEmptyString(req.asset, 'selectedRequirements.asset'));
  const payTo = normalizeAddress(assertNonEmptyString(req.payTo, 'selectedRequirements.payTo'));
  const scheme = assertNonEmptyString(req.scheme ?? 'exact', 'selectedRequirements.scheme');
  const reqResource = extractResourceUrl(req.resource);
  const prResource = extractResourceUrl(pr.resource);
  const resource = reqResource.length > 0 ? reqResource : prResource;
  const account = typeof context.account === 'string' && context.account.length > 0
    ? context.account
    : 'default';

  return Object.freeze({
    account,
    resource,
    scheme,
    network,
    asset,
    payTo,
    amount,
    maxTimeoutSeconds: req.maxTimeoutSeconds ?? null,
    extra: req.extra ?? null,
  });
}

/** Domain-separated SHA-256 digest over every payment-authorizing field. */
export function computePaymentDigest(context, domain = DEFAULT_DOMAIN) {
  assertNonEmptyString(domain, 'domain');
  const normalized = normalizeX402Payment(context);
  const canonical = canonicalizeValue({
    domain,
    account: normalized.account,
    resource: normalized.resource,
    scheme: normalized.scheme,
    network: normalized.network,
    asset: normalized.asset,
    payTo: normalized.payTo,
    amount: normalized.amount.toString(10),
    maxTimeoutSeconds: normalized.maxTimeoutSeconds,
    extra: normalized.extra,
  });
  return createHash('sha256').update(`${DIGEST_TAG}\0${canonical}`, 'utf8').digest('hex');
}

/**
 * Atomic rolling 24h BigInt budget guard with per-(account, network, asset) Promise serialization,
 * reserve/commit/rollback lifecycle, fail-closed hold expiry promotion, and monotonic clock protection.
 */
export class RollingBudgetGuard {
  #cap;
  #windowMs;
  #defaultHoldTtlMs;
  #states = new Map();
  #reservationIndex = new Map();
  #promotedIndex = new Map(); // reservationId -> bucket key, for expired holds still in the 24h ledger
  #queues = new Map();
  #seq = 0n;

  constructor({
    rolling24hCap,
    windowMs = ROLLING_WINDOW_MS,
    defaultHoldTtlMs = DEFAULT_HOLD_TTL_MS,
  }) {
    this.#cap = parseAmountBigInt(rolling24hCap, 'rolling24hCap');
    if (!Number.isSafeInteger(windowMs) || windowMs <= 0) {
      throw new GateError('INVALID_CONFIG', 'windowMs must be a positive safe integer');
    }
    if (!Number.isSafeInteger(defaultHoldTtlMs) || defaultHoldTtlMs <= 0) {
      throw new GateError('INVALID_CONFIG', 'defaultHoldTtlMs must be a positive safe integer');
    }
    this.#windowMs = windowMs;
    this.#defaultHoldTtlMs = defaultHoldTtlMs;
  }

  async reserve({ account, network, asset, amount, now, holdTtlMs = this.#defaultHoldTtlMs }) {
    const amt = parseAmountBigInt(amount, 'amount');
    const key = this.#bucketKey(account, network, asset);

    return this.#enqueue(key, () => {
      const ts = this.#resolveTimestamp(now);
      const expiresAt = ts + holdTtlMs;
      if (!Number.isSafeInteger(holdTtlMs) || holdTtlMs <= 0 || !Number.isSafeInteger(expiresAt)) {
        throw new GateError('INVALID_HOLD_TTL', 'hold expiry must be a safe integer timestamp in the future');
      }
      const state = this.#getOrCreate(key, ts);
      this.#advanceAndPrune(state, ts);

      const used = state.spent24h + state.held;
      const available = this.#cap - used;
      if (amt > available) {
        throw new GateError(
          'BUDGET_EXCEEDED',
          `requested ${amt.toString(10)} exceeds rolling 24h available budget ${available.toString(10)} (cap=${this.#cap.toString(10)})`,
        );
      }

      const reservationId = `res-${++this.#seq}`;
      state.holds.set(reservationId, { amount: amt, reservedAt: ts, expiresAt });
      state.held += amt;
      this.#reservationIndex.set(reservationId, key);
      return reservationId;
    });
  }

  async commit(reservationId, { actualAmount, now }) {
    const key = this.#reservationIndex.get(reservationId);
    if (!key) {
      throw new GateError('INVALID_RESERVATION', `reservation ${reservationId} is not active`);
    }

    return this.#enqueue(key, () => {
      const ts = this.#resolveTimestamp(now);
      const state = this.#states.get(key);
      const hold = state?.holds.get(reservationId);
      if (!hold) {
        throw new GateError('INVALID_RESERVATION', `reservation ${reservationId} is not active`);
      }
      this.#advanceAndPrune(state, ts);
      if (!state.holds.has(reservationId)) {
        throw new GateError('RESERVATION_EXPIRED', `reservation ${reservationId} expired before commit`);
      }

      const settled = actualAmount === undefined ? hold.amount : parseAmountBigInt(actualAmount, 'actualAmount');
      if (settled > hold.amount) {
        throw new GateError('INVALID_COMMIT', 'actualAmount cannot exceed reserved amount');
      }

      state.holds.delete(reservationId);
      state.held -= hold.amount;
      this.#reservationIndex.delete(reservationId);

      if (settled > 0n) {
        state.ledger.push({ amount: settled, committedAt: ts });
        state.spent24h += settled;
      }
      return { committedAmount: settled, available: this.#cap - (state.spent24h + state.held) };
    });
  }

  async rollback(reservationId, { now }) {
    const key = this.#reservationIndex.get(reservationId);
    if (!key) return { releasedAmount: 0n };

    return this.#enqueue(key, () => {
      const ts = this.#resolveTimestamp(now);
      const state = this.#states.get(key);
      const hold = state?.holds.get(reservationId);
      if (!hold) return { releasedAmount: 0n };
      this.#advanceAndPrune(state, ts);
      if (!state.holds.has(reservationId)) {
        return { releasedAmount: 0n };
      }
      state.holds.delete(reservationId);
      state.held -= hold.amount;
      this.#reservationIndex.delete(reservationId);
      return { releasedAmount: hold.amount, available: this.#cap - (state.spent24h + state.held) };
    });
  }

  /**
   * Release an expired hold whose signed authorization was independently proven unsettled.
   * The caller MUST have verified that proof. Removes only the exact ledger entry promoted from
   * `reservationId`, so committed spend is never refundable and a replay releases nothing.
   */
  async releaseProvenUnsettled(reservationId, { now }) {
    const key = this.#reservationIndex.get(reservationId) ?? this.#promotedIndex.get(reservationId);
    if (!key) return { releasedAmount: 0n };

    return this.#enqueue(key, () => {
      const ts = this.#resolveTimestamp(now);
      const state = this.#states.get(key);
      this.#advanceAndPrune(state, ts);
      // Expired holds were just promoted, so a remaining hold is still inside its authorization window.
      if (state.holds.has(reservationId)) {
        throw new GateError('AUTHORIZATION_NOT_EXPIRED', 'cannot release budget before authorization expiry');
      }
      const idx = state.ledger.findIndex((entry) => entry.promotedFrom === reservationId);
      if (idx === -1) return { releasedAmount: 0n };

      const [entry] = state.ledger.splice(idx, 1);
      state.spent24h -= entry.amount;
      this.#promotedIndex.delete(reservationId);
      return { releasedAmount: entry.amount, available: this.#cap - (state.spent24h + state.held) };
    });
  }

  /**
   * Monotonically extend a hold's expiry (e.g. after signing completes or once a later signed
   * `validBefore` is known). Never shortens an existing expiry.
   */
  async extendHold(reservationId, newExpiresAt, { now }) {
    if (!Number.isSafeInteger(newExpiresAt) || newExpiresAt <= 0) {
      throw new GateError('INVALID_EXPIRY', 'extended expiry must be a positive safe integer (ms)');
    }
    const key = this.#reservationIndex.get(reservationId) ?? this.#promotedIndex.get(reservationId);
    if (!key) return { extended: false };

    return this.#enqueue(key, () => {
      const ts = this.#resolveTimestamp(now);
      const state = this.#states.get(key);
      if (!state) return { extended: false };
      this.#advanceAndPrune(state, ts);

      const hold = state.holds.get(reservationId);
      if (hold) {
        if (newExpiresAt > hold.expiresAt) {
          hold.expiresAt = newExpiresAt;
          return { extended: true, expiresAt: hold.expiresAt };
        }
        return { extended: false, expiresAt: hold.expiresAt };
      }

      const entry = state.ledger.find((e) => e.promotedFrom === reservationId);
      if (entry && newExpiresAt > entry.committedAt) {
        entry.committedAt = newExpiresAt;
        if (state.ledger.length > 1) {
          state.ledger.sort((a, b) => a.committedAt - b.committedAt);
        }
        return { extended: true, expiresAt: entry.committedAt };
      }
      return { extended: false };
    });
  }

  /**
   * Read-only budget snapshot. Does NOT mutate `state.lastTs` outside the serialized queue so
   * concurrent async operations never observe a spurious CLOCK_REGRESSION.
   */
  snapshot({ account, network, asset, now }) {
    const ts = this.#resolveTimestamp(now);
    const key = this.#bucketKey(account, network, asset);
    const state = this.#states.get(key);
    if (!state) {
      return Object.freeze({ cap: this.#cap, spent24h: 0n, held: 0n, available: this.#cap });
    }
    if (ts < state.lastTs) {
      throw new GateError('CLOCK_REGRESSION', `timestamp ${ts} precedes last seen ${state.lastTs}`);
    }

    const cutoff = ts - this.#windowMs;
    let spent24h = 0n;
    for (const entry of state.ledger) {
      if (entry.committedAt > cutoff) {
        spent24h += entry.amount;
      }
    }
    let held = 0n;
    for (const hold of state.holds.values()) {
      if (ts >= hold.expiresAt) {
        // Fail-closed: expired holds promote into spent24h until the rolling window ages them out.
        if (hold.expiresAt > cutoff) {
          spent24h += hold.amount;
        }
      } else {
        held += hold.amount;
      }
    }

    return Object.freeze({
      cap: this.#cap,
      spent24h,
      held,
      available: this.#cap - (spent24h + held),
    });
  }

  #bucketKey(account, network, asset) {
    return JSON.stringify([account, network, asset]);
  }

  #resolveTimestamp(now) {
    const value = typeof now === 'function' ? now() : now;
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new GateError('INVALID_CLOCK', 'timestamp must be a non-negative safe integer (ms)');
    }
    return value;
  }

  #getOrCreate(key, now) {
    let state = this.#states.get(key);
    if (!state) {
      state = { lastTs: now, ledger: [], spent24h: 0n, holds: new Map(), held: 0n };
      this.#states.set(key, state);
    }
    return state;
  }

  #advanceAndPrune(state, now) {
    if (now < state.lastTs) {
      throw new GateError('CLOCK_REGRESSION', `timestamp ${now} precedes last seen ${state.lastTs}`);
    }
    state.lastTs = now;

    // Fail-closed hold expiry: any hold that reaches holdTtlMs without an explicit rollback
    // promotes to spent24h (preventing silent 24h cap bypasses when outcome hooks do not fire).
    let promoted = false;
    for (const [id, hold] of state.holds) {
      if (now >= hold.expiresAt) {
        const key = this.#reservationIndex.get(id);
        state.holds.delete(id);
        state.held -= hold.amount;
        this.#reservationIndex.delete(id);
        if (hold.amount > 0n) {
          state.ledger.push({ amount: hold.amount, committedAt: hold.expiresAt, promotedFrom: id });
          state.spent24h += hold.amount;
          this.#promotedIndex.set(id, key);
          promoted = true;
        }
      }
    }
    if (promoted && state.ledger.length > 1) {
      state.ledger.sort((a, b) => a.committedAt - b.committedAt);
    }

    const cutoff = now - this.#windowMs;
    let keepIdx = 0;
    while (keepIdx < state.ledger.length && state.ledger[keepIdx].committedAt <= cutoff) {
      const aged = state.ledger[keepIdx];
      state.spent24h -= aged.amount;
      if (aged.promotedFrom) this.#promotedIndex.delete(aged.promotedFrom);
      keepIdx += 1;
    }
    if (keepIdx > 0) {
      state.ledger.splice(0, keepIdx);
    }
  }

  #enqueue(key, fn) {
    const prev = this.#queues.get(key) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    const tail = next.then(() => {}, () => {});
    this.#queues.set(key, tail);
    return next.finally(() => {
      if (this.#queues.get(key) === tail) {
        this.#queues.delete(key);
      }
    });
  }
}

/**
 * Create a fail-closed x402 beforePayment confirmation + rolling 24h BigInt budget gate
 * matching Coinbase AgentKit #1576 and @x402/core x402Client lifecycle hooks.
 */
export function createX402BeforePaymentGate({
  rolling24hCap,
  perPaymentMaxAmount = rolling24hCap,
  autoApproveBelowAmount = 0n,
  allowedNetworks = null,
  allowedAssets = null,
  allowedPayTo = null,
  domain = DEFAULT_DOMAIN,
  receiptTtlMs = DEFAULT_RECEIPT_TTL_MS,
  holdTtlMs = DEFAULT_HOLD_TTL_MS,
  windowMs = ROLLING_WINDOW_MS,
  now = defaultClock,
  resolveReceipt = null,
  verifyNonSettlementProof = null,
  onAuditEvent = null,
} = {}) {
  const cap = parseAmountBigInt(rolling24hCap, 'rolling24hCap');
  const maxPerTx = parseAmountBigInt(perPaymentMaxAmount, 'perPaymentMaxAmount');
  const autoApproveBelow = parseAmountBigInt(autoApproveBelowAmount, 'autoApproveBelowAmount');
  const hmacKey = randomBytes(32);
  const receipts = new Map(); // confirmationId -> { state: 'APPROVED' | 'CONSUMED', expiresAt, requestDigest }
  const reservationsById = new Map(); // reservationId -> record
  const pendingNonSettlement = new Map(); // reservationId -> record held after a server-reported failure
  const createdReservations = new Set(); // reservationIds that passed onAfterPaymentCreation (signed payload exists)
  const holdTtlById = new Map(); // reservationId -> effectiveHoldTtlMs
  const activeByPaymentId = new Map(); // paymentId -> reservationId[] (FIFO)
  const activeByDigest = new Map(); // requestDigest -> reservationId[] (FIFO)
  const contextReservations = new WeakMap(); // PaymentCreationContext -> reservationId
  const payloadReservations = new WeakMap(); // PaymentPayload -> reservationId
  const auditEvents = [];
  let latestClock = 0;

  const budget = new RollingBudgetGuard({
    rolling24hCap: cap,
    windowMs,
    defaultHoldTtlMs: holdTtlMs,
  });

  const networkSet = allowedNetworks ? new Set(allowedNetworks) : null;
  const assetSet = allowedAssets ? new Set([...allowedAssets].map((a) => normalizeAddress(a))) : null;
  const payToSet = allowedPayTo ? new Set([...allowedPayTo].map((a) => normalizeAddress(a))) : null;

  function monotonicNow() {
    const sample = now();
    if (!Number.isSafeInteger(sample) || sample < 0) {
      throw new GateError('INVALID_CLOCK', 'clock returned invalid timestamp');
    }
    if (sample > latestClock) latestClock = sample;
    return latestClock;
  }

  function recordAudit(event, detail) {
    const entry = Object.freeze({ event, timestamp: monotonicNow(), ...detail });
    auditEvents.push(entry);
    if (typeof onAuditEvent === 'function') {
      onAuditEvent(entry);
    }
  }

  function pushFifo(map, key, id) {
    let queue = map.get(key);
    if (!queue) {
      queue = [];
      map.set(key, queue);
    }
    queue.push(id);
  }

  function removeFromFifo(map, key, id) {
    const queue = map.get(key);
    if (!queue) return;
    const idx = queue.indexOf(id);
    if (idx !== -1) queue.splice(idx, 1);
    if (queue.length === 0) map.delete(key);
  }

  function firstActiveInFifo(map, key) {
    const queue = map.get(key);
    if (!queue) return null;
    while (queue.length > 0) {
      const id = queue[0];
      if (reservationsById.has(id)) return id;
      queue.shift();
    }
    map.delete(key);
    return null;
  }

  function registerActiveReservation(record, context) {
    reservationsById.set(record.reservationId, record);
    if (context && typeof context === 'object') {
      contextReservations.set(context, record.reservationId);
      if (!Object.isFrozen(context)) {
        context.__reservationId = record.reservationId;
      }
    }
    if (record.paymentId) {
      pushFifo(activeByPaymentId, record.paymentId, record.reservationId);
    }
    pushFifo(activeByDigest, record.requestDigest, record.reservationId);
  }

  function unregisterActiveReservation(reservationId) {
    const record = reservationsById.get(reservationId);
    if (!record) return null;
    reservationsById.delete(reservationId);
    if (record.paymentId) {
      removeFromFifo(activeByPaymentId, record.paymentId, reservationId);
    }
    removeFromFifo(activeByDigest, record.requestDigest, reservationId);
    return record;
  }

  function isTracked(reservationId) {
    return reservationsById.has(reservationId) || pendingNonSettlement.has(reservationId);
  }

  function trackPendingNonSettlement(record) {
    // Entries past expiry + window have already aged out of the 24h ledger: nothing left to release.
    const cutoff = monotonicNow() - windowMs;
    for (const [id, entry] of pendingNonSettlement) {
      if (entry.authorizationExpiresAt <= cutoff) {
        pendingNonSettlement.delete(id);
        createdReservations.delete(id);
        holdTtlById.delete(id);
      }
    }
    pendingNonSettlement.set(record.reservationId, record);
  }

  function raiseAuthorizationExpiry(record, newExpiresAt) {
    if (newExpiresAt <= record.authorizationExpiresAt) return record;
    const id = record.reservationId;
    const updated = Object.freeze({ ...record, authorizationExpiresAt: newExpiresAt });
    if (reservationsById.get(id) === record) {
      reservationsById.set(id, updated);
    }
    if (pendingNonSettlement.get(id) === record) {
      pendingNonSettlement.set(id, updated);
    }
    return updated;
  }

  /** Strict `=== true` check; a missing or throwing verifier counts as unproven. */
  async function isProvenUnsettled(proofContext, record) {
    if (typeof verifyNonSettlementProof !== 'function') return false;
    try {
      return (await verifyNonSettlementProof(proofContext, record)) === true;
    } catch (err) {
      recordAudit('NON_SETTLEMENT_PROOF_ERROR', {
        reservationId: record.reservationId,
        reason: err instanceof Error ? err.message : String(err),
      });
      return false;
    }
  }

  /**
   * Release a post-expiry hold after `isProvenUnsettled` succeeded. The record is claimed
   * synchronously so concurrent confirmations or a late commit cannot both act on it.
   * Returns null when there is nothing left to release.
   */
  async function releaseProvenHold(record) {
    const id = record.reservationId;
    if (pendingNonSettlement.get(id) !== record && reservationsById.get(id) !== record) return null;
    pendingNonSettlement.delete(id);
    unregisterActiveReservation(id);

    let res;
    try {
      res = await budget.releaseProvenUnsettled(id, { now: monotonicNow });
    } catch (err) {
      pendingNonSettlement.set(id, record);
      throw err;
    }
    createdReservations.delete(id);
    holdTtlById.delete(id);
    if (res.releasedAmount === 0n) return null;
    recordAudit('ROLLED_BACK_PROVEN_UNSETTLED', {
      reservationId: id,
      releasedAmount: res.releasedAmount.toString(10),
    });
    return res;
  }

  function tryComputeDigestFromContext(ctx) {
    if (!ctx || typeof ctx !== 'object') return null;
    const selectedRequirements = ctx.selectedRequirements ?? ctx.requirements;
    if (!selectedRequirements || typeof selectedRequirements !== 'object') return null;
    try {
      return computePaymentDigest(
        {
          account: ctx.account,
          paymentRequired: ctx.paymentRequired,
          selectedRequirements,
        },
        domain,
      );
    } catch {
      return null;
    }
  }

  function findReservationId(ctx) {
    if (!ctx || typeof ctx !== 'object') return null;
    if (typeof ctx.reservationId === 'string' && ctx.reservationId.length > 0) {
      return ctx.reservationId;
    }
    if (typeof ctx.__reservationId === 'string' && ctx.__reservationId.length > 0) {
      return ctx.__reservationId;
    }
    const fromContext = contextReservations.get(ctx);
    if (fromContext && isTracked(fromContext)) {
      return fromContext;
    }
    if (ctx.paymentPayload && typeof ctx.paymentPayload === 'object') {
      const fromPayload = payloadReservations.get(ctx.paymentPayload);
      if (fromPayload && isTracked(fromPayload)) {
        return fromPayload;
      }
    }
    if (typeof ctx.paymentId === 'string' && ctx.paymentId.length > 0) {
      const fromPaymentId = firstActiveInFifo(activeByPaymentId, ctx.paymentId);
      if (fromPaymentId) return fromPaymentId;
    }
    const digest = tryComputeDigestFromContext(ctx);
    if (digest) {
      const fromDigest = firstActiveInFifo(activeByDigest, digest);
      if (fromDigest) return fromDigest;
    }
    return null;
  }

  function signReceipt(confirmationId, requestDigest, expiresAt) {
    return createHmac('sha256', hmacKey)
      .update(`${RECEIPT_TAG}\0${domain}\0${confirmationId}\0${requestDigest}\0${expiresAt}`, 'utf8')
      .digest();
  }

  function pruneExpiredReceipts(ts) {
    for (const [id, entry] of receipts) {
      if (ts >= entry.expiresAt) {
        receipts.delete(id);
      }
    }
  }

  /**
   * Issue a single-use HMAC-SHA256 approval receipt bound to the exact canonical payment digest.
   * Called by the human-in-the-loop / out-of-band confirmation surface.
   */
  function issueApproval(context, { ttlMs = receiptTtlMs } = {}) {
    if (!Number.isSafeInteger(ttlMs) || ttlMs <= 0) {
      throw new GateError('INVALID_CONFIG', 'ttlMs must be a positive safe integer');
    }
    const ts = monotonicNow();
    pruneExpiredReceipts(ts);
    const requestDigest = computePaymentDigest(context, domain);
    const confirmationId = randomBytes(16).toString('hex');
    const expiresAt = ts + ttlMs;
    const mac = signReceipt(confirmationId, requestDigest, expiresAt).toString('hex');

    receipts.set(confirmationId, { state: 'APPROVED', expiresAt, requestDigest });
    recordAudit('APPROVED', { confirmationId, requestDigest, expiresAt });

    return Object.freeze({ confirmationId, requestDigest, expiresAt, mac });
  }

  function verifyAndConsumeReceipt(receipt, actualDigest, ts) {
    if (!receipt || typeof receipt !== 'object') {
      throw new GateError('APPROVAL_REQUIRED', 'missing approval receipt for payment');
    }
    const { confirmationId, requestDigest, expiresAt, mac } = receipt;
    if (
      typeof confirmationId !== 'string' || !HEX_32.test(confirmationId) ||
      typeof requestDigest !== 'string' || !HEX_64.test(requestDigest) ||
      typeof mac !== 'string' || !HEX_64.test(mac) ||
      !Number.isSafeInteger(expiresAt)
    ) {
      throw new GateError('INVALID_RECEIPT', 'malformed approval receipt fields');
    }

    const expectedMac = signReceipt(confirmationId, requestDigest, expiresAt);
    const providedMac = Buffer.from(mac, 'hex');
    if (expectedMac.length !== providedMac.length || !timingSafeEqual(expectedMac, providedMac)) {
      throw new GateError('INVALID_RECEIPT', 'HMAC verification failed');
    }

    const entry = receipts.get(confirmationId);
    if (!entry) {
      if (ts >= expiresAt) {
        throw new GateError('RECEIPT_EXPIRED', 'approval receipt has expired');
      }
      throw new GateError('INVALID_RECEIPT', 'unknown approval receipt');
    }
    if (entry.state === 'CONSUMED') {
      recordAudit('REPLAY_REJECTED', { confirmationId, requestDigest: actualDigest });
      throw new GateError('REPLAY_REJECTED', 'approval receipt has already been consumed');
    }
    if (ts >= entry.expiresAt) {
      receipts.delete(confirmationId);
      recordAudit('EXPIRED', { confirmationId, requestDigest: actualDigest });
      throw new GateError('RECEIPT_EXPIRED', 'approval receipt has expired');
    }

    // Consume immediately (single-use), even if the request digest was tampered with.
    entry.state = 'CONSUMED';

    if (requestDigest !== actualDigest || entry.requestDigest !== actualDigest) {
      recordAudit('DIGEST_MISMATCH', { confirmationId, expectedDigest: requestDigest, actualDigest });
      throw new GateError(
        'DIGEST_MISMATCH',
        'payment fields (payTo, amount, asset, network, or resource) were modified after approval',
      );
    }

    return confirmationId;
  }

  /**
   * Coinbase AgentKit #1576 / @x402/core `onBeforePaymentCreation` hook.
   *
   * Returns `undefined` ONLY when policy, single-use HMAC confirmation, and atomic 24h budget
   * reservation ALL succeed. On ANY violation or unexpected error, fails closed with
   * `{ abort: true, reason }`.
   */
  async function beforePayment(context) {
    let reservationId = null;
    try {
      const payment = normalizeX402Payment(context);
      const actualDigest = computePaymentDigest(context, domain);

      if (networkSet && !networkSet.has(payment.network)) {
        return abortWith('NETWORK_NOT_ALLOWED', `network ${payment.network} is not in allowlist`, { actualDigest });
      }
      if (assetSet && !assetSet.has(payment.asset)) {
        return abortWith('ASSET_NOT_ALLOWED', `asset ${payment.asset} is not in allowlist`, { actualDigest });
      }
      if (payToSet && !payToSet.has(payment.payTo)) {
        return abortWith('RECIPIENT_NOT_ALLOWED', `recipient ${payment.payTo} is not in allowlist`, { actualDigest });
      }
      if (payment.amount > maxPerTx) {
        return abortWith(
          'PER_PAYMENT_LIMIT_EXCEEDED',
          `amount ${payment.amount.toString(10)} exceeds per-payment cap ${maxPerTx.toString(10)}`,
          { actualDigest },
        );
      }

      const needsConfirmation = payment.amount >= autoApproveBelow;
      let confirmationId = null;
      if (needsConfirmation) {
        const suppliedReceipt = context.approvalReceipt ??
          (typeof resolveReceipt === 'function' ? await resolveReceipt(context, actualDigest) : null);
        // Sample monotonic clock AFTER async resolveReceipt so concurrent completions never trigger CLOCK_REGRESSION.
        const verifyTs = monotonicNow();
        confirmationId = verifyAndConsumeReceipt(suppliedReceipt, actualDigest, verifyTs);
      }

      // The hold must outlive the signed authorization, so cover the requested maxTimeoutSeconds.
      // An absurdly large timeout overflows to an unsafe expiry and is rejected by reserve().
      const { maxTimeoutSeconds } = payment;
      const maxTimeoutMs = Number.isFinite(maxTimeoutSeconds) && maxTimeoutSeconds > 0
        ? Math.ceil(maxTimeoutSeconds * 1000)
        : 0;
      const effectiveHoldTtlMs = Math.max(holdTtlMs, maxTimeoutMs);

      // Sample monotonic clock inside RollingBudgetGuard's serialized queue. Capturing that sample
      // keeps record.authorizationExpiresAt identical to the hold's expiresAt.
      let reserveTs;
      reservationId = await budget.reserve({
        account: payment.account,
        network: payment.network,
        asset: payment.asset,
        amount: payment.amount,
        holdTtlMs: effectiveHoldTtlMs,
        now: () => {
          reserveTs = monotonicNow();
          return reserveTs;
        },
      });

      const record = Object.freeze({
        reservationId,
        paymentId: typeof context.paymentId === 'string' && context.paymentId.length > 0 ? context.paymentId : null,
        requestDigest: actualDigest,
        account: payment.account,
        network: payment.network,
        asset: payment.asset,
        amount: payment.amount,
        authorizationExpiresAt: reserveTs + effectiveHoldTtlMs,
      });
      holdTtlById.set(reservationId, effectiveHoldTtlMs);
      registerActiveReservation(record, context);

      recordAudit('RESERVED', {
        paymentKey: record.paymentId ?? actualDigest,
        reservationId,
        confirmationId,
        requestDigest: actualDigest,
        amount: payment.amount.toString(10),
      });
      return undefined;
    } catch (err) {
      if (reservationId) {
        unregisterActiveReservation(reservationId);
        createdReservations.delete(reservationId);
        holdTtlById.delete(reservationId);
        await budget.rollback(reservationId, { now: monotonicNow }).catch(() => {});
      }
      const code = err instanceof GateError ? err.code : 'GATE_INTERNAL_ERROR';
      const detail = err instanceof Error ? err.message : String(err);
      return abortWith(code, detail, {});
    }
  }

  function abortWith(code, detail, meta) {
    const reason = detail.startsWith(`${code}:`) ? detail : `${code}: ${detail}`;
    recordAudit('ABORTED', { code, reason, ...meta });
    return Object.freeze({ abort: true, reason });
  }

  /**
   * @x402/core `onAfterPaymentCreation` hook (`{ paymentRequired, selectedRequirements, paymentPayload }`).
   * Binds `ctx.paymentPayload` to the active reservation via WeakMap so `onPaymentResponse` correlates
   * cleanly without requiring any custom `paymentId` field on `@x402/core` payloads.
   */
  async function onAfterPaymentCreation(ctx = {}) {
    const targetId = findReservationId(ctx);
    if (!targetId) {
      return { bound: false, reservationId: null };
    }
    createdReservations.add(targetId);
    if (ctx && typeof ctx === 'object' && ctx.paymentPayload && typeof ctx.paymentPayload === 'object') {
      payloadReservations.set(ctx.paymentPayload, targetId);
    }
    const record = reservationsById.get(targetId) ?? pendingNonSettlement.get(targetId) ?? null;
    if (record) {
      const signedAt = monotonicNow();
      const effectiveHoldTtlMs = holdTtlById.get(targetId) ?? holdTtlMs;
      const fromSignedAtRaw = signedAt + effectiveHoldTtlMs;
      const fromSignedAt = Number.isSafeInteger(fromSignedAtRaw) ? fromSignedAtRaw : Number.MAX_SAFE_INTEGER;
      const payloadExpiryMs = extractSignedExpiryMs(ctx?.paymentPayload);
      const newExpiresAt = Math.max(record.authorizationExpiresAt, fromSignedAt, payloadExpiryMs);
      if (newExpiresAt > record.authorizationExpiresAt) {
        raiseAuthorizationExpiry(record, newExpiresAt);
        await budget.extendHold(targetId, newExpiresAt, { now: monotonicNow });
      }
    }
    return { bound: true, reservationId: targetId };
  }

  /**
   * Handles both real @x402/core `PaymentResponseContext`
   * (`{ paymentPayload, requirements, settleResponse?, paymentRequired?, error? }`)
   * and direct standalone `{ paymentId?, reservationId?, status: number, actualAmount? }`.
   *
   * A server-reported failure never refunds the budget by itself: the signed authorization has
   * already left the client and stays settleable until it expires.
   */
  async function onPaymentResponse(ctx = {}) {
    const targetId = findReservationId(ctx);
    if (!targetId) return { settled: false, action: 'NO_ACTIVE_RESERVATION' };

    const record = unregisterActiveReservation(targetId) ?? pendingNonSettlement.get(targetId) ?? null;

    let shouldCommit;
    if (typeof ctx.status === 'number') {
      shouldCommit = ctx.status >= 200 && ctx.status < 300;
    } else {
      const explicitSuccess = ctx.settleResponse?.success === true && !ctx.error && !ctx.paymentRequired;
      const explicitFailure =
        ctx.settleResponse?.success === false || Boolean(ctx.error) || Boolean(ctx.paymentRequired);
      // Fail-closed: commit on success or ambiguous outcome; explicit failure keeps the hold (below).
      shouldCommit = explicitSuccess || !explicitFailure;
    }

    if (shouldCommit) {
      pendingNonSettlement.delete(targetId);
      createdReservations.delete(targetId);
      holdTtlById.delete(targetId);
      if (ctx.paymentPayload && typeof ctx.paymentPayload === 'object') {
        payloadReservations.delete(ctx.paymentPayload);
      }
      try {
        const res = await budget.commit(targetId, { actualAmount: ctx.actualAmount, now: monotonicNow });
        recordAudit('COMMITTED', {
          reservationId: targetId,
          status: ctx.status ?? (ctx.settleResponse?.success === true ? 'SETTLED' : 'COMMITTED_FAIL_CLOSED'),
          committedAmount: res.committedAmount.toString(10),
        });
        return { settled: true, action: 'COMMITTED', ...res };
      } catch (err) {
        if (err instanceof GateError && (err.code === 'RESERVATION_EXPIRED' || err.code === 'INVALID_RESERVATION')) {
          recordAudit('COMMITTED_ON_EXPIRY', {
            reservationId: targetId,
            committedAmount: record ? record.amount.toString(10) : '0',
          });
          return {
            settled: true,
            action: 'COMMITTED_ON_EXPIRY',
            committedAmount: record ? record.amount : 0n,
          };
        }
        throw err;
      }
    }

    if (!record) return { settled: false, action: 'NO_ACTIVE_RESERVATION' };

    // Track before any await so no concurrent hook can refund the hold while the verifier runs.
    trackPendingNonSettlement(record);

    // Check expiry BEFORE verifying: a proof evaluated pre-expiry could go stale while it resolves.
    if (monotonicNow() >= record.authorizationExpiresAt && (await isProvenUnsettled(ctx, record))) {
      const res = await releaseProvenHold(record);
      if (!res) return { settled: false, action: 'NO_ACTIVE_RESERVATION' };
      return { settled: false, action: 'ROLLED_BACK_PROVEN_UNSETTLED', ...res };
    }

    recordAudit('HELD_UNTIL_EXPIRY', {
      reservationId: targetId,
      authorizationExpiresAt: record.authorizationExpiresAt,
      status: ctx.status ?? (ctx.error ? String(ctx.error) : 'SETTLE_FAILED'),
    });
    return {
      settled: false,
      action: 'HELD_UNTIL_EXPIRY',
      heldAmount: record.amount,
      authorizationExpiresAt: record.authorizationExpiresAt,
    };
  }

  /**
   * Release a held budget reservation once its signed authorization has expired AND
   * `verifyNonSettlementProof` confirms it never settled. Single-use per reservation. Without this
   * call the expired hold stays charged to `spent24h` for the full rolling window.
   *
   * Optional `validBeforeMs` enforces `now >= max(authorizationExpiresAt, validBeforeMs)` and
   * monotonically raises the stored expiry so slow signing cannot allow premature release.
   */
  async function confirmNonSettlement({ reservationId, proof, validBeforeMs } = {}) {
    if (validBeforeMs !== undefined && (!Number.isSafeInteger(validBeforeMs) || validBeforeMs < 0)) {
      throw new GateError('INVALID_EXPIRY', 'validBeforeMs must be a non-negative safe integer (ms)');
    }
    const notFound = { released: false, action: 'NO_ACTIVE_RESERVATION', releasedAmount: 0n };
    let record = pendingNonSettlement.get(reservationId) ?? reservationsById.get(reservationId);
    if (!record) return notFound;

    if (validBeforeMs !== undefined && validBeforeMs > record.authorizationExpiresAt) {
      record = raiseAuthorizationExpiry(record, validBeforeMs);
      await budget.extendHold(reservationId, validBeforeMs, { now: monotonicNow });
    }

    if (monotonicNow() < record.authorizationExpiresAt) {
      throw new GateError('AUTHORIZATION_NOT_EXPIRED', 'cannot release budget before authorization expiry');
    }
    if (!(await isProvenUnsettled({ reservationId, proof, record }, record))) {
      throw new GateError(
        'NON_SETTLEMENT_UNPROVEN',
        'explicit non-settlement proof is required to release held budget',
      );
    }

    const res = await releaseProvenHold(record);
    return res ? { released: true, action: 'ROLLED_BACK_PROVEN_UNSETTLED', ...res } : notFound;
  }

  /**
   * Handles both real @x402/core `PaymentCreationFailureContext`
   * (`{ paymentRequired, selectedRequirements, error }`) and standalone `{ paymentId?, reservationId?, error? }`.
   * Rolls back immediately only if no signed authorization has been created yet.
   */
  async function onPaymentCreationFailure(ctx = {}) {
    const targetId = findReservationId(ctx);
    if (!targetId) return { releasedAmount: 0n };
    const pending = pendingNonSettlement.get(targetId);
    if (pending) {
      // A payment response was already seen, so the authorization did leave the client: keep the hold.
      return {
        action: 'HELD_UNTIL_EXPIRY',
        releasedAmount: 0n,
        heldAmount: pending.amount,
        authorizationExpiresAt: pending.authorizationExpiresAt,
      };
    }
    if (createdReservations.has(targetId)) {
      // onAfterPaymentCreation already observed a signed paymentPayload: keep the hold.
      const createdRecord = unregisterActiveReservation(targetId);
      if (!createdRecord) return { releasedAmount: 0n };
      trackPendingNonSettlement(createdRecord);
      recordAudit('HELD_UNTIL_EXPIRY', {
        reservationId: targetId,
        authorizationExpiresAt: createdRecord.authorizationExpiresAt,
        status: ctx.error ? String(ctx.error) : 'POST_SIGN_CREATION_FAILURE',
      });
      return {
        action: 'HELD_UNTIL_EXPIRY',
        releasedAmount: 0n,
        heldAmount: createdRecord.amount,
        authorizationExpiresAt: createdRecord.authorizationExpiresAt,
      };
    }
    unregisterActiveReservation(targetId);
    holdTtlById.delete(targetId);
    const res = await budget.rollback(targetId, { now: monotonicNow });
    recordAudit('ROLLED_BACK', {
      reservationId: targetId,
      reason: ctx.error ? String(ctx.error) : 'PAYMENT_CREATION_FAILURE',
      releasedAmount: res.releasedAmount.toString(10),
    });
    return { action: 'ROLLED_BACK', ...res };
  }

  function attachToX402Client(client) {
    if (!client || typeof client.onBeforePaymentCreation !== 'function') {
      throw new GateError('INVALID_CLIENT', 'client must expose onBeforePaymentCreation');
    }
    client.onBeforePaymentCreation(beforePayment);
    if (typeof client.onAfterPaymentCreation === 'function') {
      client.onAfterPaymentCreation((ctx) => onAfterPaymentCreation(ctx ?? {}));
    }
    if (typeof client.onPaymentCreationFailure === 'function') {
      client.onPaymentCreationFailure((ctx) => onPaymentCreationFailure(ctx ?? {}));
    }
    if (typeof client.onPaymentResponse === 'function') {
      client.onPaymentResponse((ctx) => onPaymentResponse(ctx ?? {}));
    }
    return client;
  }

  return Object.freeze({
    beforePayment,
    issueApproval,
    onAfterPaymentCreation,
    onPaymentResponse,
    onPaymentCreationFailure,
    confirmNonSettlement,
    attachToX402Client,
    getBudgetSnapshot: ({ account = 'default', network, asset }) =>
      budget.snapshot({ account, network, asset: normalizeAddress(asset), now: monotonicNow }),
    getAuditLog: () => Object.freeze([...auditEvents]),
  });
}
