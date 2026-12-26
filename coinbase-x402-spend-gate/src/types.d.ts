export interface X402ResourceInfo {
  url: string;
  description?: string;
  mimeType?: string;
  [key: string]: unknown;
}

export interface X402PaymentRequirements {
  scheme?: string;
  network: string;
  asset: string;
  payTo: string;
  amount?: string | bigint | number;
  maxAmountRequired?: string | bigint | number;
  resource?: string | X402ResourceInfo;
  maxTimeoutSeconds?: number;
  extra?: Record<string, unknown> | null;
}

export interface X402PaymentRequired {
  x402Version?: number;
  resource?: string | X402ResourceInfo;
  accepts?: X402PaymentRequirements[];
  [key: string]: unknown;
}

export interface X402PaymentPayload {
  x402Version?: number;
  scheme?: string;
  network?: string;
  payload?: unknown;
  [key: string]: unknown;
}

export interface X402SettleResponse {
  success: boolean;
  transaction?: string;
  network?: string;
  payer?: string;
  errorReason?: string;
  [key: string]: unknown;
}

export interface ApprovalReceipt {
  readonly confirmationId: string;
  readonly requestDigest: string;
  readonly expiresAt: number;
  readonly mac: string;
}

export interface BeforePaymentContext {
  paymentRequired?: X402PaymentRequired;
  selectedRequirements: X402PaymentRequirements;
  account?: string;
  paymentId?: string;
  approvalReceipt?: ApprovalReceipt | null;
  __reservationId?: string;
}

export interface X402PaymentCreatedContext extends BeforePaymentContext {
  paymentPayload: X402PaymentPayload;
}

export interface X402PaymentCreationFailureContext {
  paymentRequired?: X402PaymentRequired;
  selectedRequirements?: X402PaymentRequirements;
  account?: string;
  paymentId?: string;
  reservationId?: string;
  __reservationId?: string;
  error?: unknown;
}

export interface X402PaymentResponseContext {
  paymentPayload?: X402PaymentPayload;
  requirements?: X402PaymentRequirements;
  selectedRequirements?: X402PaymentRequirements;
  settleResponse?: X402SettleResponse;
  paymentRequired?: X402PaymentRequired;
  error?: unknown;
  account?: string;
  paymentId?: string;
  reservationId?: string;
  __reservationId?: string;
  status?: number;
  actualAmount?: bigint | string | number;
}

export type BeforePaymentResult = void | Readonly<{ abort: true; reason: string }>;

export interface BudgetSnapshot {
  readonly cap: bigint;
  readonly spent24h: bigint;
  readonly held: bigint;
  readonly available: bigint;
}

export interface AuditEvent {
  readonly event: string;
  readonly timestamp: number;
  readonly [key: string]: unknown;
}

/** Reservation details passed to `verifyNonSettlementProof`. */
export interface HeldReservationRecord {
  readonly reservationId: string;
  readonly paymentId: string | null;
  readonly requestDigest: string;
  readonly account: string;
  readonly network: string;
  readonly asset: string;
  readonly amount: bigint;
  /**
   * Hold expiry (ms): starts at reservation time + max(holdTtlMs, maxTimeoutSeconds * 1000),
   * and monotonically extends on `onAfterPaymentCreation` (covering signing latency and signed
   * `payload.authorization.validBefore` / `deadline`) or `confirmNonSettlement({ validBeforeMs })`.
   */
  readonly authorizationExpiresAt: number;
}

export interface NonSettlementClaim {
  reservationId: string;
  proof?: unknown;
  record: HeldReservationRecord;
}

export type NonSettlementVerifier = (
  context: X402PaymentResponseContext | NonSettlementClaim,
  record: HeldReservationRecord,
) => boolean | Promise<boolean>;

export type PaymentResponseAction =
  | 'COMMITTED'
  | 'COMMITTED_ON_EXPIRY'
  | 'HELD_UNTIL_EXPIRY'
  | 'ROLLED_BACK_PROVEN_UNSETTLED'
  | 'NO_ACTIVE_RESERVATION';

export interface PaymentResponseResult {
  settled: boolean;
  action: PaymentResponseAction;
  committedAmount?: bigint;
  releasedAmount?: bigint;
  available?: bigint;
  /** Set with `HELD_UNTIL_EXPIRY`: amount still charged against the 24h cap. */
  heldAmount?: bigint;
  /** Set with `HELD_UNTIL_EXPIRY`: earliest time (ms) `confirmNonSettlement` can succeed. */
  authorizationExpiresAt?: number;
}

export interface PaymentCreationFailureResult {
  /** Absent when no matching reservation exists. */
  action?: 'ROLLED_BACK' | 'HELD_UNTIL_EXPIRY';
  releasedAmount: bigint;
  available?: bigint;
  heldAmount?: bigint;
  authorizationExpiresAt?: number;
}

export interface ConfirmNonSettlementResult {
  released: boolean;
  action: 'ROLLED_BACK_PROVEN_UNSETTLED' | 'NO_ACTIVE_RESERVATION';
  releasedAmount: bigint;
  available?: bigint;
}

export interface BeforePaymentGateConfig {
  rolling24hCap: bigint | string | number;
  perPaymentMaxAmount?: bigint | string | number;
  autoApproveBelowAmount?: bigint | string | number;
  allowedNetworks?: Iterable<string> | null;
  allowedAssets?: Iterable<string> | null;
  allowedPayTo?: Iterable<string> | null;
  domain?: string;
  receiptTtlMs?: number;
  holdTtlMs?: number;
  windowMs?: number;
  now?: () => number;
  resolveReceipt?: (
    context: BeforePaymentContext,
    requestDigest: string,
  ) => ApprovalReceipt | null | Promise<ApprovalReceipt | null>;
  /**
   * Independently proves that an expired authorization never settled (e.g. unused on-chain
   * authorization state at a finalized block past the signed `validBefore`). Must never rely on the
   * resource server's own claim. Consulted only at/after `authorizationExpiresAt`; anything other
   * than `true` keeps the budget charged. Default `null`: held budget is never released early.
   */
  verifyNonSettlementProof?: NonSettlementVerifier | null;
  onAuditEvent?: (event: AuditEvent) => void;
}

export interface X402ClientLike {
  onBeforePaymentCreation(
    hook: (context: BeforePaymentContext) => Promise<BeforePaymentResult>,
  ): unknown;
  onAfterPaymentCreation?: (hook: (context: X402PaymentCreatedContext) => Promise<unknown>) => unknown;
  onPaymentCreationFailure?: (
    hook: (context: X402PaymentCreationFailureContext) => Promise<unknown>,
  ) => unknown;
  onPaymentResponse?: (hook: (context: X402PaymentResponseContext) => Promise<unknown>) => unknown;
}

export interface BeforePaymentGate {
  readonly beforePayment: (context: BeforePaymentContext) => Promise<BeforePaymentResult>;
  readonly issueApproval: (
    context: BeforePaymentContext,
    options?: { ttlMs?: number },
  ) => ApprovalReceipt;
  readonly onAfterPaymentCreation: (
    context: X402PaymentCreatedContext,
  ) => Promise<{ bound: boolean; reservationId: string | null }>;
  readonly onPaymentResponse: (
    params: X402PaymentResponseContext,
  ) => Promise<PaymentResponseResult>;
  readonly onPaymentCreationFailure: (
    params: X402PaymentCreationFailureContext,
  ) => Promise<PaymentCreationFailureResult>;
  /**
   * Single-use release of a held reservation at/after `max(authorizationExpiresAt, validBeforeMs)`.
   * Rejects with `AUTHORIZATION_NOT_EXPIRED` before expiry, `INVALID_EXPIRY` on malformed
   * `validBeforeMs`, and `NON_SETTLEMENT_UNPROVEN` without a valid proof.
   */
  readonly confirmNonSettlement: (params: {
    reservationId: string;
    proof?: unknown;
    validBeforeMs?: number;
  }) => Promise<ConfirmNonSettlementResult>;
  readonly attachToX402Client: <T extends X402ClientLike>(client: T) => T;
  readonly getBudgetSnapshot: (params: {
    account?: string;
    network: string;
    asset: string;
  }) => BudgetSnapshot;
  readonly getAuditLog: () => readonly AuditEvent[];
}

export const DEFAULT_DOMAIN: string;
export const ROLLING_WINDOW_MS: number;
export const DEFAULT_RECEIPT_TTL_MS: number;
export const DEFAULT_HOLD_TTL_MS: number;

export class GateError extends Error {
  readonly code: string;
  constructor(code: string, message: string);
}

export function canonicalizeValue(input: unknown): string;
export function parseAmountBigInt(raw: unknown, label?: string): bigint;
export function computePaymentDigest(context: BeforePaymentContext, domain?: string): string;
export function createX402BeforePaymentGate(config: BeforePaymentGateConfig): BeforePaymentGate;
