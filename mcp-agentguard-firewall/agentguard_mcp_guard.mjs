// SPDX-License-Identifier: MIT
/**
 * AgentGuard MCP Pre-Signing Firewall (Drop-In mcp-agentguard-firewall).
 *
 * Zero-dependency Node ESM middleware (`node:crypto` only) that enforces
 * fail-closed pre-signing policy checks on Model Context Protocol (MCP)
 * wallet tool calls before any signer or bundler receives a transaction or
 * payment voucher.
 *
 * Mirrors the on-chain invariants of:
 *   - ERC-AgentGuard (`IAgentGuardHook` 0x15666e5c, `IAgentFragmentExecutor` 0x8f219d79)
 *   - PQ-x402-Channel (`IPqX402ChannelEscrow` 0x9478da10)
 *   - GlauxDefiSessionValidator target exclusions (`0xef0100`, EIP-3541 `0xef*`, EOAs, installed modules)
 */

import { createHash, createHmac, createPublicKey, generateKeyPairSync, sign, timingSafeEqual, verify } from "node:crypto";

export const INTERFACE_IDS = Object.freeze({
  IAgentGuardHook: "0x15666e5c",
  IAgentFragmentExecutor: "0x8f219d79",
  IPqX402ChannelEscrow: "0x9478da10",
  IPqStealthProfile5564: "0x4aea6317",
  IERC7913Verifier: "0x024ad318",
  IQuorumVerifier: "0xcf61b5e4",
});

export const SELECTORS = Object.freeze({
  EMPTY_CALLDATA: "EMPTY_CALLDATA",
  ERC20_TRANSFER: "0xa9059cbb",
  ERC20_APPROVE: "0x095ea7b3",
  ERC20_TRANSFER_FROM: "0x23b872dd",
  ERC20_INCREASE_ALLOWANCE: "0x39509351",
  ERC20_DECREASE_ALLOWANCE: "0xa457c2d7",
  PERMIT2_APPROVE: "0x87517c45",
  PERMIT2_TRANSFER_FROM: "0x36c78516",
  PERMIT2_BATCH_TRANSFER_FROM: "0x0d58b1db",
  PERMIT2_PERMIT_SINGLE: "0x2b67b570",
  PERMIT2_PERMIT_BATCH: "0x2a2d80d1",
  EIP2612_PERMIT: "0xd505accf",
  DAI_PERMIT: "0x8fcbaf0c",
  ERC721_SET_APPROVAL_FOR_ALL: "0xa22cb465",
  MULTISEND: "0x8d80ff0a",
  MULTICALL: "0xac9650d8",
  MULTICALL_DEADLINE: "0x5ae401dc",
  MULTICALL3_AGGREGATE3: "0x82ad56cb",
  SAFE_EXEC_TRANSACTION: "0x6a761202",
  UNIVERSAL_ROUTER_EXECUTE: "0x3593564c",
  GENERIC_EXECUTE: "0xb61d27f6",
  ERC7579_EXECUTE: "0xe9ae5c53",
  ERC7579_EXECUTE_FROM_EXECUTOR: "0xd691c964",
});

export const ALLOWED_SIGNING_METHODS = Object.freeze([
  "eth_sendTransaction",
  "wallet_sendCalls",
  "x402_signVoucher",
]);

const ALLOWED_EVM_METHODS = new Set(["eth_sendTransaction", "wallet_sendCalls"]);
const ALLOWED_X402_METHODS = new Set(["x402_signVoucher"]);

export const NATIVE_ASSET = "0x0000000000000000000000000000000000000000";
export const EIP7702_DELEGATION_PREFIX = "0xef0100";
export const EIP3541_EF_PREFIX = "0xef";
export const UINT256_MAX = (1n << 256n) - 1n;
export const UINT160_MAX = (1n << 160n) - 1n;
export const UINT48_MAX = (1n << 48n) - 1n;
export const INFINITE_APPROVAL_THRESHOLD = 1n << 255n;
export const PERMIT2_INFINITE_APPROVAL_THRESHOLD = 1n << 159n;
export const DEFAULT_ROLLING_WINDOW_SECONDS = 86_400n;
export const DEFAULT_MAX_CLOCK_SKEW_SECONDS = 60n;

const KNOWN_BLIND_SIGNING_METHODS = new Set([
  "eth_sign",
  "personal_sign",
  "eth_ecsign",
  "wallet_sign",
  "wallet_signtypeddata",
  "eth_signuseroperation",
  "wallet_grantpermissions",
  "personal_sign_raw_hash",
  "raw_hash_sign",
  "sign_raw_digest",
  "eth_signtypeddata",
  "eth_signtypeddata_v1",
  "eth_signtypeddata_v3",
  "eth_signtypeddata_v4",
  "eth_signtypeddata_raw",
  "sign_typed_data",
  "eth_signraw",
]);

const BLIND_SIGN_FIELDS = new Set([
  "blindSign",
  "rawHash",
  "messageHash",
  "rawDigest",
  "personalSignMessage",
  "typedData",
  "hash",
  "digest",
  "message",
  "domain",
]);

const BANNED_OPAQUE_WRAPPER_SELECTORS = new Set([
  SELECTORS.MULTISEND,
  SELECTORS.MULTICALL,
  SELECTORS.MULTICALL_DEADLINE,
  SELECTORS.MULTICALL3_AGGREGATE3,
  SELECTORS.SAFE_EXEC_TRANSACTION,
  SELECTORS.UNIVERSAL_ROUTER_EXECUTE,
  SELECTORS.GENERIC_EXECUTE,
  SELECTORS.ERC7579_EXECUTE,
  SELECTORS.ERC7579_EXECUTE_FROM_EXECUTOR,
  SELECTORS.PERMIT2_BATCH_TRANSFER_FROM,
  SELECTORS.PERMIT2_PERMIT_SINGLE,
  SELECTORS.PERMIT2_PERMIT_BATCH,
]);

const COMMON_TOP_KEYS = new Set([
  "kind",
  "method",
  "fragmentId",
  "sessionRevision",
  "timestamp",
  "authProof",
]);

const SINGLE_CALL_KEYS = new Set([
  "target",
  "calldata",
  "data",
  "value",
  "erc20Action",
  "operation",
  "callType",
  "execMode",
  "mode",
  "delegateCall",
  "isDelegateCall",
  "targetCode",
  "targetIsEoa",
]);

const X402_VOUCHER_KEYS = new Set([
  "channelId",
  "cumulativeAmount",
  "nonce",
  "validUntil",
  "recipient",
  "resourceUrl",
  "epochId",
  "chainId",
  "token",
]);

const AUTH_PROOF_KEYS = new Set(["scheme", "hostNonce", "proof"]);

const HEX_ADDRESS_RE = /^0x[0-9a-fA-F]{40}$/;
const HEX_BYTES32_RE = /^0x[0-9a-fA-F]{64}$/;
const HEX_ED25519_SIG_RE = /^0x[0-9a-fA-F]{128}$/;
const HEX_DATA_RE = /^0x(?:[0-9a-fA-F]{2})*$/;
const HEX_SELECTOR_RE = /^0x[0-9a-fA-F]{8}$/;
const DEC_UINT_RE = /^(?:0|[1-9][0-9]*)$/;
const HEX_UINT_RE = /^0x[0-9a-fA-F]+$/;
const HOST_NONCE_RE = /^[A-Za-z0-9._:-]{1,128}$/;
// Max `${uint256_decimal(<=78)}:${hostNonce(<=128)}` = 207 chars; cap at 256 so valid 256-bit fragmentIds never brick state.
const MAX_AUTH_NONCE_KEY_LENGTH = 256;

function normalizeAddress(value) {
  if (typeof value !== "string" || !HEX_ADDRESS_RE.test(value)) {
    return null;
  }
  return value.toLowerCase();
}

function normalizeBytes32(value) {
  if (typeof value !== "string" || !HEX_BYTES32_RE.test(value)) {
    return null;
  }
  return value.toLowerCase();
}

function normalizeHexData(value) {
  if (value === undefined || value === null || value === "") {
    return "0x";
  }
  if (typeof value !== "string" || !HEX_DATA_RE.test(value)) {
    return null;
  }
  return value.toLowerCase();
}

function normalizeSelector(value) {
  if (value === "0x" || value === SELECTORS.EMPTY_CALLDATA) {
    return SELECTORS.EMPTY_CALLDATA;
  }
  if (typeof value !== "string" || !HEX_SELECTOR_RE.test(value)) {
    return null;
  }
  return value.toLowerCase();
}

function isPlainObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isZeroBytes32(hex) {
  return hex === "0x" + "0".repeat(64);
}

/**
 * Strictly parses non-negative integers into BigInt.
 * Rejects floating-point numbers, negative values, scientific notation, and non-numeric strings.
 */
export function parseExactUint(value) {
  if (typeof value === "bigint") {
    return value >= 0n ? value : null;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      return null;
    }
    return BigInt(value);
  }
  if (typeof value === "string") {
    const trimmed = value.trim();
    if (DEC_UINT_RE.test(trimmed)) {
      return BigInt(trimmed);
    }
    if (HEX_UINT_RE.test(trimmed)) {
      return BigInt(trimmed);
    }
    return null;
  }
  return null;
}

export function parseExactUint256(value) {
  const parsed = parseExactUint(value);
  if (parsed === null || parsed > UINT256_MAX) {
    return null;
  }
  return parsed;
}

export function computeFragmentKeyHash(rawKeyMaterial) {
  if (typeof rawKeyMaterial !== "string" || rawKeyMaterial.length === 0) {
    throw new TypeError("rawKeyMaterial must be a non-empty string");
  }
  const digest = createHash("sha256")
    .update("AGENTGUARD-FRAGMENT-KEY-V1:")
    .update(rawKeyMaterial)
    .digest("hex");
  return `0x${digest}`;
}

function padAddressWord(address) {
  const norm = normalizeAddress(address);
  if (!norm) {
    throw new TypeError(`Invalid EVM address: ${String(address)}`);
  }
  return norm.slice(2).padStart(64, "0");
}

function padUint256Word(amount) {
  const value = parseExactUint(amount);
  if (value === null || value > UINT256_MAX) {
    throw new TypeError(`Invalid uint256 value: ${String(amount)}`);
  }
  return value.toString(16).padStart(64, "0");
}

function padUint160Word(amount) {
  const value = parseExactUint(amount);
  if (value === null || value > UINT160_MAX) {
    throw new TypeError(`Invalid uint160 value: ${String(amount)}`);
  }
  return value.toString(16).padStart(64, "0");
}

function padUint48Word(amount) {
  const value = parseExactUint(amount);
  if (value === null || value > UINT48_MAX) {
    throw new TypeError(`Invalid uint48 value: ${String(amount)}`);
  }
  return value.toString(16).padStart(64, "0");
}

export function encodeErc20Transfer(to, amount) {
  return `${SELECTORS.ERC20_TRANSFER}${padAddressWord(to)}${padUint256Word(amount)}`;
}

export function encodeErc20Approve(spender, amount) {
  return `${SELECTORS.ERC20_APPROVE}${padAddressWord(spender)}${padUint256Word(amount)}`;
}

export function encodeErc20IncreaseAllowance(spender, amount) {
  return `${SELECTORS.ERC20_INCREASE_ALLOWANCE}${padAddressWord(spender)}${padUint256Word(amount)}`;
}

export function encodeErc20TransferFrom(from, to, amount) {
  return `${SELECTORS.ERC20_TRANSFER_FROM}${padAddressWord(from)}${padAddressWord(to)}${padUint256Word(amount)}`;
}

export function encodePermit2Approve(token, spender, amount, expiration) {
  return (
    `${SELECTORS.PERMIT2_APPROVE}` +
    `${padAddressWord(token)}` +
    `${padAddressWord(spender)}` +
    `${padUint160Word(amount)}` +
    `${padUint48Word(expiration)}`
  );
}

function decodeWordAddress(wordHex) {
  if (wordHex.slice(0, 24) !== "0".repeat(24)) {
    return null;
  }
  return `0x${wordHex.slice(24)}`.toLowerCase();
}

function decodeWordUint160(wordHex) {
  if (wordHex.slice(0, 24) !== "0".repeat(24)) {
    return null;
  }
  return BigInt(`0x${wordHex.slice(24)}`);
}

function decodeWordUint48(wordHex) {
  if (wordHex.slice(0, 52) !== "0".repeat(52)) {
    return null;
  }
  return BigInt(`0x${wordHex.slice(52)}`);
}

function decodeWordUint8(wordHex) {
  if (wordHex.slice(0, 62) !== "0".repeat(62)) {
    return null;
  }
  return BigInt(`0x${wordHex.slice(62)}`);
}

function decodeWordBool(wordHex) {
  if (wordHex.slice(0, 62) !== "0".repeat(62)) {
    return null;
  }
  const lowByte = wordHex.slice(62);
  if (lowByte === "00") {
    return false;
  }
  if (lowByte === "01") {
    return true;
  }
  return null;
}

function decodeErc20Calldata(calldata) {
  if (calldata === "0x") {
    return { kind: "empty", selector: SELECTORS.EMPTY_CALLDATA };
  }
  if (calldata.length < 10) {
    return { kind: "malformed_short", selector: null };
  }
  const selector = calldata.slice(0, 10);
  const body = calldata.slice(10);

  if (BANNED_OPAQUE_WRAPPER_SELECTORS.has(selector)) {
    return { kind: "banned_wrapper", selector };
  }

  if (selector === SELECTORS.ERC20_TRANSFER) {
    if (body.length !== 128) {
      return { kind: "malformed", selector };
    }
    const to = decodeWordAddress(body.slice(0, 64));
    if (!to) {
      return { kind: "malformed", selector };
    }
    const amount = BigInt(`0x${body.slice(64, 128)}`);
    return { kind: "transfer", selector, to, amount };
  }

  if (selector === SELECTORS.ERC20_APPROVE) {
    if (body.length !== 128) {
      return { kind: "malformed", selector };
    }
    const spender = decodeWordAddress(body.slice(0, 64));
    if (!spender) {
      return { kind: "malformed", selector };
    }
    const amount = BigInt(`0x${body.slice(64, 128)}`);
    return { kind: "approve", selector, spender, amount };
  }

  if (selector === SELECTORS.ERC20_INCREASE_ALLOWANCE) {
    if (body.length !== 128) {
      return { kind: "malformed", selector };
    }
    const spender = decodeWordAddress(body.slice(0, 64));
    if (!spender) {
      return { kind: "malformed", selector };
    }
    const amount = BigInt(`0x${body.slice(64, 128)}`);
    return { kind: "increaseAllowance", selector, spender, amount };
  }

  if (selector === SELECTORS.ERC20_DECREASE_ALLOWANCE) {
    if (body.length !== 128) {
      return { kind: "malformed", selector };
    }
    const spender = decodeWordAddress(body.slice(0, 64));
    if (!spender) {
      return { kind: "malformed", selector };
    }
    const amount = BigInt(`0x${body.slice(64, 128)}`);
    return { kind: "decreaseAllowance", selector, spender, amount };
  }

  if (selector === SELECTORS.ERC20_TRANSFER_FROM) {
    if (body.length !== 192) {
      return { kind: "malformed", selector };
    }
    const from = decodeWordAddress(body.slice(0, 64));
    const to = decodeWordAddress(body.slice(64, 128));
    if (!from || !to) {
      return { kind: "malformed", selector };
    }
    const amount = BigInt(`0x${body.slice(128, 192)}`);
    return { kind: "transferFrom", selector, from, to, amount };
  }

  if (selector === SELECTORS.PERMIT2_APPROVE) {
    if (body.length !== 256) {
      return { kind: "malformed", selector };
    }
    const token = decodeWordAddress(body.slice(0, 64));
    const spender = decodeWordAddress(body.slice(64, 128));
    const amount = decodeWordUint160(body.slice(128, 192));
    const expiration = decodeWordUint48(body.slice(192, 256));
    if (!token || !spender || amount === null || expiration === null) {
      return { kind: "malformed", selector };
    }
    return { kind: "permit2Approve", selector, token, spender, amount, expiration };
  }

  if (selector === SELECTORS.PERMIT2_TRANSFER_FROM) {
    if (body.length !== 256) {
      return { kind: "malformed", selector };
    }
    const from = decodeWordAddress(body.slice(0, 64));
    const to = decodeWordAddress(body.slice(64, 128));
    const amount = decodeWordUint160(body.slice(128, 192));
    const token = decodeWordAddress(body.slice(192, 256));
    if (!from || !to || amount === null || !token) {
      return { kind: "malformed", selector };
    }
    return { kind: "permit2TransferFrom", selector, from, to, amount, token };
  }

  if (selector === SELECTORS.EIP2612_PERMIT) {
    if (body.length !== 448) {
      return { kind: "malformed", selector };
    }
    const owner = decodeWordAddress(body.slice(0, 64));
    const spender = decodeWordAddress(body.slice(64, 128));
    const amount = BigInt(`0x${body.slice(128, 192)}`);
    const deadline = BigInt(`0x${body.slice(192, 256)}`);
    const v = decodeWordUint8(body.slice(256, 320));
    if (!owner || !spender || v === null) {
      return { kind: "malformed", selector };
    }
    return { kind: "eip2612Permit", selector, owner, spender, amount, deadline };
  }

  if (selector === SELECTORS.DAI_PERMIT) {
    if (body.length !== 512) {
      return { kind: "malformed", selector };
    }
    const holder = decodeWordAddress(body.slice(0, 64));
    const spender = decodeWordAddress(body.slice(64, 128));
    const allowed = decodeWordBool(body.slice(256, 320));
    if (!holder || !spender || allowed === null) {
      return { kind: "malformed", selector };
    }
    return { kind: "daiPermit", selector, holder, spender, allowed };
  }

  if (selector === SELECTORS.ERC721_SET_APPROVAL_FOR_ALL) {
    if (body.length !== 128) {
      return { kind: "malformed", selector };
    }
    const operator = decodeWordAddress(body.slice(0, 64));
    const approved = decodeWordBool(body.slice(64, 128));
    if (!operator || approved === null) {
      return { kind: "malformed", selector };
    }
    return { kind: "setApprovalForAll", selector, operator, approved };
  }

  return { kind: "other", selector };
}

function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) {
    return false;
  }
  const bufA = Buffer.from(a, "utf8");
  const bufB = Buffer.from(b, "utf8");
  if (bufA.length !== bufB.length) {
    return false;
  }
  return timingSafeEqual(bufA, bufB);
}

function canonicalStringify(value) {
  if (value === null || value === undefined) {
    return "null";
  }
  if (typeof value === "bigint") {
    return JSON.stringify(value.toString(10));
  }
  if (typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalStringify(item)).join(",")}]`;
  }
  const keys = Object.keys(value).sort();
  const pairs = [];
  for (const k of keys) {
    if (value[k] !== undefined) {
      pairs.push(`${JSON.stringify(k)}:${canonicalStringify(value[k])}`);
    }
  }
  return `{${pairs.join(",")}}`;
}

function normalizeValueForDigest(value) {
  if (value === null || value === undefined) {
    return value;
  }
  if (typeof value === "bigint") {
    return value.toString(10);
  }
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? BigInt(value).toString(10) : value;
  }
  if (typeof value === "string") {
    if (HEX_ADDRESS_RE.test(value) || HEX_BYTES32_RE.test(value) || HEX_DATA_RE.test(value)) {
      return value.toLowerCase();
    }
    return value;
  }
  if (Array.isArray(value)) {
    return value.map(normalizeValueForDigest);
  }
  if (isPlainObject(value)) {
    const out = {};
    for (const k of Object.keys(value).sort()) {
      if (value[k] !== undefined) {
        out[k] = normalizeValueForDigest(value[k]);
      }
    }
    return out;
  }
  return String(value);
}

/**
 * Computes the canonical SHA-256 request digest over all request fields EXCEPT `authProof`.
 * Binds both the fragment Proof-of-Possession signature and the decision `auditDigest`
 * to the exact signing payload.
 */
export function computeRequestDigest(req) {
  if (!isPlainObject(req)) {
    return `0x${createHash("sha256").update("AGENTGUARD-MCP-REQ-V1:INVALID").digest("hex")}`;
  }
  const stripped = {};
  for (const k of Object.keys(req).sort()) {
    if (k !== "authProof" && req[k] !== undefined) {
      stripped[k] = normalizeValueForDigest(req[k]);
    }
  }
  return `0x${createHash("sha256")
    .update("AGENTGUARD-MCP-REQ-V1:")
    .update(canonicalStringify(stripped))
    .digest("hex")}`;
}

function buildAuthProofMessage({ fragmentId, sessionRevision, hostNonce, requestDigest }) {
  return (
    "AGENTGUARD-FRAGMENT-POP-V1:" +
    canonicalStringify({
      fragmentId: fragmentId.toString(10),
      hostNonce,
      requestDigest,
      sessionRevision: sessionRevision.toString(10),
    })
  );
}

/**
 * Host/signer-boundary helper to create a cryptographic Proof-of-Possession (`authProof`)
 * over `(fragmentId, sessionRevision, hostNonce, requestDigest)`.
 *
 * Supports `scheme: "ed25519"` (asymmetric Ed25519 signature verified against policy `authPublicKey`)
 * and `scheme: "hmac-sha256"` (HMAC-SHA256 MAC verified against host-side policy `authMacKey`).
 */
export function createFragmentAuthProof({
  scheme,
  key,
  fragmentId,
  sessionRevision,
  hostNonce,
  req,
  requestDigest,
}) {
  const fid = parseExactUint256(fragmentId ?? req?.fragmentId);
  const rev = parseExactUint256(sessionRevision ?? req?.sessionRevision);
  if (fid === null || rev === null) {
    throw new TypeError("Valid fragmentId and sessionRevision are required");
  }
  if (typeof hostNonce !== "string" || !HOST_NONCE_RE.test(hostNonce)) {
    throw new TypeError("hostNonce must match /^[A-Za-z0-9._:-]{1,128}$/");
  }
  const digest = requestDigest ? normalizeBytes32(requestDigest) : computeRequestDigest(req);
  if (!digest) {
    throw new TypeError("Invalid requestDigest");
  }
  const msg = buildAuthProofMessage({
    fragmentId: fid,
    sessionRevision: rev,
    hostNonce,
    requestDigest: digest,
  });

  if (scheme === "ed25519") {
    const sigHex = sign(null, Buffer.from(msg, "utf8"), key).toString("hex");
    return { scheme: "ed25519", hostNonce, proof: `0x${sigHex}` };
  }
  if (scheme === "hmac-sha256") {
    if ((typeof key !== "string" || key.length === 0) && !Buffer.isBuffer(key)) {
      throw new TypeError("hmac-sha256 key must be a non-empty string or Buffer");
    }
    const macHex = createHmac("sha256", key).update(msg).digest("hex");
    return { scheme: "hmac-sha256", hostNonce, proof: `0x${macHex}` };
  }
  throw new TypeError(`Unsupported authProof scheme: ${String(scheme)}`);
}

function computeAuditDigest(payload) {
  return `0x${createHash("sha256")
    .update("AGENTGUARD-MCP-AUDIT-V1:")
    .update(canonicalStringify(payload))
    .digest("hex")}`;
}

function normalizeSpendLogKey(rawKey) {
  if (typeof rawKey !== "string") {
    return null;
  }
  const colonIdx = rawKey.indexOf(":");
  if (colonIdx <= 0 || rawKey.indexOf(":", colonIdx + 1) !== -1) {
    return null;
  }
  const fid = parseExactUint256(rawKey.slice(0, colonIdx));
  const addr = normalizeAddress(rawKey.slice(colonIdx + 1));
  if (fid === null || fid === 0n || !addr) {
    return null;
  }
  return `${fid.toString(10)}:${addr}`;
}

/**
 * Build (or rehydrate) firewall state.
 *
 * Throws TypeError on any malformed field that is present: silently dropping an unreadable spend
 * entry, revocation, nonce, or channel would erase recorded limits and fail open.
 */
export function createInitialState(initial = {}) {
  const requireUint = (value, label) => {
    const parsed = parseExactUint256(value);
    if (parsed === null) {
      throw new TypeError(`Invalid initial state: ${label}`);
    }
    return parsed;
  };
  const optionalUint = (value, label) =>
    value === undefined ? undefined : requireUint(value, label);
  const requireThat = (cond, label) => {
    if (!cond) {
      throw new TypeError(`Invalid initial state: ${label}`);
    }
  };

  requireThat(isPlainObject(initial), "state");
  requireThat(
    initial.quarantined === undefined || typeof initial.quarantined === "boolean",
    "quarantined",
  );
  requireThat(
    initial.globalFrozen === undefined || typeof initial.globalFrozen === "boolean",
    "globalFrozen",
  );

  const spendLog = {};
  if (initial.spendLog !== undefined) {
    requireThat(isPlainObject(initial.spendLog), "spendLog");
    for (const [key, entries] of Object.entries(initial.spendLog)) {
      const normKey = normalizeSpendLogKey(key);
      requireThat(normKey && Array.isArray(entries), "spendLog bucket");
      const bucket = spendLog[normKey] ?? [];
      for (const entry of entries) {
        requireThat(isPlainObject(entry), "spendLog entry");
        bucket.push({
          timestamp: requireUint(entry.timestamp, "spendLog timestamp"),
          amount: requireUint(entry.amount, "spendLog amount"),
        });
      }
      spendLog[normKey] = bucket;
    }
  }

  const x402Channels = {};
  if (initial.x402Channels !== undefined) {
    requireThat(isPlainObject(initial.x402Channels), "x402Channels");
    for (const [cid, entry] of Object.entries(initial.x402Channels)) {
      const normCid = normalizeBytes32(cid);
      requireThat(
        normCid &&
          !isZeroBytes32(normCid) &&
          isPlainObject(entry) &&
          !Object.hasOwn(x402Channels, normCid),
        "x402Channels entry",
      );
      x402Channels[normCid] = {
        lastCumulativeAmount: requireUint(entry.lastCumulativeAmount, "lastCumulativeAmount"),
        lastNonce: requireUint(entry.lastNonce, "lastNonce"),
        lastTimestamp: optionalUint(entry.lastTimestamp, "x402Channels lastTimestamp"),
      };
    }
  }

  const revokedFragments = new Set();
  if (initial.revokedFragments !== undefined) {
    requireThat(
      Array.isArray(initial.revokedFragments) || initial.revokedFragments instanceof Set,
      "revokedFragments",
    );
    for (const fid of initial.revokedFragments) {
      revokedFragments.add(requireUint(fid, "revokedFragments entry").toString(10));
    }
  }

  const usedAuthNonces = new Set();
  if (initial.usedAuthNonces !== undefined) {
    requireThat(
      Array.isArray(initial.usedAuthNonces) || initial.usedAuthNonces instanceof Set,
      "usedAuthNonces",
    );
    for (const item of initial.usedAuthNonces) {
      requireThat(
        typeof item === "string" && item.length > 0 && item.length <= MAX_AUTH_NONCE_KEY_LENGTH,
        "usedAuthNonces entry",
      );
      usedAuthNonces.add(item);
    }
  }

  return {
    quarantined: initial.quarantined ?? false,
    globalFrozen: initial.globalFrozen ?? false,
    sessionRevision: optionalUint(initial.sessionRevision, "sessionRevision"),
    lastTimestamp: optionalUint(initial.lastTimestamp, "lastTimestamp"),
    revokedFragments: [...revokedFragments],
    usedAuthNonces: [...usedAuthNonces],
    spendLog,
    x402Channels,
  };
}

function validateAndCloneState(state) {
  if (!isPlainObject(state)) {
    return { error: "INVALID_STATE", safeState: null };
  }
  if (state.quarantined !== undefined && typeof state.quarantined !== "boolean") {
    return { error: "INVALID_STATE", safeState: null };
  }
  if (state.globalFrozen !== undefined && typeof state.globalFrozen !== "boolean") {
    return { error: "INVALID_STATE", safeState: null };
  }

  let sessionRevision;
  if (state.sessionRevision !== undefined) {
    sessionRevision = parseExactUint256(state.sessionRevision);
    if (sessionRevision === null) {
      return { error: "INVALID_STATE", safeState: null };
    }
  }

  let lastTimestamp;
  if (state.lastTimestamp !== undefined) {
    lastTimestamp = parseExactUint256(state.lastTimestamp);
    if (lastTimestamp === null) {
      return { error: "INVALID_STATE", safeState: null };
    }
  }

  const revokedSet = new Set();
  if (state.revokedFragments !== undefined) {
    if (!Array.isArray(state.revokedFragments) && !(state.revokedFragments instanceof Set)) {
      return { error: "INVALID_STATE", safeState: null };
    }
    for (const fid of state.revokedFragments) {
      const parsed = parseExactUint256(fid);
      if (parsed === null) {
        return { error: "INVALID_STATE", safeState: null };
      }
      revokedSet.add(parsed.toString(10));
    }
  }

  const usedNonces = new Set();
  if (state.usedAuthNonces !== undefined) {
    if (!Array.isArray(state.usedAuthNonces) && !(state.usedAuthNonces instanceof Set)) {
      return { error: "INVALID_STATE", safeState: null };
    }
    for (const item of state.usedAuthNonces) {
      if (typeof item !== "string" || item.length === 0 || item.length > MAX_AUTH_NONCE_KEY_LENGTH) {
        return { error: "INVALID_STATE", safeState: null };
      }
      usedNonces.add(item);
    }
  }

  const spendLog = {};
  if (state.spendLog !== undefined) {
    if (!isPlainObject(state.spendLog)) {
      return { error: "INVALID_STATE", safeState: null };
    }
    for (const [rawKey, entries] of Object.entries(state.spendLog)) {
      const normKey = normalizeSpendLogKey(rawKey);
      if (!normKey || !Array.isArray(entries) || Object.hasOwn(spendLog, normKey)) {
        return { error: "INVALID_STATE", safeState: null };
      }
      const clonedEntries = [];
      for (const entry of entries) {
        if (!isPlainObject(entry)) {
          return { error: "INVALID_STATE", safeState: null };
        }
        const ts = parseExactUint256(entry.timestamp);
        const amt = parseExactUint256(entry.amount);
        if (ts === null || amt === null) {
          return { error: "INVALID_STATE", safeState: null };
        }
        clonedEntries.push({ timestamp: ts, amount: amt });
      }
      spendLog[normKey] = clonedEntries;
    }
  }

  const x402Channels = {};
  if (state.x402Channels !== undefined) {
    if (!isPlainObject(state.x402Channels)) {
      return { error: "INVALID_STATE", safeState: null };
    }
    for (const [rawCid, entry] of Object.entries(state.x402Channels)) {
      const normCid = normalizeBytes32(rawCid);
      if (
        !normCid ||
        isZeroBytes32(normCid) ||
        !isPlainObject(entry) ||
        Object.hasOwn(x402Channels, normCid)
      ) {
        return { error: "INVALID_STATE", safeState: null };
      }
      const cum = parseExactUint256(entry.lastCumulativeAmount);
      const nonce = parseExactUint256(entry.lastNonce);
      let lastTs;
      if (entry.lastTimestamp !== undefined) {
        lastTs = parseExactUint256(entry.lastTimestamp);
        if (lastTs === null) {
          return { error: "INVALID_STATE", safeState: null };
        }
      }
      if (cum === null || nonce === null) {
        return { error: "INVALID_STATE", safeState: null };
      }
      x402Channels[normCid] = {
        lastCumulativeAmount: cum,
        lastNonce: nonce,
        lastTimestamp: lastTs,
      };
    }
  }

  return {
    safeState: {
      quarantined: Boolean(state.quarantined),
      globalFrozen: Boolean(state.globalFrozen),
      sessionRevision,
      lastTimestamp,
      revokedFragments: [...revokedSet],
      usedAuthNonces: [...usedNonces],
      spendLog,
      x402Channels,
    },
  };
}

function cloneState(state) {
  return {
    quarantined: state.quarantined,
    globalFrozen: state.globalFrozen,
    sessionRevision: state.sessionRevision,
    lastTimestamp: state.lastTimestamp,
    revokedFragments: [...state.revokedFragments],
    usedAuthNonces: [...state.usedAuthNonces],
    spendLog: Object.fromEntries(
      Object.entries(state.spendLog).map(([k, entries]) => [
        k,
        entries.map((e) => ({ timestamp: e.timestamp, amount: e.amount })),
      ]),
    ),
    x402Channels: Object.fromEntries(
      Object.entries(state.x402Channels).map(([k, ch]) => [
        k,
        {
          lastCumulativeAmount: ch.lastCumulativeAmount,
          lastNonce: ch.lastNonce,
          lastTimestamp: ch.lastTimestamp,
        },
      ]),
    ),
  };
}

export function serializeForJson(value) {
  if (typeof value === "bigint") {
    return value.toString(10);
  }
  if (Array.isArray(value)) {
    return value.map(serializeForJson);
  }
  if (value && typeof value === "object") {
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (v !== undefined) {
        out[k] = serializeForJson(v);
      }
    }
    return out;
  }
  return value;
}

function buildDecision(allowed, reason, updatedState, context = {}, evaluatedCalls = null) {
  const safeUpdatedState = allowed ? updatedState : null;
  const safeEvaluatedCalls = allowed && Array.isArray(evaluatedCalls) ? evaluatedCalls : null;
  const auditContext =
    safeEvaluatedCalls !== null ? { ...context, evaluatedCalls: safeEvaluatedCalls } : context;
  const auditDigest = computeAuditDigest({
    interfaces: INTERFACE_IDS,
    allowed,
    reason,
    context: auditContext,
  });
  return {
    allowed,
    reason,
    updatedState: safeUpdatedState,
    evaluatedCalls: safeEvaluatedCalls,
    auditDigest,
  };
}

function parseEd25519PublicKey(rawPubKey) {
  try {
    const keyObj = createPublicKey(rawPubKey);
    if (keyObj.asymmetricKeyType !== "ed25519") {
      return null;
    }
    const derHex = keyObj.export({ type: "spki", format: "der" }).toString("hex");
    return { keyObj, fingerprint: `ed25519:${derHex}` };
  } catch {
    return null;
  }
}

function collectFragments(policy) {
  const map = new Map();
  const keyHashToFragment = new Map();
  const authCredentialFingerprints = new Set();
  const rootKeyHash =
    policy.rootKeyHash !== undefined ? normalizeBytes32(policy.rootKeyHash) : null;

  if (policy.rootKeyHash !== undefined && (!rootKeyHash || isZeroBytes32(rootKeyHash))) {
    return { error: "INVALID_ROOT_KEY_HASH" };
  }

  const entries = Array.isArray(policy.fragments)
    ? policy.fragments
    : policy.fragments && typeof policy.fragments === "object"
      ? Object.entries(policy.fragments).map(([id, cfg]) => ({
          fragmentId: cfg && cfg.fragmentId !== undefined ? cfg.fragmentId : id,
          ...cfg,
        }))
      : null;

  if (!entries || entries.length === 0) {
    return { error: "MISSING_FRAGMENTS_POLICY" };
  }

  for (const rawFrag of entries) {
    if (!isPlainObject(rawFrag)) {
      return { error: "INVALID_FRAGMENT_ENTRY" };
    }
    const fid = parseExactUint256(rawFrag.fragmentId);
    if (fid === null) {
      return { error: "INVALID_FRAGMENT_ID" };
    }
    if (fid === 0n) {
      return { error: "ROOT_FRAGMENT_RESERVED" };
    }
    const fidKey = fid.toString(10);
    if (map.has(fidKey)) {
      return { error: "DUPLICATE_FRAGMENT_ID" };
    }

    const fkHash = normalizeBytes32(rawFrag.fragmentKeyHash);
    if (!fkHash || isZeroBytes32(fkHash)) {
      return { error: "INVALID_FRAGMENT_KEY_HASH" };
    }
    if (rootKeyHash && timingSafeHexEqual(fkHash, rootKeyHash)) {
      return { error: "FRAGMENT_KEY_EQUALS_ROOT" };
    }
    if (keyHashToFragment.has(fkHash)) {
      return { error: "DUPLICATE_FRAGMENT_KEY_HASH" };
    }
    keyHashToFragment.set(fkHash, fidKey);

    // Host-side cryptographic Proof-of-Possession verifier (Ed25519 public key and/or HMAC-SHA256 key).
    let authPublicKey = null;
    let authMacKey = null;
    if (rawFrag.authPublicKey !== undefined) {
      const parsedPub = parseEd25519PublicKey(rawFrag.authPublicKey);
      if (!parsedPub) {
        return { error: "INVALID_FRAGMENT_AUTH_KEY" };
      }
      if (authCredentialFingerprints.has(parsedPub.fingerprint)) {
        return { error: "DUPLICATE_FRAGMENT_AUTH_KEY" };
      }
      authCredentialFingerprints.add(parsedPub.fingerprint);
      authPublicKey = parsedPub.keyObj;
    }
    if (rawFrag.authMacKey !== undefined) {
      if (
        (typeof rawFrag.authMacKey !== "string" || rawFrag.authMacKey.length < 16) &&
        (!Buffer.isBuffer(rawFrag.authMacKey) || rawFrag.authMacKey.length < 16)
      ) {
        return { error: "INVALID_FRAGMENT_AUTH_KEY" };
      }
      const macFp = `hmac:${createHash("sha256").update(rawFrag.authMacKey).digest("hex")}`;
      if (authCredentialFingerprints.has(macFp)) {
        return { error: "DUPLICATE_FRAGMENT_AUTH_KEY" };
      }
      authCredentialFingerprints.add(macFp);
      authMacKey = rawFrag.authMacKey;
    }
    if (!authPublicKey && !authMacKey) {
      return { error: "MISSING_FRAGMENT_AUTH_KEY" };
    }

    if (rawFrag.revoked !== undefined && typeof rawFrag.revoked !== "boolean") {
      return { error: "INVALID_FRAGMENT_REVOKED_FLAG" };
    }

    const caps = new Map();
    if (rawFrag.assetCaps !== undefined) {
      if (!Array.isArray(rawFrag.assetCaps)) {
        return { error: "INVALID_ASSET_CAPS" };
      }
      for (const rawCap of rawFrag.assetCaps) {
        if (!isPlainObject(rawCap)) {
          return { error: "INVALID_ASSET_CAP_ENTRY" };
        }
        const asset = normalizeAddress(rawCap.asset);
        const perCallCap = parseExactUint256(rawCap.perCallCap);
        const periodCap = parseExactUint256(rawCap.periodCap);
        const windowSeconds =
          rawCap.windowSeconds !== undefined
            ? parseExactUint256(rawCap.windowSeconds)
            : DEFAULT_ROLLING_WINDOW_SECONDS;

        if (rawCap.decimals !== undefined) {
          const dec = parseExactUint(rawCap.decimals);
          if (dec === null || dec > 77n) {
            return { error: "INVALID_ASSET_CAP_DECIMALS" };
          }
        }

        if (
          !asset ||
          perCallCap === null ||
          periodCap === null ||
          windowSeconds === null ||
          windowSeconds === 0n ||
          perCallCap > periodCap
        ) {
          return { error: "INVALID_ASSET_CAP_BOUNDS" };
        }
        if (caps.has(asset)) {
          return { error: "DUPLICATE_ASSET_CAP" };
        }
        caps.set(asset, {
          asset,
          decimals: rawCap.decimals,
          symbol: rawCap.symbol,
          perCallCap,
          periodCap,
          windowSeconds,
        });
      }
    }

    let allowedTargets = null;
    if (rawFrag.allowedTargets !== undefined) {
      if (!Array.isArray(rawFrag.allowedTargets)) {
        return { error: "INVALID_ALLOWED_TARGETS" };
      }
      allowedTargets = new Set();
      for (const addr of rawFrag.allowedTargets) {
        const norm = normalizeAddress(addr);
        if (!norm || norm === NATIVE_ASSET) {
          return { error: "INVALID_ALLOWED_TARGET_ADDRESS" };
        }
        allowedTargets.add(norm);
      }
    }

    let allowedSelectors = null;
    if (rawFrag.allowedSelectors !== undefined) {
      if (!Array.isArray(rawFrag.allowedSelectors)) {
        return { error: "INVALID_ALLOWED_SELECTORS" };
      }
      allowedSelectors = new Set();
      for (const sel of rawFrag.allowedSelectors) {
        const norm = normalizeSelector(sel);
        if (!norm || BANNED_OPAQUE_WRAPPER_SELECTORS.has(norm)) {
          return { error: "INVALID_ALLOWED_SELECTOR" };
        }
        allowedSelectors.add(norm);
      }
    }

    const validUntil =
      rawFrag.validUntil !== undefined ? parseExactUint256(rawFrag.validUntil) : null;
    if (rawFrag.validUntil !== undefined && validUntil === null) {
      return { error: "INVALID_FRAGMENT_VALID_UNTIL" };
    }

    map.set(fidKey, {
      fragmentId: fid,
      fragmentKeyHash: fkHash,
      authPublicKey,
      authMacKey,
      assetCaps: caps,
      allowedTargets,
      allowedSelectors,
      validUntil,
      revoked: Boolean(rawFrag.revoked),
    });
  }

  return { fragments: map };
}

function collectTargetCodeMap(policy) {
  if (policy.targetCodeMap === undefined) {
    return { targetCodeMap: null };
  }
  if (!isPlainObject(policy.targetCodeMap)) {
    return { error: "INVALID_TARGET_CODE_MAP" };
  }
  const map = new Map();
  for (const [rawAddr, rawCode] of Object.entries(policy.targetCodeMap)) {
    const addr = normalizeAddress(rawAddr);
    if (!addr) {
      return { error: "INVALID_TARGET_CODE_ADDRESS" };
    }
    if (map.has(addr)) {
      return { error: "DUPLICATE_TARGET_CODE_ENTRY" };
    }
    if (typeof rawCode !== "string" || !HEX_DATA_RE.test(rawCode)) {
      return { error: "INVALID_TARGET_CODE" };
    }
    map.set(addr, rawCode.toLowerCase());
  }
  return { targetCodeMap: map };
}

function checkSpecialAndModuleExclusions(policy, normalizedAddr, prefix = "TARGET") {
  if (normalizedAddr === NATIVE_ASSET) {
    return `${prefix}_ZERO_ADDRESS`;
  }

  const forbiddenSpecial = [
    ["account", `${prefix}_IS_ACCOUNT`],
    ["entryPoint", `${prefix}_IS_ENTRYPOINT`],
    ["adapter", `${prefix}_IS_ADAPTER`],
    ["validator", `${prefix}_IS_VALIDATOR`],
  ];
  for (const [field, reason] of forbiddenSpecial) {
    if (policy[field] !== undefined) {
      const addr = normalizeAddress(policy[field]);
      if (!addr) {
        return `INVALID_POLICY_${field.toUpperCase()}`;
      }
      if (addr === normalizedAddr) {
        return reason;
      }
    }
  }

  if (policy.installedModules !== undefined) {
    if (!Array.isArray(policy.installedModules)) {
      return "INVALID_INSTALLED_MODULES";
    }
    for (const mod of policy.installedModules) {
      const norm = normalizeAddress(mod);
      if (!norm) {
        return "INVALID_INSTALLED_MODULE_ADDRESS";
      }
      if (norm === normalizedAddr) {
        return `${prefix}_IS_INSTALLED_MODULE`;
      }
    }
  }

  return null;
}

function checkBytecodePrefix(code) {
  if (code.startsWith(EIP7702_DELEGATION_PREFIX)) {
    return "TARGET_EIP7702_DELEGATED";
  }
  if (code.startsWith(EIP3541_EF_PREFIX)) {
    return "TARGET_EF_PREFIX_FORBIDDEN";
  }
  if (code === "0x") {
    return "TARGET_IS_EOA";
  }
  return null;
}

function checkSpenderExclusions(policy, targetCodeMap, spenderAddr) {
  if (spenderAddr === NATIVE_ASSET) {
    return "ZERO_ADDRESS_SPOOF";
  }
  const specialErr = checkSpecialAndModuleExclusions(policy, spenderAddr, "TARGET");
  if (specialErr) {
    return specialErr;
  }
  if (targetCodeMap && targetCodeMap.has(spenderAddr)) {
    const code = targetCodeMap.get(spenderAddr);
    if (code.startsWith(EIP7702_DELEGATION_PREFIX)) {
      return "TARGET_EIP7702_DELEGATED";
    }
    if (code.startsWith(EIP3541_EF_PREFIX)) {
      return "TARGET_EF_PREFIX_FORBIDDEN";
    }
  }
  return null;
}

function checkTargetExclusions(policy, targetCodeMap, callReq, normalizedTarget) {
  const specialErr = checkSpecialAndModuleExclusions(policy, normalizedTarget, "TARGET");
  if (specialErr) {
    return specialErr;
  }

  // Caller-supplied targetIsEoa / targetCode can ONLY add rejection reasons, never override
  // a missing or failing authoritative policy.targetCodeMap check.
  if (callReq.targetIsEoa !== undefined && typeof callReq.targetIsEoa !== "boolean") {
    return "INVALID_TARGET_EOA_FLAG";
  }
  if (callReq.targetIsEoa === true) {
    return "TARGET_IS_EOA";
  }

  let reqCode;
  if (callReq.targetCode !== undefined) {
    if (typeof callReq.targetCode !== "string" || !HEX_DATA_RE.test(callReq.targetCode)) {
      return "INVALID_TARGET_CODE";
    }
    reqCode = callReq.targetCode.toLowerCase();
    const reqCodeErr = checkBytecodePrefix(reqCode);
    if (reqCodeErr) {
      return reqCodeErr;
    }
  }

  const requireTargetCode = policy.requireTargetCode === undefined ? true : policy.requireTargetCode;
  if (typeof requireTargetCode !== "boolean") {
    return "INVALID_POLICY";
  }

  const policyCode = targetCodeMap ? targetCodeMap.get(normalizedTarget) : undefined;
  if (policyCode !== undefined) {
    const policyCodeErr = checkBytecodePrefix(policyCode);
    if (policyCodeErr) {
      return policyCodeErr;
    }
    if (reqCode !== undefined && reqCode !== policyCode) {
      return "TARGET_CODE_MISMATCH";
    }
    return null;
  }

  if (requireTargetCode) {
    return "MISSING_TARGET_CODE";
  }

  return null;
}

function checkSigningMethodAllowlist(req, kind) {
  for (const field of BLIND_SIGN_FIELDS) {
    if (req[field] !== undefined) {
      return "BLIND_SIGN_BLOCKED";
    }
  }
  if (req.rpcMethod !== undefined) {
    if (typeof req.rpcMethod === "string") {
      const m = req.rpcMethod.trim().toLowerCase();
      if (KNOWN_BLIND_SIGNING_METHODS.has(m) || m.includes("sign") || m.startsWith("snap_")) {
        return "BLIND_SIGN_BLOCKED";
      }
    }
    return "UNKNOWN_REQUEST_FIELD";
  }
  if (req.method === undefined) {
    return "MISSING_SIGNING_METHOD";
  }
  if (typeof req.method !== "string") {
    return "INVALID_SIGNING_METHOD";
  }
  const method = req.method.trim();
  if (!ALLOWED_SIGNING_METHODS.includes(method)) {
    const lower = method.toLowerCase();
    if (
      KNOWN_BLIND_SIGNING_METHODS.has(lower) ||
      lower.includes("sign") ||
      lower.startsWith("snap_") ||
      lower === "wallet_grantpermissions"
    ) {
      return "BLIND_SIGN_BLOCKED";
    }
    return "METHOD_NOT_ALLOWED";
  }
  if (kind === "evm_call" && !ALLOWED_EVM_METHODS.has(method)) {
    return "METHOD_KIND_MISMATCH";
  }
  if (kind === "x402_voucher" && !ALLOWED_X402_METHODS.has(method)) {
    return "METHOD_KIND_MISMATCH";
  }
  return null;
}

function checkCallExecutionMode(reqLike) {
  for (const field of BLIND_SIGN_FIELDS) {
    if (reqLike[field] !== undefined) {
      return "BLIND_SIGN_BLOCKED";
    }
  }

  if (reqLike.delegateCall !== undefined && reqLike.delegateCall !== false) {
    return "DELEGATECALL_BLOCKED";
  }
  if (reqLike.isDelegateCall !== undefined && reqLike.isDelegateCall !== false) {
    return "DELEGATECALL_BLOCKED";
  }

  for (const modeField of ["execMode", "mode"]) {
    if (reqLike[modeField] !== undefined) {
      if (typeof reqLike[modeField] !== "string") {
        return "UNSUPPORTED_CALL_TYPE";
      }
      const trimmedMode = reqLike[modeField].trim().toLowerCase();
      if (trimmedMode === "delegatecall" || trimmedMode === "calltype_delegatecall") {
        return "DELEGATECALL_BLOCKED";
      }
      if (!HEX_DATA_RE.test(trimmedMode) || trimmedMode.length < 4) {
        return "UNSUPPORTED_CALL_TYPE";
      }
      const firstByte = trimmedMode.slice(2, 4);
      if (firstByte === "ff") {
        return "DELEGATECALL_BLOCKED";
      }
      // Single callReq entries are never decoded as ERC-7579 Execution[] batches; only CALLTYPE_SINGLE (0x00) is valid here.
      if (firstByte !== "00") {
        return "UNSUPPORTED_CALL_TYPE";
      }
      if (trimmedMode !== "0x00") {
        if (trimmedMode.length !== 66) {
          return "UNSUPPORTED_CALL_TYPE";
        }
        const execTypeByte = trimmedMode.slice(4, 6);
        const tailBytes = trimmedMode.slice(6);
        if ((execTypeByte !== "00" && execTypeByte !== "01") || tailBytes !== "00".repeat(30)) {
          return "UNSUPPORTED_CALL_TYPE";
        }
      }
    }
  }

  if (reqLike.callType !== undefined) {
    if (typeof reqLike.callType !== "string") {
      const numType = parseExactUint(reqLike.callType);
      if (numType === 1n || numType === 255n) {
        return "DELEGATECALL_BLOCKED";
      }
      // A numeric CALL (0) must fall through so a conflicting `operation` is still checked below.
      if (numType !== 0n) {
        return "UNSUPPORTED_CALL_TYPE";
      }
    } else {
      const callType = reqLike.callType.trim().toUpperCase();
      if (
        callType === "DELEGATECALL" ||
        callType === "CALLTYPE_DELEGATECALL" ||
        callType === "0XFF"
      ) {
        return "DELEGATECALL_BLOCKED";
      }
      if (
        callType !== "CALL" &&
        callType !== "SINGLE" &&
        callType !== "CALLTYPE_SINGLE" &&
        callType !== "0X00"
      ) {
        return "UNSUPPORTED_CALL_TYPE";
      }
    }
  }

  if (reqLike.operation !== undefined) {
    if (typeof reqLike.operation === "string") {
      const opUpper = reqLike.operation.trim().toUpperCase();
      if (opUpper === "DELEGATECALL") {
        return "DELEGATECALL_BLOCKED";
      }
      if (opUpper === "CALL") {
        return null;
      }
    }
    const opNum = parseExactUint(reqLike.operation);
    if (opNum === 1n || opNum === 255n) {
      return "DELEGATECALL_BLOCKED";
    }
    if (opNum !== 0n) {
      return "UNSUPPORTED_CALL_TYPE";
    }
  }

  return null;
}

function validateRequestShape(req) {
  // Reject legacy/insecure credential fields explicitly before unknown-key filtering.
  if (req.signerKeyMaterial !== undefined) {
    return { error: "RAW_SIGNER_KEY_MATERIAL_FORBIDDEN" };
  }
  if (req.fragmentKeyHash !== undefined) {
    return { error: "FRAGMENT_KEY_HASH_AUTH_FORBIDDEN" };
  }

  // Check blind-sign fields & method allowlist before parsing payload details.
  for (const field of BLIND_SIGN_FIELDS) {
    if (req[field] !== undefined) {
      return { error: "BLIND_SIGN_BLOCKED" };
    }
  }

  if (req.kind === undefined) {
    // Allow blind-sign methods to report BLIND_SIGN_BLOCKED even if kind was omitted.
    if (typeof req.method === "string") {
      const mErr = checkSigningMethodAllowlist(req, "evm_call");
      if (mErr === "BLIND_SIGN_BLOCKED") {
        return { error: "BLIND_SIGN_BLOCKED" };
      }
    }
    return { error: "MISSING_REQUEST_KIND" };
  }
  if (req.kind !== "evm_call" && req.kind !== "x402_voucher") {
    return { error: "UNSUPPORTED_REQUEST_KIND" };
  }
  const kind = req.kind;

  const methodErr = checkSigningMethodAllowlist(req, kind);
  if (methodErr) {
    return { error: methodErr };
  }

  if (kind === "evm_call") {
    if (req.x402Voucher !== undefined || req.voucher !== undefined) {
      return { error: "AMBIGUOUS_REQUEST_KIND" };
    }
    const modeErr = checkCallExecutionMode(req);
    if (modeErr) {
      return { error: modeErr };
    }
    const trimmedMethod = req.method.trim();
    if (req.calls !== undefined) {
      if (!Array.isArray(req.calls)) {
        return { error: "INVALID_CALL_BATCH" };
      }
      for (const k of SINGLE_CALL_KEYS) {
        if (req[k] !== undefined) {
          return { error: "AMBIGUOUS_CALL_SHAPE" };
        }
      }
      if (trimmedMethod !== "wallet_sendCalls") {
        return { error: "AMBIGUOUS_CALL_SHAPE" };
      }
      for (const k of Object.keys(req)) {
        if (req[k] !== undefined && !COMMON_TOP_KEYS.has(k) && k !== "calls") {
          return { error: "UNKNOWN_REQUEST_FIELD" };
        }
      }
    } else {
      if (trimmedMethod !== "eth_sendTransaction") {
        return { error: "AMBIGUOUS_CALL_SHAPE" };
      }
      for (const k of Object.keys(req)) {
        if (req[k] !== undefined && !COMMON_TOP_KEYS.has(k) && !SINGLE_CALL_KEYS.has(k)) {
          return { error: "UNKNOWN_REQUEST_FIELD" };
        }
      }
    }
  } else {
    if (req.voucher !== undefined || req.calls !== undefined) {
      return { error: "AMBIGUOUS_REQUEST_KIND" };
    }
    for (const k of SINGLE_CALL_KEYS) {
      if (req[k] !== undefined) {
        return { error: "AMBIGUOUS_REQUEST_KIND" };
      }
    }
    for (const k of Object.keys(req)) {
      if (req[k] !== undefined && !COMMON_TOP_KEYS.has(k) && k !== "x402Voucher") {
        return { error: "UNKNOWN_REQUEST_FIELD" };
      }
    }
    if (!isPlainObject(req.x402Voucher)) {
      return { error: "INVALID_X402_VOUCHER" };
    }
    for (const k of Object.keys(req.x402Voucher)) {
      if (req.x402Voucher[k] !== undefined && !X402_VOUCHER_KEYS.has(k)) {
        return { error: "UNKNOWN_VOUCHER_FIELD" };
      }
    }
  }

  return { kind, method: req.method.trim() };
}

function accumulateSpend(assetTotals, asset, amount) {
  if (amount === 0n) {
    return null;
  }
  const prev = assetTotals.get(asset) ?? 0n;
  const next = prev + amount;
  if (next > UINT256_MAX) {
    return "SPEND_OVERFLOW";
  }
  assetTotals.set(asset, next);
  return null;
}

function canonicalizeErc20Action(action, target, value) {
  if (!isPlainObject(action)) {
    return { error: "INVALID_ERC20_ACTION" };
  }
  const actionType = typeof action.type === "string" ? action.type : "";
  const allowedActionKeys = {
    transfer: new Set(["type", "token", "to", "amount"]),
    approve: new Set(["type", "token", "spender", "amount"]),
    increaseAllowance: new Set(["type", "token", "spender", "amount"]),
    transferFrom: new Set(["type", "token", "from", "to", "amount"]),
    permit2Approve: new Set(["type", "token", "spender", "amount", "expiration"]),
  };
  if (!Object.hasOwn(allowedActionKeys, actionType)) {
    return { error: "UNSUPPORTED_ERC20_ACTION" };
  }
  for (const k of Object.keys(action)) {
    if (action[k] !== undefined && !allowedActionKeys[actionType].has(k)) {
      return { error: "INVALID_ERC20_ACTION" };
    }
  }
  if (value > 0n) {
    return { error: "NONZERO_VALUE_ON_ERC20_CALL" };
  }

  const amount = parseExactUint256(action.amount);
  if (amount === null) {
    return { error: "INVALID_ERC20_ACTION_AMOUNT" };
  }
  if (
    (actionType === "approve" || actionType === "increaseAllowance") &&
    amount >= INFINITE_APPROVAL_THRESHOLD
  ) {
    return { error: "INFINITE_APPROVAL_BLOCKED" };
  }

  if (actionType !== "permit2Approve" && action.token !== undefined) {
    const normToken = normalizeAddress(action.token);
    if (!normToken || normToken !== target) {
      return { error: "CALLDATA_ARGS_MISMATCH" };
    }
  }

  if (actionType === "transfer") {
    const to = normalizeAddress(action.to);
    if (!to) {
      return { error: "INVALID_ERC20_ACTION" };
    }
    return { canonicalCalldata: encodeErc20Transfer(to, amount) };
  }

  if (actionType === "approve") {
    const spender = normalizeAddress(action.spender);
    if (!spender) {
      return { error: "INVALID_ERC20_ACTION" };
    }
    return { canonicalCalldata: encodeErc20Approve(spender, amount) };
  }

  if (actionType === "increaseAllowance") {
    const spender = normalizeAddress(action.spender);
    if (!spender) {
      return { error: "INVALID_ERC20_ACTION" };
    }
    return { canonicalCalldata: encodeErc20IncreaseAllowance(spender, amount) };
  }

  if (actionType === "transferFrom") {
    const from = normalizeAddress(action.from);
    const to = normalizeAddress(action.to);
    if (!from || !to) {
      return { error: "INVALID_ERC20_ACTION" };
    }
    return { canonicalCalldata: encodeErc20TransferFrom(from, to, amount) };
  }

  // permit2Approve: token, spender, amount (uint160), and expiration (uint48) are ALL mandatory.
  const token = normalizeAddress(action.token);
  const spender = normalizeAddress(action.spender);
  const expiration = parseExactUint(action.expiration);
  if (!token || !spender || expiration === null || expiration > UINT48_MAX) {
    return { error: "INVALID_ERC20_ACTION" };
  }
  if (amount > UINT160_MAX) {
    return { error: "INVALID_ERC20_ACTION_AMOUNT" };
  }
  if (amount >= PERMIT2_INFINITE_APPROVAL_THRESHOLD) {
    return { error: "INFINITE_APPROVAL_BLOCKED" };
  }
  return { canonicalCalldata: encodePermit2Approve(token, spender, amount, expiration) };
}

function inspectAndExtractCallSpends(
  policy,
  targetCodeMap,
  fragment,
  callReq,
  assetTotals,
  evaluatedCallsOut,
) {
  const modeErr = checkCallExecutionMode(callReq);
  if (modeErr) {
    return modeErr;
  }

  const target = normalizeAddress(callReq.target);
  if (!target) {
    return "INVALID_TARGET_ADDRESS";
  }

  const exclusionErr = checkTargetExclusions(policy, targetCodeMap, callReq, target);
  if (exclusionErr) {
    return exclusionErr;
  }

  if (fragment.allowedTargets && !fragment.allowedTargets.has(target)) {
    return "TARGET_NOT_ALLOWED";
  }

  const value = callReq.value !== undefined ? parseExactUint256(callReq.value) : 0n;
  if (value === null) {
    return "INVALID_NATIVE_VALUE";
  }
  if (value > 0n) {
    const nativeAccErr = accumulateSpend(assetTotals, NATIVE_ASSET, value);
    if (nativeAccErr) {
      return nativeAccErr;
    }
  }

  const rawCalldata = callReq.calldata !== undefined ? callReq.calldata : callReq.data;
  if (
    callReq.calldata !== undefined &&
    callReq.data !== undefined &&
    normalizeHexData(callReq.calldata) !== normalizeHexData(callReq.data)
  ) {
    return "CALLDATA_ARGS_MISMATCH";
  }
  let calldata = normalizeHexData(rawCalldata);
  if (calldata === null) {
    return "INVALID_CALLDATA_HEX";
  }

  // If structured erc20Action is supplied, enforce all mandatory fields and re-encode canonical
  // calldata BEFORE evaluating, failing closed on any mismatch with supplied raw calldata.
  if (callReq.erc20Action !== undefined) {
    if (calldata !== "0x") {
      const preDecoded = decodeErc20Calldata(calldata);
      if (preDecoded.kind === "malformed_short") {
        return "MALFORMED_CALLDATA";
      }
      if (preDecoded.kind === "malformed") {
        return "MALFORMED_ERC20_CALLDATA";
      }
    }
    const canon = canonicalizeErc20Action(callReq.erc20Action, target, value);
    if (canon.error) {
      return canon.error;
    }
    if (calldata !== "0x" && calldata !== canon.canonicalCalldata) {
      return "CALLDATA_ARGS_MISMATCH";
    }
    calldata = canon.canonicalCalldata;
  }

  const decoded = decodeErc20Calldata(calldata);
  if (decoded.kind === "malformed_short") {
    return "MALFORMED_CALLDATA";
  }
  if (decoded.kind === "malformed") {
    return "MALFORMED_ERC20_CALLDATA";
  }
  if (decoded.kind === "banned_wrapper") {
    return "SELECTOR_NOT_ALLOWED";
  }

  if (decoded.kind === "empty") {
    if (fragment.allowedSelectors && !fragment.allowedSelectors.has(SELECTORS.EMPTY_CALLDATA)) {
      return "SELECTOR_NOT_ALLOWED";
    }
  } else if (decoded.kind === "other") {
    // Fail closed on unrecognized opaque selectors unless explicitly allowlisted on the fragment.
    if (!fragment.allowedSelectors || !fragment.allowedSelectors.has(decoded.selector)) {
      return "SELECTOR_NOT_ALLOWED";
    }
  } else {
    if (fragment.allowedSelectors && !fragment.allowedSelectors.has(decoded.selector)) {
      return "SELECTOR_NOT_ALLOWED";
    }
    // ERC-AgentGuard invariant: ERC-20 / token-allowance calls MUST NOT carry nonzero ETH value.
    if (value > 0n) {
      return "NONZERO_VALUE_ON_ERC20_CALL";
    }
  }

  if (decoded.kind === "transfer") {
    if (decoded.to === NATIVE_ASSET) {
      return "ZERO_ADDRESS_SPOOF";
    }
    if (fragment.allowedTargets && !fragment.allowedTargets.has(decoded.to)) {
      return "TARGET_NOT_ALLOWED";
    }
    const accErr = accumulateSpend(assetTotals, target, decoded.amount);
    if (accErr) {
      return accErr;
    }
  } else if (decoded.kind === "transferFrom") {
    if (decoded.from === NATIVE_ASSET || decoded.to === NATIVE_ASSET) {
      return "ZERO_ADDRESS_SPOOF";
    }
    if (fragment.allowedTargets && !fragment.allowedTargets.has(decoded.to)) {
      return "TARGET_NOT_ALLOWED";
    }
    const accErr = accumulateSpend(assetTotals, target, decoded.amount);
    if (accErr) {
      return accErr;
    }
  } else if (decoded.kind === "approve" || decoded.kind === "increaseAllowance") {
    const spenderErr = checkSpenderExclusions(policy, targetCodeMap, decoded.spender);
    if (spenderErr) {
      return spenderErr;
    }
    if (fragment.allowedTargets && !fragment.allowedTargets.has(decoded.spender)) {
      return "TARGET_NOT_ALLOWED";
    }
    if (decoded.amount >= INFINITE_APPROVAL_THRESHOLD) {
      return "INFINITE_APPROVAL_BLOCKED";
    }
    const accErr = accumulateSpend(assetTotals, target, decoded.amount);
    if (accErr) {
      return accErr;
    }
  } else if (decoded.kind === "decreaseAllowance") {
    if (decoded.spender === NATIVE_ASSET) {
      return "ZERO_ADDRESS_SPOOF";
    }
    if (fragment.allowedTargets && !fragment.allowedTargets.has(decoded.spender)) {
      return "TARGET_NOT_ALLOWED";
    }
  } else if (decoded.kind === "permit2Approve") {
    if (decoded.token === NATIVE_ASSET || decoded.spender === NATIVE_ASSET) {
      return "ZERO_ADDRESS_SPOOF";
    }
    const tokenExclErr = checkTargetExclusions(policy, targetCodeMap, {}, decoded.token);
    if (tokenExclErr) {
      return tokenExclErr;
    }
    const spenderErr = checkSpenderExclusions(policy, targetCodeMap, decoded.spender);
    if (spenderErr) {
      return spenderErr;
    }
    if (
      fragment.allowedTargets &&
      (!fragment.allowedTargets.has(decoded.token) || !fragment.allowedTargets.has(decoded.spender))
    ) {
      return "TARGET_NOT_ALLOWED";
    }
    if (decoded.amount >= PERMIT2_INFINITE_APPROVAL_THRESHOLD) {
      return "INFINITE_APPROVAL_BLOCKED";
    }
    const accErr = accumulateSpend(assetTotals, decoded.token, decoded.amount);
    if (accErr) {
      return accErr;
    }
  } else if (decoded.kind === "permit2TransferFrom") {
    if (
      decoded.token === NATIVE_ASSET ||
      decoded.from === NATIVE_ASSET ||
      decoded.to === NATIVE_ASSET
    ) {
      return "ZERO_ADDRESS_SPOOF";
    }
    const tokenExclErr = checkTargetExclusions(policy, targetCodeMap, {}, decoded.token);
    if (tokenExclErr) {
      return tokenExclErr;
    }
    if (
      fragment.allowedTargets &&
      (!fragment.allowedTargets.has(decoded.token) || !fragment.allowedTargets.has(decoded.to))
    ) {
      return "TARGET_NOT_ALLOWED";
    }
    const accErr = accumulateSpend(assetTotals, decoded.token, decoded.amount);
    if (accErr) {
      return accErr;
    }
  } else if (decoded.kind === "eip2612Permit") {
    if (decoded.owner === NATIVE_ASSET) {
      return "ZERO_ADDRESS_SPOOF";
    }
    const spenderErr = checkSpenderExclusions(policy, targetCodeMap, decoded.spender);
    if (spenderErr) {
      return spenderErr;
    }
    if (fragment.allowedTargets && !fragment.allowedTargets.has(decoded.spender)) {
      return "TARGET_NOT_ALLOWED";
    }
    if (decoded.amount >= INFINITE_APPROVAL_THRESHOLD) {
      return "INFINITE_APPROVAL_BLOCKED";
    }
    const accErr = accumulateSpend(assetTotals, target, decoded.amount);
    if (accErr) {
      return accErr;
    }
  } else if (decoded.kind === "daiPermit") {
    if (decoded.holder === NATIVE_ASSET || decoded.spender === NATIVE_ASSET) {
      return "ZERO_ADDRESS_SPOOF";
    }
    const spenderErr = checkSpenderExclusions(policy, targetCodeMap, decoded.spender);
    if (spenderErr) {
      return spenderErr;
    }
    if (decoded.allowed) {
      return "INFINITE_APPROVAL_BLOCKED";
    }
    if (fragment.allowedTargets && !fragment.allowedTargets.has(decoded.spender)) {
      return "TARGET_NOT_ALLOWED";
    }
  } else if (decoded.kind === "setApprovalForAll") {
    const opErr = checkSpenderExclusions(policy, targetCodeMap, decoded.operator);
    if (opErr) {
      return opErr;
    }
    if (decoded.approved) {
      return "INFINITE_APPROVAL_BLOCKED";
    }
    if (fragment.allowedTargets && !fragment.allowedTargets.has(decoded.operator)) {
      return "TARGET_NOT_ALLOWED";
    }
  }

  evaluatedCallsOut.push({ target, value, calldata });
  return null;
}

function applyRollingAssetCaps(fragment, nextState, assetTotals, now) {
  const fidKey = fragment.fragmentId.toString(10);

  // Two-phase check: validate ALL assets before mutating nextState.spendLog.
  const prunedByKey = new Map();
  for (const [asset, amount] of assetTotals.entries()) {
    const cap = fragment.assetCaps.get(asset);
    if (!cap) {
      return "ASSET_CAP_NOT_CONFIGURED";
    }
    if (amount > cap.perCallCap) {
      return "PER_CALL_CAP_EXCEEDED";
    }

    const logKey = `${fidKey}:${asset}`;
    const existing = Array.isArray(nextState.spendLog[logKey])
      ? nextState.spendLog[logKey]
      : [];
    const active = existing.filter((entry) => entry.timestamp + cap.windowSeconds > now);
    let rollingSpent = 0n;
    for (const entry of active) {
      rollingSpent += entry.amount;
    }
    const nextTotal = rollingSpent + amount;
    if (nextTotal > UINT256_MAX || nextTotal > cap.periodCap) {
      return "PERIOD_CAP_EXCEEDED";
    }
    prunedByKey.set(logKey, [...active, { timestamp: now, amount }]);
  }

  for (const [logKey, updatedEntries] of prunedByKey.entries()) {
    nextState.spendLog[logKey] = updatedEntries;
  }

  return null;
}

function evaluateX402Voucher(policy, fragment, nextState, req, now) {
  const voucher = req.x402Voucher;
  const channelId = normalizeBytes32(voucher.channelId);
  if (!channelId || isZeroBytes32(channelId)) {
    return "INVALID_X402_CHANNEL_ID";
  }

  if (!isPlainObject(policy.x402Channels)) {
    return "X402_CHANNEL_NOT_CONFIGURED";
  }

  const seenChannelIds = new Set();
  let channelCfg = null;
  for (const [rawCid, cfg] of Object.entries(policy.x402Channels)) {
    const normCid = normalizeBytes32(rawCid);
    if (!normCid || isZeroBytes32(normCid)) {
      return "INVALID_X402_CHANNEL_ID";
    }
    if (seenChannelIds.has(normCid)) {
      return "DUPLICATE_X402_CHANNEL";
    }
    seenChannelIds.add(normCid);
    if (normCid === channelId) {
      channelCfg = cfg;
    }
  }
  if (!isPlainObject(channelCfg)) {
    return "X402_CHANNEL_NOT_CONFIGURED";
  }

  const cfgFragmentId = parseExactUint256(channelCfg.fragmentId);
  if (cfgFragmentId === null || cfgFragmentId !== fragment.fragmentId) {
    return "X402_CHANNEL_FRAGMENT_MISMATCH";
  }

  const channelDeposit = parseExactUint256(channelCfg.channelDeposit ?? channelCfg.deposit);
  if (channelDeposit === null || channelDeposit === 0n) {
    return "INVALID_X402_CHANNEL_DEPOSIT";
  }

  let channelExpiry = null;
  if (channelCfg.expiry !== undefined) {
    channelExpiry = parseExactUint256(channelCfg.expiry);
    if (channelExpiry === null || now >= channelExpiry) {
      return "X402_CHANNEL_EXPIRED";
    }
  }

  const cumulativeAmount = parseExactUint256(voucher.cumulativeAmount);
  const nonce = parseExactUint256(voucher.nonce);
  const validUntil = parseExactUint256(voucher.validUntil);

  if (cumulativeAmount === null) {
    return "INVALID_X402_CUMULATIVE_AMOUNT";
  }
  if (nonce === null) {
    return "INVALID_X402_NONCE";
  }
  if (validUntil === null) {
    return "INVALID_X402_VALID_UNTIL";
  }

  if (validUntil <= now) {
    return "X402_VOUCHER_EXPIRED";
  }
  if (channelExpiry !== null && validUntil > channelExpiry) {
    return "X402_VOUCHER_EXCEEDS_CHANNEL_EXPIRY";
  }

  const prev = nextState.x402Channels[channelId] ?? {
    lastCumulativeAmount: 0n,
    lastNonce: 0n,
  };

  if (nonce <= prev.lastNonce) {
    return "X402_NONCE_REPLAY";
  }
  if (cumulativeAmount <= prev.lastCumulativeAmount) {
    return "X402_NON_MONOTONIC_AMOUNT";
  }
  if (cumulativeAmount > channelDeposit) {
    return "X402_DEPOSIT_CEILING_EXCEEDED";
  }

  if (channelCfg.resourceUrl !== undefined) {
    if (typeof channelCfg.resourceUrl !== "string" || channelCfg.resourceUrl.length === 0) {
      return "INVALID_X402_RESOURCE_URL";
    }
    if (typeof voucher.resourceUrl !== "string" || voucher.resourceUrl !== channelCfg.resourceUrl) {
      return "X402_RESOURCE_MISMATCH";
    }
  }

  if (channelCfg.recipient !== undefined) {
    const cfgRec = normalizeAddress(channelCfg.recipient);
    if (!cfgRec) {
      return "INVALID_X402_RECIPIENT";
    }
    const vRec = normalizeAddress(voucher.recipient);
    if (!vRec || cfgRec !== vRec) {
      return "X402_RECIPIENT_MISMATCH";
    }
  } else if (voucher.recipient !== undefined && !normalizeAddress(voucher.recipient)) {
    return "X402_RECIPIENT_MISMATCH";
  }

  const expectedEpoch =
    channelCfg.epochId !== undefined ? channelCfg.epochId : policy.epochId;
  if (expectedEpoch !== undefined) {
    const cfgEpoch = parseExactUint256(expectedEpoch);
    const vEpoch = parseExactUint256(voucher.epochId);
    if (cfgEpoch === null || vEpoch === null || cfgEpoch !== vEpoch) {
      return "X402_EPOCH_MISMATCH";
    }
  }

  const expectedChainId =
    channelCfg.chainId !== undefined ? channelCfg.chainId : policy.chainId;
  if (expectedChainId !== undefined) {
    const cfgChain = parseExactUint256(expectedChainId);
    const vChain = parseExactUint256(voucher.chainId);
    if (cfgChain === null || vChain === null || cfgChain !== vChain) {
      return "X402_CHAIN_MISMATCH";
    }
  }

  // Mandatory token on EVERY x402 channel (NATIVE_ASSET accepted and mapped to native cap);
  // ALWAYS invoke applyRollingAssetCaps fail-closed on the incremental delta.
  if (channelCfg.token === undefined) {
    return "MISSING_X402_TOKEN";
  }
  const token = normalizeAddress(channelCfg.token);
  if (!token) {
    return "INVALID_X402_TOKEN";
  }
  if (voucher.token !== undefined) {
    const vToken = normalizeAddress(voucher.token);
    if (!vToken || vToken !== token) {
      return "X402_TOKEN_MISMATCH";
    }
  }
  const delta = cumulativeAmount - prev.lastCumulativeAmount;
  const capErr = applyRollingAssetCaps(fragment, nextState, new Map([[token, delta]]), now);
  if (capErr) {
    return capErr;
  }

  nextState.x402Channels[channelId] = {
    lastCumulativeAmount: cumulativeAmount,
    lastNonce: nonce,
    lastTimestamp: now,
  };
  return null;
}

function verifyFragmentAuthProof({
  fragment,
  policyRev,
  req,
  requestDigest,
  safeOriginalState,
  options,
}) {
  if (req.authProof === undefined) {
    return { error: "MISSING_AUTH_PROOF" };
  }
  if (!isPlainObject(req.authProof)) {
    return { error: "INVALID_AUTH_PROOF" };
  }
  for (const k of Object.keys(req.authProof)) {
    if (req.authProof[k] !== undefined && !AUTH_PROOF_KEYS.has(k)) {
      return { error: "INVALID_AUTH_PROOF" };
    }
  }

  const { scheme, hostNonce, proof } = req.authProof;
  if (typeof hostNonce !== "string" || !HOST_NONCE_RE.test(hostNonce)) {
    return { error: "INVALID_AUTH_PROOF" };
  }
  if (options.expectedHostNonce !== undefined) {
    if (
      typeof options.expectedHostNonce !== "string" ||
      !timingSafeHexEqual(hostNonce, options.expectedHostNonce)
    ) {
      return { error: "HOST_NONCE_MISMATCH" };
    }
  }

  const nonceKey = `${fragment.fragmentId.toString(10)}:${hostNonce}`;
  if (safeOriginalState.usedAuthNonces.includes(nonceKey)) {
    return { error: "AUTH_NONCE_REPLAY" };
  }

  const msg = buildAuthProofMessage({
    fragmentId: fragment.fragmentId,
    sessionRevision: policyRev,
    hostNonce,
    requestDigest,
  });

  if (scheme === "ed25519") {
    if (!fragment.authPublicKey) {
      return { error: "INVALID_AUTH_PROOF" };
    }
    if (typeof proof !== "string" || !HEX_ED25519_SIG_RE.test(proof)) {
      return { error: "INVALID_AUTH_PROOF" };
    }
    const sigBuf = Buffer.from(proof.slice(2), "hex");
    const ok = verify(null, Buffer.from(msg, "utf8"), fragment.authPublicKey, sigBuf);
    if (!ok) {
      return { error: "INVALID_AUTH_PROOF" };
    }
    return { nonceKey };
  }

  if (scheme === "hmac-sha256") {
    if (!fragment.authMacKey) {
      return { error: "INVALID_AUTH_PROOF" };
    }
    if (typeof proof !== "string" || !HEX_BYTES32_RE.test(proof)) {
      return { error: "INVALID_AUTH_PROOF" };
    }
    const expected = `0x${createHmac("sha256", fragment.authMacKey).update(msg).digest("hex")}`;
    if (!timingSafeHexEqual(proof.toLowerCase(), expected)) {
      return { error: "INVALID_AUTH_PROOF" };
    }
    return { nonceKey };
  }

  return { error: "INVALID_AUTH_PROOF" };
}

/**
 * Fail-closed pre-signing MCP tool-call firewall.
 *
 * IMPORTANT: Persist `updatedState` ONLY when `allowed === true`.
 * On any rejected evaluation (including `INVALID_STATE`), `updatedState` is `null`.
 *
 * @param {object} policy  - Immutable host-side policy specification.
 * @param {object} state   - Current stateful counters (never mutated in place).
 * @param {object} req     - Incoming MCP signing / execution / x402 voucher request.
 * @param {object} [options] - Host-supplied authoritative runtime context:
 *   `{ hostNow?: bigint|number|string, maxClockSkewSeconds?: bigint|number|string, expectedHostNonce?: string }`.
 * @returns {{ allowed: boolean, reason: string, updatedState: object|null, auditDigest: string }}
 */
export function evaluateToolCall(policy, state, req, options = {}) {
  let requestDigest;
  try {
    requestDigest = computeRequestDigest(req);
  } catch {
    // Circular or excessively nested requests must yield a denial, never an exception.
    return buildDecision(false, "INTERNAL_FAIL_CLOSED", null, { method: null, requestDigest: null });
  }
  const reqMethod = isPlainObject(req) && typeof req.method === "string" ? req.method.trim() : null;
  const baseAuditCtx = { method: reqMethod, requestDigest };

  try {
    if (options !== undefined && !isPlainObject(options)) {
      return buildDecision(false, "INVALID_OPTIONS", null, baseAuditCtx);
    }
    const opts = options ?? {};

    const validatedState = validateAndCloneState(state);
    if (validatedState.error) {
      return buildDecision(false, validatedState.error, null, baseAuditCtx);
    }
    const safeOriginalState = validatedState.safeState;

    if (!isPlainObject(policy)) {
      return buildDecision(false, "INVALID_POLICY", null, baseAuditCtx);
    }
    if (!isPlainObject(req)) {
      return buildDecision(false, "INVALID_REQUEST", null, baseAuditCtx);
    }
    if (policy.globalFrozen !== undefined && typeof policy.globalFrozen !== "boolean") {
      return buildDecision(false, "INVALID_POLICY", null, baseAuditCtx);
    }
    if (policy.quarantined !== undefined && typeof policy.quarantined !== "boolean") {
      return buildDecision(false, "INVALID_POLICY", null, baseAuditCtx);
    }

    // 1. Authoritative host clock (NEVER trust req.timestamp as the clock).
    const now =
      opts.hostNow !== undefined
        ? parseExactUint256(opts.hostNow)
        : BigInt(Math.floor(Date.now() / 1000));
    if (now === null) {
      return buildDecision(false, "INVALID_HOST_CLOCK", null, baseAuditCtx);
    }
    const auditCtx = { ...baseAuditCtx, timestamp: now };

    if (
      safeOriginalState.lastTimestamp !== undefined &&
      now < safeOriginalState.lastTimestamp
    ) {
      return buildDecision(false, "CLOCK_REGRESSION", null, auditCtx);
    }

    if (req.timestamp !== undefined) {
      const reqTs = parseExactUint256(req.timestamp);
      if (reqTs === null) {
        return buildDecision(false, "INVALID_TIMESTAMP", null, auditCtx);
      }
      const rawSkew =
        policy.maxClockSkewSeconds !== undefined
          ? policy.maxClockSkewSeconds
          : opts.maxClockSkewSeconds !== undefined
            ? opts.maxClockSkewSeconds
            : DEFAULT_MAX_CLOCK_SKEW_SECONDS;
      const maxSkew = parseExactUint256(rawSkew);
      if (maxSkew === null) {
        return buildDecision(false, "INVALID_POLICY", null, auditCtx);
      }
      const skew = reqTs >= now ? reqTs - now : now - reqTs;
      if (skew > maxSkew) {
        return buildDecision(false, "CLOCK_SKEW_EXCEEDED", null, auditCtx);
      }
    }

    // 2. Instant global freeze & quarantine halt checks.
    if (policy.globalFrozen === true || safeOriginalState.globalFrozen === true) {
      return buildDecision(false, "GLOBAL_FROZEN", null, auditCtx);
    }
    if (policy.quarantined === true || safeOriginalState.quarantined === true) {
      return buildDecision(false, "ACCOUNT_QUARANTINED", null, auditCtx);
    }

    // 3. Session revision kill-switch check (monotonic revision invalidation).
    const policyRev = parseExactUint256(policy.sessionRevision);
    const reqRev = parseExactUint256(req.sessionRevision);
    if (policyRev === null || reqRev === null) {
      return buildDecision(false, "INVALID_SESSION_REVISION", null, auditCtx);
    }
    if (reqRev !== policyRev) {
      return buildDecision(false, "SESSION_REVISION_MISMATCH", null, auditCtx);
    }
    if (
      safeOriginalState.sessionRevision !== undefined &&
      safeOriginalState.sessionRevision !== policyRev
    ) {
      return buildDecision(false, "SESSION_REVISION_MISMATCH", null, auditCtx);
    }

    // 4. Strict request shape, explicit kind, method allowlist, unknown-key & DELEGATECALL checks.
    const shape = validateRequestShape(req);
    if (shape.error) {
      return buildDecision(false, shape.error, null, auditCtx);
    }
    const { kind, method } = shape;
    const kindAuditCtx = { ...auditCtx, kind, method };

    // 5. Fragment policy, target code map, revocation, expiry & cryptographic Proof-of-Possession.
    const parsedFragments = collectFragments(policy);
    if (parsedFragments.error) {
      return buildDecision(false, parsedFragments.error, null, kindAuditCtx);
    }

    const parsedCodeMap = collectTargetCodeMap(policy);
    if (parsedCodeMap.error) {
      return buildDecision(false, parsedCodeMap.error, null, kindAuditCtx);
    }

    if (policy.revokedFragments !== undefined) {
      if (!Array.isArray(policy.revokedFragments)) {
        return buildDecision(false, "INVALID_REVOKED_FRAGMENTS", null, kindAuditCtx);
      }
      for (const item of policy.revokedFragments) {
        if (parseExactUint256(item) === null) {
          return buildDecision(false, "INVALID_REVOKED_FRAGMENTS", null, kindAuditCtx);
        }
      }
    }

    const fragmentId = parseExactUint256(req.fragmentId);
    if (fragmentId === null) {
      return buildDecision(false, "INVALID_FRAGMENT_ID", null, kindAuditCtx);
    }
    if (fragmentId === 0n) {
      return buildDecision(false, "ROOT_FRAGMENT_RESERVED", null, kindAuditCtx);
    }

    const fidKey = fragmentId.toString(10);
    const fragAuditCtx = { ...kindAuditCtx, fragmentId };
    const fragment = parsedFragments.fragments.get(fidKey);
    if (!fragment) {
      return buildDecision(false, "UNKNOWN_FRAGMENT", null, fragAuditCtx);
    }

    if (
      fragment.revoked ||
      safeOriginalState.revokedFragments.includes(fidKey) ||
      (Array.isArray(policy.revokedFragments) &&
        policy.revokedFragments.some((x) => parseExactUint256(x) === fragmentId))
    ) {
      return buildDecision(false, "FRAGMENT_REVOKED", null, fragAuditCtx);
    }

    if (fragment.validUntil !== null && now >= fragment.validUntil) {
      return buildDecision(false, "FRAGMENT_EXPIRED", null, fragAuditCtx);
    }

    const authCheck = verifyFragmentAuthProof({
      fragment,
      policyRev,
      req,
      requestDigest,
      safeOriginalState,
      options: opts,
    });
    if (authCheck.error) {
      return buildDecision(false, authCheck.error, null, fragAuditCtx);
    }

    const nextState = cloneState(safeOriginalState);
    nextState.sessionRevision = policyRev;
    nextState.lastTimestamp = now;
    nextState.usedAuthNonces.push(authCheck.nonceKey);

    // 6. Evaluate explicit kind: x402 cumulative voucher vs EVM call(s).
    if (kind === "x402_voucher") {
      const voucherErr = evaluateX402Voucher(policy, fragment, nextState, req, now);
      if (voucherErr) {
        return buildDecision(false, voucherErr, null, fragAuditCtx);
      }
      return buildDecision(true, "ALLOW_X402_VOUCHER", nextState, {
        ...fragAuditCtx,
        sessionRevision: policyRev,
      });
    }

    const calls = Array.isArray(req.calls) ? req.calls : [req];
    if (calls.length === 0) {
      return buildDecision(false, "EMPTY_CALL_BATCH", null, fragAuditCtx);
    }

    const assetTotals = new Map();
    const evaluatedCalls = [];
    for (const callReq of calls) {
      if (!isPlainObject(callReq)) {
        return buildDecision(false, "INVALID_CALL_ENTRY", null, fragAuditCtx);
      }
      if (Array.isArray(req.calls)) {
        for (const field of BLIND_SIGN_FIELDS) {
          if (callReq[field] !== undefined) {
            return buildDecision(false, "BLIND_SIGN_BLOCKED", null, fragAuditCtx);
          }
        }
        for (const k of Object.keys(callReq)) {
          if (callReq[k] !== undefined && !SINGLE_CALL_KEYS.has(k)) {
            return buildDecision(false, "UNKNOWN_CALL_FIELD", null, fragAuditCtx);
          }
        }
      }
      const callErr = inspectAndExtractCallSpends(
        policy,
        parsedCodeMap.targetCodeMap,
        fragment,
        callReq,
        assetTotals,
        evaluatedCalls,
      );
      if (callErr) {
        return buildDecision(false, callErr, null, fragAuditCtx);
      }
    }

    const capErr = applyRollingAssetCaps(fragment, nextState, assetTotals, now);
    if (capErr) {
      return buildDecision(false, capErr, null, fragAuditCtx);
    }

    return buildDecision(
      true,
      "ALLOW_EVM_CALL",
      nextState,
      {
        ...fragAuditCtx,
        callCount: calls.length,
        sessionRevision: policyRev,
      },
      evaluatedCalls,
    );
  } catch {
    return buildDecision(false, "INTERNAL_FAIL_CLOSED", null, baseAuditCtx);
  }
}

export function runSelfTest() {
  const usdc = "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48";
  const recipient = "0x1111111111111111111111111111111111111111";
  const installedMod = "0x2222222222222222222222222222222222222222";
  const delegated7702 = "0x3333333333333333333333333333333333333333";
  const channelId = "0x" + "ab".repeat(32);

  const kpA = generateKeyPairSync("ed25519");
  const kpB = generateKeyPairSync("ed25519");
  const keyAHash = computeFragmentKeyHash("agent-fragment-a");
  const keyBHash = computeFragmentKeyHash("agent-fragment-b");
  const rootKey = computeFragmentKeyHash("root-pq-cold-key");

  const policy = {
    account: "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    entryPoint: "0x0000000071727de22e5e9d8baf0edac6f37da032",
    rootKeyHash: rootKey,
    sessionRevision: 1n,
    installedModules: [installedMod],
    targetCodeMap: {
      [usdc]: "0x6080604052",
      [delegated7702]: "0xef01001234567890123456789012345678901234567890",
    },
    fragments: [
      {
        fragmentId: 1n,
        fragmentKeyHash: keyAHash,
        authPublicKey: kpA.publicKey.export({ type: "spki", format: "pem" }),
        assetCaps: [
          {
            asset: usdc,
            decimals: 6,
            symbol: "USDC",
            perCallCap: 50_000_000n,
            periodCap: 100_000_000n,
          },
        ],
      },
      {
        fragmentId: 2n,
        fragmentKeyHash: keyBHash,
        authPublicKey: kpB.publicKey.export({ type: "spki", format: "pem" }),
        assetCaps: [
          {
            asset: usdc,
            decimals: 6,
            symbol: "USDC",
            perCallCap: 10_000_000n,
            periodCap: 20_000_000n,
          },
        ],
      },
    ],
    x402Channels: {
      [channelId]: {
        fragmentId: 1n,
        token: usdc,
        channelDeposit: 25_000_000n,
        expiry: 2_000_000n,
      },
    },
  };

  function signReq(req, privKey, hostNonce) {
    return {
      ...req,
      authProof: createFragmentAuthProof({
        scheme: "ed25519",
        key: privKey,
        hostNonce,
        req,
      }),
    };
  }

  let state = createInitialState({ sessionRevision: 1n });
  const checks = [];

  const r1 = evaluateToolCall(
    policy,
    state,
    signReq(
      {
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 1n,
        timestamp: 1_000_000n,
        target: usdc,
        calldata: encodeErc20Transfer(recipient, 20_000_000n),
      },
      kpA.privateKey,
      "self-1",
    ),
    { hostNow: 1_000_000n },
  );
  checks.push({ name: "bounded_erc20_allow", ok: r1.allowed === true });
  state = r1.updatedState;

  const r2 = evaluateToolCall(
    policy,
    state,
    signReq(
      {
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 1n,
        timestamp: 1_000_010n,
        target: usdc,
        calldata: encodeErc20Approve(recipient, UINT256_MAX),
      },
      kpA.privateKey,
      "self-2",
    ),
    { hostNow: 1_000_010n },
  );
  checks.push({
    name: "infinite_approve_block",
    ok: r2.allowed === false && r2.reason === "INFINITE_APPROVAL_BLOCKED" && r2.updatedState === null,
  });

  const r3 = evaluateToolCall(
    policy,
    state,
    signReq(
      {
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 2n,
        sessionRevision: 1n,
        timestamp: 1_000_020n,
        target: usdc,
        calldata: encodeErc20Transfer(recipient, 1_000_000n),
      },
      kpA.privateKey,
      "self-3",
    ),
    { hostNow: 1_000_020n },
  );
  checks.push({
    name: "cross_fragment_key_block",
    ok: r3.allowed === false && r3.reason === "INVALID_AUTH_PROOF",
  });

  const r4 = evaluateToolCall(
    policy,
    state,
    signReq(
      {
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 1n,
        timestamp: 1_000_030n,
        target: delegated7702,
        calldata: "0x",
      },
      kpA.privateKey,
      "self-4",
    ),
    { hostNow: 1_000_030n },
  );
  checks.push({
    name: "eip7702_target_block",
    ok: r4.allowed === false && r4.reason === "TARGET_EIP7702_DELEGATED",
  });

  const r5 = evaluateToolCall(
    policy,
    state,
    signReq(
      {
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 1n,
        timestamp: 1_000_040n,
        x402Voucher: {
          channelId,
          cumulativeAmount: 10_000_000n,
          nonce: 1n,
          validUntil: 1_500_000n,
        },
      },
      kpA.privateKey,
      "self-5",
    ),
    { hostNow: 1_000_040n },
  );
  checks.push({ name: "x402_voucher_allow", ok: r5.allowed === true });
  state = r5.updatedState;

  const r6 = evaluateToolCall(
    policy,
    state,
    signReq(
      {
        kind: "x402_voucher",
        method: "x402_signVoucher",
        fragmentId: 1n,
        sessionRevision: 1n,
        timestamp: 1_000_050n,
        x402Voucher: {
          channelId,
          cumulativeAmount: 30_000_000n,
          nonce: 2n,
          validUntil: 1_500_000n,
        },
      },
      kpA.privateKey,
      "self-6",
    ),
    { hostNow: 1_000_050n },
  );
  checks.push({
    name: "x402_ceiling_block",
    ok: r6.allowed === false && r6.reason === "X402_DEPOSIT_CEILING_EXCEEDED",
  });

  const r7 = evaluateToolCall(
    { ...policy, sessionRevision: 2n },
    state,
    signReq(
      {
        kind: "evm_call",
        method: "eth_sendTransaction",
        fragmentId: 1n,
        sessionRevision: 1n,
        timestamp: 1_000_060n,
        target: usdc,
        calldata: encodeErc20Transfer(recipient, 1_000_000n),
      },
      kpA.privateKey,
      "self-7",
    ),
    { hostNow: 1_000_060n },
  );
  checks.push({
    name: "session_revision_halt",
    ok: r7.allowed === false && r7.reason === "SESSION_REVISION_MISMATCH",
  });

  const ok = checks.every((c) => c.ok);
  return { ok, passed: checks.filter((c) => c.ok).length, total: checks.length, checks };
}

async function readStdinText() {
  let data = "";
  for await (const chunk of process.stdin) {
    data += typeof chunk === "string" ? chunk : chunk.toString("utf8");
  }
  return data;
}

async function runCli(argv) {
  if (argv.includes("--self-test")) {
    const summary = runSelfTest();
    process.stdout.write(`${JSON.stringify(summary)}\n`);
    process.exitCode = summary.ok ? 0 : 1;
    return;
  }

  const evalIdx = argv.indexOf("--eval-json");
  if (evalIdx !== -1) {
    const rawArg = argv[evalIdx + 1];
    if (!rawArg) {
      process.stderr.write("Usage: node agentguard_mcp_guard.mjs --eval-json <json|->\n");
      process.exitCode = 2;
      return;
    }
    let rawJson = rawArg;
    if (rawArg === "-") {
      rawJson = await readStdinText();
    }
    let parsed;
    try {
      parsed = JSON.parse(rawJson);
    } catch (err) {
      process.stderr.write(`Invalid JSON input: ${err.message}\n`);
      process.exitCode = 2;
      return;
    }
    const opts = isPlainObject(parsed.options)
      ? parsed.options
      : parsed.hostNow !== undefined
        ? { hostNow: parsed.hostNow }
        : {};
    const decision = evaluateToolCall(parsed.policy, parsed.state, parsed.req, opts);
    process.stdout.write(`${JSON.stringify(serializeForJson(decision))}\n`);
    process.exitCode = 0;
    return;
  }

  process.stderr.write(
    "Usage: node agentguard_mcp_guard.mjs [--self-test | --eval-json <json|->]\n",
  );
  process.exitCode = 2;
}

const invokedPath = process.argv[1] ?? "";
const isDirectCli =
  invokedPath === import.meta.filename ||
  invokedPath === "agentguard_mcp_guard.mjs" ||
  invokedPath.endsWith("/agentguard_mcp_guard.mjs");

if (isDirectCli) {
  await runCli(process.argv.slice(2));
}
