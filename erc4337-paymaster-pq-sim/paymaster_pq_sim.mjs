// SPDX-License-Identifier: MIT
// ERC-4337 & EIP-7702 Paymaster Post-Quantum Sponsorship Simulator
// Zero-dependency Node.js ES module mirror of `paymaster_pq_sim.py` with
// 100% exact deterministic JSON parity (`diff = 0`).
//
// Unaudited research & simulation tooling - never use with real funds.

import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

// ---------------------------------------------------------------------------
// Protocol & EntryPoint Constants
// ---------------------------------------------------------------------------

export const PAYMASTER_SIG_MAGIC = "0x22e325a297439656";
export const CANDIDE_SIGNING_PHASES = Object.freeze(["commit", "finalize"]);
export const ENTRYPOINT_VERSIONS = Object.freeze(["v0.7", "v0.8", "v0.9"]);
export const CALLDATA_REGIMES = Object.freeze(["eip7623", "eip7976"]);
export const PAYMENT_MODES = Object.freeze(["verifying", "erc20"]);
export const SIGNING_PHASE_OPTIONS = Object.freeze(["auto", "commit", "finalize"]);

export const UNUSED_GAS_PENALTY_PERCENT = 10;
export const UNUSED_GAS_PENALTY_THRESHOLD = 40_000;

export const TX_BASE_GAS = 21_000;
export const EIP_7623_BASE_GAS = 21_000;
export const EIP_7623_FLOOR_PER_TOKEN = 10;
export const EIP_7976_BASE_GAS = 15_000;
export const EIP_7976_FLOOR_PER_TOKEN = 16;

export const STD_ZERO_BYTE_GAS = 4;
export const STD_NONZERO_BYTE_GAS = 16;

export const EIP_7825_TX_GAS_CAP = 16_777_216;
export const GETH_TX_MAX_SIZE_BYTES = 131_072;
export const ARBITRUM_TX_SIZE_CAP_BYTES = 95_000;
export const LINEA_TX_SIZE_CAP_BYTES = 60_000;

export const ERC_7562_MAX_USEROP_SIZE_BYTES = 8_192;
export const ERC_7562_MAX_VERIFICATION_GAS = 500_000;
export const EIP_8141_PUBLIC_MAX_VERIFY_GAS = 100_000;

export const USEROP_WRAPPER_OVERHEAD_BYTES = 512;
export const HANDLE_OPS_OVERHEAD_GAS = 250_000;
export const EIP_150_DIVISOR = 63;

export const VERIFYING_PM_VERIFICATION_GAS = 75_000;
export const VERIFYING_PM_POST_OP_GAS = 0;
export const ERC20_PM_VERIFICATION_GAS = 110_000;
export const ERC20_PM_POST_OP_GAS = 95_000;

const WEI_PER_ETH = 10n ** 18n;
const BPS_DENOM = 10_000n;
const MAX_CONCURRENT_OPS = 100_000;
const MAX_SAFETY_HEADROOM_BPS = 100_000;
const MAX_UNUSED_GAS = 30_000_000;
const MAX_SAFE_USD_CENTS = 9_007_199_254_740_991n; // 2**53 - 1 (IEEE-754 exact integer parity bound)

const PLAN_OPTION_KEYS = new Set([
  "workload_id",
  "provider_id",
  "ep_version",
  "network_id",
  "calldata_regime",
  "gas_price_gwei",
  "eth_price_usd",
  "payment_mode",
  "concurrent_ops",
  "safety_headroom_bps",
  "unused_call_gas",
  "unused_post_op_gas",
  "zero_bytes",
  "staked_paymaster",
  "enterprise_tier",
  "prefer_native_relay",
  "signing_phase",
]);

export const ROUTES = Object.freeze([
  "NATIVE_EIP1559_RELAY",
  "VERIFYING_PAYMASTER_V09",
  "ERC20_PAYMASTER",
  "PRIVATE_BUNDLER_REQUIRED",
  "SPLIT_OR_DIRECT_TX",
]);

// ---------------------------------------------------------------------------
// Network Profiles
// ---------------------------------------------------------------------------

export const NETWORKS = Object.freeze({
  ethereum_l1: Object.freeze({
    id: "ethereum_l1",
    label: "Ethereum L1",
    tx_gas_cap: EIP_7825_TX_GAS_CAP,
    tx_size_cap_bytes: GETH_TX_MAX_SIZE_BYTES,
    default_gwei: "10",
    is_l2: false,
  }),
  base: Object.freeze({
    id: "base",
    label: "Base (OP Stack)",
    tx_gas_cap: EIP_7825_TX_GAS_CAP,
    tx_size_cap_bytes: GETH_TX_MAX_SIZE_BYTES,
    default_gwei: "0.01",
    is_l2: true,
  }),
  op_mainnet: Object.freeze({
    id: "op_mainnet",
    label: "OP Mainnet (OP Stack)",
    tx_gas_cap: EIP_7825_TX_GAS_CAP,
    tx_size_cap_bytes: GETH_TX_MAX_SIZE_BYTES,
    default_gwei: "0.01",
    is_l2: true,
  }),
  arbitrum: Object.freeze({
    id: "arbitrum",
    label: "Arbitrum One (Nitro 95 KB cap)",
    tx_gas_cap: EIP_7825_TX_GAS_CAP,
    tx_size_cap_bytes: ARBITRUM_TX_SIZE_CAP_BYTES,
    default_gwei: "0.02",
    is_l2: true,
  }),
  linea: Object.freeze({
    id: "linea",
    label: "Linea (60 KB sequencer cap)",
    tx_gas_cap: EIP_7825_TX_GAS_CAP,
    tx_size_cap_bytes: LINEA_TX_SIZE_CAP_BYTES,
    default_gwei: "0.05",
    is_l2: true,
  }),
});

// ---------------------------------------------------------------------------
// Verified Glaux / pq-stark-prover Workloads
// ---------------------------------------------------------------------------

export const WORKLOADS = Object.freeze({
  slh_dsa_single: Object.freeze({
    id: "slh_dsa_single",
    label: "SLH-DSA-SHA2-128s Single Signature (GlauxSlhVerifier)",
    category: "direct_pq",
    sig_bytes: 7_856,
    tx_wire_bytes: 8_112,
    userop_bytes: 7_856 + USEROP_WRAPPER_OVERHEAD_BYTES,
    frame_gas: 826_900,
    median_verify_gas: 831_665,
    raw_tx_gas: 982_500,
    eip7976_ref_tx_gas: 982_500,
    verifications: 1,
    native_relay_eligible: false,
    erc8569_batch: false,
    experimental: false,
  }),
  leansphincs_160: Object.freeze({
    id: "leansphincs_160",
    label: "leanSPHINCS-160 Compact Direct Signature",
    category: "direct_pq",
    sig_bytes: 6_772,
    tx_wire_bytes: 7_028,
    userop_bytes: 6_772 + USEROP_WRAPPER_OVERHEAD_BYTES,
    frame_gas: 93_140,
    median_verify_gas: 93_140,
    raw_tx_gas: 226_588,
    eip7976_ref_tx_gas: 464_792,
    verifications: 1,
    native_relay_eligible: false,
    erc8569_batch: false,
    experimental: false,
  }),
  calendar_shrincs_fast: Object.freeze({
    id: "calendar_shrincs_fast",
    label: "Calendar-SHRINCS Fast (Experimental Compact PQ)",
    category: "direct_pq",
    sig_bytes: 926,
    tx_wire_bytes: 1_182,
    userop_bytes: 926 + USEROP_WRAPPER_OVERHEAD_BYTES,
    frame_gas: 22_300,
    median_verify_gas: 22_300,
    raw_tx_gas: 172_076,
    eip7976_ref_tx_gas: 172_076,
    verifications: 1,
    native_relay_eligible: false,
    erc8569_batch: false,
    experimental: true,
  }),
  migra_0_0: Object.freeze({
    id: "migra_0_0",
    label: "Glaux MIGRA Plain (0,0) 2-of-m PqPair",
    category: "migra",
    sig_bytes: 15_778,
    tx_wire_bytes: 16_034,
    userop_bytes: 15_778 + USEROP_WRAPPER_OVERHEAD_BYTES,
    frame_gas: 1_770_000,
    median_verify_gas: 1_770_000,
    raw_tx_gas: 2_043_765,
    eip7976_ref_tx_gas: 2_043_765,
    verifications: 2,
    native_relay_eligible: true,
    erc8569_batch: false,
    experimental: false,
  }),
  migra_deferred_2_8: Object.freeze({
    id: "migra_deferred_2_8",
    label: "Glaux MIGRA Deferred-Cert (2,8) - 14 Verifications",
    category: "migra",
    sig_bytes: 110_446,
    tx_wire_bytes: 110_702,
    userop_bytes: 110_446 + USEROP_WRAPPER_OVERHEAD_BYTES,
    frame_gas: 11_600_000,
    median_verify_gas: 11_600_000,
    raw_tx_gas: 13_870_000,
    eip7976_ref_tx_gas: 13_870_000,
    verifications: 14,
    native_relay_eligible: true,
    erc8569_batch: false,
    experimental: false,
  }),
  migra_deferred_3_8: Object.freeze({
    id: "migra_deferred_3_8",
    label: "Glaux MIGRA Deferred-Cert (3,8) - 16 Verifications",
    category: "migra",
    sig_bytes: 126_224,
    tx_wire_bytes: 126_480,
    userop_bytes: 126_224 + USEROP_WRAPPER_OVERHEAD_BYTES,
    frame_gas: 13_250_000,
    median_verify_gas: 13_250_000,
    raw_tx_gas: 15_840_000,
    eip7976_ref_tx_gas: 15_840_000,
    verifications: 16,
    native_relay_eligible: true,
    erc8569_batch: false,
    experimental: false,
  }),
  stark_v031_l1: Object.freeze({
    id: "stark_v031_l1",
    label: "pq-stark-prover v0.3.1 Mainnet L1 STARK Batch (ERC-8569)",
    category: "stark_batch",
    sig_bytes: 105_800,
    tx_wire_bytes: 105_800,
    userop_bytes: 105_800 + USEROP_WRAPPER_OVERHEAD_BYTES,
    frame_gas: 3_180_000,
    median_verify_gas: 3_180_000,
    raw_tx_gas: 4_900_000,
    eip7976_ref_tx_gas: 6_790_000,
    verifications: 1,
    native_relay_eligible: false,
    erc8569_batch: true,
    experimental: false,
  }),
  stark_v090_l2: Object.freeze({
    id: "stark_v090_l2",
    label: "pq-stark-prover v0.9.0 L2 STARK Batch (ERC-8569)",
    category: "stark_batch",
    sig_bytes: 168_000,
    tx_wire_bytes: 168_000,
    userop_bytes: 168_000 + USEROP_WRAPPER_OVERHEAD_BYTES,
    frame_gas: 5_650_000,
    median_verify_gas: 5_650_000,
    raw_tx_gas: 8_350_000,
    eip7976_ref_tx_gas: 10_980_000,
    verifications: 1,
    native_relay_eligible: false,
    erc8569_batch: true,
    experimental: false,
  }),
  fp4_compact128_v2_c64: Object.freeze({
    id: "fp4_compact128_v2_c64",
    label: "Fp4Compact128V2 C64 STARK Batch (Sepolia)",
    category: "stark_batch",
    sig_bytes: 121_113,
    tx_wire_bytes: 121_113,
    userop_bytes: 121_113 + USEROP_WRAPPER_OVERHEAD_BYTES,
    frame_gas: 14_200_000,
    median_verify_gas: 14_200_000,
    raw_tx_gas: 16_232_380,
    eip7976_ref_tx_gas: 16_232_380,
    verifications: 1,
    native_relay_eligible: false,
    erc8569_batch: true,
    experimental: false,
  }),
  fp4_compact128_v2_c128: Object.freeze({
    id: "fp4_compact128_v2_c128",
    label: "Fp4Compact128V2 C128 STARK Batch (Sepolia)",
    category: "stark_batch",
    sig_bytes: 120_729,
    tx_wire_bytes: 120_729,
    userop_bytes: 120_729 + USEROP_WRAPPER_OVERHEAD_BYTES,
    frame_gas: 14_350_000,
    median_verify_gas: 14_350_000,
    raw_tx_gas: 16_381_483,
    eip7976_ref_tx_gas: 16_381_483,
    verifications: 1,
    native_relay_eligible: false,
    erc8569_batch: true,
    experimental: false,
  }),
});

// ---------------------------------------------------------------------------
// Six Paymaster Provider Profiles (with honest [NEEDS_VERIFY] tags)
// ---------------------------------------------------------------------------

export const PROVIDERS = Object.freeze({
  pimlico: Object.freeze({
    id: "pimlico",
    label: "Pimlico (Singleton + ERC-20 PM / alto)",
    bundler: "alto",
    supported_ep_versions: Object.freeze(["v0.6", "v0.7", "v0.8", "v0.9"]),
    erc7677_supported: true,
    eip7702_supported: true,
    eip7702_opt_in: false,
    max_verification_gas: 10_000_000,
    max_op_bundle_gas: 16_000_000,
    max_bundle_calldata_bytes: 90_000,
    max_spend_per_uo_usd_cents: null,
    max_spend_per_sender_usd_cents: null,
    max_spend_global_usd_cents: null,
    erc20_supported: true,
    erc20_enterprise_only: false,
    erc20_markup_bps: 1_000,
    verifying_admin_fee_bps: 0,
    supports_signing_phase: false,
    needs_verify_fields: Object.freeze([
      "hosted_sim_vgl_cap",
      "hosted_op_gas_cap_8m_15m",
      "hosted_single_op_calldata_cap",
    ]),
    notes:
      "singleton-paymaster (VERIFYING_MODE=0, ERC20_MODE=1); erc20-paymaster " +
      "Modes 0-3 (Mode 1 cap); 10% (1.1x) markup; postOp refund; no FoT; " +
      "hosted overrides [NEEDS_VERIFY].",
  }),
  alchemy: Object.freeze({
    id: "alchemy",
    label: "Alchemy (Gas Manager / rundler)",
    bundler: "rundler",
    supported_ep_versions: Object.freeze(["v0.6", "v0.7", "v0.8", "v0.9"]),
    erc7677_supported: true,
    eip7702_supported: true,
    eip7702_opt_in: false,
    max_verification_gas: 5_000_000,
    max_op_bundle_gas: 15_100_000,
    max_bundle_calldata_bytes: ERC_7562_MAX_USEROP_SIZE_BYTES,
    max_spend_per_uo_usd_cents: 2_000,
    max_spend_per_sender_usd_cents: 10_000,
    max_spend_global_usd_cents: 500_000,
    erc20_supported: true,
    erc20_enterprise_only: true,
    erc20_markup_bps: 800,
    verifying_admin_fee_bps: 800,
    supports_signing_phase: false,
    needs_verify_fields: Object.freeze([
      "hosted_vgl_cap",
      "hosted_calldata_cap",
      "enterprise_erc20_markup",
    ]),
    notes:
      "OSS rundler 5M VGL / ~15.1M bundle; defaults $20 per-UO, $100 per-sender, " +
      "$5,000 global; 8% PAYG mainnet admin fee; mainnet ERC-20 Enterprise-gated " +
      "(custom markup [NEEDS_VERIFY]).",
  }),
  coinbase_cdp: Object.freeze({
    id: "coinbase_cdp",
    label: "Coinbase CDP Paymaster",
    bundler: "cdp",
    supported_ep_versions: Object.freeze(["v0.6", "v0.7"]),
    erc7677_supported: true,
    eip7702_supported: true,
    eip7702_opt_in: false,
    max_verification_gas: ERC_7562_MAX_VERIFICATION_GAS,
    max_op_bundle_gas: EIP_7825_TX_GAS_CAP,
    max_bundle_calldata_bytes: ERC_7562_MAX_USEROP_SIZE_BYTES,
    max_spend_per_uo_usd_cents: null,
    max_spend_per_sender_usd_cents: null,
    max_spend_global_usd_cents: null,
    erc20_supported: true,
    erc20_enterprise_only: false,
    erc20_markup_bps: 0,
    verifying_admin_fee_bps: 0,
    supports_signing_phase: false,
    needs_verify_fields: Object.freeze([
      "ep_v08_v09_support",
      "hosted_vgl_op_cap",
      "hosted_calldata_cap",
      "usdc_erc20_markup",
    ]),
    notes:
      "Base enforces EIP-7825 16.78M cap; ERC-7562 8 KiB canonical; USDC gas " +
      "payments supported; v0.8/v0.9 and hosted caps [NEEDS_VERIFY].",
  }),
  biconomy: Object.freeze({
    id: "biconomy",
    label: "Biconomy (Gas Tank / MEE Supertransaction)",
    bundler: "biconomy_mee",
    supported_ep_versions: Object.freeze(["v0.7", "v0.8"]),
    erc7677_supported: true,
    eip7702_supported: true,
    eip7702_opt_in: false,
    max_verification_gas: ERC_7562_MAX_VERIFICATION_GAS,
    max_op_bundle_gas: 15_000_000,
    max_bundle_calldata_bytes: ERC_7562_MAX_USEROP_SIZE_BYTES,
    max_spend_per_uo_usd_cents: null,
    max_spend_per_sender_usd_cents: null,
    max_spend_global_usd_cents: null,
    erc20_supported: true,
    erc20_enterprise_only: false,
    erc20_markup_bps: 0,
    verifying_admin_fee_bps: 0,
    supports_signing_phase: false,
    needs_verify_fields: Object.freeze([
      "ep_v09_support",
      "hosted_vgl_op_cap",
      "hosted_calldata_cap",
      "erc20_markup",
    ]),
    notes:
      "v0.7+ / MEE supertransaction; 7702 via MEE; Unified Gas Tank; native " +
      "USDC/DAI + cross-chain gas abstraction; hosted caps [NEEDS_VERIFY].",
  }),
  zerodev: Object.freeze({
    id: "zerodev",
    label: "ZeroDev (Kernel + Paymaster)",
    bundler: "zerodev",
    supported_ep_versions: Object.freeze(["v0.7", "v0.8"]),
    erc7677_supported: true,
    eip7702_supported: true,
    eip7702_opt_in: false,
    max_verification_gas: ERC_7562_MAX_VERIFICATION_GAS,
    max_op_bundle_gas: 15_000_000,
    max_bundle_calldata_bytes: ERC_7562_MAX_USEROP_SIZE_BYTES,
    max_spend_per_uo_usd_cents: null,
    max_spend_per_sender_usd_cents: null,
    max_spend_global_usd_cents: null,
    erc20_supported: true,
    erc20_enterprise_only: false,
    erc20_markup_bps: 0,
    verifying_admin_fee_bps: 0,
    supports_signing_phase: false,
    needs_verify_fields: Object.freeze([
      "ep_v09_support",
      "hosted_vgl_op_cap",
      "hosted_calldata_cap",
      "erc20_markup",
    ]),
    notes:
      "Default-deny policies; estimateGasInERC20() USDC oracle quote; " +
      "v0.7-v0.8 (v0.9 and hosted caps [NEEDS_VERIFY]).",
  }),
  candide: Object.freeze({
    id: "candide",
    label: "Candide (API V3 / InstaGas / voltaire)",
    bundler: "voltaire",
    supported_ep_versions: Object.freeze(["v0.6", "v0.7", "v0.8", "v0.9"]),
    erc7677_supported: true,
    eip7702_supported: true,
    eip7702_opt_in: true,
    max_verification_gas: 10_000_000,
    max_op_bundle_gas: 15_000_000,
    max_bundle_calldata_bytes: ERC_7562_MAX_USEROP_SIZE_BYTES,
    max_spend_per_uo_usd_cents: null,
    max_spend_per_sender_usd_cents: null,
    max_spend_global_usd_cents: null,
    erc20_supported: true,
    erc20_enterprise_only: false,
    erc20_markup_bps: 0,
    verifying_admin_fee_bps: 0,
    supports_signing_phase: true,
    needs_verify_fields: Object.freeze([
      "hosted_vgl_cap",
      "hosted_op_gas_cap_8m_15m",
      "hosted_calldata_cap",
      "erc20_markup",
    ]),
    notes:
      "OSS voltaire 10M VGL; signingPhase commit|finalize; v0.6-v0.9; " +
      "7702 opt-in; hosted caps and markup [NEEDS_VERIFY].",
  }),
});

// ---------------------------------------------------------------------------
// Exact Integer Decimal & Rounding Helpers (100% Python <-> Node Parity)
// ---------------------------------------------------------------------------

const DECIMAL_RE = /^\d+(?:\.\d+)?$/;
const FLOAT_SCI_RE = /^(\d+)(?:\.(\d+))?(?:[eE]([+-]?\d+))?$/;

function ownOpt(obj, key, defaultVal) {
  if (Object.hasOwn(obj, key) && obj[key] !== undefined) {
    return obj[key];
  }
  return defaultVal;
}

function requireNonNegInt(name, value, minVal = 0, maxVal = null) {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || Object.is(value, -0)) {
    throw new TypeError(`${name} must be an integer`);
  }
  if (value < minVal) {
    throw new RangeError(`${name} must be >= ${minVal}`);
  }
  if (maxVal !== null && value > maxVal) {
    throw new RangeError(`${name} must be <= ${maxVal}`);
  }
  return value;
}

function requireBigInt(name, value, minVal = 0n) {
  let out;
  if (typeof value === "bigint") {
    out = value;
  } else if (typeof value === "number" && Number.isSafeInteger(value) && !Object.is(value, -0)) {
    out = BigInt(value);
  } else {
    throw new TypeError(`${name} must be an integer or BigInt`);
  }
  if (out < minVal) {
    throw new RangeError(`${name} must be >= ${minVal.toString()}`);
  }
  return out;
}

function floatToPlainDecimal(raw, name) {
  if (!Number.isFinite(raw) || raw < 0 || Object.is(raw, -0)) {
    throw new RangeError(`${name} must be a finite non-negative number`);
  }
  const m = FLOAT_SCI_RE.exec(String(raw));
  if (!m) {
    throw new RangeError(`${name} has invalid float representation: ${JSON.stringify(raw)}`);
  }
  const wholePart = m[1];
  const fracPart = m[2] || "";
  const expPart = m[3];
  const digits = wholePart + fracPart;
  const exp = (expPart !== undefined ? Number(expPart) : 0) - fracPart.length;
  let plain;
  if (exp >= 0) {
    plain = digits + "0".repeat(exp);
  } else {
    const splitIdx = digits.length + exp;
    if (splitIdx > 0) {
      plain = `${digits.slice(0, splitIdx)}.${digits.slice(splitIdx)}`;
    } else {
      plain = `0.${"0".repeat(-splitIdx)}${digits}`;
    }
  }
  if (plain.includes(".")) {
    plain = plain.replace(/0+$/, "").replace(/\.$/, "");
  }
  return plain || "0";
}

export function parseDecimalScaled(raw, scaleDigits, name) {
  requireNonNegInt("scale_digits", scaleDigits, 0, 36);
  let text;
  if (typeof raw === "boolean" || raw === null || raw === undefined) {
    throw new TypeError(`${name} must be a non-negative decimal number`);
  }
  if (typeof raw === "number") {
    text = floatToPlainDecimal(raw, name);
  } else if (typeof raw === "string") {
    text = raw.trim();
  } else {
    throw new TypeError(`${name} must be a non-negative decimal number`);
  }

  if (!DECIMAL_RE.test(text)) {
    throw new RangeError(`${name} has invalid decimal syntax: ${JSON.stringify(raw)}`);
  }

  const dotIdx = text.indexOf(".");
  const whole = dotIdx === -1 ? text : text.slice(0, dotIdx);
  const frac = dotIdx === -1 ? "" : text.slice(dotIdx + 1);
  if (frac.length > scaleDigits) {
    throw new RangeError(`${name} exceeds ${scaleDigits} decimal places: ${JSON.stringify(raw)}`);
  }

  const fracPadded = frac.padEnd(scaleDigits, "0");
  const factor = 10n ** BigInt(scaleDigits);
  return BigInt(whole) * factor + (fracPadded ? BigInt(fracPadded) : 0n);
}

export function divRoundHalfUp(num, den) {
  const n = requireBigInt("num", num, 0n);
  const d = requireBigInt("den", den, 1n);
  return (n * 2n + d) / (2n * d);
}

export function divCeil(num, den) {
  const n = requireBigInt("num", num, 0n);
  const d = requireBigInt("den", den, 1n);
  return (n + d - 1n) / d;
}

export function formatFixed(scaledValue, decimals) {
  const val = requireBigInt("scaled_value", scaledValue, 0n);
  requireNonNegInt("decimals", decimals, 0, 36);
  if (decimals === 0) {
    return val.toString();
  }
  const factor = 10n ** BigInt(decimals);
  const whole = val / factor;
  const frac = val % factor;
  return `${whole.toString()}.${frac.toString().padStart(decimals, "0")}`;
}

export function formatWeiAsEth(wei, decimals = 6) {
  const w = requireBigInt("wei", wei, 0n);
  requireNonNegInt("decimals", decimals, 0, 18);
  const scaleDiv = 10n ** BigInt(18 - decimals);
  const scaled = divRoundHalfUp(w, scaleDiv);
  return formatFixed(scaled, decimals);
}

export function weiToUsdCents(wei, ethPriceUsdCents) {
  const w = requireBigInt("wei", wei, 0n);
  const p = requireBigInt("eth_price_usd_cents", ethPriceUsdCents, 0n);
  const cents = divRoundHalfUp(w * p, WEI_PER_ETH);
  if (cents > MAX_SAFE_USD_CENTS) {
    throw new RangeError("USD cents value exceeds IEEE-754 safe integer range");
  }
  return Number(cents);
}

export function computeCalldataFloors(totalBytes, zeroBytes = null) {
  requireNonNegInt("total_bytes", totalBytes);
  let zBytes;
  if (zeroBytes === null || zeroBytes === undefined) {
    zBytes = 0;
  } else {
    zBytes = requireNonNegInt("zero_bytes", zeroBytes, 0, totalBytes);
  }
  const nzBytes = totalBytes - zBytes;
  const tokens = zBytes + 4 * nzBytes;
  const stdCalldataGas = STD_ZERO_BYTE_GAS * zBytes + STD_NONZERO_BYTE_GAS * nzBytes;
  const eip7623FloorGas = EIP_7623_BASE_GAS + EIP_7623_FLOOR_PER_TOKEN * tokens;
  const eip7976FloorGas = EIP_7976_BASE_GAS + EIP_7976_FLOOR_PER_TOKEN * tokens;
  return {
    total_bytes: totalBytes,
    zero_bytes: zBytes,
    nonzero_bytes: nzBytes,
    calldata_tokens: tokens,
    std_calldata_gas: stdCalldataGas,
    eip7623_floor_gas: eip7623FloorGas,
    eip7976_floor_gas: eip7976FloorGas,
  };
}

// Compute EntryPoint unused-gas penalty (10%):
// - EP v0.7 pools callGasLimit + paymasterPostOpGasLimit before applying the 10% floor (threshold_gas = 0).
// - EP v0.8/v0.9 applies 10% per field when unused gas > 40,000.
export function computeUnusedGasPenalty(epVersion, unusedCallGas, unusedPostOpGas) {
  if (typeof epVersion !== "string" || !ENTRYPOINT_VERSIONS.includes(epVersion)) {
    throw new RangeError(`Unsupported ep_version: ${JSON.stringify(epVersion)}`);
  }
  const uCgl = requireNonNegInt("unused_call_gas", unusedCallGas, 0, MAX_UNUSED_GAS);
  const uPost = requireNonNegInt("unused_post_op_gas", unusedPostOpGas, 0, MAX_UNUSED_GAS);
  const penaltyActive = true;
  let thresholdGas;
  let callPenalty;
  let postOpPenalty;
  let totalPenalty;
  if (epVersion === "v0.7") {
    thresholdGas = 0;
    const pooledUnused = uCgl + uPost;
    totalPenalty = Math.floor((pooledUnused * UNUSED_GAS_PENALTY_PERCENT) / 100);
    callPenalty = Math.floor((uCgl * UNUSED_GAS_PENALTY_PERCENT) / 100);
    postOpPenalty = totalPenalty - callPenalty;
  } else {
    thresholdGas = UNUSED_GAS_PENALTY_THRESHOLD;
    callPenalty =
      uCgl > UNUSED_GAS_PENALTY_THRESHOLD
        ? Math.floor((uCgl * UNUSED_GAS_PENALTY_PERCENT) / 100)
        : 0;
    postOpPenalty =
      uPost > UNUSED_GAS_PENALTY_THRESHOLD
        ? Math.floor((uPost * UNUSED_GAS_PENALTY_PERCENT) / 100)
        : 0;
    totalPenalty = callPenalty + postOpPenalty;
  }
  return {
    penalty_active: penaltyActive,
    threshold_gas: thresholdGas,
    penalty_percent: UNUSED_GAS_PENALTY_PERCENT,
    unused_call_gas: uCgl,
    unused_post_op_gas: uPost,
    call_unused_penalty_gas: callPenalty,
    post_op_unused_penalty_gas: postOpPenalty,
    total_unused_penalty_gas: totalPenalty,
  };
}

export function planMigrationFunding(options = {}) {
  if (options === null || typeof options !== "object" || Array.isArray(options)) {
    throw new TypeError("options must be a plain object");
  }
  for (const key of Object.keys(options)) {
    if (!PLAN_OPTION_KEYS.has(key)) {
      throw new TypeError(`Unknown option: ${JSON.stringify(key)}`);
    }
  }

  const workload_id = ownOpt(options, "workload_id", "migra_0_0");
  const provider_id = ownOpt(options, "provider_id", "pimlico");
  const ep_version = ownOpt(options, "ep_version", "v0.9");
  const network_id = ownOpt(options, "network_id", "ethereum_l1");
  const calldata_regime = ownOpt(options, "calldata_regime", "eip7623");
  const gas_price_gwei = ownOpt(options, "gas_price_gwei", "10");
  const eth_price_usd = ownOpt(options, "eth_price_usd", "3000");
  const payment_mode = ownOpt(options, "payment_mode", "verifying");
  const concurrent_ops = ownOpt(options, "concurrent_ops", 10);
  const safety_headroom_bps = ownOpt(options, "safety_headroom_bps", 2_000);
  const unused_call_gas = ownOpt(options, "unused_call_gas", 0);
  const unused_post_op_gas = ownOpt(options, "unused_post_op_gas", 0);
  const zero_bytes = ownOpt(options, "zero_bytes", null);
  const staked_paymaster = ownOpt(options, "staked_paymaster", false);
  const enterprise_tier = ownOpt(options, "enterprise_tier", false);
  const prefer_native_relay = ownOpt(options, "prefer_native_relay", true);
  const signing_phase = ownOpt(options, "signing_phase", "auto");

  if (typeof workload_id !== "string" || !Object.hasOwn(WORKLOADS, workload_id)) {
    throw new RangeError(`Unknown workload_id: ${JSON.stringify(workload_id)}`);
  }
  if (typeof provider_id !== "string" || !Object.hasOwn(PROVIDERS, provider_id)) {
    throw new RangeError(`Unknown provider_id: ${JSON.stringify(provider_id)}`);
  }
  if (typeof ep_version !== "string" || !ENTRYPOINT_VERSIONS.includes(ep_version)) {
    throw new RangeError(`Unknown ep_version: ${JSON.stringify(ep_version)}`);
  }
  if (typeof network_id !== "string" || !Object.hasOwn(NETWORKS, network_id)) {
    throw new RangeError(`Unknown network_id: ${JSON.stringify(network_id)}`);
  }
  if (typeof calldata_regime !== "string" || !CALLDATA_REGIMES.includes(calldata_regime)) {
    throw new RangeError(`Unknown calldata_regime: ${JSON.stringify(calldata_regime)}`);
  }
  if (typeof payment_mode !== "string" || !PAYMENT_MODES.includes(payment_mode)) {
    throw new RangeError(`Unknown payment_mode: ${JSON.stringify(payment_mode)}`);
  }
  if (typeof signing_phase !== "string" || !SIGNING_PHASE_OPTIONS.includes(signing_phase)) {
    throw new RangeError(`Unknown signing_phase: ${JSON.stringify(signing_phase)}`);
  }
  if (typeof staked_paymaster !== "boolean") {
    throw new TypeError("staked_paymaster must be a boolean");
  }
  if (typeof enterprise_tier !== "boolean") {
    throw new TypeError("enterprise_tier must be a boolean");
  }
  if (typeof prefer_native_relay !== "boolean") {
    throw new TypeError("prefer_native_relay must be a boolean");
  }

  const nOps = requireNonNegInt("concurrent_ops", concurrent_ops, 1, MAX_CONCURRENT_OPS);
  const headroomBps = requireNonNegInt(
    "safety_headroom_bps",
    safety_headroom_bps,
    0,
    MAX_SAFETY_HEADROOM_BPS,
  );
  const gasPriceWei = parseDecimalScaled(gas_price_gwei, 9, "gas_price_gwei");
  const ethPriceUsdCents = parseDecimalScaled(eth_price_usd, 2, "eth_price_usd");

  const workload = WORKLOADS[workload_id];
  const provider = PROVIDERS[provider_id];
  const network = NETWORKS[network_id];

  // 1. Direct tx calldata floor & binding gas
  const txFloors = computeCalldataFloors(workload.tx_wire_bytes, zero_bytes);
  const baselineStdCalldataGas = STD_NONZERO_BYTE_GAS * workload.tx_wire_bytes;
  const calldataZeroDiscount = baselineStdCalldataGas - txFloors.std_calldata_gas;
  const activeFloorGas =
    calldata_regime === "eip7623" ? txFloors.eip7623_floor_gas : txFloors.eip7976_floor_gas;
  const verificationGasLimit = workload.median_verify_gas;
  const adjustedRawTxGas = Math.max(
    TX_BASE_GAS + verificationGasLimit,
    workload.raw_tx_gas - calldataZeroDiscount,
  );
  const directTxGas = Math.max(adjustedRawTxGas, activeFloorGas);
  const calldataFloorBinding = activeFloorGas > adjustedRawTxGas;

  // 2. ERC-4337 UserOperation gas envelope
  const uPenalty = computeUnusedGasPenalty(ep_version, unused_call_gas, unused_post_op_gas);
  const rawExecAfterVerify = Math.max(
    0,
    workload.raw_tx_gas - TX_BASE_GAS - baselineStdCalldataGas - verificationGasLimit,
  );
  const baseCallGasLimit = Math.max(25_000, rawExecAfterVerify);
  const callGasLimit = baseCallGasLimit + uPenalty.unused_call_gas;

  let paymasterVerificationGasLimit;
  let basePostOpGas;
  let emptyContext;
  let requiresStake;
  let stakingRules;
  let feeBps;

  if (payment_mode === "verifying") {
    paymasterVerificationGasLimit = VERIFYING_PM_VERIFICATION_GAS;
    basePostOpGas = VERIFYING_PM_POST_OP_GAS;
    emptyContext = true;
    requiresStake = false;
    stakingRules = [];
    feeBps = provider.verifying_admin_fee_bps;
  } else {
    paymasterVerificationGasLimit = ERC20_PM_VERIFICATION_GAS;
    basePostOpGas = ERC20_PM_POST_OP_GAS;
    emptyContext = false;
    requiresStake = true;
    stakingRules = ["SREP-010", "STO-033", "STO-040", "STO-041"];
    feeBps = provider.erc20_markup_bps;
  }

  const paymasterPostOpGasLimit = basePostOpGas + uPenalty.unused_post_op_gas;

  const eip150HoldbackGas = Number(
    divCeil(verificationGasLimit + baseCallGasLimit, EIP_150_DIVISOR),
  );
  const directNonExecGas = Math.max(
    TX_BASE_GAS,
    directTxGas - verificationGasLimit - baseCallGasLimit,
  );
  const preVerificationGas = directNonExecGas + HANDLE_OPS_OVERHEAD_GAS + eip150HoldbackGas;

  const useropMaxGas =
    preVerificationGas +
    callGasLimit +
    verificationGasLimit +
    paymasterVerificationGasLimit +
    paymasterPostOpGasLimit;
  const useropBaseGas =
    useropMaxGas - uPenalty.unused_call_gas - uPenalty.unused_post_op_gas;
  const useropActualBilledGas = useropBaseGas + uPenalty.total_unused_penalty_gas;

  // 3. Exact Wei & USD Costs
  const directCostWei = BigInt(directTxGas) * gasPriceWei;
  const directCostUsdCents = weiToUsdCents(directCostWei, ethPriceUsdCents);

  const useropMaxCostWei = BigInt(useropMaxGas) * gasPriceWei;
  const useropMaxCostUsdCents = weiToUsdCents(useropMaxCostWei, ethPriceUsdCents);

  const useropEffectiveMaxCostWei = divRoundHalfUp(
    useropMaxCostWei * (BPS_DENOM + BigInt(feeBps)),
    BPS_DENOM,
  );
  const useropEffectiveMaxCostUsdCents = weiToUsdCents(
    useropEffectiveMaxCostWei,
    ethPriceUsdCents,
  );

  const unusedPenaltyWei = BigInt(uPenalty.total_unused_penalty_gas) * gasPriceWei;
  const unusedPenaltyUsdCents = weiToUsdCents(unusedPenaltyWei, ethPriceUsdCents);

  // 4. AA31 / EREP-010 Burst depositTo() Pre-Funding Sizing
  const burstBaseWei = BigInt(nOps) * useropMaxCostWei;
  const burstDepositWei = divCeil(
    burstBaseWei * (BPS_DENOM + BigInt(headroomBps)),
    BPS_DENOM,
  );
  const burstDepositUsdCents = weiToUsdCents(burstDepositWei, ethPriceUsdCents);

  // 5. Parallel Signing & AA34 Risk Analysis
  const parallelSigningSupported = ep_version === "v0.9";
  let resolvedSigningPhase;
  if (signing_phase !== "auto") {
    if (!provider.supports_signing_phase) {
      throw new RangeError(
        `signing_phase ${JSON.stringify(signing_phase)} is not supported by provider ${JSON.stringify(provider_id)}`,
      );
    }
    if (!parallelSigningSupported) {
      throw new RangeError(
        `signing_phase ${JSON.stringify(signing_phase)} requires ep_version 'v0.9'`,
      );
    }
    resolvedSigningPhase = signing_phase;
  } else if (provider.supports_signing_phase && parallelSigningSupported) {
    resolvedSigningPhase = "commit";
  } else {
    resolvedSigningPhase = "none";
  }

  // 6. Policy & Protocol Blocker Flags
  const erc7562Lim010Blocked = workload.userop_bytes > ERC_7562_MAX_USEROP_SIZE_BYTES;
  const erc7562Lim060Blocked = verificationGasLimit > ERC_7562_MAX_VERIFICATION_GAS;
  const canonicalMempoolBlocked = erc7562Lim010Blocked || erc7562Lim060Blocked;

  const eip7825DirectBlocked = directTxGas > network.tx_gas_cap;
  const eip7825HandleopsBlocked = useropMaxGas > network.tx_gas_cap;
  const geth128kibBlocked = workload.tx_wire_bytes > GETH_TX_MAX_SIZE_BYTES;
  const l2SequencerCapBlocked = workload.tx_wire_bytes > network.tx_size_cap_bytes;
  const eip8141_100kVerifyBlocked = verificationGasLimit > EIP_8141_PUBLIC_MAX_VERIFY_GAS;
  const epSerialSigningAa34Risk = ep_version === "v0.7" || ep_version === "v0.8";

  const providerEpUnsupported = !provider.supported_ep_versions.includes(ep_version);
  const providerVglBlocked = verificationGasLimit > provider.max_verification_gas;
  const providerBundleGasBlocked = useropMaxGas > provider.max_op_bundle_gas;
  const providerCalldataBlocked = workload.userop_bytes > provider.max_bundle_calldata_bytes;

  const spendCapCents = provider.max_spend_per_uo_usd_cents;
  const alchemy20usdCapBlocked =
    spendCapCents !== null && useropEffectiveMaxCostUsdCents > spendCapCents;
  const erc20EnterpriseGated =
    payment_mode === "erc20" && provider.erc20_enterprise_only && !enterprise_tier;
  const erc20StakeRequiredUnmet = payment_mode === "erc20" && !staked_paymaster;

  const flags = {
    alchemy_20usd_cap_blocked: alchemy20usdCapBlocked,
    canonical_mempool_blocked: canonicalMempoolBlocked,
    eip7825_direct_blocked: eip7825DirectBlocked,
    eip7825_handleops_blocked: eip7825HandleopsBlocked,
    eip8141_100k_verify_blocked: eip8141_100kVerifyBlocked,
    ep_serial_signing_aa34_risk: epSerialSigningAa34Risk,
    erc20_enterprise_gated: erc20EnterpriseGated,
    erc20_stake_required_unmet: erc20StakeRequiredUnmet,
    erc7562_lim010_blocked: erc7562Lim010Blocked,
    erc7562_lim060_blocked: erc7562Lim060Blocked,
    geth_128kib_blocked: geth128kibBlocked,
    l2_sequencer_cap_blocked: l2SequencerCapBlocked,
    provider_bundle_gas_blocked: providerBundleGasBlocked,
    provider_calldata_blocked: providerCalldataBlocked,
    provider_ep_unsupported: providerEpUnsupported,
    provider_vgl_blocked: providerVglBlocked,
  };

  const blockerPairs = [
    ["ALCHEMY_20USD_CAP", alchemy20usdCapBlocked],
    ["EIP-7825_DIRECT", eip7825DirectBlocked],
    ["EIP-7825_HANDLEOPS", eip7825HandleopsBlocked],
    ["EIP-8141_100K_VERIFY", eip8141_100kVerifyBlocked],
    ["EP_SERIAL_SIGNING_AA34", epSerialSigningAa34Risk],
    ["ERC-7562_LIM-010", erc7562Lim010Blocked],
    ["ERC-7562_LIM-060", erc7562Lim060Blocked],
    ["ERC20_ENTERPRISE_GATED", erc20EnterpriseGated],
    ["ERC20_STAKE_REQUIRED", erc20StakeRequiredUnmet],
    ["GETH_128KIB", geth128kibBlocked],
    ["L2_SEQUENCER_CAP", l2SequencerCapBlocked],
    ["PROVIDER_BUNDLE_GAS_CAP", providerBundleGasBlocked],
    ["PROVIDER_CALLDATA_CAP", providerCalldataBlocked],
    ["PROVIDER_EP_UNSUPPORTED", providerEpUnsupported],
    ["PROVIDER_VGL_CAP", providerVglBlocked],
  ];
  const activeBlockers = blockerPairs.filter(([, active]) => active).map(([code]) => code);

  const providerPolicyPass = !(
    providerEpUnsupported ||
    providerVglBlocked ||
    providerBundleGasBlocked ||
    providerCalldataBlocked ||
    alchemy20usdCapBlocked
  );

  // 7. Deterministic Route Selection
  let primaryRoute;
  let routeRationale;
  let requiresPrivateBundler = false;

  if (geth128kibBlocked || l2SequencerCapBlocked || eip7825DirectBlocked) {
    primaryRoute = "SPLIT_OR_DIRECT_TX";
    routeRationale =
      "Exceeds Geth 128 KiB txMaxSize, L2 sequencer calldata cap, or direct " +
      "EIP-7825 16,777,216 gas cap; split proof/certs or submit via private builder.";
  } else if (workload.native_relay_eligible && prefer_native_relay) {
    primaryRoute = "NATIVE_EIP1559_RELAY";
    routeRationale =
      "Permissionless native EIP-1559 relay bypasses ERC-4337 LIM-010/LIM-060, " +
      "handleOps overhead, and AA34 serial signing risk.";
  } else if (eip7825HandleopsBlocked) {
    primaryRoute = "SPLIT_OR_DIRECT_TX";
    routeRationale =
      "Fits EIP-7825 (16,777,216) as a direct tx but overflows under ERC-4337 " +
      "handleOps overhead; submit as direct EIP-1559 tx or split verification.";
  } else if (payment_mode === "erc20") {
    if (
      provider.erc20_supported &&
      !erc20EnterpriseGated &&
      !erc20StakeRequiredUnmet &&
      providerPolicyPass &&
      !canonicalMempoolBlocked
    ) {
      primaryRoute = "ERC20_PAYMASTER";
      routeRationale =
        "Staked ERC-20 paymaster within canonical ERC-7562 and provider policy " +
        "caps; postOp settlement active.";
    } else {
      primaryRoute = "PRIVATE_BUNDLER_REQUIRED";
      requiresPrivateBundler = true;
      routeRationale =
        "ERC-20 sponsorship blocked by canonical ERC-7562 limits, provider caps, " +
        "Enterprise gating, or unstaked paymaster (SREP-010/STO-033); use private " +
        "bundler or pure verifying paymaster.";
    }
  } else if (providerPolicyPass && ep_version === "v0.9") {
    primaryRoute = "VERIFYING_PAYMASTER_V09";
    requiresPrivateBundler = canonicalMempoolBlocked;
    routeRationale =
      "Pure verifying paymaster on EP v0.9 using PAYMASTER_SIG_MAGIC " +
      "(0x22e325a297439656) for parallel PQ signing with empty context and " +
      "zero postOp staking friction.";
  } else {
    primaryRoute = "PRIVATE_BUNDLER_REQUIRED";
    requiresPrivateBundler = true;
    routeRationale =
      "Canonical ERC-7562, EP v0.7/v0.8 serial AA34 risk, or selected provider " +
      "caps/EP support block sponsorship; route via self-hosted alto/voltaire " +
      "bundler (10M VGL) on EP v0.9.";
  }

  const gasPriceGweiStr =
    formatFixed(gasPriceWei, 9).replace(/0+$/, "").replace(/\.$/, "") || "0";

  return {
    inputs: {
      calldata_regime,
      concurrent_ops: nOps,
      enterprise_tier,
      ep_version,
      eth_price_usd: formatFixed(ethPriceUsdCents, 2),
      gas_price_gwei: gasPriceGweiStr,
      network_id,
      payment_mode,
      prefer_native_relay,
      provider_id,
      safety_headroom_bps: headroomBps,
      signing_phase,
      staked_paymaster,
      unused_call_gas: uPenalty.unused_call_gas,
      unused_post_op_gas: uPenalty.unused_post_op_gas,
      workload_id,
      zero_bytes: txFloors.zero_bytes,
    },
    workload: {
      category: workload.category,
      erc8569_batch: workload.erc8569_batch,
      experimental: workload.experimental,
      id: workload.id,
      label: workload.label,
      native_relay_eligible: workload.native_relay_eligible,
      sig_bytes: workload.sig_bytes,
      tx_wire_bytes: workload.tx_wire_bytes,
      userop_bytes: workload.userop_bytes,
      verifications: workload.verifications,
    },
    provider: {
      bundler: provider.bundler,
      eip7702_opt_in: provider.eip7702_opt_in,
      eip7702_supported: provider.eip7702_supported,
      erc7677_supported: provider.erc7677_supported,
      fee_or_markup_bps: feeBps,
      id: provider.id,
      label: provider.label,
      needs_verify_fields: [...provider.needs_verify_fields],
      supported_ep_versions: [...provider.supported_ep_versions],
    },
    gas: {
      active_floor_gas: activeFloorGas,
      base_call_gas_limit: baseCallGasLimit,
      call_gas_limit: callGasLimit,
      calldata_floor_binding: calldataFloorBinding,
      calldata_tokens: txFloors.calldata_tokens,
      direct_tx_gas: directTxGas,
      eip150_holdback_gas: eip150HoldbackGas,
      eip7623_floor_gas: txFloors.eip7623_floor_gas,
      eip7976_floor_gas: txFloors.eip7976_floor_gas,
      eip7976_ref_tx_gas: workload.eip7976_ref_tx_gas,
      frame_gas: workload.frame_gas,
      handle_ops_overhead_gas: HANDLE_OPS_OVERHEAD_GAS,
      nonzero_bytes: txFloors.nonzero_bytes,
      paymaster_post_op_gas_limit: paymasterPostOpGasLimit,
      paymaster_verification_gas_limit: paymasterVerificationGasLimit,
      pre_verification_gas: preVerificationGas,
      raw_tx_gas: workload.raw_tx_gas,
      std_calldata_gas: txFloors.std_calldata_gas,
      userop_actual_billed_gas: useropActualBilledGas,
      userop_base_gas: useropBaseGas,
      userop_max_gas: useropMaxGas,
      verification_gas_limit: verificationGasLimit,
      zero_bytes: txFloors.zero_bytes,
    },
    unused_gas_penalty: {
      call_unused_penalty_gas: uPenalty.call_unused_penalty_gas,
      penalty_active: uPenalty.penalty_active,
      penalty_percent: uPenalty.penalty_percent,
      penalty_usd: formatFixed(unusedPenaltyUsdCents, 2),
      penalty_usd_cents: unusedPenaltyUsdCents,
      penalty_wei: unusedPenaltyWei.toString(),
      post_op_unused_penalty_gas: uPenalty.post_op_unused_penalty_gas,
      threshold_gas: uPenalty.threshold_gas,
      total_unused_penalty_gas: uPenalty.total_unused_penalty_gas,
    },
    economics: {
      direct_tx_cost_eth: formatWeiAsEth(directCostWei),
      direct_tx_cost_usd: formatFixed(directCostUsdCents, 2),
      direct_tx_cost_usd_cents: directCostUsdCents,
      direct_tx_cost_wei: directCostWei.toString(),
      fee_or_markup_bps: feeBps,
      userop_effective_max_cost_eth: formatWeiAsEth(useropEffectiveMaxCostWei),
      userop_effective_max_cost_usd: formatFixed(useropEffectiveMaxCostUsdCents, 2),
      userop_effective_max_cost_usd_cents: useropEffectiveMaxCostUsdCents,
      userop_effective_max_cost_wei: useropEffectiveMaxCostWei.toString(),
      userop_max_cost_eth: formatWeiAsEth(useropMaxCostWei),
      userop_max_cost_usd: formatFixed(useropMaxCostUsdCents, 2),
      userop_max_cost_usd_cents: useropMaxCostUsdCents,
      userop_max_cost_wei: useropMaxCostWei.toString(),
    },
    paymaster_deposit_sizing: {
      burst_base_eth: formatWeiAsEth(burstBaseWei),
      burst_base_wei: burstBaseWei.toString(),
      burst_deposit_eth: formatWeiAsEth(burstDepositWei),
      burst_deposit_usd: formatFixed(burstDepositUsdCents, 2),
      burst_deposit_usd_cents: burstDepositUsdCents,
      burst_deposit_wei: burstDepositWei.toString(),
      concurrent_ops: nOps,
      empty_context: emptyContext,
      requires_stake: requiresStake,
      rule_ref: "AA31/EREP-010",
      safety_headroom_bps: headroomBps,
      staking_rules: stakingRules,
    },
    signing: {
      candide_signing_phase: resolvedSigningPhase,
      ep_version,
      parallel_signing_supported: parallelSigningSupported,
      paymaster_sig_magic: parallelSigningSupported ? PAYMASTER_SIG_MAGIC : null,
      serial_signing_aa34_risk: epSerialSigningAa34Risk,
    },
    policy: {
      active_blockers: activeBlockers,
      flags,
      provider_policy_pass: providerPolicyPass,
    },
    routing: {
      primary_route: primaryRoute,
      rationale: routeRationale,
      requires_private_bundler: requiresPrivateBundler,
    },
  };
}

export const plan_migration_funding = planMigrationFunding;

export function listPresets() {
  return {
    constants: {
      ARBITRUM_TX_SIZE_CAP_BYTES,
      CANDIDE_SIGNING_PHASES: [...CANDIDE_SIGNING_PHASES],
      EIP_7623_BASE_GAS,
      EIP_7623_FLOOR_PER_TOKEN,
      EIP_7825_TX_GAS_CAP,
      EIP_7976_BASE_GAS,
      EIP_7976_FLOOR_PER_TOKEN,
      EIP_8141_PUBLIC_MAX_VERIFY_GAS,
      ERC_7562_MAX_USEROP_SIZE_BYTES,
      ERC_7562_MAX_VERIFICATION_GAS,
      GETH_TX_MAX_SIZE_BYTES,
      LINEA_TX_SIZE_CAP_BYTES,
      PAYMASTER_SIG_MAGIC,
      ROUTES: [...ROUTES],
      UNUSED_GAS_PENALTY_PERCENT,
      UNUSED_GAS_PENALTY_THRESHOLD,
    },
    networks: Object.keys(NETWORKS),
    providers: Object.keys(PROVIDERS),
    workloads: Object.keys(WORKLOADS),
  };
}

export const VECTOR_GAS_REGIMES = Object.freeze([
  Object.freeze({
    id: "l1_eip7623_1gwei",
    network_id: "ethereum_l1",
    calldata_regime: "eip7623",
    gas_price_gwei: "1",
    eth_price_usd: "3000",
  }),
  Object.freeze({
    id: "l1_eip7623_10gwei",
    network_id: "ethereum_l1",
    calldata_regime: "eip7623",
    gas_price_gwei: "10",
    eth_price_usd: "3000",
  }),
  Object.freeze({
    id: "l1_eip7976_10gwei",
    network_id: "ethereum_l1",
    calldata_regime: "eip7976",
    gas_price_gwei: "10",
    eth_price_usd: "3000",
  }),
  Object.freeze({
    id: "arbitrum_eip7976_0_02gwei",
    network_id: "arbitrum",
    calldata_regime: "eip7976",
    gas_price_gwei: "0.02",
    eth_price_usd: "3000",
  }),
  Object.freeze({
    id: "linea_eip7623_0_05gwei",
    network_id: "linea",
    calldata_regime: "eip7623",
    gas_price_gwei: "0.05",
    eth_price_usd: "3000",
  }),
]);

export function generateVectors() {
  const matrixVectors = [];
  for (const workloadId of Object.keys(WORKLOADS)) {
    for (const providerId of Object.keys(PROVIDERS)) {
      for (const epVersion of ENTRYPOINT_VERSIONS) {
        for (const regime of VECTOR_GAS_REGIMES) {
          const res = planMigrationFunding({
            workload_id: workloadId,
            provider_id: providerId,
            ep_version: epVersion,
            network_id: regime.network_id,
            calldata_regime: regime.calldata_regime,
            gas_price_gwei: regime.gas_price_gwei,
            eth_price_usd: regime.eth_price_usd,
          });
          matrixVectors.push({
            active_blockers: res.policy.active_blockers,
            burst_deposit_eth: res.paymaster_deposit_sizing.burst_deposit_eth,
            burst_deposit_wei: res.paymaster_deposit_sizing.burst_deposit_wei,
            calldata_floor_binding: res.gas.calldata_floor_binding,
            direct_tx_cost_usd: res.economics.direct_tx_cost_usd,
            direct_tx_gas: res.gas.direct_tx_gas,
            ep_version: epVersion,
            parallel_signing_supported: res.signing.parallel_signing_supported,
            primary_route: res.routing.primary_route,
            provider_id: providerId,
            provider_policy_pass: res.policy.provider_policy_pass,
            regime_id: regime.id,
            requires_private_bundler: res.routing.requires_private_bundler,
            userop_effective_max_cost_usd: res.economics.userop_effective_max_cost_usd,
            userop_max_gas: res.gas.userop_max_gas,
            workload_id: workloadId,
          });
        }
      }
    }
  }

  const edgeCasesSpec = [
    [
      "penalty_v07_pooled_no_threshold",
      {
        workload_id: "slh_dsa_single",
        provider_id: "pimlico",
        ep_version: "v0.7",
        unused_call_gas: 25_000,
        unused_post_op_gas: 25_000,
      },
    ],
    [
      "penalty_v08_boundary_40000",
      {
        workload_id: "slh_dsa_single",
        provider_id: "pimlico",
        ep_version: "v0.8",
        unused_call_gas: 40_000,
      },
    ],
    [
      "penalty_v08_boundary_40001",
      {
        workload_id: "slh_dsa_single",
        provider_id: "pimlico",
        ep_version: "v0.8",
        unused_call_gas: 40_001,
      },
    ],
    [
      "penalty_v09_1m_padding_and_postop",
      {
        workload_id: "leansphincs_160",
        provider_id: "pimlico",
        ep_version: "v0.9",
        payment_mode: "erc20",
        staked_paymaster: true,
        unused_call_gas: 1_000_000,
        unused_post_op_gas: 50_000,
      },
    ],
    [
      "erc20_pimlico_staked_leansphincs",
      {
        workload_id: "leansphincs_160",
        provider_id: "pimlico",
        ep_version: "v0.9",
        payment_mode: "erc20",
        staked_paymaster: true,
      },
    ],
    [
      "erc20_pimlico_unstaked_blocked",
      {
        workload_id: "leansphincs_160",
        provider_id: "pimlico",
        ep_version: "v0.9",
        payment_mode: "erc20",
        staked_paymaster: false,
      },
    ],
    [
      "erc20_alchemy_non_enterprise_blocked",
      {
        workload_id: "calendar_shrincs_fast",
        provider_id: "alchemy",
        ep_version: "v0.9",
        payment_mode: "erc20",
        staked_paymaster: true,
        enterprise_tier: false,
        gas_price_gwei: "5",
      },
    ],
    [
      "erc20_alchemy_enterprise_allowed",
      {
        workload_id: "calendar_shrincs_fast",
        provider_id: "alchemy",
        ep_version: "v0.9",
        payment_mode: "erc20",
        staked_paymaster: true,
        enterprise_tier: true,
        gas_price_gwei: "5",
      },
    ],
    [
      "migra_forced_4337_comparison",
      {
        workload_id: "migra_0_0",
        provider_id: "pimlico",
        ep_version: "v0.9",
        prefer_native_relay: false,
      },
    ],
    [
      "candide_finalize_phase_v09",
      {
        workload_id: "calendar_shrincs_fast",
        provider_id: "candide",
        ep_version: "v0.9",
        signing_phase: "finalize",
      },
    ],
    [
      "zero_bytes_split_stark_v031_eip7976",
      {
        workload_id: "stark_v031_l1",
        provider_id: "pimlico",
        ep_version: "v0.9",
        calldata_regime: "eip7976",
        zero_bytes: 25_000,
      },
    ],
    [
      "burst_deposit_zero_headroom_10_ops",
      {
        workload_id: "migra_deferred_2_8",
        provider_id: "pimlico",
        ep_version: "v0.9",
        concurrent_ops: 10,
        safety_headroom_bps: 0,
        gas_price_gwei: "10",
      },
    ],
  ];

  const edgeVectors = edgeCasesSpec.map(([caseId, spec]) => ({
    case_id: caseId,
    result: planMigrationFunding(spec),
  }));

  return {
    edge_count: edgeVectors.length,
    edge_vectors: edgeVectors,
    matrix_count: matrixVectors.length,
    matrix_vectors: matrixVectors,
    schema_version: "kit-l-paymaster-pq-sim-v1",
  };
}

export function runSelfTest() {
  const checks = [];
  const check = (name, cond, detail = "") => {
    checks.push([name, Boolean(cond), detail]);
  };

  const rMigra = planMigrationFunding({
    workload_id: "migra_0_0",
    provider_id: "pimlico",
    ep_version: "v0.9",
  });
  check("migra_0_0_native_relay", rMigra.routing.primary_route === "NATIVE_EIP1559_RELAY");
  check("migra_0_0_direct_usd_61_31", rMigra.economics.direct_tx_cost_usd === "61.31");

  const rSlhPim = planMigrationFunding({
    workload_id: "slh_dsa_single",
    provider_id: "pimlico",
    ep_version: "v0.9",
  });
  check("slh_pimlico_v09_verifying", rSlhPim.routing.primary_route === "VERIFYING_PAYMASTER_V09");
  check("slh_pimlico_v09_magic", rSlhPim.signing.paymaster_sig_magic === PAYMASTER_SIG_MAGIC);
  check(
    "slh_pimlico_lim010_and_lim060",
    rSlhPim.policy.flags.erc7562_lim010_blocked && rSlhPim.policy.flags.erc7562_lim060_blocked,
  );

  const rSlhAlc = planMigrationFunding({
    workload_id: "slh_dsa_single",
    provider_id: "alchemy",
    ep_version: "v0.9",
  });
  check("slh_alchemy_20usd_blocked", rSlhAlc.policy.flags.alchemy_20usd_cap_blocked);
  check(
    "slh_alchemy_private_bundler",
    rSlhAlc.routing.primary_route === "PRIVATE_BUNDLER_REQUIRED",
  );

  const rCal = planMigrationFunding({
    workload_id: "calendar_shrincs_fast",
    provider_id: "pimlico",
    ep_version: "v0.9",
  });
  check("cal_fits_eip8141_100k", !rCal.policy.flags.eip8141_100k_verify_blocked);
  check("cal_fits_erc7562", !rCal.policy.flags.canonical_mempool_blocked);

  const rErc20 = planMigrationFunding({
    workload_id: "leansphincs_160",
    provider_id: "pimlico",
    ep_version: "v0.9",
    payment_mode: "erc20",
    staked_paymaster: true,
  });
  check("erc20_staked_route", rErc20.routing.primary_route === "ERC20_PAYMASTER");
  check("erc20_10pct_markup", rErc20.economics.fee_or_markup_bps === 1_000);

  const rC64 = planMigrationFunding({
    workload_id: "fp4_compact128_v2_c64",
    provider_id: "pimlico",
    ep_version: "v0.9",
  });
  check("c64_direct_fits_7825", !rC64.policy.flags.eip7825_direct_blocked);
  check("c64_handleops_overflows_7825", rC64.policy.flags.eip7825_handleops_blocked);
  check("c64_split_or_direct", rC64.routing.primary_route === "SPLIT_OR_DIRECT_TX");

  const rV090 = planMigrationFunding({
    workload_id: "stark_v090_l2",
    provider_id: "pimlico",
    ep_version: "v0.9",
  });
  check("v090_geth_128kib_blocked", rV090.policy.flags.geth_128kib_blocked);
  check("v090_split_or_direct", rV090.routing.primary_route === "SPLIT_OR_DIRECT_TX");

  const pV07_30k = computeUnusedGasPenalty("v0.7", 30_000, 0);
  const pV07Pool = computeUnusedGasPenalty("v0.7", 25_000, 25_000);
  const pV07_1m = computeUnusedGasPenalty("v0.7", 1_000_000, 0);
  const pV08 = computeUnusedGasPenalty("v0.8", 1_000_000, 50_000);
  const pBdr = computeUnusedGasPenalty("v0.9", 40_000, 40_001);
  check(
    "penalty_v07_30k_no_threshold",
    pV07_30k.penalty_active &&
      pV07_30k.threshold_gas === 0 &&
      pV07_30k.total_unused_penalty_gas === 3_000,
  );
  check("penalty_v07_pooled_25k_25k", pV07Pool.total_unused_penalty_gas === 5_000);
  check("penalty_v07_1m_padding", pV07_1m.total_unused_penalty_gas === 100_000);
  check("penalty_v08_105000", pV08.total_unused_penalty_gas === 105_000);
  check(
    "penalty_v09_threshold",
    pBdr.call_unused_penalty_gas === 0 && pBdr.post_op_unused_penalty_gas === 4_000,
  );

  const rArb = planMigrationFunding({
    workload_id: "stark_v031_l1",
    provider_id: "pimlico",
    ep_version: "v0.9",
    network_id: "arbitrum",
  });
  check("arb_95kb_blocked", rArb.policy.flags.l2_sequencer_cap_blocked);
  check("arb_split_or_direct", rArb.routing.primary_route === "SPLIT_OR_DIRECT_TX");

  const passed = checks.filter(([, ok]) => ok).length;
  const failed = checks
    .filter(([, ok]) => !ok)
    .map(([name, , detail]) => ({ detail, name }));
  return {
    failed,
    ok: failed.length === 0,
    passed,
    total: checks.length,
  };
}

function sortKeysDeep(value) {
  if (Array.isArray(value)) {
    return value.map(sortKeysDeep);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Non-finite number forbidden in canonical JSON");
    }
    return Object.is(value, -0) ? 0 : value;
  }
  if (value !== null && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      Object.defineProperty(out, key, {
        value: sortKeysDeep(value[key]),
        enumerable: true,
        configurable: true,
        writable: true,
      });
    }
    return out;
  }
  return value;
}

function escapeNonAsciiJson(jsonStr) {
  return jsonStr.replace(
    /[\u007f-\uffff]/g,
    (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`,
  );
}

export function canonicalJson(obj) {
  return escapeNonAsciiJson(JSON.stringify(sortKeysDeep(obj), null, 2));
}

function parseIntArg(flag, value) {
  if (value === undefined || value.length > 32 || !/^\d+$/.test(value)) {
    throw new Error(`${flag} requires an unsigned ASCII integer value`);
  }
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed)) {
    throw new Error(`${flag} integer out of safe range`);
  }
  return parsed;
}

function parseCliArgs(argv) {
  const planOpts = {
    workload_id: "migra_0_0",
    provider_id: "pimlico",
    ep_version: "v0.9",
    network_id: "ethereum_l1",
    calldata_regime: "eip7623",
    gas_price_gwei: "10",
    eth_price_usd: "3000",
    payment_mode: "verifying",
    concurrent_ops: 10,
    safety_headroom_bps: 2_000,
    unused_call_gas: 0,
    unused_post_op_gas: 0,
    zero_bytes: null,
    staked_paymaster: false,
    enterprise_tier: false,
    prefer_native_relay: true,
    signing_phase: "auto",
  };
  const actions = {
    list_presets: false,
    vectors: false,
    self_test: false,
    help: false,
  };

  const boolFlags = new Set([
    "-h",
    "--help",
    "--self-test",
    "--list-presets",
    "--vectors",
    "--staked-paymaster",
    "--enterprise-tier",
    "--no-native-relay",
  ]);
  const valueFlags = new Set([
    "--workload",
    "--provider",
    "--ep-version",
    "--network",
    "--calldata-regime",
    "--gas-price-gwei",
    "--eth-price-usd",
    "--payment-mode",
    "--concurrent-ops",
    "--safety-headroom-bps",
    "--unused-call-gas",
    "--unused-post-op-gas",
    "--zero-bytes",
    "--signing-phase",
  ]);

  for (let i = 0; i < argv.length; i += 1) {
    let token = argv[i];
    let eqVal = undefined;
    const eqIdx = token.indexOf("=");
    if (token.startsWith("--") && eqIdx !== -1) {
      eqVal = token.slice(eqIdx + 1);
      token = token.slice(0, eqIdx);
    }

    if (boolFlags.has(token) && eqVal !== undefined) {
      throw new Error(`${token} does not take an explicit value`);
    }

    const nextVal = () => {
      if (eqVal !== undefined) {
        return eqVal;
      }
      if (i + 1 >= argv.length) {
        throw new Error(`Missing value for ${token}`);
      }
      i += 1;
      return argv[i];
    };

    if (token === "-h" || token === "--help") {
      if (eqVal !== undefined) {
        throw new Error(`${token} does not accept a value`);
      }
      actions.help = true;
      return { actions, planOpts };
    } else if (token === "--self-test") {
      actions.self_test = true;
    } else if (token === "--list-presets") {
      actions.list_presets = true;
    } else if (token === "--vectors") {
      actions.vectors = true;
    } else if (token === "--staked-paymaster") {
      planOpts.staked_paymaster = true;
    } else if (token === "--enterprise-tier") {
      planOpts.enterprise_tier = true;
    } else if (token === "--no-native-relay") {
      planOpts.prefer_native_relay = false;
    } else if (valueFlags.has(token)) {
      const val = nextVal();
      if (token === "--workload") planOpts.workload_id = val;
      else if (token === "--provider") planOpts.provider_id = val;
      else if (token === "--ep-version") planOpts.ep_version = val;
      else if (token === "--network") planOpts.network_id = val;
      else if (token === "--calldata-regime") planOpts.calldata_regime = val;
      else if (token === "--gas-price-gwei") planOpts.gas_price_gwei = val;
      else if (token === "--eth-price-usd") planOpts.eth_price_usd = val;
      else if (token === "--payment-mode") planOpts.payment_mode = val;
      else if (token === "--concurrent-ops") planOpts.concurrent_ops = parseIntArg(token, val);
      else if (token === "--safety-headroom-bps") {
        planOpts.safety_headroom_bps = parseIntArg(token, val);
      } else if (token === "--unused-call-gas") planOpts.unused_call_gas = parseIntArg(token, val);
      else if (token === "--unused-post-op-gas") {
        planOpts.unused_post_op_gas = parseIntArg(token, val);
      } else if (token === "--zero-bytes") planOpts.zero_bytes = parseIntArg(token, val);
      else if (token === "--signing-phase") planOpts.signing_phase = val;
    } else {
      throw new Error(`Unknown CLI argument: ${token}`);
    }
  }
  return { actions, planOpts };
}

export function main(argv = process.argv.slice(2)) {
  try {
    const { actions, planOpts } = parseCliArgs(argv);
    if (actions.help) {
      console.log(
        "Usage: node paymaster_pq_sim.mjs [--workload ID] [--provider ID] " +
          "[--ep-version v0.7|v0.8|v0.9] [--network ID] [--calldata-regime eip7623|eip7976] " +
          "[--gas-price-gwei N] [--eth-price-usd N] [--payment-mode verifying|erc20] " +
          "[--concurrent-ops N] [--safety-headroom-bps N] [--unused-call-gas N] " +
          "[--unused-post-op-gas N] [--zero-bytes N] [--staked-paymaster] " +
          "[--enterprise-tier] [--no-native-relay] [--signing-phase auto|commit|finalize] " +
          "[--list-presets] [--vectors] [--self-test]",
      );
      return 0;
    }
    if (actions.self_test) {
      const res = runSelfTest();
      console.log(canonicalJson(res));
      return res.ok ? 0 : 1;
    }
    if (actions.list_presets) {
      console.log(canonicalJson(listPresets()));
      return 0;
    }
    if (actions.vectors) {
      console.log(canonicalJson(generateVectors()));
      return 0;
    }
    const result = planMigrationFunding(planOpts);
    console.log(canonicalJson(result));
    return 0;
  } catch (err) {
    console.error(canonicalJson({ error: String(err.message || err), ok: false }));
    return 2;
  }
}

function isMainModule() {
  if (!process.argv[1]) {
    return false;
  }
  try {
    const scriptReal = fs.realpathSync(path.resolve(process.argv[1]));
    const moduleReal = fs.realpathSync(fileURLToPath(import.meta.url));
    return scriptReal === moduleReal;
  } catch {
    return false;
  }
}

if (isMainModule()) {
  process.exitCode = main();
}
