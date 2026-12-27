# ERC-4337 & EIP-7702 Paymaster Post-Quantum Sponsorship Simulator

> **Status.** Offline, zero-dependency Python 3 + Node.js simulation toolkit for testnets and protocol economics modeling only. Unaudited research software — never use with real funds. Unexposed hosted RPC provider caps are explicitly tagged `[NEEDS_VERIFY]` pending live RPC probes.

Dual-runtime (`paymaster_pq_sim.py` + `paymaster_pq_sim.mjs`) simulator with **byte-for-byte canonical JSON parity (`diff = 0`)** modeling ERC-4337 (`v0.7`, `v0.8`, `v0.9`), EIP-7702, and EIP-8141 post-quantum sponsorship economics across 10 calibrated Glaux / `pq-stark-prover` workloads, 6 paymaster providers, and 5 Ethereum L1/L2 networks.

## Files

| File | Role |
| --- | --- |
| `paymaster_pq_sim.py` | Pure Python 3 stdlib library & CLI (`plan_migration_funding`, `--vectors`, `--self-test`, `--list-presets`) |
| `paymaster_pq_sim.mjs` | Pure Node.js ES module mirror (`planMigrationFunding`, `--vectors`, `--self-test`, `--list-presets`) with exact `diff = 0` parity |
| `test_kit_l_paymaster_pq.py` | Offline `unittest` suite covering protocol rules, negative validation, Python/Node parity across all 900 matrix + 12 edge vectors, and hygiene |
| `README.md` | Protocol constants, workload catalog, provider matrix with `[NEEDS_VERIFY]` annotations, and usage |

## Protocol Constants & Economics Modeled

- **EntryPoint `v0.9` Parallel Signing:** `PAYMASTER_SIG_MAGIC = 0x22e325a297439656` enables parallel PQ and paymaster signing without serial `AA34` invalidation risk present on `v0.7`/`v0.8` (plus Candide `signingPhase: "commit" | "finalize"`).
- **Unused-Gas Penalty (`v0.7` / `v0.8` / `v0.9`):** `UNUSED_GAS_PENALTY_PERCENT = 10%` across all three EntryPoint versions:
  - **`v0.7`:** pools `callGasLimit + paymasterPostOpGasLimit` unused execution gas with **no threshold** (`threshold_gas = 0`) before applying the `10%` floor (`(pooled_unused * 10) // 100`; `call_unused_penalty_gas + post_op_unused_penalty_gas == total_unused_penalty_gas`). For example, `30,000` unused CGL burns `3,000` gas, and `25,000 + 25,000` pooled unused gas burns `5,000` gas.
  - **`v0.8` / `v0.9`:** applied per field whenever unused `callGasLimit` or `paymasterPostOpGasLimit > 40,000` (`threshold_gas = 40,000`; `40,000` incurs `0` penalty, `40,001` incurs `4,000`). Static `1,000,000` gas padding burns `100,000` gas on `v0.7`, `v0.8`, and `v0.9`.
- **Worst-Case Pre-Charge & `AA31 / EREP-010` Burst Deposit Sizing:**
  - `maxCost = (preVerificationGas + callGasLimit + verificationGasLimit + paymasterVerificationGasLimit + paymasterPostOpGasLimit) * maxFeePerGas`
  - Burst `depositTo()` pre-funding for `N` concurrent pending PQ operations = `ceil(N * maxCost * (10000 + safetyHeadroomBps) / 10000)`.
  - **Verifying paymaster** (`empty context`, `paymasterPostOpGasLimit = 0`, zero stake friction) vs **ERC-20 token paymaster** (requires staked paymaster under `SREP-010` / `STO-033` / `STO-040` / `STO-041` + provider markup).
- **Calldata Floors & Hard Protocol Caps:**
  - `EIP-7623`: `21,000 + 10 * (zero_bytes + 4 * nonzero_bytes)` (`40 g/nonzero B`, `10 g/zero B`).
  - `EIP-7976` + `EIP-2780`: `15,000 + 16 * (zero_bytes + 4 * nonzero_bytes)` (`64 g/nonzero B`, `16 g/zero B`).
  - `EIP-7825` (Final/Fusaka): `16,777,216` (`2^24`) gas/tx cap.
  - Geth public mempool `txMaxSize`: `131,072 B` (`128 KiB`).
  - L2 sequencer calldata caps: **Arbitrum Nitro `95,000 B`**, **Linea `60,000 B`**, **Base / OP Mainnet `131,072 B`**.
  - `ERC-7562` canonical mempool: `LIM-010` `MAX_USEROP_SIZE = 8,192 B`, `LIM-060` `MAX_VERIFICATION_GAS = 500,000`.
  - `EIP-8141` public mempool: `MAX_VERIFY_GAS = 100,000` (pure-EVM `SLH-DSA`/STARK require `SENDER` frame or private builder; `calendar_shrincs_fast` at `22,300` and `leansphincs_160` at `93,140` fit).

## Calibrated Workloads (10 Presets)

| Workload ID | Sig / Wire Size | Verify Gas | Raw Tx Gas | Key Properties |
| --- | --- | --- | --- | --- |
| `slh_dsa_single` | `7,856 B` sig (`8,112 B` tx) | `831,665` (`826,900` frame) | `982,500` | Exec-bound; overflows `LIM-010` (`+512 B` UserOp) & `LIM-060` |
| `leansphincs_160` | `6,772 B` sig (`7,028 B` tx) | `93,140` | `226,588` | Fits `ERC-7562` `LIM-010`/`LIM-060` & `EIP-8141` `100k` |
| `calendar_shrincs_fast` | `926 B` sig (`1,182 B` tx) | `22,300` | `172,076` | Experimental compact PQ; fits `ERC-7562` & `EIP-8141` `100k` |
| `migra_0_0` | `15,778 B` `PqPair` (`16,034 B` tx) | `1,770,000` | `2,043,765` | Permissionless native EIP-1559 relay eligible (`$61.31` @ 10 gwei) |
| `migra_deferred_2_8` | `110,446 B` (`14` verifs) | `11,600,000` | `13,870,000` | Native EIP-1559 on L1; exceeds Arbitrum `95 KB` & Linea `60 KB` |
| `migra_deferred_3_8` | `126,224 B` (`16` verifs) | `13,250,000` | `15,840,000` | Native EIP-1559 on L1; exceeds Arbitrum `95 KB` & Linea `60 KB` |
| `stark_v031_l1` | `105,800 B` wire | `3,180,000` | `4,900,000` | `ERC-8569`; `EIP-7976` floor-bound (`6,786,200` / `~6.79M` ref) |
| `stark_v090_l2` | `168,000 B` wire | `5,650,000` | `8,350,000` | Exceeds Geth `128 KiB`; `EIP-7976` floor-bound (`10,767,000` @ `168 KB`; `~10.98M` ref) |
| `fp4_compact128_v2_c64` | `121,113 B` RLP | `14,200,000` | `16,232,380` | Fits `EIP-7825` directly; overflows under `handleOps` overhead |
| `fp4_compact128_v2_c128` | `120,729 B` RLP | `14,350,000` | `16,381,483` | Fits `EIP-7825` directly; overflows under `handleOps` overhead |

## Paymaster Provider Matrix (6 Presets)

| Provider ID | EP / 7677 / 7702 | VGL / Bundle / Calldata | Policy / Spend / Fee Notes |
| --- | --- | --- | --- |
| `pimlico` | `v0.6-v0.9`; 7677; 7702 | OSS `alto`: `10M` VGL, `16M` op/bundle, `90 KB` bundle cd; hosted `[NEEDS_VERIFY]` | `singleton-paymaster` (`VERIFYING_MODE=0`, `ERC20_MODE=1`); `10%` (`1.1x`) ERC-20 markup; hosted `8M-15M` op cap `[NEEDS_VERIFY]` |
| `alchemy` | `v0.6-v0.9`; 7677; 7702 | OSS `rundler`: `5M` VGL, `15.1M` bundle, `8 KiB` canonical; hosted `[NEEDS_VERIFY]` | Default `$20` per-UO / `$100` per-sender / `$5,000` global; `8%` PAYG admin fee; mainnet ERC-20 Enterprise-gated (markup `[NEEDS_VERIFY]`) |
| `coinbase_cdp` | `v0.6-v0.7` (`v0.8/v0.9` `[NEEDS_VERIFY]`); 7677; 7702 | Base `16.78M` cap, `8 KiB` canonical; hosted VGL/op/cd `[NEEDS_VERIFY]` | USDC gas payments supported; markup and hosted single-op gas `[NEEDS_VERIFY]` |
| `biconomy` | `v0.7-v0.8` (`v0.9` `[NEEDS_VERIFY]`); 7677; 7702 (MEE) | Hosted VGL/op/cd `[NEEDS_VERIFY]` | Unified Gas Tank / MEE supertransaction; USDC/DAI + cross-chain gas; markup `[NEEDS_VERIFY]` |
| `zerodev` | `v0.7-v0.8` (`v0.9` `[NEEDS_VERIFY]`); 7677; 7702 | Default-deny; hosted VGL/op/cd `[NEEDS_VERIFY]` | `estimateGasInERC20()` USDC oracle quote; markup `[NEEDS_VERIFY]` |
| `candide` | `v0.6-v0.9` (`signingPhase: commit\|finalize`); 7677; 7702 opt-in | OSS `voltaire`: `10M` VGL; hosted `8M-15M` op & cd `[NEEDS_VERIFY]` | `CandidePaymaster` / `Erc7677Paymaster` stablecoin gas; markup `[NEEDS_VERIFY]` |

## Deterministic Primary Routes (`plan_migration_funding` / `planMigrationFunding`)

1. `NATIVE_EIP1559_RELAY` — Permissionless native EIP-1559 relay (e.g., Glaux `MIGRA` bypassing ERC-4337 entirely).
2. `VERIFYING_PAYMASTER_V09` — Pure verifying paymaster (`empty context`, zero `postOp`, EP `v0.9` `PAYMASTER_SIG_MAGIC`, private bundler flagged when canonical ERC-7562 rejects).
3. `ERC20_PAYMASTER` — Staked ERC-20 paymaster within canonical ERC-7562, provider markup/policy, and Enterprise tier constraints.
4. `PRIVATE_BUNDLER_REQUIRED` — Canonical ERC-7562, serial `AA34`, or hosted provider caps block sponsorship; requires custom `alto`/`voltaire` bundler or pure verifying fallback.
5. `SPLIT_OR_DIRECT_TX` — Exceeds `EIP-7825` (`16,777,216`) directly or under `handleOps`, Geth `128 KiB`, or L2 sequencer calldata cap (`Arbitrum 95 KB`, `Linea 60 KB`).

## CLI Usage

```sh
# Single scenario (Python or Node produce identical JSON)
PYTHONDONTWRITEBYTECODE=1 python3 -B paymaster_pq_sim.py \
  --workload slh_dsa_single --provider pimlico --ep-version v0.9 --gas-price-gwei 10

node paymaster_pq_sim.mjs \
  --workload leansphincs_160 --provider pimlico --ep-version v0.9 \
  --payment-mode erc20 --staked-paymaster --unused-call-gas 1000000

# Preset catalog
node paymaster_pq_sim.mjs --list-presets

# Full deterministic parity vector matrix (900 matrix + 12 edge vectors)
diff <(PYTHONDONTWRITEBYTECODE=1 python3 -B paymaster_pq_sim.py --vectors) \
     <(node paymaster_pq_sim.mjs --vectors)
```

## One-Command Offline Verification

```sh
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -v
node --check paymaster_pq_sim.mjs
node paymaster_pq_sim.mjs --self-test
diff <(PYTHONDONTWRITEBYTECODE=1 python3 -B paymaster_pq_sim.py --vectors) \
     <(node paymaster_pq_sim.mjs --vectors)
ruff check --no-cache .
ruff check --no-cache --line-length 120 --select E501 .
```
