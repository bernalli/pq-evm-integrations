# L2 Security Council PQ Shadow Simulator (`l2-council-coa-sim`)

> **Status.** Unaudited, offline, zero-dependency shadow-mode simulator for Ethereum L2 Security Councils evaluating post-quantum execution rails, L2BEAT Stage-2 dual external-accountability invariants, and pause-only `Quorum-Atlas` covering designs. Never use for production signing or real funds.

## What Is Included

- `sim_l2_council_pq.py` — Pure Python 3 stdlib simulator modeling 6 primary real-world L2 Security Council topologies (`arbitrum-emergency-9of12`, `arbitrum-non-emergency-7of12`, `base-nested-council`, `optimism-bicameral-2of2`, `zksync-zip21-council`, `polygon-pip93-council`) plus optional 7th preset `starknet-council`.
- `index.html` — Self-contained, zero-CDN dark/light interactive browser simulator sharing verbatim integer formulas with `sim_l2_council_pq.py` (supports custom `(N, t, external_seats)`, network sequencer cap overrides, and `EIP-7976` `64 gas/B` vs `EIP-7623` `40 gas/B` toggling).
- `test_kit_i_l2_council.py` — `unittest` suite verifying all presets, L2BEAT Stage-2 dual boundaries, `Quorum-Atlas` bounds, retired `101-bit Fp3` rejection, L2 sequencer size caps, `EIP-150` `63/64` adapter limits, exact Python <-> Node.js parity across all 6 councils x 4 rails, and zero-CDN hygiene.

## Core Invariants Modeled

1. **L2BEAT Stage-2 Dual External & Nested-Veto Check:** Enforces `total_seats >= 8`, `threshold / total_seats >= 0.75`, `external_blocking_weight > 0.25`, `external_seat_share >= 0.50`, `core_cannot_force`, **and** `core_veto_present == False` simultaneously (nested/bicameral presets such as `base-nested-council` and `optimism-bicameral-2of2` where a core leg retains veto fail closed with `NESTED_CORE_VETO_PRESENT`).
2. **Quorum-Atlas Pause-Only Covering Designs:** Computes Schoenheim bounds (`=` for verified exact coverings `C(12,3,2)=24`, `C(10,3,2)=17`, `C(13,3,2)=26`, `C(11,3,2)=19`; `>=` lower-bound notation for unverified geometries such as `C(12,5,2)>=8`) and explicitly flags the offline tolerance gap (`2` offline seats for pre-signed Atlas pause vs `3` offline seats for live `9-of-12`), pause-only scope, mandatory expiry + epoch nonce, and reveal-accountability bypass.
3. **Four Post-Quantum Execution Rails (`pq-stark-prover v2.0.0`, `EIP-7976` `64 g/B`, `EIP-7825` `16,777,216`, `EIP-150` `63/64`, L2 Sequencer Caps):**
   - `direct_slh_dsa_128s`: Prover-free stateless `SLH-DSA-SHA2-128s` (`t x 7,856 B`, `~982.5k` gas/sig, exec-bound; beats `v2.0.0` `Single-L2` for `t < 12` under `EIP-7976` or `t < 9` under `EIP-7623`).
   - `direct_leansphincs_160`: Direct-mode only (`t x 7,142 B` ABI; floor-bound `>= 4.11M` at `t=9` under `EIP-7976`; max `t <= 18` under `128 KiB`, `t <= 13` on Arbitrum `95,000 B`, `t <= 8` on Linea `60,000 B`).
   - `fp4_compact128_v2_adapter`: `Fp4Compact128V2Erc8569Adapter` (`SLH-DSA-SHA2-128s` `128-bit Fp4`, `B=2048, g=28, q=19, K320`): live `v1.0.0` Sepolia direct `t=1` fixtures measure `16,232,380` (`C64`, `121,113 B`) and `16,381,483` (`C128`, `120,729 B`); with `v2.0.0` `QuorumFp4WindowEval` (`22,464 B`, local Prague == Osaka `--isolate`), both `C64` (`15,895,440` adapter / `15,951,939` standalone ERC-1271) and `C128` (`16,043,730` adapter / `16,100,107` standalone ERC-1271) **PASS** `< 16,777,216` (pending `v2.0.0` Sepolia redeploy and distinct-key receipt), while Safe `1.5.0` `execTransaction` (`16,507,888` `C64` / `16,654,254` `C128` gas used) **FAILS** the EIP-150 4-hop cap; `~121 KB` fails Arbitrum `95,000 B` & Linea `60,000 B` (`2-tx DCFS` / `3-tx DCFS` fallback).
   - `v090_fp4_single_l2`: `v2.0.0 128-bit Fp4 Single-L2` (`SLH-DSA-SHA2-128s`, `Falcon-512`, `leanXMSS` only; `v0.8.0`/`v0.9.0` benchmark carried in `v2.0.0`): `10.98M-11.01M` excl. `21k` floor-bound post-`EIP-7976` (`8.35M-8.38M` under `EIP-7623`), `> 128 KiB` wire (`private builder + EIP-7934` on L1), beats direct `SLH-DSA` from dynamic crossover (`t >= 12` under `EIP-7976`, `t >= 9` under `EIP-7623`).
4. **Hard Tier & Scheme Guard (`RETIRED_SECURITY_TIER` / `RETIRED_SCHEME`):** Explicitly rejects retired `101-bit Fp3` STARK profiles (`fp3_101bit`, `blinded_fp3`, `v031_fp3`, and historical Fp3 profiles for `leanSPHINCS-160` / `ML-DSA-65`) as well as retired `Calendar-SHRINCS` (`pq-stark-prover v2.0.0`, scheme ID `0x05` reserved), keeping only the **5 active schemes** (`SLH-DSA-SHA2-128s`, `leanSPHINCS-160`, `Falcon-512`, `ML-DSA-65`, `leanXMSS`).

## CLI Usage

```bash
# Markdown report across all presets (default EIP-7976 64 gas/B)
python3 sim_l2_council_pq.py --markdown

# JSON output for the 6 primary L2 Security Councils
python3 sim_l2_council_pq.py --primary-six --json

# Single preset under Linea 60,000 B sequencer cap
python3 sim_l2_council_pq.py --council arbitrum-emergency-9of12 --network linea --markdown

# Custom council (N=10, t=7, external_seats=6) under EIP-7623 (40 gas/B)
python3 sim_l2_council_pq.py --custom 10 7 6 --no-eip7976 --json

# Verify hard rejection of retired 101-bit Fp3 profiles (exits with code 2)
python3 sim_l2_council_pq.py --check-profile fp3_101bit --json
```

## Running Tests

```bash
PYTHONDONTWRITEBYTECODE=1 python3 -m unittest discover -s . -v
ruff check --no-cache .
```

Open `index.html` directly in any browser (no server, build step, or network access required).
