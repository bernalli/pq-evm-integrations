<!-- SPDX-License-Identifier: MIT -->
# Hardware Wallet Post-Quantum Transport Framing & Silicon-Budget Simulator

> **Status.** Unaudited offline protocol simulator and framing reference for engineering and testnet evaluation only. Never deploy unaudited framing code to mainnet or protect real funds without device-level hardware testing.

Zero-dependency Python 3 stdlib library and CLI (`hw_pq_transport_sim.py`) that models deterministic binary chunking, reassembly, integrity validation, transport timeout enforcement, and hardware silicon memory budgets for post-quantum smart-account signatures across real hardware wallet channels.

## 1. Verified PQ Payload Catalog

| Scheme ID | Standard / Profile | Signature / Bundle Size | Single QR v40-L (`2,953 B`)? |
| --- | --- | ---: | --- |
| `slh-dsa-sha2-128s` | FIPS 205 (stateless) | `7,856 B` | No (rejected fail-closed) |
| `leansphincs-160` | Compact hash-based (stateless) | `6,772 B` | No (rejected fail-closed) |
| `ml-dsa-65` | FIPS 204 (stateless) | `3,309 B` | No (rejected fail-closed) |
| `calendar-shrincs-fast` | Stateful WOTS+C (Tier-0b) | `926 B` | Yes |
| `calendar-shrincs-compact` | Stateful WOTS+C (Tier-0a) | `614 B` | Yes |
| `glaux-migra-pqpair` | 2-of-m `SLH-DSA-SHA2-128s` MIGRA | `15,778 B` | No (rejected fail-closed) |

## 2. Deterministic Binary Transports & Framing Math

| Transport | Framing Specification | `SLH-DSA` (`7,856 B`) | `leanSPHINCS` (`6,772 B`) | `ML-DSA-65` (`3,309 B`) | Failure / Policy Guards |
| --- | --- | ---: | ---: | ---: | --- |
| **USB Full-Speed HID** (`usb_hid`) | `64 B` reports, `7 B` header (`channel \| tag \| seq \| len \| crc16`), `57-63 B` payload, `>= 1 ms/pkt` interrupt polling floor | `125-138` pkts (`>= 125-138 ms`) | `108-119` pkts (`>= 108-119 ms`) | `53-59` pkts (`>= 53-59 ms`) | Rejects bad length, CRC16 flip, out-of-order/duplicate seq, missing `FINAL` |
| **BLE 5.x ATT** (`ble_att_247`, `ble_att_512`) | `244 B` ATT payload (`MTU 247`) or `509 B` (`MTU 512`), minus `5 B` wallet header (`flags \| seq \| crc16`) | `33` raw (`16` @ MTU 512) | `28` raw (`14` @ MTU 512) | `14` raw (`7` @ MTU 512) | Device-negotiated MTU varies `[NEEDS_VERIFY]`; rejects oversized/corrupt packets |
| **NFC Type-4 Short APDU** (`nfc_short_apdu`) | ISO 7816-4 `CLA \| 0x10` chaining bit, `Lc <= 255 B` / `Le <= 256 B`, `261 B` Android `IsoDep` floor, `6 B` integrity envelope (`GP \| len \| crc16`) | `31` chained APDUs | `27` chained APDUs | `13` APDUs (`14` if header `> 6 B`) | Enforces iOS `CoreNFC` `20 s` tag-link / `60 s` session caps; warns on `ML-DSA-65`'s `6 B` spare margin |
| **NFC Extended APDU** (`nfc_extended_apdu`) | ISO 7816-4 up to `65,535 B` | `1` APDU (spec only) | `1` APDU (spec only) | `1` APDU (spec only) | **Rejected by default** (`UNSAFE_NON_PORTABLE`) unless `allow_unsafe_extended_apdu=True` |
| **Animated QR** (`qr_animated`, `BC-UR`/`BBQr`) | Minimal canonical RFC 8949 CBOR byte-string (`major type 2`), `200-400 B/frame`, deterministic XOR fountain parity shards | `20-40` frames | `17-34` frames | `9-17` frames | Explicit single-frame QR v40-L (`2,953 B`) rejection; per-frame & full CRC16 |

## 3. Hardware Silicon & Memory-Budget Evaluator (Honest `[NEEDS_VERIFY]` Caveats)

- **Ledger Flex / Stax / Nano Gen 5** (`ST33K1M5`, Cortex-M35P `63-70 MHz`, `64 KB` user RAM, `1.5 MB` Flash, `2 KB` cache): `TIGHT_STREAMING_REQUIRED`. `ledger-secure-sdk` experimental `ML-DSA`/`ML-KEM` streams piece-by-piece; `SLH-DSA` tx support and device-negotiated BLE MTU remain `[NEEDS_VERIFY]`.
- **Tangem Cards / Ring** (Samsung `S3D350A` / `S3D232A`, `11 KB` total RAM, `232-352 KB` Flash, `32 KB` ROM): `PHONE_OFFLOAD_REQUIRED` (*Quantum Bridge* pattern: classical ECDSA on-card + `leanSPHINCS` in phone RAM; exact mainnet block `26602404` `0x` tx hash `[NEEDS_VERIFY]`).
- **Trezor Safe 5** (`STM32U5` up to `786 KB` SRAM / `2 MB` Flash + `OPTIGA V3`, USB-only; exact SKU `[NEEDS_VERIFY]`): `MCU_SRAM_FEASIBLE_NO_PQ_FW`.
- **Trezor Safe 7** (`STM32U5G` up to `3 MB` SRAM / `4 MB` Flash + `TROPIC01` + `OPTIGA V3`, USB + BLE; exact SKU & BLE MTU `[NEEDS_VERIFY]`): `HIGH_FEASIBILITY_MCU_SRAM` (internal `SLH-DSA-128` boardloader + `ML-DSA-44` attestation live; no PQ tx yet).
- **Keystone 3 Pro** (`ATECC608B` + `DS28S60` + `MAX32520` `136 KB` RAM + `34 KB` ECC, QR-only `BC-UR`): `QR_TRANSPORT_OK_SIGNING_NEEDS_VERIFY` (main app MCU/RAM proprietary `[NEEDS_VERIFY]`).
- **Coldcard Q** (`STM32L4S5` `640 KB` SRAM + `ATECC608` + `DS28C36B`, `BBQr` / microSD / NFC-V / USB-C): `MODERATE_STREAMED_PQ`.
- **Foundation Passport Core** (`STM32H753` `1 MB` SRAM + `ATECC608A`, QR/SD; Prime RAM `[NEEDS_VERIFY]`): `HIGH_FEASIBILITY_MCU_SRAM`.
- **Apple iOS 26 Secure Enclave** (`CryptoKit` native `ML-DSA-65/87`, software `SLH-DSA`, `CoreNFC` `20 s` tag-link / `60 s` session caps; SE internal RAM ceiling `[NEEDS_VERIFY]`): `NATIVE_ML_DSA_65_SW_HASH_PQ`.
- **Android 17 KeyMint / StrongBox** (native `ML-DSA-65/87` in KeyMint/Keystore/AVB, `IsoDep` `261 B` floor; vendor StrongBox RAM & OEM rollout `[NEEDS_VERIFY]`): `NATIVE_ML_DSA_65_SW_HASH_PQ`.

## 4. Usage & Verification

```sh
# Print transport framing matrix
PYTHONDONTWRITEBYTECODE=1 python3 -B hw_pq_transport_sim.py --matrix

# Simulate a specific (device, scheme, transport) in JSON
PYTHONDONTWRITEBYTECODE=1 python3 -B hw_pq_transport_sim.py \
  --simulate ledger-flex-stax-gen5 slh-dsa-sha2-128s nfc_short_apdu --json

# Run built-in self-test
PYTHONDONTWRITEBYTECODE=1 python3 -B hw_pq_transport_sim.py --self-test

# Run full unittest suite & lint
PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s . -v
ruff check --no-cache .
ruff check --no-cache --line-length 120 --select E501 .
```

## License

MIT
