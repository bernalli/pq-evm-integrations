# Post-Quantum EVM Integrations & Simulators

> **Status.** Unaudited research integrations — testnets and local evaluation only. Never use with real funds.

Thirteen self-contained post-quantum EVM adapters, NIST FIPS 205 ACVP test harnesses, and offline ERC-4337 / Safe / hardware-wallet / L2 Security Council simulators.

## Packages

| Directory | Description |
| --- | --- |
| [`safe-v15-pq-bench/`](safe-v15-pq-bench/) | Safe v1.5.0 SLH-DSA vs leanSPHINCS gas benchmark (Foundry, 7/7 tests) |
| [`hyperliquid-slh-acvp/`](hyperliquid-slh-acvp/) | Hyperliquid SLH-DSA NIST ACVP & canonical MessagePack guard harness (Python + OpenSSL 3.5+, 17 ACVP + 7 tests) |
| [`coinbase-x402-spend-gate/`](coinbase-x402-spend-gate/) | Zero-dependency x402 / AgentKit pre-payment budget & replay gate (Node, 24/24 tests) |
| [`go-precompile-acvp/`](go-precompile-acvp/) | Go NIST FIPS 205 ACVP test harness for EVM SLH-DSA precompiles (Go, 5/5 suites / 38 subtests) |
| [`metamask-delegation-quorum/`](metamask-delegation-quorum/) | ERC-8569 SLH-DSA 2-of-3 caveat enforcer for MetaMask delegation-framework (Foundry, 9/9 tests; MIT + Apache-2.0 NOTICE) |
| [`cow-intent-pq-session/`](cow-intent-pq-session/) | ERC-1271 post-quantum session adapter for CoW Swap / UniswapX intents (Solidity + Python, 22/22 tests) |
| [`mcp-agentguard-firewall/`](mcp-agentguard-firewall/) | Fail-closed MCP AI wallet spending firewall middleware (Node 34/34 + Python 5/5 tests) |
| [`circle-arc-pqregistry-bridge/`](circle-arc-pqregistry-bridge/) | Zero-admin PQRegistry verifier bridge & precompile switchover adapter (Solidity + Python, 22/22 tests) |
| [`l2-council-coa-sim/`](l2-council-coa-sim/) | Offline L2 Security Council post-quantum migration & CoA simulator (Python + zero-CDN HTML, 20/20 tests) |
| [`hw-wallet-pq-transport/`](hw-wallet-pq-transport/) | Hardware wallet USB/BLE/NFC/QR transport & silicon RAM simulator for PQ signatures (Python, 20/20 + 31/31 tests) |
| [`bridge-dvn-pq-cutoff/`](bridge-dvn-pq-cutoff/) | Zero-admin LayerZero / Hyperlane DVN post-quantum cutoff adapter (Solidity + Forge + Python, 26/26 tests) |
| [`erc4337-paymaster-pq-sim/`](erc4337-paymaster-pq-sim/) | ERC-4337 v0.7/v0.8/v0.9 paymaster sponsorship & 10% unused-gas penalty simulator (Python <-> Node diff=0, 18/18 tests) |
| [`safe-erc8569-coa-guard/`](safe-erc8569-coa-guard/) | Zero-admin Safe v1.4.1/v1.5.0 ERC-8569 + CoA treasury guard (23,863 B <= EIP-170, Forge + Python, 26/26 tests) |

## Licensing

- All original code is licensed under **MIT** (see [LICENSE](LICENSE)).
- [`metamask-delegation-quorum/`](metamask-delegation-quorum/) includes `LICENSE-MIT`, `LICENSE-APACHE`, and `NOTICE` attributing MetaMask `delegation-framework` interface definitions (`ICaveatEnforcer`, `ModeCode`).
- [`safe-v15-pq-bench/`](safe-v15-pq-bench/) includes isolated **LGPL-3.0-only** Safe v1.5.0 test fixtures alongside their license files.
- [`bridge-dvn-pq-cutoff/test/fixtures/`](bridge-dvn-pq-cutoff/test/fixtures/) and [`safe-erc8569-coa-guard/test/fixtures/`](safe-erc8569-coa-guard/test/fixtures/) include **CC0-1.0** reference contracts.

## Attribution

AI tools assisted with implementation and review.

## Security & Contact

Report security issues privately to `glaux-eth@protonmail.com` (see [SECURITY.md](SECURITY.md)).

## Attribution

Author: Samuele Martinalli ([@bernalli](https://github.com/bernalli)).
AI tools assisted with implementation and review.
