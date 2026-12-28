# x402-agent-stablecoin-gateway

[![CI](https://github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/actions/workflows/ci.yml)
![Go 1.24](https://img.shields.io/badge/Go-1.24-00ADD8?logo=go&logoColor=white)
![Release](https://img.shields.io/badge/version-v0.1.0-blue)

An **institutional HTTP `402` (`x402`) AI agent stablecoin payment & risk gateway** (`RLUSD` / `USDC` on **XRPL Testnet**), enforcing Ed25519-scoped session mandates, rolling 1h/24h velocity caps, OFAC/KYB checks, replay-safe CRC32 WAL, and batched off-chain micropayment netting.

## Phased Milestones

- [x] **Phase 1 (`v0.1.0`)**: 128-bit `MicroUSD` math, Ed25519-signed scoped `SessionMandate` manager (64 shards, rolling 1h/24h velocity caps, KYB/OFAC guards, instant freeze), and [`ADR-001`](docs/adr/001-ed25519-scoped-session-mandates.md).
- [ ] **Phase 2 (`v0.2.0`)**: `x402` HTTP 402 challenge protocol, CRC32 torn-tail-safe replay WAL, and Ed25519 micropayment netting tab.
- [ ] **Phase 3 (`v0.3.0`)**: Live XRPL JSON-RPC payment verifier, full HTTP `402 -> 200 OK` gateway server, Prometheus `/metrics`, and `BENCHMARKS.md`.
- [ ] **Phase 4 (`v1.0.0`)**: Real **XRPL Testnet `RLUSD` on-chain proof transactions** (`ONCHAIN_PROOF.md`) + Python 3.12 MCP autonomous buyer agent with anti-injection spend guardrails.

## Quickstart

```bash
go vet ./...
go test -race -cover -v ./...
```

## License

MIT — © 2026 Shawn Wang
