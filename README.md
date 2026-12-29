# x402-agent-stablecoin-gateway

[![CI](https://github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/actions/workflows/ci.yml/badge.svg)](https://github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/actions/workflows/ci.yml)
![Go 1.24](https://img.shields.io/badge/Go-1.24-00ADD8?logo=go&logoColor=white)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![XRPL Testnet](https://img.shields.io/badge/XRPL%20Testnet-9%20Live%20Txs%20Verified-34D399)
![Solana Verifier](https://img.shields.io/badge/Solana-SPL%20%26%20Token--2022%20USDG%2FUSDC-9945FF)
![Release](https://img.shields.io/badge/version-v1.0.0-success)

An **institutional HTTP `402` (`x402`) AI agent stablecoin payment & risk gateway** supporting **`RLUSD` on XRPL Testnet** and **`USDG` / `USDC` / `PYUSD` on Solana (`SPL Token` & `Token-2022`)**—combining **Ed25519-scoped session mandates**, **rolling 1h/24h velocity circuit breakers**, **IEEE CRC32 replay-safe WAL**, **batched off-chain micropayment netting**, a **Python 3.12 MCP autonomous buyer agent**, and **live validated on-chain XRPL Testnet proof transactions** with a **zero-dependency Go Solana settlement verifier**.

---

## Live On-Chain Proof — XRPL Testnet (`tesSUCCESS`)

All 9 transactions below were executed live on **`xrpl:testnet`** (ledgers `855558`–`855574`) using ephemeral in-memory wallets (**zero private keys or seeds stored anywhere in this repo**) and verified end-to-end by our Go `xrpl.Verifier` (`LIVE_XRPL_TEST=1`). See full artifact in [`ONCHAIN_PROOF.md`](ONCHAIN_PROOF.md) and [`deployments/xrpl_testnet_proof.json`](deployments/xrpl_testnet_proof.json).

| Step | Type | Amount / Flag | Ledger | Explorer Proof |
| :--- | :---: | :---: | ---: | :--- |
| `issuer_enable_default_ripple` | `AccountSet` | `ASF_DEFAULT_RIPPLE` | `855558` | [`B20495CBD9...D13C61`](https://testnet.xrpl.org/transactions/B20495CBD9830A0690D97E38D771F4A037284F74E9E4D2568B1BAC2F2CD13C61) |
| `issuer_enable_clawback` | `AccountSet` | `ASF_ALLOW_TRUSTLINE_CLAWBACK` | `855560` | [`9C93ECA04C...706027`](https://testnet.xrpl.org/transactions/9C93ECA04C184E1EF340FA322DF031BA99CB25B85650A25CA09FEEEB82706027) |
| `primary_rlusd_mint` | `Payment` | `10,000.00 RLUSD` | `855568` | [`E144EF11AE...BA8EB2`](https://testnet.xrpl.org/transactions/E144EF11AE2273FC933F2A0B99494A5AC00DBD6CCADEED3F34600670F0BA8EB2) |
| **`x402_direct_settlement`** | `Payment` | **`2.50 RLUSD` + SHA-256 Memo** | `855570` | [`D932F8FFE0...D8BC96`](https://testnet.xrpl.org/transactions/D932F8FFE02AF67D2AB4642D0B035F8E7A0ACBA00428BEE752636FD8D2D8BC96) |
| **`x402_batched_tab_net_settlement`** | `Payment` | **`12.50 RLUSD` (50 calls → 1 tx)** | `855572` | [`27311D27A6...D96769`](https://testnet.xrpl.org/transactions/27311D27A6C0BE8A15DE34B209975C1DE71CE0FF9EEA1DEB618BD523EAD96769) |
| **`compliance_individual_freeze`** | `TrustSet` | **`TF_SET_FREEZE` (Rogue Agent)** | `855574` | [`EADFC14276...B1CCF3`](https://testnet.xrpl.org/transactions/EADFC142767C49515F0ED5BBF323F6C565D49684BAEA5655A5BDFE696AB1CCF3) |

*(Issuer: [`rfBpzZ8EPPoLBrPmv7mnoWqn9CZ6jAfLSC`](https://testnet.xrpl.org/accounts/rfBpzZ8EPPoLBrPmv7mnoWqn9CZ6jAfLSC) · Merchant: [`r48v13MnCf3tVfgPTcvNMmD3bW3DmsXF9f`](https://testnet.xrpl.org/accounts/r48v13MnCf3tVfgPTcvNMmD3bW3DmsXF9f) · Agent Vault: [`rpUcXuhHvwL1iSqrMSYRmWgPD6F6xYeu6X`](https://testnet.xrpl.org/accounts/rpUcXuhHvwL1iSqrMSYRmWgPD6F6xYeu6X) · 40-hex currency: `524C555344000000000000000000000000000000`)*

---

## Architecture

```mermaid
sequenceDiagram
    autonumber
    participant Agent as Python MCP Buyer Agent<br/>(SpendGuard + Ed25519)
    participant GW as Go 1.24 x402 Gateway<br/>(64-Shard Session + CRC32 WAL)
    participant Chain as XRPL Testnet / Solana<br/>(RLUSD · USDG/USDC Token-2022)

    Agent->>GW: GET /v1/market/institutional-alpha
    GW-->>Agent: 402 Payment Required + X-Payment-Required (MemoDigestHex)
    Note over Agent: SpendGuard checks prompt-injection,<br/>merchant allowlist & task budget
    alt Mode A: XRPL_DIRECT / SOLANA_DIRECT (high-value invoice)
        Agent->>Chain: Payment / TransferChecked + SHA-256 Memo
        Agent->>GW: Retry GET + X-Payment (tx_hash / signature)
        GW->>Chain: JSON-RPC tx (XRPL) or getTransaction (Solana finalized)
    else Mode B: MICROPAY_TAB (50 calls -> 1 L1 tx)
        Agent->>GW: Retry GET + X-Payment (Ed25519 cumulative voucher)
    end
    GW->>GW: Enforce 1h/24h velocity, OFAC & CRC32 WAL replay lock
    GW-->>Agent: 200 OK + Ed25519 X-Payment-Receipt + Alpha Payload
```

## Measured Performance (`v0.3.0` / `internal/solana`)

See full XRPL gateway report in [`BENCHMARKS.md`](BENCHMARKS.md) (`Go 1.24`, `Intel Xeon @ 2.30GHz`, `GOMAXPROCS=4`):

- **64-Shard Velocity & Policy Check**: **`1.29 µs/op`** (`~775,800 checks/sec`, `74 B/op`, `1 alloc/op`)
- **Full Ed25519 Voucher Sign + Verify + Debit + Receipt Sign**: **`188.3 µs/op`** (`~5,310 vouchers/sec`)

Solana verifier benchmark (`Go 1.24`, `Intel Xeon Platinum 8581C @ 2.10GHz`, `GOMAXPROCS=4`, local `httptest` RPC mock):

- **`BenchmarkVerifyDirectPayment` (`Token-2022` `USDG` + Memo v2)**: **`141.7 µs/op`** (`12,330 B/op`, `149 allocs/op`)
- **`BenchmarkSessionCheckAndDebitParallel64Shards`**: **`1.01 µs/op`** (`74 B/op`, `1 alloc/op`)
- **`BenchmarkEd25519MicropayVoucherVerify`**: **`101.2 µs/op`** (`1,604 B/op`, `30 allocs/op`)

## Engineering Design & Milestones (`v0.1.0` → `v1.1.0`)

- [x] **Phase 1 (`v0.1.0`)**: 128-bit `MicroUSD` math, Ed25519-signed scoped `SessionMandate` manager (64 shards, rolling 1h/24h caps, OFAC/KYB guards, instant kill-switch freeze), [`ADR-001`](docs/adr/001-ed25519-scoped-session-mandates.md).
- [x] **Phase 2 (`v0.2.0`)**: `x402` challenge/receipt engine, IEEE CRC32 torn-tail-safe replay WAL, 50-call micropayment netting tab (`98%` L1 tx reduction), [`ADR-002`](docs/adr/002-dual-settlement-and-replay-safe-wal.md).
- [x] **Phase 3 (`v0.3.0`)**: Pure-stdlib XRPL JSON-RPC verifier (`rippled` v2/v3 `tx_json` + legacy), HTTP `402` gateway server, Prometheus `/metrics`, [`BENCHMARKS.md`](BENCHMARKS.md), [`ADR-003`](docs/adr/003-xrpl-memo-binding-and-micropayment-netting.md).
- [x] **Phase 4 (`v1.0.0`)**: **9 live validated XRPL Testnet `RLUSD` transactions** ([`ONCHAIN_PROOF.md`](ONCHAIN_PROOF.md)) + Python 3.12 FastAPI/MCP autonomous buyer agent with deterministic prompt-injection `SpendGuard` (`python_agent/`).
- [x] **Phase 5 (`internal/solana`, zero external Go deps)**: Pure-Go Base58 codec + Solana JSON-RPC settlement verifier supporting **SPL Token (`USDC`)** and **Token-2022 (`USDG`/`PYUSD`)**, exact `big.Int` `pre/postTokenBalances` deltas, CPI Memo v1/v2 binding, Agave ALT-safe account-key resolution, Solana Pay reference-key lookup, multi-RPC failover, `GATEWAY_CHAIN=solana` runtime mode, and [`ADR-004`](docs/adr/004-solana-token2022-balance-delta-and-memo-binding.md).

## Quickstart

```bash
# 1. Go gateway tests, benchmarks & live XRPL Testnet cross-verification
go vet ./...
go test -race -cover -v ./...
LIVE_XRPL_TEST=1 go test -v -run TestLiveTestnetTxVerification ./internal/xrpl
make bench

# 2. Run the gateway in Solana Token-2022 USDG mode (zero external Go deps)
GATEWAY_CHAIN=solana \
  SOLANA_NETWORK=solana:devnet \
  SOLANA_ASSET=USDG \
  SOLANA_RPC_URLS=https://api.devnet.solana.com \
  MERCHANT_PAY_TO=<SOLANA_MERCHANT_OWNER_PUBKEY> \
  go run ./cmd/gateway

# 3. Python MCP Buyer Agent & SpendGuard tests
pip install -r python_agent/requirements.txt pytest
PYTHONPATH=python_agent/src pytest -v python_agent/tests

# 4. Execute your own fresh live XRPL Testnet RLUSD proof
pip install xrpl-py
python3 scripts/xrpl_testnet_live_demo.py

# 5. Solana Devnet proof tool (pure Go, ephemeral keys only)
# Note: api.devnet.solana.com closed RPC requestAirdrop (HTTP 410);
# obtain Devnet test SOL via https://faucet.solana.com if running live.
go test -v ./cmd/solana-devnet-proof
LIVE_SOLANA_TEST=1 go test -v -run TestLiveDevnetTxVerification ./internal/solana
```

## License

MIT — © 2026 Shawn Wang
