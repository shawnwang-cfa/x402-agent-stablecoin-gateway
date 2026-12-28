# ADR-002: Dual Settlement Modes (`XRPL_DIRECT` & `MICROPAY_TAB`) and CRC32 Replay-Safe WAL

- **Status**: Accepted (`v0.2.0`)
- **Date**: 2026-12-28
- **Deciders**: Shawn Wang

## Context

Purely on-chain per-request settlement works cleanly for high-value invoices (`$2.50+` research snapshots) where a 3–5 second XRPL ledger close is negligible. However, autonomous AI agents issuing dozens of sub-dollar tool calls per second cannot absorb L1 latency on every request. Additionally, server crashes must never allow a previously spent `tx_hash` or voucher nonce to be replayed.

## Decision

1. **Dual-Mode `x402` Settlement Engine (`internal/x402`)**:
   - **`XRPL_DIRECT`**: Binds an HTTP `402` invoice deterministically to a SHA-256 `MemoDigestHex` included in the on-chain XRPL Payment memo field, verified via `ChainVerifier`.
   - **`MICROPAY_TAB`**: High-frequency off-chain payment channel using monotonically increasing Ed25519 cumulative vouchers (`x402-tab-v1|tab|session|seq|cumulative|challenge`). `CloseAndPrepareNetSettlement` batches `N` tool calls (e.g. `50 × $0.25 = $12.50`) into **1** on-chain XRPL `RLUSD` settlement (`98%` L1 transaction reduction).
2. **IEEE CRC32 Checksummed Replay WAL (`internal/wal`)**:
   - Fsync every consumed `tx_hash` and highest `tab_seq` to an append-only JSONL log protected by CRC32 checksums.
   - Automatically truncate torn trailing lines on startup (`SIGKILL` mid-`write()` recovery) so replay defenses stay intact without crashing boot.

## Consequences

- **Positive**: Supports both immediate cryptographic finality (`XRPL_DIRECT`) and microsecond agentic throughput (`MICROPAY_TAB`) with durable restart-safe replay protection.
- **Trade-off**: `MICROPAY_TAB` introduces bounded counterparty settlement exposure equal to the open tab's un-settled balance (capped by the session's rolling 1h limit).
