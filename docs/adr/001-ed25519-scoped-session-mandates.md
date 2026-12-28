# ADR-001: Ed25519 Scoped Agent Session Mandates & Velocity Circuit Breakers

- **Status**: Accepted (`v0.1.0`)
- **Date**: 2026-12-28
- **Deciders**: Shawn Wang

## Context

When autonomous AI agents gain programmatic access to stablecoin rails (`RLUSD`, `USDC`) via HTTP `402` (`x402`) payments, giving each agent unrestricted custody keys creates unacceptable blast-radius risk: a single prompt-injection attack or runaway retry loop can drain corporate funds within seconds.

## Decision

1. **Delegated Ed25519 Session Mandates (`internal/session`)**:
   - An institutional root custody key signs a canonical `SessionMandate` binding a distinct worker `agent_pubkey_hex` to strict caps (`max_per_call <= rolling_1h_cap <= rolling_24h_cap`), expiry timestamp, `RLUSD`/`USDC` asset lock, and explicit merchant/address allowlists.
   - Any tampering with mandate limits invalidates the root Ed25519 signature immediately (`ErrInvalidSignature`).
2. **64-Shard Lock Table + Sliding-Window Ring Buffer**:
   - Partition session state across 64 FNV-1a shards so concurrent AI agents never contend on a global mutex.
   - Enforce exact `int64` `MicroUSD` (`1e6`) sliding 1h/24h windows via an injected `Clock` interface for deterministic testing.
3. **Fail-Closed Compliance Controls**:
   - Evaluate sanctions/OFAC blocklists before debiting funds (`ErrSanctionsBlocked`).
   - Support atomic per-session kill-switch freezes (`FreezeSession`) mirroring on-chain XRPL issuer trustline freezes (`TF_SET_FREEZE`).

## Consequences

- **Positive**: Caps worst-case blast radius of a compromised AI agent to its scoped session window with zero external dependencies and deterministic race-free concurrency.
- **Trade-off**: Sessions must be re-signed by the root custody service upon expiry or limit expansion.
