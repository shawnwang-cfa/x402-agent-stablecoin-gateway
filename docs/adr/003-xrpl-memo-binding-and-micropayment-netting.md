# ADR-003: XRPL Invoice Memo Binding & Hex Currency Encoding

- **Status**: Accepted (`v0.3.0`)
- **Date**: 2026-12-28
- **Deciders**: Shawn Wang

## Context

On the XRP Ledger, two subtle protocol details cause payment-verification bugs in production gateways:

1. **Non-3-letter currency codes**: Strings longer than 3 ASCII characters (such as `RLUSD`) are rejected as raw strings (`temBAD_CURRENCY`) and must be encoded as 160-bit (40-hex-character) ASCII-padded identifiers (`524C555344000000000000000000000000000000`).
2. **Invoice substitution attacks**: Checking only `Destination == merchant` and `delivered_amount >= price` allows an attacker to settle a `$2.50` invoice using an unrelated payment sent by another desk.

## Decision

1. **Canonical 40-Hex Currency Verification**: Enforce case-insensitive equality against `RLUSDCurrencyHex` AND exact issuer address matching on `meta.delivered_amount` (never `Amount`, which can differ from delivered value under partial payments).
2. **Deterministic Invoice Memo Binding**: Compute `MemoDigestHex = SHA256(challenge_id + "|" + resource_path)` on every HTTP `402` challenge and require the validated XRPL `Payment` to carry that exact digest in `Memos[].Memo.MemoData`.
3. **Dual-Envelope Support (`rippled` v2/v3)**: Read `TransactionType`, `Destination`, and `Memos` from `result.tx_json` when present (modern `rippled` / Clio) with fallback to legacy top-level `result`.

## Consequences

- **Positive**: Eliminates partial-payment spoofing, currency encoding bugs, and cross-invoice substitution on live XRPL Testnet and Mainnet.
- **Trade-off**: Direct verification adds one RPC round-trip per invoice; mitigated for high-frequency calls by `MICROPAY_TAB` netting.
