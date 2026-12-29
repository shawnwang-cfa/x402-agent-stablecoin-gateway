# ADR-004: Solana Token-2022 Balance-Delta Verification & Memo Binding

- **Status**: Accepted (`v1.1.0`)
- **Date**: 2026-12-29
- **Deciders**: Shawn Wang

## Context

Supporting institutional stablecoins on Solana (`USDG` and `PYUSD` on **Token-2022**, `USDC` on **SPL Token**) exposes four verification pitfalls that break naive instruction-parsing gateways:

1. **Token-2022 extensions & CPI wrappers**: Transfer-fee extensions deduct fees between the sender's requested `TransferChecked` amount and what actually lands in the merchant's token account. Router/swap transactions also bury transfers inside CPI `innerInstructions`.
2. **Same-transaction drain-and-refill attacks**: Checking a single credited ATA ignores an attacker draining or closing another merchant-owned ATA inside the same atomic transaction.
3. **Log spoofing & substring smuggling**: `meta.logMessages` can be emitted by any arbitrary program, and substring checks on memos allow unrelated payloads to match an invoice digest.
4. **Agave `jsonParsed` account-key layout**: Modern Agave validators inline Address Lookup Table (ALT) entries directly into `transaction.message.accountKeys` (tagged `source: "lookupTable"`) while also returning `meta.loadedAddresses`. Blindly appending `loadedAddresses` shifts every `accountIndex`.

## Decision

1. **Exact Integer `preTokenBalances` / `postTokenBalances` Net Delta**: Compute `sum(post - pre)` across every merchant-matching token account (`owner == pay_to_addr` or resolved `accountKeys[accountIndex] == pay_to_addr`) filtered by exact `mint` and expected `programId` (`SPL Token` or `Token-2022`). Use arbitrary-precision `math/big.Int` base-10 integer arithmetic—never IEEE 754 `uiAmount`—scaling to `fixed.MicroUSD` (`1e6`) with truncation toward zero so positive deliveries never round up.
2. **Strict Memo Program Instruction Binding**: Accept memos exclusively from `MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr` (v2) or `Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo` (v1), scanning both top-level and CPI `innerInstructions`. Require exact case-insensitive equality against `<digest>`, `x402:<digest>`, or `x402/invoice:<digest>`, ignoring `meta.logMessages`.
3. **Agave-Safe Account-Key Resolution**: Only append `meta.loadedAddresses` (`writable`, then `readonly`) when no entry in `transaction.message.accountKeys` carries `source == "lookupTable"`.
4. **Solana Pay Reference Keys & Multi-RPC Failover**: Optionally enforce `ReferenceKey` presence in resolved `accountKeys`, expose `FindSignaturesByReference` (`getSignaturesForAddress` at `finalized`), and fail over sequentially across configured RPC endpoints on HTTP/transport errors or indexing lag (`result: null`) with `io.LimitReader` response caps.

## Consequences

- **Positive**: Zero external Go dependencies (`go.mod` remains stdlib-only); immune to transfer-fee overpayment assumptions, fake log memos, drain-and-refill swaps, and ALT index drift across SPL Token and Token-2022 stablecoins.
- **Trade-off**: Direct verification enforces `finalized` commitment by default (~12s finality vs ~400ms optimistic confirmation) for institutional settlement safety; high-frequency agent tool calls remain sub-millisecond via `MICROPAY_TAB` Ed25519 netting.
