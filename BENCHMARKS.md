# x402 Gateway Benchmarks (`v0.3.0`)

Measured directly with `go test -run=^$ -bench=. -benchmem -benchtime=1s ./internal/x402`.

## Environment
- **Go**: `1.24.3 linux/amd64`
- **CPU**: `Intel(R) Xeon(R) CPU @ 2.30GHz` (`GOMAXPROCS=4`)

## Measured Results

| Benchmark | Iterations | Latency (`ns/op`) | Throughput (approx) | Memory (`B/op`) | Allocs (`allocs/op`) |
| :--- | ---: | ---: | ---: | ---: | ---: |
| `BenchmarkSessionCheckAndDebitParallel64Shards-4` | 1,000,000 | **1,289 ns** (`1.29 µs`) | ~775,800 checks/sec | 74 B | 1 |
| `BenchmarkEd25519MicropayVoucherVerify-4` | 6,727 | **188,272 ns** (`188.3 µs`) | ~5,310 signed vouchers/sec | 1,562 B | 30 |

*Note*: `BenchmarkEd25519MicropayVoucherVerify` includes agent-side Ed25519 signing, gateway Ed25519 verification, sliding-window session debit, and gateway Ed25519 receipt signing inside each iteration.

## Reproduce

```bash
make bench
```
