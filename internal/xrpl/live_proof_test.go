package xrpl

import (
	"context"
	"os"
	"testing"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/x402"
)

// TestLiveTestnetTxVerification verifies the recorded XRPL Testnet x402 invoice payment
// when LIVE_XRPL_TEST=1 is set (opt-in so offline CI stays fast and deterministic).
func TestLiveTestnetTxVerification(t *testing.T) {
	if os.Getenv("LIVE_XRPL_TEST") != "1" {
		t.Skip("set LIVE_XRPL_TEST=1 to verify live XRPL Testnet settlement proof")
	}
	v := NewVerifier(DefaultTestnetRPC, nil)
	chl := x402.PaymentChallenge{
		ChallengeID:   "chl_live_xrpl_001",
		ResourcePath:  "/v1/market/institutional-alpha",
		CurrencyHex:   x402.RLUSDCurrencyHex,
		IssuerAddr:    "rfBpzZ8EPPoLBrPmv7mnoWqn9CZ6jAfLSC",
		PayToAddr:     "r48v13MnCf3tVfgPTcvNMmD3bW3DmsXF9f",
		AmountMicros:  fixed.MicroUSD(2_500_000),
		MemoDigestHex: x402.ExpectedMemoDigest("chl_live_xrpl_001", "/v1/market/institutional-alpha"),
	}
	const liveTxHash = "D932F8FFE02AF67D2AB4642D0B035F8E7A0ACBA00428BEE752636FD8D2D8BC96"
	if err := v.VerifyDirectPayment(context.Background(), liveTxHash, chl); err != nil {
		t.Fatalf("live XRPL Testnet verification failed: %v", err)
	}
}
