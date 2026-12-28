package xrpl

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/x402"
)

func sampleChallenge() x402.PaymentChallenge {
	return x402.PaymentChallenge{
		ChallengeID:   "chl_demo",
		ResourcePath:  "/v1/market/institutional-alpha",
		CurrencyHex:   x402.RLUSDCurrencyHex,
		IssuerAddr:    "rIssuerXYZ",
		PayToAddr:     "rMerchantXYZ",
		AmountMicros:  fixed.MicroUSD(2_500_000),
		MemoDigestHex: x402.ExpectedMemoDigest("chl_demo", "/v1/market/institutional-alpha"),
	}
}

func TestVerifyDirectPaymentV3EnvelopeAndChecks(t *testing.T) {
	chl := sampleChallenge()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"status":    "success",
				"validated": true,
				"tx_json": map[string]any{
					"TransactionType": "Payment",
					"Destination":     chl.PayToAddr,
					"Memos": []map[string]any{
						{
							"Memo": map[string]string{
								"MemoType": hex.EncodeToString([]byte("x402/invoice")),
								"MemoData": hex.EncodeToString([]byte(chl.MemoDigestHex)),
							},
						},
					},
				},
				"meta": map[string]any{
					"TransactionResult": "tesSUCCESS",
					"delivered_amount": map[string]string{
						"currency": x402.RLUSDCurrencyHex,
						"issuer":   chl.IssuerAddr,
						"value":    "2.50",
					},
				},
			},
		})
	}))
	defer srv.Close()

	v := NewVerifier(srv.URL, srv.Client())
	if err := v.VerifyDirectPayment(context.Background(), "FAKE_HASH", chl); err != nil {
		t.Fatalf("expected valid payment verification, got %v", err)
	}

	// Wrong amount triggers ErrTxUnderpaid.
	higher := chl
	higher.AmountMicros = fixed.USD(5)
	if err := v.VerifyDirectPayment(context.Background(), "FAKE_HASH", higher); !errors.Is(err, ErrTxUnderpaid) {
		t.Fatalf("expected ErrTxUnderpaid, got %v", err)
	}

	// Wrong memo triggers ErrTxMemoMismatch.
	badMemo := chl
	badMemo.MemoDigestHex = "deadbeef"
	if err := v.VerifyDirectPayment(context.Background(), "FAKE_HASH", badMemo); !errors.Is(err, ErrTxMemoMismatch) {
		t.Fatalf("expected ErrTxMemoMismatch, got %v", err)
	}
}

func TestVerifyRejectsUnvalidatedTx(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"result": map[string]any{
				"status":    "success",
				"validated": false,
			},
		})
	}))
	defer srv.Close()

	v := NewVerifier(srv.URL, srv.Client())
	if err := v.VerifyDirectPayment(context.Background(), "UNVAL", sampleChallenge()); !errors.Is(err, ErrTxNotValidated) {
		t.Fatalf("expected ErrTxNotValidated, got %v", err)
	}
}
