package xrpl

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/x402"
)

const DefaultTestnetRPC = "https://s.altnet.rippletest.net:51234"

var (
	ErrTxNotValidated     = errors.New("xrpl transaction is not yet validated")
	ErrTxFailed           = errors.New("xrpl transaction result is not tesSUCCESS")
	ErrTxWrongType        = errors.New("xrpl transaction type is not Payment")
	ErrTxWrongDestination = errors.New("xrpl payment destination does not match challenge pay_to_addr")
	ErrTxWrongCurrency    = errors.New("xrpl delivered_amount currency or issuer mismatch")
	ErrTxUnderpaid        = errors.New("xrpl delivered_amount below challenge invoice amount")
	ErrTxMemoMismatch     = errors.New("xrpl transaction memo missing expected x402 invoice digest")
)

// Verifier validates direct XRPL Payment settlements against public JSON-RPC endpoints.
type Verifier struct {
	Endpoint   string
	HTTPClient *http.Client
}

func NewVerifier(endpoint string, client *http.Client) *Verifier {
	if endpoint == "" {
		endpoint = DefaultTestnetRPC
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Verifier{Endpoint: endpoint, HTTPClient: client}
}

type txRPCResponse struct {
	Result struct {
		Status          string `json:"status"`
		ErrorMessage    string `json:"error_message"`
		Validated       bool   `json:"validated"`
		TransactionType string `json:"TransactionType"`
		Destination     string `json:"Destination"`
		Hash            string `json:"hash"`
		Memos           []struct {
			Memo struct {
				MemoType string `json:"MemoType"`
				MemoData string `json:"MemoData"`
			} `json:"Memo"`
		} `json:"Memos"`
		// XRPL rippled v2+/v3 nests tx fields inside tx_json while keeping meta at result.meta.
		TxJSON struct {
			TransactionType string `json:"TransactionType"`
			Destination     string `json:"Destination"`
			Memos           []struct {
				Memo struct {
					MemoType string `json:"MemoType"`
					MemoData string `json:"MemoData"`
				} `json:"Memo"`
			} `json:"Memos"`
		} `json:"tx_json"`
		Meta struct {
			TransactionResult string          `json:"TransactionResult"`
			DeliveredAmount   json.RawMessage `json:"delivered_amount"`
		} `json:"meta"`
	} `json:"result"`
}

type issuedAmount struct {
	Currency string `json:"currency"`
	Issuer   string `json:"issuer"`
	Value    string `json:"value"`
}

// VerifyDirectPayment queries XRPL `tx` JSON-RPC and verifies finality, tesSUCCESS,
// destination, delivered RLUSD/issued currency amount, issuer, and x402 memo digest.
func (v *Verifier) VerifyDirectPayment(ctx context.Context, txHash string, chl x402.PaymentChallenge) error {
	reqBody, err := json.Marshal(map[string]any{
		"method": "tx",
		"params": []map[string]any{
			{"transaction": txHash, "binary": false},
		},
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, v.Endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := v.HTTPClient.Do(req)
	if err != nil {
		return fmt.Errorf("xrpl rpc request failed: %w", err)
	}
	defer resp.Body.Close()

	var parsed txRPCResponse
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return fmt.Errorf("decode xrpl tx response: %w", err)
	}
	r := parsed.Result
	if r.Status != "success" {
		return fmt.Errorf("xrpl rpc error: %s", r.ErrorMessage)
	}
	if !r.Validated {
		return ErrTxNotValidated
	}
	if r.Meta.TransactionResult != "tesSUCCESS" {
		return fmt.Errorf("%w: got %s", ErrTxFailed, r.Meta.TransactionResult)
	}

	txType := r.TransactionType
	dest := r.Destination
	memos := r.Memos
	if txType == "" {
		txType = r.TxJSON.TransactionType
		dest = r.TxJSON.Destination
		memos = r.TxJSON.Memos
	}

	if txType != "Payment" {
		return fmt.Errorf("%w: got %s", ErrTxWrongType, txType)
	}
	if dest != chl.PayToAddr {
		return fmt.Errorf("%w: got %s want %s", ErrTxWrongDestination, dest, chl.PayToAddr)
	}

	var delivered issuedAmount
	if err := json.Unmarshal(r.Meta.DeliveredAmount, &delivered); err != nil {
		return fmt.Errorf("%w: expected issued currency object, got %s", ErrTxWrongCurrency, string(r.Meta.DeliveredAmount))
	}
	if !strings.EqualFold(delivered.Currency, chl.CurrencyHex) || delivered.Issuer != chl.IssuerAddr {
		return fmt.Errorf("%w: got currency=%s issuer=%s", ErrTxWrongCurrency, delivered.Currency, delivered.Issuer)
	}
	gotMicros, err := fixed.ParseDecimalMicros(delivered.Value)
	if err != nil {
		return fmt.Errorf("parse delivered value %q: %w", delivered.Value, err)
	}
	if gotMicros < chl.AmountMicros {
		return fmt.Errorf("%w: delivered %s < required %s", ErrTxUnderpaid, gotMicros, chl.AmountMicros)
	}

	// Verify MemoData matches hex-encoded UTF-8 MemoDigestHex (or raw digest bytes).
	wantDigest := strings.ToLower(chl.MemoDigestHex)
	wantDigestAsUTF8Hex := strings.ToLower(hex.EncodeToString([]byte(chl.MemoDigestHex)))
	memoMatched := false
	for _, m := range memos {
		md := strings.ToLower(m.Memo.MemoData)
		if md == wantDigest || md == wantDigestAsUTF8Hex {
			memoMatched = true
			break
		}
	}
	if !memoMatched {
		return fmt.Errorf("%w: want %s", ErrTxMemoMismatch, chl.MemoDigestHex)
	}
	return nil
}
