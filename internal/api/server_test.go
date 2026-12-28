package api

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/session"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/wal"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/x402"
)

type noopVerifier struct{}

func (noopVerifier) VerifyDirectPayment(_ context.Context, _ string, _ x402.PaymentChallenge) error {
	return nil
}

func TestHTTP402To200NegotiationAndFreeze(t *testing.T) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	agentPub, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	clk := &session.FakeClock{Current: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	mgr := session.NewManager(rootPub, clk, 64)
	rw, err := wal.Open(filepath.Join(t.TempDir(), "api.wal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rw.Close() })
	eng, err := x402.NewEngine(x402.Config{
		Sessions:   mgr,
		WAL:        rw,
		Verifier:   noopVerifier{},
		Clock:      clk,
		IssuerAddr: "rIssuerDemo",
		Merchant:   "alpha.inst",
		PayToAddr:  "rMerchantDemo",
	})
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(mgr, eng, 2_500_000)
	h := srv.Handler()

	// 1. Register signed session mandate.
	m, _ := session.SignMandate(rootPriv, session.SessionMandate{
		SessionID:          "s_api",
		AgentID:            "buyer_1",
		AgentPubKeyHex:     hex.EncodeToString(agentPub),
		Asset:              "RLUSD",
		MaxPerCallMicros:   fixed.USD(5),
		Rolling1hCapMicros: fixed.USD(20),
		Rolling24hCapMicro: fixed.USD(50),
		AllowedMerchants:   []string{"alpha.inst"},
		AllowedPayToAddrs:  []string{"rMerchantDemo"},
		ExpiresAtUnix:      clk.Now().Add(24 * time.Hour).Unix(),
	})
	doReq(t, h, http.MethodPost, "/v1/sessions", m, "", http.StatusCreated)

	// 2. Open micropayment tab.
	tabRec := doReq(t, h, http.MethodPost, "/v1/tabs", map[string]string{"session_id": "s_api"}, "", http.StatusCreated)
	var tab x402.MicropayTab
	_ = json.Unmarshal(tabRec.Body.Bytes(), &tab)

	// 3. Unpaid request returns HTTP 402 + X-Payment-Required header.
	r402 := doReq(t, h, http.MethodGet, "/v1/market/institutional-alpha?tier=micropay", nil, "", http.StatusPaymentRequired)
	if r402.Header().Get("X-Payment-Required") == "" {
		t.Fatalf("expected X-Payment-Required header")
	}
	var chl x402.PaymentChallenge
	_ = json.Unmarshal(r402.Body.Bytes(), &chl)

	// 4. Sign Ed25519 voucher & retry -> 200 OK + X-Payment-Receipt.
	msg := x402.VoucherMessage(tab.TabID, "s_api", 1, chl.AmountMicros, chl.ChallengeID)
	sig := hex.EncodeToString(ed25519.Sign(agentPriv, msg))
	proofBytes, _ := json.Marshal(x402.PaymentProof{
		Mode:             x402.ModeMicropayTab,
		ChallengeID:      chl.ChallengeID,
		SessionID:        "s_api",
		TabID:            tab.TabID,
		Seq:              1,
		CumulativeMicros: chl.AmountMicros,
		SignatureHex:     sig,
	})
	r200 := doReq(t, h, http.MethodGet, "/v1/market/institutional-alpha?tier=micropay", nil, base64.StdEncoding.EncodeToString(proofBytes), http.StatusOK)
	if r200.Header().Get("X-Payment-Receipt") == "" {
		t.Fatalf("expected X-Payment-Receipt header")
	}

	// 5. Close tab & verify net instruction.
	doReq(t, h, http.MethodPost, "/v1/tabs/"+tab.TabID+"/settle", nil, "", http.StatusOK)

	// 6. Freeze session -> subsequent direct proof returns 403 Forbidden.
	doReq(t, h, http.MethodPost, "/v1/sessions/s_api/freeze", map[string]string{"reason": "risk stop"}, "", http.StatusOK)
	r402b := doReq(t, h, http.MethodGet, "/v1/market/institutional-alpha", nil, "", http.StatusPaymentRequired)
	var chl2 x402.PaymentChallenge
	_ = json.Unmarshal(r402b.Body.Bytes(), &chl2)
	p2, _ := json.Marshal(x402.PaymentProof{Mode: x402.ModeXRPLDirect, ChallengeID: chl2.ChallengeID, SessionID: "s_api", TxHash: "HASH2"})
	doReq(t, h, http.MethodGet, "/v1/market/institutional-alpha", nil, base64.StdEncoding.EncodeToString(p2), http.StatusForbidden)

	// 7. Metrics endpoint.
	recM := httptest.NewRecorder()
	h.ServeHTTP(recM, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if !bytes.Contains(recM.Body.Bytes(), []byte("x402_micropay_vouchers_verified_total 1")) {
		t.Fatalf("unexpected metrics: %s", recM.Body.String())
	}
}

func doReq(t *testing.T, h http.Handler, method, path string, body any, xPay string, want int) *httptest.ResponseRecorder {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req := httptest.NewRequest(method, path, &buf)
	req.Header.Set("Content-Type", "application/json")
	if xPay != "" {
		req.Header.Set("X-Payment", xPay)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != want {
		t.Fatalf("%s %s: expected %d, got %d (%s)", method, path, want, rec.Code, rec.Body.String())
	}
	return rec
}
