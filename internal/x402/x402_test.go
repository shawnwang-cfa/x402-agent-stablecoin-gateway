package x402

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/session"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/wal"
)

type stubVerifier struct {
	err error
}

func (s stubVerifier) VerifyDirectPayment(_ context.Context, _ string, _ PaymentChallenge) error {
	return s.err
}

func setupTestEngine(t *testing.T, v ChainVerifier) (*Engine, ed25519.PrivateKey, *session.FakeClock) {
	t.Helper()
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPub, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clk := &session.FakeClock{Current: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	mgr := session.NewManager(rootPub, clk, 64)
	m, err := session.SignMandate(rootPriv, session.SessionMandate{
		SessionID:          "sess_test",
		AgentID:            "agent_01",
		AgentPubKeyHex:     hex.EncodeToString(agentPub),
		Asset:              "RLUSD",
		MaxPerCallMicros:   fixed.USD(10),
		Rolling1hCapMicros: fixed.USD(50),
		Rolling24hCapMicro: fixed.USD(100),
		AllowedMerchants:   []string{"alpha.inst"},
		AllowedPayToAddrs:  []string{"rMerchantTest"},
		ExpiresAtUnix:      clk.Now().Add(24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Register(m); err != nil {
		t.Fatal(err)
	}
	rw, err := wal.Open(filepath.Join(t.TempDir(), "x402.wal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rw.Close() })

	eng, err := NewEngine(Config{
		Sessions:   mgr,
		WAL:        rw,
		Verifier:   v,
		Clock:      clk,
		IssuerAddr: "rIssuerTest",
		Merchant:   "alpha.inst",
		PayToAddr:  "rMerchantTest",
	})
	if err != nil {
		t.Fatal(err)
	}
	return eng, agentPriv, clk
}

func TestDirectSettlementAndReplayBlock(t *testing.T) {
	eng, _, _ := setupTestEngine(t, stubVerifier{})
	chl1 := eng.IssueChallenge("/v1/alpha", []byte("req1"), fixed.USD(2), 5*time.Minute)
	rcp, err := eng.VerifyAndSettle(context.Background(), PaymentProof{
		Mode:        ModeXRPLDirect,
		ChallengeID: chl1.ChallengeID,
		SessionID:   "sess_test",
		TxHash:      "XRPL_TX_LIVE_1",
	})
	if err != nil || rcp.GatewaySigHex == "" {
		t.Fatalf("expected signed receipt, got rcp=%+v err=%v", rcp, err)
	}

	// Replaying the same tx_hash against a new challenge must fail closed.
	chl2 := eng.IssueChallenge("/v1/alpha", []byte("req2"), fixed.USD(2), 5*time.Minute)
	if _, err := eng.VerifyAndSettle(context.Background(), PaymentProof{
		Mode:        ModeXRPLDirect,
		ChallengeID: chl2.ChallengeID,
		SessionID:   "sess_test",
		TxHash:      "XRPL_TX_LIVE_1",
	}); !errors.Is(err, wal.ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}
}

func TestMicropaymentTabCompresses50CallsInto1Settlement(t *testing.T) {
	eng, agentPriv, _ := setupTestEngine(t, stubVerifier{})
	tab, err := eng.OpenTab("sess_test")
	if err != nil {
		t.Fatal(err)
	}

	const calls = 50
	perCall := fixed.MicroUSD(250_000) // $0.25 each -> $12.50 total
	var cum fixed.MicroUSD
	for seq := uint64(1); seq <= calls; seq++ {
		chl := eng.IssueChallenge("/v1/alpha", []byte("data"), perCall, 5*time.Minute)
		cum += perCall
		msg := VoucherMessage(tab.TabID, "sess_test", seq, cum, chl.ChallengeID)
		sig := hex.EncodeToString(ed25519.Sign(agentPriv, msg))
		if _, err := eng.VerifyAndSettle(context.Background(), PaymentProof{
			Mode:             ModeMicropayTab,
			ChallengeID:      chl.ChallengeID,
			SessionID:        "sess_test",
			TabID:            tab.TabID,
			Seq:              seq,
			CumulativeMicros: cum,
			SignatureHex:     sig,
		}); err != nil {
			t.Fatalf("call %d failed: %v", seq, err)
		}
	}

	inst, err := eng.CloseAndPrepareNetSettlement(tab.TabID)
	if err != nil {
		t.Fatal(err)
	}
	if inst.CallsNetted != 50 || inst.NetAmountMicros != 12_500_000 || inst.TxSavedCount != 49 {
		t.Fatalf("unexpected netting instruction: %+v", inst)
	}
}

func TestSolanaUSDGDirectAndModeEnforcement(t *testing.T) {
	rootPub, rootPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	agentPub, agentPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clk := &session.FakeClock{Current: time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)}
	mgr := session.NewManager(rootPub, clk, 64)
	m, err := session.SignMandate(rootPriv, session.SessionMandate{
		SessionID:          "sess_sol",
		AgentID:            "agent_sol",
		AgentPubKeyHex:     hex.EncodeToString(agentPub),
		Asset:              "USDG",
		MaxPerCallMicros:   fixed.USD(10),
		Rolling1hCapMicros: fixed.USD(50),
		Rolling24hCapMicro: fixed.USD(100),
		AllowedMerchants:   []string{"alpha.inst"},
		AllowedPayToAddrs:  []string{"SolMerchantOwner111"},
		ExpiresAtUnix:      clk.Now().Add(24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Register(m); err != nil {
		t.Fatal(err)
	}
	rw, err := wal.Open(filepath.Join(t.TempDir(), "sol.wal"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = rw.Close() })

	eng, err := NewEngine(Config{
		Sessions:     mgr,
		WAL:          rw,
		Verifier:     stubVerifier{},
		Clock:        clk,
		Network:      "solana:devnet",
		MintAddr:     "4F6PM96JJxngmHnZLBh9n58RH4aTVNWvDs2nuwrT5BP7",
		TokenProgram: "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb",
		Merchant:     "alpha.inst",
		PayToAddr:    "SolMerchantOwner111",
	})
	if err != nil {
		t.Fatal(err)
	}

	chl := eng.IssueChallenge("/v1/alpha", []byte("sol"), fixed.MicroUSD(2_500_000), 5*time.Minute)
	if chl.Asset != "USDG" || chl.CurrencyHex != "" || chl.MintAddr == "" || chl.TokenProgram == "" {
		t.Fatalf("unexpected Solana challenge metadata: %+v", chl)
	}
	if len(chl.Modes) != 2 || chl.Modes[0] != ModeSolanaDirect || chl.Modes[1] != ModeMicropayTab {
		t.Fatalf("unexpected Solana challenge modes: %+v", chl.Modes)
	}

	// XRPL_DIRECT must be rejected on a Solana challenge.
	if _, err := eng.VerifyAndSettle(context.Background(), PaymentProof{
		Mode:        ModeXRPLDirect,
		ChallengeID: chl.ChallengeID,
		SessionID:   "sess_sol",
		TxHash:      "WRONG_CHAIN_TX",
	}); !errors.Is(err, ErrUnsupportedMode) {
		t.Fatalf("expected ErrUnsupportedMode for XRPL_DIRECT on Solana challenge, got %v", err)
	}

	// Valid SOLANA_DIRECT proof settles and issues signed receipt.
	rcp, err := eng.VerifyAndSettle(context.Background(), PaymentProof{
		Mode:        ModeSolanaDirect,
		ChallengeID: chl.ChallengeID,
		SessionID:   "sess_sol",
		TxHash:      "SOL_SIG_1",
	})
	if err != nil || rcp.Mode != ModeSolanaDirect || rcp.GatewaySigHex == "" {
		t.Fatalf("expected signed SOLANA_DIRECT receipt, got rcp=%+v err=%v", rcp, err)
	}

	// Replay of SOL_SIG_1 fails closed with ErrReplayDetected.
	chl2 := eng.IssueChallenge("/v1/alpha", []byte("sol2"), fixed.MicroUSD(2_500_000), 5*time.Minute)
	if _, err := eng.VerifyAndSettle(context.Background(), PaymentProof{
		Mode:        ModeSolanaDirect,
		ChallengeID: chl2.ChallengeID,
		SessionID:   "sess_sol",
		TxHash:      "SOL_SIG_1",
	}); !errors.Is(err, wal.ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected, got %v", err)
	}

	// MICROPAY_TAB netting instruction preserves Solana mint, program, and network metadata.
	tab, err := eng.OpenTab("sess_sol")
	if err != nil {
		t.Fatal(err)
	}
	if tab.Asset != "USDG" {
		t.Fatalf("expected tab asset USDG, got %s", tab.Asset)
	}
	chl3 := eng.IssueChallenge("/v1/alpha", []byte("sol3"), fixed.MicroUSD(250_000), 5*time.Minute)
	msg := VoucherMessage(tab.TabID, "sess_sol", 1, fixed.MicroUSD(250_000), chl3.ChallengeID)
	sig := hex.EncodeToString(ed25519.Sign(agentPriv, msg))
	if _, err := eng.VerifyAndSettle(context.Background(), PaymentProof{
		Mode:             ModeMicropayTab,
		ChallengeID:      chl3.ChallengeID,
		SessionID:        "sess_sol",
		TabID:            tab.TabID,
		Seq:              1,
		CumulativeMicros: fixed.MicroUSD(250_000),
		SignatureHex:     sig,
	}); err != nil {
		t.Fatalf("micropay voucher failed: %v", err)
	}
	inst, err := eng.CloseAndPrepareNetSettlement(tab.TabID)
	if err != nil {
		t.Fatal(err)
	}
	if inst.Asset != "USDG" || inst.MintAddr != chl.MintAddr || inst.TokenProgram != chl.TokenProgram || inst.Network != "solana:devnet" {
		t.Fatalf("unexpected Solana net settlement instruction: %+v", inst)
	}
}
