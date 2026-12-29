package session

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
)

func makeKeyPair(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestMandateSignatureAndTamperRejection(t *testing.T) {
	rootPub, rootPriv := makeKeyPair(t)
	agentPub, _ := makeKeyPair(t)
	clk := &FakeClock{Current: time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)}
	mgr := NewManager(rootPub, clk, 64)

	m, err := SignMandate(rootPriv, SessionMandate{
		SessionID:          "sess_01",
		AgentID:            "agent_alpha",
		AgentPubKeyHex:     hex.EncodeToString(agentPub),
		Asset:              "RLUSD",
		MaxPerCallMicros:   fixed.USD(5),
		Rolling1hCapMicros: fixed.USD(10),
		Rolling24hCapMicro: fixed.USD(20),
		AllowedMerchants:   []string{"alpha-api.inst"},
		AllowedPayToAddrs:  []string{"rMerchantValid111"},
		ExpiresAtUnix:      clk.Now().Add(48 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	// Tampered cap must fail signature verification.
	tampered := m
	tampered.MaxPerCallMicros = fixed.USD(8)
	if err := mgr.Register(tampered); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature on tampered mandate, got %v", err)
	}

	if err := mgr.Register(m); err != nil {
		t.Fatalf("valid mandate register failed: %v", err)
	}
}

func TestVelocityCapsAllowlistSanctionsAndFreeze(t *testing.T) {
	rootPub, rootPriv := makeKeyPair(t)
	agentPub, _ := makeKeyPair(t)
	clk := &FakeClock{Current: time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)}
	mgr := NewManager(rootPub, clk, 64)

	m, err := SignMandate(rootPriv, SessionMandate{
		SessionID:          "sess_vel",
		AgentID:            "agent_desk",
		AgentPubKeyHex:     hex.EncodeToString(agentPub),
		Asset:              "RLUSD",
		MaxPerCallMicros:   fixed.USD(5),
		Rolling1hCapMicros: fixed.USD(10),
		Rolling24hCapMicro: fixed.USD(15),
		AllowedMerchants:   []string{"api.x402.inst"},
		AllowedPayToAddrs:  []string{"rMerchantKYB001"},
		ExpiresAtUnix:      clk.Now().Add(72 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Register(m); err != nil {
		t.Fatal(err)
	}

	// Sanctions hit must fail closed.
	if err := mgr.CheckAndDebit("sess_vel", "RLUSD", "api.x402.inst", "rOFACSanctioned999", fixed.USD(1)); !errors.Is(err, ErrSanctionsBlocked) {
		t.Fatalf("expected ErrSanctionsBlocked, got %v", err)
	}
	// Non-allowlisted address must be rejected.
	if err := mgr.CheckAndDebit("sess_vel", "RLUSD", "api.x402.inst", "rUnknownWallet", fixed.USD(1)); !errors.Is(err, ErrCounterpartyNotAllow) {
		t.Fatalf("expected ErrCounterpartyNotAllow, got %v", err)
	}
	// Per-call limit breach.
	if err := mgr.CheckAndDebit("sess_vel", "RLUSD", "api.x402.inst", "rMerchantKYB001", fixed.USD(6)); !errors.Is(err, ErrPerCallLimitExceeded) {
		t.Fatalf("expected ErrPerCallLimitExceeded, got %v", err)
	}

	// Spend $5 + $5 = $10 (hits 1h cap).
	if err := mgr.CheckAndDebit("sess_vel", "RLUSD", "api.x402.inst", "rMerchantKYB001", fixed.USD(5)); err != nil {
		t.Fatal(err)
	}
	if err := mgr.CheckAndDebit("sess_vel", "RLUSD", "api.x402.inst", "rMerchantKYB001", fixed.USD(5)); err != nil {
		t.Fatal(err)
	}
	if err := mgr.CheckAndDebit("sess_vel", "RLUSD", "api.x402.inst", "rMerchantKYB001", fixed.USD(1)); !errors.Is(err, ErrVelocityCapExceeded) {
		t.Fatalf("expected 1h ErrVelocityCapExceeded, got %v", err)
	}

	// Advance 61 minutes: 1h window clears, $5 fits in 24h cap ($15).
	clk.Advance(61 * time.Minute)
	if err := mgr.CheckAndDebit("sess_vel", "RLUSD", "api.x402.inst", "rMerchantKYB001", fixed.USD(5)); err != nil {
		t.Fatalf("expected spend to succeed after 1h window reset: %v", err)
	}
	// Another $1 breaches 24h cap ($16 > $15).
	if err := mgr.CheckAndDebit("sess_vel", "RLUSD", "api.x402.inst", "rMerchantKYB001", fixed.USD(1)); !errors.Is(err, ErrVelocityCapExceeded) {
		t.Fatalf("expected 24h ErrVelocityCapExceeded, got %v", err)
	}

	// Instant compliance kill-switch freeze blocks all future payments even after 24h reset.
	clk.Advance(25 * time.Hour)
	if err := mgr.FreezeSession("sess_vel", "suspicious outbound spike"); err != nil {
		t.Fatal(err)
	}
	if err := mgr.CheckAndDebit("sess_vel", "RLUSD", "api.x402.inst", "rMerchantKYB001", fixed.USD(1)); !errors.Is(err, ErrSessionFrozen) {
		t.Fatalf("expected ErrSessionFrozen, got %v", err)
	}
}

func TestConcurrentShardedSessionDebits(t *testing.T) {
	rootPub, rootPriv := makeKeyPair(t)
	agentPub, _ := makeKeyPair(t)
	clk := &FakeClock{Current: time.Date(2026, 12, 28, 10, 0, 0, 0, time.UTC)}
	mgr := NewManager(rootPub, clk, 64)

	const numSessions = 64
	for i := 0; i < numSessions; i++ {
		m, err := SignMandate(rootPriv, SessionMandate{
			SessionID:          fmt.Sprintf("s_%d", i),
			AgentID:            fmt.Sprintf("a_%d", i),
			AgentPubKeyHex:     hex.EncodeToString(agentPub),
			Asset:              "RLUSD",
			MaxPerCallMicros:   fixed.USD(1),
			Rolling1hCapMicros: fixed.USD(100),
			Rolling24hCapMicro: fixed.USD(100),
			ExpiresAtUnix:      clk.Now().Add(24 * time.Hour).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := mgr.Register(m); err != nil {
			t.Fatal(err)
		}
	}

	var wg sync.WaitGroup
	errCh := make(chan error, numSessions*10)
	for i := 0; i < numSessions; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			id := fmt.Sprintf("s_%d", idx)
			for j := 0; j < 10; j++ {
				if err := mgr.CheckAndDebit(id, "RLUSD", "m1", "rPayTo", fixed.USD(1)); err != nil {
					errCh <- err
				}
			}
		}(i)
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent debit error: %v", err)
	}
	_, approved, _, _ := mgr.Stats()
	if approved != numSessions*10 {
		t.Fatalf("expected %d approved debits, got %d", numSessions*10, approved)
	}
}

func TestMandateSolanaAssetsAndRejection(t *testing.T) {
	rootPub, rootPriv := makeKeyPair(t)
	agentPub, _ := makeKeyPair(t)
	clk := &FakeClock{Current: time.Date(2026, 12, 29, 12, 0, 0, 0, time.UTC)}
	mgr := NewManager(rootPub, clk, 64)

	for _, asset := range []string{"USDG", "PYUSD", "usdg"} {
		sessID := "sess_" + asset
		m, err := SignMandate(rootPriv, SessionMandate{
			SessionID:          sessID,
			AgentID:            "agent_sol",
			AgentPubKeyHex:     hex.EncodeToString(agentPub),
			Asset:              asset,
			MaxPerCallMicros:   fixed.USD(5),
			Rolling1hCapMicros: fixed.USD(10),
			Rolling24hCapMicro: fixed.USD(20),
			ExpiresAtUnix:      clk.Now().Add(24 * time.Hour).Unix(),
		})
		if err != nil {
			t.Fatal(err)
		}
		if err := mgr.Register(m); err != nil {
			t.Fatalf("expected asset %q mandate registration to succeed, got %v", asset, err)
		}
		if err := mgr.CheckAndDebit(sessID, asset, "alpha.inst", "SolMerchant", fixed.USD(1)); err != nil {
			t.Fatalf("expected asset %q debit to succeed, got %v", asset, err)
		}
	}

	bad, err := SignMandate(rootPriv, SessionMandate{
		SessionID:          "sess_bad",
		AgentID:            "agent_sol",
		AgentPubKeyHex:     hex.EncodeToString(agentPub),
		Asset:              "DOGE",
		MaxPerCallMicros:   fixed.USD(5),
		Rolling1hCapMicros: fixed.USD(10),
		Rolling24hCapMicro: fixed.USD(20),
		ExpiresAtUnix:      clk.Now().Add(24 * time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := mgr.Register(bad); !errors.Is(err, ErrInvalidMandate) {
		t.Fatalf("expected ErrInvalidMandate for DOGE, got %v", err)
	}
}
