package x402

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"sync/atomic"
	"testing"
	"time"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/session"
)

func BenchmarkSessionCheckAndDebitParallel64Shards(b *testing.B) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	agentPub, _, _ := ed25519.GenerateKey(rand.Reader)
	clk := &session.FakeClock{Current: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	mgr := session.NewManager(rootPub, clk, 64)

	const numSessions = 256
	ids := make([]string, numSessions)
	for i := 0; i < numSessions; i++ {
		id := fmt.Sprintf("bench_s_%d", i)
		ids[i] = id
		m, _ := session.SignMandate(rootPriv, session.SessionMandate{
			SessionID:          id,
			AgentID:            id,
			AgentPubKeyHex:     hex.EncodeToString(agentPub),
			Asset:              "RLUSD",
			MaxPerCallMicros:   fixed.USD(10),
			Rolling1hCapMicros: fixed.USD(1_000_000_000),
			Rolling24hCapMicro: fixed.USD(1_000_000_000),
			ExpiresAtUnix:      clk.Now().Add(24 * time.Hour).Unix(),
		})
		_ = mgr.Register(m)
	}

	var seq atomic.Uint64
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			n := seq.Add(1)
			if err := mgr.CheckAndDebit(ids[n%numSessions], "RLUSD", "m1", "rPayTo", 100); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkEd25519MicropayVoucherVerify(b *testing.B) {
	rootPub, rootPriv, _ := ed25519.GenerateKey(rand.Reader)
	agentPub, agentPriv, _ := ed25519.GenerateKey(rand.Reader)
	clk := &session.FakeClock{Current: time.Date(2026, 12, 28, 12, 0, 0, 0, time.UTC)}
	mgr := session.NewManager(rootPub, clk, 64)
	m, _ := session.SignMandate(rootPriv, session.SessionMandate{
		SessionID:          "s_bench",
		AgentID:            "a_bench",
		AgentPubKeyHex:     hex.EncodeToString(agentPub),
		Asset:              "RLUSD",
		MaxPerCallMicros:   fixed.USD(10),
		Rolling1hCapMicros: fixed.USD(1_000_000_000),
		Rolling24hCapMicro: fixed.USD(1_000_000_000),
		ExpiresAtUnix:      clk.Now().Add(24 * time.Hour).Unix(),
	})
	_ = mgr.Register(m)
	eng, _ := NewEngine(Config{
		Sessions:   mgr,
		Clock:      clk,
		IssuerAddr: "rIssuer",
		Merchant:   "alpha.inst",
		PayToAddr:  "rMerchant",
	})
	tab, _ := eng.OpenTab("s_bench")

	b.ResetTimer()
	for i := 1; i <= b.N; i++ {
		chl := PaymentChallenge{
			ChallengeID:   "c_bench",
			ResourcePath:  "/v1/alpha",
			Asset:         "RLUSD",
			CurrencyHex:   RLUSDCurrencyHex,
			IssuerAddr:    "rIssuer",
			PayToAddr:     "rMerchant",
			AmountMicros:  100,
			ExpiresAtUnix: clk.Now().Add(5 * time.Minute).Unix(),
		}
		eng.RegisterChallenge(chl)
		cum := fixed.MicroUSD(i * 100)
		msg := VoucherMessage(tab.TabID, "s_bench", uint64(i), cum, chl.ChallengeID)
		sig := hex.EncodeToString(ed25519.Sign(agentPriv, msg))
		if _, err := eng.VerifyAndSettle(context.Background(), PaymentProof{
			Mode:             ModeMicropayTab,
			ChallengeID:      chl.ChallengeID,
			SessionID:        "s_bench",
			TabID:            tab.TabID,
			Seq:              uint64(i),
			CumulativeMicros: cum,
			SignatureHex:     sig,
		}); err != nil {
			b.Fatal(err)
		}
	}
}
