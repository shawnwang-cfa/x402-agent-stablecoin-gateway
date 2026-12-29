package solana

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/x402"
)

type proofArtifact struct {
	Network       string `json:"network"`
	RPCURL        string `json:"rpc_url"`
	TokenProgram  string `json:"token_program"`
	MintAddr      string `json:"mint_addr"`
	MerchantOwner string `json:"merchant_owner"`
	ReferenceKey  string `json:"reference_key"`
	DirectProof   struct {
		ChallengeID   string `json:"challenge_id"`
		ResourcePath  string `json:"resource_path"`
		AmountMicros  int64  `json:"amount_micros"`
		MemoDigestHex string `json:"memo_digest_hex"`
		Signature     string `json:"signature"`
	} `json:"direct_proof"`
}

// TestLiveDevnetTxVerification verifies a recorded Solana Devnet x402 settlement proof
// when LIVE_SOLANA_TEST=1 is set (opt-in so offline CI remains deterministic).
func TestLiveDevnetTxVerification(t *testing.T) {
	if os.Getenv("LIVE_SOLANA_TEST") != "1" {
		t.Skip("set LIVE_SOLANA_TEST=1 to verify live Solana Devnet settlement proof")
	}

	var (
		rpcURL = os.Getenv("SOLANA_RPC_URL")
		sig    = os.Getenv("SOLANA_LIVE_TX_SIG")
		chl    x402.PaymentChallenge
	)

	if sig == "" {
		proofPath := filepath.Join("..", "..", "deployments", "solana_devnet_proof.json")
		raw, err := os.ReadFile(proofPath)
		if err != nil {
			t.Fatalf("read %s (or set SOLANA_LIVE_TX_SIG): %v", proofPath, err)
		}
		var p proofArtifact
		if err := json.Unmarshal(raw, &p); err != nil {
			t.Fatalf("decode %s: %v", proofPath, err)
		}
		if rpcURL == "" {
			rpcURL = p.RPCURL
		}
		sig = p.DirectProof.Signature
		chl = x402.PaymentChallenge{
			ChallengeID:   p.DirectProof.ChallengeID,
			ResourcePath:  p.DirectProof.ResourcePath,
			MintAddr:      p.MintAddr,
			TokenProgram:  p.TokenProgram,
			ReferenceKey:  p.ReferenceKey,
			PayToAddr:     p.MerchantOwner,
			AmountMicros:  fixed.MicroUSD(p.DirectProof.AmountMicros),
			Network:       p.Network,
			MemoDigestHex: p.DirectProof.MemoDigestHex,
		}
	} else {
		chl = x402.PaymentChallenge{
			ChallengeID:   os.Getenv("SOLANA_LIVE_CHALLENGE_ID"),
			ResourcePath:  os.Getenv("SOLANA_LIVE_RESOURCE_PATH"),
			MintAddr:      os.Getenv("SOLANA_LIVE_MINT_ADDR"),
			TokenProgram:  os.Getenv("SOLANA_LIVE_TOKEN_PROGRAM"),
			ReferenceKey:  os.Getenv("SOLANA_LIVE_REFERENCE_KEY"),
			PayToAddr:     os.Getenv("SOLANA_LIVE_PAY_TO"),
			AmountMicros:  fixed.MicroUSD(2_500_000),
			Network:       "solana:devnet",
			MemoDigestHex: os.Getenv("SOLANA_LIVE_MEMO_DIGEST"),
		}
	}
	if rpcURL == "" {
		rpcURL = DefaultDevnetRPC
	}

	v := NewVerifier([]string{rpcURL}, nil)
	if err := v.VerifyDirectPayment(context.Background(), sig, chl); err != nil {
		t.Fatalf("live Solana Devnet verification failed: %v", err)
	}
	if chl.ReferenceKey != "" {
		infos, err := v.FindSignaturesByReference(context.Background(), chl.ReferenceKey, 5)
		if err != nil {
			t.Fatalf("live Solana Pay reference lookup failed: %v", err)
		}
		found := false
		for _, info := range infos {
			if info.Signature == sig {
				found = true
				break
			}
		}
		if !found {
			t.Fatalf("expected signature %s in getSignaturesForAddress(%s), got %+v", sig, chl.ReferenceKey, infos)
		}
	}
}
