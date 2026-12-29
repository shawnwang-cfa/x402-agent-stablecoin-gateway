package solana

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/x402"
)

func testPubkey(seed byte) string {
	var b [32]byte
	for i := range b {
		b[i] = seed + byte(i)
	}
	return EncodeBase58(b[:])
}

func testSig(seed byte) string {
	var b [64]byte
	for i := range b {
		b[i] = seed + byte(i)
	}
	return EncodeBase58(b[:])
}

func baseChallenge(payTo, mint string) x402.PaymentChallenge {
	return x402.PaymentChallenge{
		ChallengeID:   "chl_sol_001",
		ResourcePath:  "/v1/market/institutional-alpha",
		Merchant:      "alpha-api.institutional.local",
		Asset:         "USDG",
		MintAddr:      mint,
		PayToAddr:     payTo,
		AmountMicros:  fixed.MicroUSD(2_500_000),
		Network:       "solana:devnet",
		MemoDigestHex: x402.ExpectedMemoDigest("chl_sol_001", "/v1/market/institutional-alpha"),
		Modes:         []string{x402.ModeSolanaDirect, x402.ModeMicropayTab},
	}
}

func TestBase58CodecAndValidators(t *testing.T) {
	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "single zero", raw: []byte{0x00}},
		{name: "leading zeros", raw: []byte{0x00, 0x00, 0x01, 0x02, 0xff}},
		{name: "32-byte pubkey", raw: bytes.Repeat([]byte{0x42}, 32)},
		{name: "64-byte sig", raw: bytes.Repeat([]byte{0x7e}, 64)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			enc := EncodeBase58(tc.raw)
			dec, err := DecodeBase58(enc)
			if err != nil {
				t.Fatalf("DecodeBase58(%q) failed: %v", enc, err)
			}
			if !bytes.Equal(dec, tc.raw) {
				t.Fatalf("roundtrip mismatch: got %x want %x", dec, tc.raw)
			}
		})
	}
	if EncodeBase58(nil) != "" {
		t.Fatalf("expected empty encoding for nil input")
	}
	for _, bad := range []string{"", "0OIl", "abc$def", "测试"} {
		if _, err := DecodeBase58(bad); !errors.Is(err, ErrInvalidBase58) {
			t.Fatalf("expected ErrInvalidBase58 for %q, got %v", bad, err)
		}
	}
	pk := testPubkey(10)
	if !IsValidPubkey(pk) || IsValidSignature(pk) {
		t.Fatalf("pubkey validator mismatch for %s", pk)
	}
	sig := testSig(20)
	if !IsValidSignature(sig) || IsValidPubkey(sig) {
		t.Fatalf("signature validator mismatch for %s", sig)
	}
}

func TestVerifyDirectPaymentAdversarialMatrix(t *testing.T) {
	merchant := testPubkey(1)
	merchantATA := testPubkey(2)
	merchantATA2 := testPubkey(3)
	agent := testPubkey(4)
	agentATA := testPubkey(5)
	fakeMint := testPubkey(6)
	refKey := testPubkey(7)
	otherWallet := testPubkey(8)
	sig := testSig(9)
	digest := x402.ExpectedMemoDigest("chl_sol_001", "/v1/market/institutional-alpha")

	validResult := func(mint, program, memoProg string, memoInst map[string]any, pre, post []map[string]any, keys []any, loaded map[string]any) map[string]any {
		meta := map[string]any{
			"err":               nil,
			"preTokenBalances":  pre,
			"postTokenBalances": post,
		}
		if loaded != nil {
			meta["loadedAddresses"] = loaded
		}
		_ = mint
		_ = program
		_ = memoProg
		return map[string]any{
			"slot": 350000123,
			"transaction": map[string]any{
				"message": map[string]any{
					"accountKeys":  keys,
					"instructions": []any{memoInst},
				},
			},
			"meta": meta,
		}
	}

	stdKeys := []any{agent, agentATA, merchantATA, merchant, MemoProgramV2ID}
	memoV2Parsed := func(text string) map[string]any {
		return map[string]any{
			"programId": MemoProgramV2ID,
			"parsed":    text,
		}
	}
	bal := func(idx int, mint, owner, program, amount string, decimals int) map[string]any {
		m := map[string]any{
			"accountIndex": idx,
			"mint":         mint,
			"uiTokenAmount": map[string]any{
				"amount":   amount,
				"decimals": decimals,
			},
		}
		if owner != "" {
			m["owner"] = owner
		}
		if program != "" {
			m["programId"] = program
		}
		return m
	}

	tests := []struct {
		name      string
		challenge func() x402.PaymentChallenge
		result    any
		wantErr   error
	}{
		{
			name: "valid SPL USDC existing ATA bare hex memo",
			challenge: func() x402.PaymentChallenge {
				c := baseChallenge(merchant, DevnetUSDCMint)
				c.Asset = "USDC"
				return c
			},
			result: validResult(
				DevnetUSDCMint, SPLTokenProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{bal(2, DevnetUSDCMint, merchant, SPLTokenProgramID, "1000000", 6)},
				[]map[string]any{bal(2, DevnetUSDCMint, merchant, SPLTokenProgramID, "3500000", 6)},
				stdKeys, nil,
			),
		},
		{
			name: "valid SPL USDC newly created ATA missing pre balance",
			challenge: func() x402.PaymentChallenge {
				c := baseChallenge(merchant, DevnetUSDCMint)
				c.Asset = "USDC"
				return c
			},
			result: validResult(
				DevnetUSDCMint, SPLTokenProgramID, MemoProgramV2ID,
				memoV2Parsed("x402/invoice:"+digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDCMint, merchant, SPLTokenProgramID, "2500000", 6)},
				stdKeys, nil,
			),
		},
		{
			name: "valid Token-2022 USDG with explicit TokenProgram and x402 prefix",
			challenge: func() x402.PaymentChallenge {
				c := baseChallenge(merchant, DevnetUSDGMint)
				c.TokenProgram = Token2022ProgramID
				return c
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed("x402:"+digest),
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "5000000", 6)},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "7500000", 6)},
				stdKeys, nil,
			),
		},
		{
			name: "valid Token-2022 USDG matched by ATA accountKey with owner omitted",
			challenge: func() x402.PaymentChallenge {
				c := baseChallenge(merchantATA, DevnetUSDGMint)
				c.TokenProgram = Token2022ProgramID
				return c
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, "", Token2022ProgramID, "2500000", 6)},
				stdKeys, nil,
			),
		},
		{
			name: "Token-2022 transfer fee net underpayment rejected",
			challenge: func() x402.PaymentChallenge {
				c := baseChallenge(merchant, DevnetUSDGMint)
				c.TokenProgram = Token2022ProgramID
				return c
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "0", 6)},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "2497500", 6)},
				stdKeys, nil,
			),
			wantErr: ErrUnderpaid,
		},
		{
			name: "same-tx drain and refill across two merchant ATAs nets zero",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{
					bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "2500000", 6),
				},
				[]map[string]any{
					bal(3, DevnetUSDGMint, merchant, Token2022ProgramID, "2500000", 6),
				},
				[]any{agent, agentATA, merchantATA, merchantATA2, MemoProgramV2ID}, nil,
			),
			wantErr: ErrUnderpaid,
		},
		{
			name: "versioned v0 tx with loadedAddresses resolves ATA and reference key",
			challenge: func() x402.PaymentChallenge {
				c := baseChallenge(merchantATA, DevnetUSDGMint)
				c.ReferenceKey = refKey
				return c
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "2500000", 6)},
				[]any{agent, agentATA},
				map[string]any{
					"writable": []string{merchantATA},
					"readonly": []string{refKey},
				},
			),
		},
		{
			name: "Agave jsonParsed lookupTable accountKeys does not duplicate loadedAddresses",
			challenge: func() x402.PaymentChallenge {
				c := baseChallenge(merchantATA, DevnetUSDGMint)
				c.ReferenceKey = refKey
				return c
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "2500000", 6)},
				[]any{
					map[string]any{"pubkey": agent, "source": "transaction"},
					map[string]any{"pubkey": agentATA, "source": "transaction"},
					map[string]any{"pubkey": merchantATA, "source": "lookupTable"},
					map[string]any{"pubkey": refKey, "source": "lookupTable"},
				},
				map[string]any{
					"writable": []string{merchantATA},
					"readonly": []string{refKey},
				},
			),
		},
		{
			name: "CPI inner-instruction Memo v2 accepted",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: map[string]any{
				"slot": 350000200,
				"transaction": map[string]any{
					"message": map[string]any{
						"accountKeys":  stdKeys,
						"instructions": []any{map[string]any{"programId": SystemProgramID}},
					},
				},
				"meta": map[string]any{
					"err":               nil,
					"preTokenBalances":  []map[string]any{},
					"postTokenBalances": []map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "2500000", 6)},
					"innerInstructions": []any{
						map[string]any{
							"index": 0,
							"instructions": []any{
								memoV2Parsed("x402:" + digest),
							},
						},
					},
				},
			},
		},
		{
			name: "raw base58 Memo v1 fallback accepted",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV1ID,
				map[string]any{
					"programId": MemoProgramV1ID,
					"data":      EncodeBase58([]byte("x402:" + digest)),
				},
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "2500000", 6)},
				stdKeys, nil,
			),
		},
		{
			name: "fake log-only memo ignored",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: map[string]any{
				"slot": 350000300,
				"transaction": map[string]any{
					"message": map[string]any{
						"accountKeys":  stdKeys,
						"instructions": []any{map[string]any{"programId": fakeMint, "parsed": digest}},
					},
				},
				"meta": map[string]any{
					"err":               nil,
					"logMessages":       []string{"Program log: Memo (len 64): " + digest},
					"preTokenBalances":  []map[string]any{},
					"postTokenBalances": []map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "2500000", 6)},
				},
			},
			wantErr: ErrMemoMismatch,
		},
		{
			name: "substring-smuggled memo rejected",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed("prefix-"+digest+"-extra"),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "2500000", 6)},
				stdKeys, nil,
			),
			wantErr: ErrMemoMismatch,
		},
		{
			name: "missing Solana Pay reference key rejected",
			challenge: func() x402.PaymentChallenge {
				c := baseChallenge(merchant, DevnetUSDGMint)
				c.ReferenceKey = refKey
				return c
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "2500000", 6)},
				stdKeys, nil,
			),
			wantErr: ErrReferenceMissing,
		},
		{
			name: "failed transaction meta.err rejected",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: map[string]any{
				"slot": 350000400,
				"transaction": map[string]any{
					"message": map[string]any{"accountKeys": stdKeys},
				},
				"meta": map[string]any{
					"err": map[string]any{"InstructionError": []any{0, "Custom"}},
				},
			},
			wantErr: ErrTxFailed,
		},
		{
			name: "null result treated as not found",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result:  nil,
			wantErr: ErrTxNotFound,
		},
		{
			name: "wrong mint spoofed USDG rejected",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: validResult(
				fakeMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, fakeMint, merchant, Token2022ProgramID, "2500000", 6)},
				stdKeys, nil,
			),
			wantErr: ErrWrongMint,
		},
		{
			name: "wrong token program rejected when Token-2022 required",
			challenge: func() x402.PaymentChallenge {
				c := baseChallenge(merchant, DevnetUSDGMint)
				c.TokenProgram = Token2022ProgramID
				return c
			},
			result: validResult(
				DevnetUSDGMint, SPLTokenProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, SPLTokenProgramID, "2500000", 6)},
				stdKeys, nil,
			),
			wantErr: ErrWrongTokenProgram,
		},
		{
			name: "empty programId fails closed when explicit TokenProgram required",
			challenge: func() x402.PaymentChallenge {
				c := baseChallenge(merchant, DevnetUSDGMint)
				c.TokenProgram = Token2022ProgramID
				return c
			},
			result: validResult(
				DevnetUSDGMint, "", MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, "", "2500000", 6)},
				stdKeys, nil,
			),
			wantErr: ErrWrongTokenProgram,
		},
		{
			name: "unknown spoofed token program rejected",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: validResult(
				DevnetUSDGMint, fakeMint, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, fakeMint, "2500000", 6)},
				stdKeys, nil,
			),
			wantErr: ErrWrongTokenProgram,
		},
		{
			name: "wrong recipient rejected",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, otherWallet, Token2022ProgramID, "2500000", 6)},
				stdKeys, nil,
			),
			wantErr: ErrWrongRecipient,
		},
		{
			name: "9-decimal mint exact scale passes",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "2500000000", 9)},
				stdKeys, nil,
			),
		},
		{
			name: "9-decimal mint 1 lamport short rounds down and fails",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "2499999999", 9)},
				stdKeys, nil,
			),
			wantErr: ErrUnderpaid,
		},
		{
			name: "2-decimal mint scales up cleanly",
			challenge: func() x402.PaymentChallenge {
				return baseChallenge(merchant, DevnetUSDGMint)
			},
			result: validResult(
				DevnetUSDGMint, Token2022ProgramID, MemoProgramV2ID,
				memoV2Parsed(digest),
				[]map[string]any{},
				[]map[string]any{bal(2, DevnetUSDGMint, merchant, Token2022ProgramID, "250", 2)},
				stdKeys, nil,
			),
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var req rpcRequest
				if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
					t.Errorf("decode request: %v", err)
				}
				if req.Method != "getTransaction" {
					t.Errorf("unexpected method: %s", req.Method)
				}
				_ = json.NewEncoder(w).Encode(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result":  tc.result,
				})
			}))
			defer srv.Close()

			v := NewVerifier([]string{srv.URL}, srv.Client())
			err := v.VerifyDirectPayment(context.Background(), sig, tc.challenge())
			if tc.wantErr == nil && err != nil {
				t.Fatalf("expected nil error, got %v", err)
			}
			if tc.wantErr != nil && !errors.Is(err, tc.wantErr) {
				t.Fatalf("expected error %v, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestInvalidSignatureRejectedBeforeRPC(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	v := NewVerifier([]string{srv.URL}, srv.Client())
	err := v.VerifyDirectPayment(context.Background(), "not-a-signature", baseChallenge(testPubkey(1), DevnetUSDGMint))
	if !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 RPC calls for invalid signature, got %d", hits.Load())
	}
}

func TestMultiRPCFailover(t *testing.T) {
	merchant := testPubkey(1)
	merchantATA := testPubkey(2)
	sig := testSig(3)
	chl := baseChallenge(merchant, DevnetUSDGMint)

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result": map[string]any{
				"slot": 100,
				"transaction": map[string]any{
					"message": map[string]any{
						"accountKeys": []string{merchantATA},
						"instructions": []map[string]any{
							{"programId": MemoProgramV2ID, "parsed": chl.MemoDigestHex},
						},
					},
				},
				"meta": map[string]any{
					"err":              nil,
					"preTokenBalances": []any{},
					"postTokenBalances": []map[string]any{
						{
							"accountIndex": 0,
							"mint":         DevnetUSDGMint,
							"owner":        merchant,
							"programId":    Token2022ProgramID,
							"uiTokenAmount": map[string]any{
								"amount":   "2500000",
								"decimals": 6,
							},
						},
					},
				},
			},
		})
	})

	errSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "upstream down", http.StatusBadGateway)
	}))
	defer errSrv.Close()

	nullSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": nil})
	}))
	defer nullSrv.Close()

	okSrv := httptest.NewServer(okHandler)
	defer okSrv.Close()

	// HTTP 502 then valid -> pass.
	v1 := NewVerifier([]string{errSrv.URL, okSrv.URL}, okSrv.Client())
	if err := v1.VerifyDirectPayment(context.Background(), sig, chl); err != nil {
		t.Fatalf("expected failover from 502 to succeed, got %v", err)
	}

	// Null lag then valid -> pass.
	v2 := NewVerifier([]string{nullSrv.URL, okSrv.URL}, okSrv.Client())
	if err := v2.VerifyDirectPayment(context.Background(), sig, chl); err != nil {
		t.Fatalf("expected failover from null lag to succeed, got %v", err)
	}

	// All HTTP failures -> ErrAllRPCsFailed.
	v3 := NewVerifier([]string{errSrv.URL, errSrv.URL}, okSrv.Client())
	if err := v3.VerifyDirectPayment(context.Background(), sig, chl); !errors.Is(err, ErrAllRPCsFailed) {
		t.Fatalf("expected ErrAllRPCsFailed, got %v", err)
	}
}

func TestFindSignaturesByReference(t *testing.T) {
	ref := testPubkey(11)
	sig := testSig(12)

	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	defer failSrv.Close()

	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req rpcRequest
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method != "getSignaturesForAddress" {
			t.Errorf("unexpected method: %s", req.Method)
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"jsonrpc": "2.0",
			"id":      req.ID,
			"result": []map[string]any{
				{
					"signature":          sig,
					"slot":               350001000,
					"confirmationStatus": "finalized",
					"err":                nil,
				},
			},
		})
	}))
	defer okSrv.Close()

	v := NewVerifier([]string{failSrv.URL, okSrv.URL}, okSrv.Client())
	if _, err := v.FindSignaturesByReference(context.Background(), "bad-ref", 5); !errors.Is(err, ErrInvalidChallenge) {
		t.Fatalf("expected ErrInvalidChallenge for bad reference, got %v", err)
	}
	infos, err := v.FindSignaturesByReference(context.Background(), ref, 5)
	if err != nil {
		t.Fatalf("FindSignaturesByReference failed: %v", err)
	}
	if len(infos) != 1 || infos[0].Signature != sig || infos[0].ConfirmationStatus != "finalized" {
		t.Fatalf("unexpected signature infos: %+v", infos)
	}
}

func BenchmarkVerifyDirectPayment(b *testing.B) {
	merchant := testPubkey(1)
	merchantATA := testPubkey(2)
	sig := testSig(3)
	chl := baseChallenge(merchant, DevnetUSDGMint)
	chl.TokenProgram = Token2022ProgramID

	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"result": map[string]any{
			"slot": 350000123,
			"transaction": map[string]any{
				"message": map[string]any{
					"accountKeys": []string{merchantATA},
					"instructions": []map[string]any{
						{"programId": MemoProgramV2ID, "parsed": "x402:" + chl.MemoDigestHex},
					},
				},
			},
			"meta": map[string]any{
				"err":              nil,
				"preTokenBalances": []any{},
				"postTokenBalances": []map[string]any{
					{
						"accountIndex": 0,
						"mint":         DevnetUSDGMint,
						"owner":        merchant,
						"programId":    Token2022ProgramID,
						"uiTokenAmount": map[string]any{
							"amount":   "2500000",
							"decimals": 6,
						},
					},
				},
			},
		},
	})
	if err != nil {
		b.Fatal(err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(payload)
	}))
	defer srv.Close()

	v := NewVerifier([]string{srv.URL}, srv.Client())
	ctx := context.Background()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := v.VerifyDirectPayment(ctx, sig, chl); err != nil {
			b.Fatal(err)
		}
	}
}
