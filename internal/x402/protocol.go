package x402

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/session"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/wal"
)

const (
	// RLUSDCurrencyHex is the standard 160-bit XRPL hex encoding for ASCII "RLUSD".
	RLUSDCurrencyHex = "524C555344000000000000000000000000000000"

	ModeXRPLDirect   = "XRPL_DIRECT"
	ModeSolanaDirect = "SOLANA_DIRECT"
	ModeMicropayTab  = "MICROPAY_TAB"
)

var (
	ErrChallengeNotFound  = errors.New("x402 challenge not found or expired")
	ErrUnsupportedMode    = errors.New("unsupported x402 payment mode")
	ErrInvalidVoucher     = errors.New("invalid ed25519 micropayment voucher")
	ErrInsufficientAmount = errors.New("voucher delta or payment amount below invoice price")
	ErrTabNotFound        = errors.New("micropayment tab not found")
	ErrTabClosed          = errors.New("micropayment tab already closed")
)

// PaymentChallenge is emitted in HTTP 402 bodies and base64-encoded X-Payment-Required headers.
type PaymentChallenge struct {
	ChallengeID   string         `json:"challenge_id"`
	ResourcePath  string         `json:"resource_path"`
	Merchant      string         `json:"merchant"`
	PayloadSHA256 string         `json:"payload_sha256"`
	Asset         string         `json:"asset"`
	CurrencyHex   string         `json:"currency_hex"`
	IssuerAddr    string         `json:"issuer_addr"`
	MintAddr      string         `json:"mint_addr,omitempty"`
	TokenProgram  string         `json:"token_program,omitempty"`
	ReferenceKey  string         `json:"reference_key,omitempty"`
	PayToAddr     string         `json:"pay_to_addr"`
	AmountMicros  fixed.MicroUSD `json:"amount_micros"`
	Network       string         `json:"network"`
	MemoDigestHex string         `json:"memo_digest_hex"`
	ExpiresAtUnix int64          `json:"expires_at_unix"`
	Modes         []string       `json:"modes"`
}

func (c PaymentChallenge) EncodeHeader() (string, error) {
	raw, err := json.Marshal(c)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(raw), nil
}

// ExpectedMemoDigest binds an on-chain XRPL Payment deterministically to one HTTP 402 invoice.
func ExpectedMemoDigest(challengeID, resourcePath string) string {
	sum := sha256.Sum256([]byte(challengeID + "|" + resourcePath))
	return hex.EncodeToString(sum[:])
}

// PaymentProof is decoded from the client's X-Payment header (base64 JSON).
type PaymentProof struct {
	Mode             string         `json:"mode"`
	ChallengeID      string         `json:"challenge_id"`
	SessionID        string         `json:"session_id"`
	TxHash           string         `json:"tx_hash,omitempty"`
	TabID            string         `json:"tab_id,omitempty"`
	Seq              uint64         `json:"seq,omitempty"`
	CumulativeMicros fixed.MicroUSD `json:"cumulative_micros,omitempty"`
	SignatureHex     string         `json:"signature_hex,omitempty"`
}

func DecodeProofHeader(headerVal string) (PaymentProof, error) {
	raw, err := base64.StdEncoding.DecodeString(headerVal)
	if err != nil {
		raw = []byte(headerVal)
	}
	var proof PaymentProof
	if err := json.Unmarshal(raw, &proof); err != nil {
		return PaymentProof{}, fmt.Errorf("invalid X-Payment header: %w", err)
	}
	return proof, nil
}

// PaymentReceipt is returned in the signed X-Payment-Receipt response header after settlement.
type PaymentReceipt struct {
	ReceiptID      string         `json:"receipt_id"`
	ChallengeID    string         `json:"challenge_id"`
	Mode           string         `json:"mode"`
	SessionID      string         `json:"session_id"`
	AmountMicros   fixed.MicroUSD `json:"amount_micros"`
	TxHash         string         `json:"tx_hash,omitempty"`
	TabID          string         `json:"tab_id,omitempty"`
	TabSeq         uint64         `json:"tab_seq,omitempty"`
	SettledAtUnix  int64          `json:"settled_at_unix"`
	GatewaySigHex  string         `json:"gateway_sig_hex"`
}

// ChainVerifier verifies on-chain XRPL Payment settlement proofs.
type ChainVerifier interface {
	VerifyDirectPayment(ctx context.Context, txHash string, challenge PaymentChallenge) error
}

// VoucherMessage builds the exact canonical signing payload for cumulative Ed25519 vouchers.
func VoucherMessage(tabID, sessionID string, seq uint64, cumulative fixed.MicroUSD, challengeID string) []byte {
	return []byte(fmt.Sprintf("x402-tab-v1|%s|%s|%d|%d|%s", tabID, sessionID, seq, cumulative, challengeID))
}

type MicropayTab struct {
	TabID            string         `json:"tab_id"`
	SessionID        string         `json:"session_id"`
	Merchant         string         `json:"merchant"`
	PayToAddr        string         `json:"pay_to_addr"`
	Asset            string         `json:"asset"`
	Seq              uint64         `json:"seq"`
	CumulativeMicros fixed.MicroUSD `json:"cumulative_micros"`
	CallCount        uint64         `json:"call_count"`
	Closed           bool           `json:"closed"`
}

type NetSettlementInstruction struct {
	TabID           string         `json:"tab_id"`
	SessionID       string         `json:"session_id"`
	PayToAddr       string         `json:"pay_to_addr"`
	Asset           string         `json:"asset"`
	CurrencyHex     string         `json:"currency_hex"`
	MintAddr        string         `json:"mint_addr,omitempty"`
	TokenProgram    string         `json:"token_program,omitempty"`
	Network         string         `json:"network,omitempty"`
	CallsNetted     uint64         `json:"calls_netted"`
	NetAmountMicros fixed.MicroUSD `json:"net_amount_micros"`
	MemoDigestHex   string         `json:"memo_digest_hex"`
	TxSavedCount    uint64         `json:"tx_saved_count"`
}

// Engine coordinates HTTP 402 challenges, dual settlement verification (XRPL_DIRECT or
// SOLANA_DIRECT, plus MICROPAY_TAB), replay-safe WAL persistence, and signed receipts.
type Engine struct {
	mu           sync.Mutex
	sessions     *session.Manager
	replayWAL    *wal.ReplayWAL
	verifier     ChainVerifier
	clock        session.Clock
	gatewayPriv  ed25519.PrivateKey
	gatewayPub   ed25519.PublicKey
	issuerAddr   string
	mintAddr     string
	tokenProgram string
	asset        string
	currencyHex  string
	directMode   string
	merchant     string
	payToAddr    string
	network      string
	challenges   map[string]PaymentChallenge
	tabs         map[string]*MicropayTab

	challengesIssued atomic.Int64
	directSettled    atomic.Int64
	vouchersVerified atomic.Int64
	replayBlocks     atomic.Int64
}

type Config struct {
	Sessions     *session.Manager
	WAL          *wal.ReplayWAL
	Verifier     ChainVerifier
	Clock        session.Clock
	GatewayPriv  ed25519.PrivateKey
	IssuerAddr   string
	MintAddr     string
	TokenProgram string
	Asset        string
	CurrencyHex  string
	DirectMode   string
	Merchant     string
	PayToAddr    string
	Network      string
}

func NewEngine(cfg Config) (*Engine, error) {
	clk := cfg.Clock
	if clk == nil {
		clk = session.SystemClock{}
	}
	priv := cfg.GatewayPriv
	if len(priv) == 0 {
		_, p, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		priv = p
	}
	pub := priv.Public().(ed25519.PublicKey)
	net := cfg.Network
	if net == "" {
		net = "xrpl:testnet"
	}
	isSolana := strings.HasPrefix(strings.ToLower(net), "solana:")
	asset := strings.ToUpper(strings.TrimSpace(cfg.Asset))
	if asset == "" {
		if isSolana {
			asset = "USDG"
		} else {
			asset = "RLUSD"
		}
	}
	directMode := strings.TrimSpace(cfg.DirectMode)
	if directMode == "" {
		if isSolana {
			directMode = ModeSolanaDirect
		} else {
			directMode = ModeXRPLDirect
		}
	}
	currencyHex := cfg.CurrencyHex
	if currencyHex == "" && !isSolana {
		currencyHex = RLUSDCurrencyHex
	}
	return &Engine{
		sessions:     cfg.Sessions,
		replayWAL:    cfg.WAL,
		verifier:     cfg.Verifier,
		clock:        clk,
		gatewayPriv:  priv,
		gatewayPub:   pub,
		issuerAddr:   cfg.IssuerAddr,
		mintAddr:     cfg.MintAddr,
		tokenProgram: cfg.TokenProgram,
		asset:        asset,
		currencyHex:  currencyHex,
		directMode:   directMode,
		merchant:     cfg.Merchant,
		payToAddr:    cfg.PayToAddr,
		network:      net,
		challenges:   make(map[string]PaymentChallenge),
		tabs:         make(map[string]*MicropayTab),
	}, nil
}

func (e *Engine) GatewayPublicKey() ed25519.PublicKey {
	return e.gatewayPub
}

// IssueChallenge mints a time-bounded HTTP 402 payment invoice bound to a memo digest.
func (e *Engine) IssueChallenge(resourcePath string, payload []byte, amount fixed.MicroUSD, ttl time.Duration) PaymentChallenge {
	id := randomID("chl")
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	payloadHash := sha256.Sum256(payload)
	chl := PaymentChallenge{
		ChallengeID:   id,
		ResourcePath:  resourcePath,
		Merchant:      e.merchant,
		PayloadSHA256: hex.EncodeToString(payloadHash[:]),
		Asset:         e.asset,
		CurrencyHex:   e.currencyHex,
		IssuerAddr:    e.issuerAddr,
		MintAddr:      e.mintAddr,
		TokenProgram:  e.tokenProgram,
		PayToAddr:     e.payToAddr,
		AmountMicros:  amount,
		Network:       e.network,
		MemoDigestHex: ExpectedMemoDigest(id, resourcePath),
		ExpiresAtUnix: e.clock.Now().Add(ttl).Unix(),
		Modes:         []string{e.directMode, ModeMicropayTab},
	}
	e.mu.Lock()
	e.challenges[id] = chl
	e.mu.Unlock()
	e.challengesIssued.Add(1)
	return chl
}

// RegisterChallenge stores a pre-created challenge (used in tests and deterministic live demos).
func (e *Engine) RegisterChallenge(chl PaymentChallenge) {
	e.mu.Lock()
	e.challenges[chl.ChallengeID] = chl
	e.mu.Unlock()
}

// OpenTab opens an off-chain Ed25519 micropayment channel for high-frequency AI tool calls.
func (e *Engine) OpenTab(sessionID string) (MicropayTab, error) {
	if _, err := e.sessions.AgentPublicKey(sessionID); err != nil {
		return MicropayTab{}, err
	}
	tab := &MicropayTab{
		TabID:     randomID("tab"),
		SessionID: sessionID,
		Merchant:  e.merchant,
		PayToAddr: e.payToAddr,
		Asset:     e.asset,
	}
	e.mu.Lock()
	e.tabs[tab.TabID] = tab
	e.mu.Unlock()
	return *tab, nil
}

// VerifyAndSettle validates an X-Payment proof under direct settlement or MICROPAY_TAB mode.
func (e *Engine) VerifyAndSettle(ctx context.Context, proof PaymentProof) (PaymentReceipt, error) {
	e.mu.Lock()
	chl, ok := e.challenges[proof.ChallengeID]
	e.mu.Unlock()
	if !ok || chl.ExpiresAtUnix <= e.clock.Now().Unix() {
		return PaymentReceipt{}, ErrChallengeNotFound
	}
	if len(chl.Modes) > 0 && !modeAllowed(chl.Modes, proof.Mode) {
		return PaymentReceipt{}, fmt.Errorf("%w: %s", ErrUnsupportedMode, proof.Mode)
	}

	switch proof.Mode {
	case ModeXRPLDirect, ModeSolanaDirect:
		return e.settleDirect(ctx, chl, proof)
	case ModeMicropayTab:
		return e.settleMicropayVoucher(chl, proof)
	default:
		return PaymentReceipt{}, fmt.Errorf("%w: %s", ErrUnsupportedMode, proof.Mode)
	}
}

func modeAllowed(allowed []string, target string) bool {
	for _, m := range allowed {
		if m == target {
			return true
		}
	}
	return false
}

func (e *Engine) settleDirect(ctx context.Context, chl PaymentChallenge, proof PaymentProof) (PaymentReceipt, error) {
	if proof.TxHash == "" {
		return PaymentReceipt{}, fmt.Errorf("missing tx_hash for %s proof", proof.Mode)
	}
	if e.replayWAL != nil && e.replayWAL.HasTx(proof.TxHash) {
		e.replayBlocks.Add(1)
		return PaymentReceipt{}, wal.ErrReplayDetected
	}
	if err := e.sessions.CheckAndDebit(proof.SessionID, chl.Asset, chl.Merchant, chl.PayToAddr, chl.AmountMicros); err != nil {
		return PaymentReceipt{}, err
	}
	if e.verifier == nil {
		return PaymentReceipt{}, fmt.Errorf("no chain verifier configured for %s", proof.Mode)
	}
	if err := e.verifier.VerifyDirectPayment(ctx, proof.TxHash, chl); err != nil {
		return PaymentReceipt{}, err
	}
	if e.replayWAL != nil {
		if err := e.replayWAL.RecordTxSettled(proof.TxHash, chl.ChallengeID, int64(chl.AmountMicros)); err != nil {
			e.replayBlocks.Add(1)
			return PaymentReceipt{}, err
		}
	}
	e.directSettled.Add(1)
	e.consumeChallenge(chl.ChallengeID)
	return e.signReceipt(chl, proof.Mode, proof.SessionID, proof.TxHash, "", 0), nil
}

func (e *Engine) settleMicropayVoucher(chl PaymentChallenge, proof PaymentProof) (PaymentReceipt, error) {
	agentPub, err := e.sessions.AgentPublicKey(proof.SessionID)
	if err != nil {
		return PaymentReceipt{}, err
	}
	sig, err := hex.DecodeString(proof.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return PaymentReceipt{}, ErrInvalidVoucher
	}
	msg := VoucherMessage(proof.TabID, proof.SessionID, proof.Seq, proof.CumulativeMicros, proof.ChallengeID)
	if !ed25519.Verify(agentPub, msg, sig) {
		return PaymentReceipt{}, ErrInvalidVoucher
	}

	e.mu.Lock()
	tab, ok := e.tabs[proof.TabID]
	if !ok {
		e.mu.Unlock()
		return PaymentReceipt{}, ErrTabNotFound
	}
	if tab.Closed {
		e.mu.Unlock()
		return PaymentReceipt{}, ErrTabClosed
	}
	if tab.SessionID != proof.SessionID {
		e.mu.Unlock()
		return PaymentReceipt{}, ErrInvalidVoucher
	}
	if proof.Seq <= tab.Seq {
		e.mu.Unlock()
		e.replayBlocks.Add(1)
		return PaymentReceipt{}, wal.ErrReplayDetected
	}
	delta := proof.CumulativeMicros - tab.CumulativeMicros
	if delta < chl.AmountMicros {
		e.mu.Unlock()
		return PaymentReceipt{}, fmt.Errorf("%w: delta %s < invoice %s", ErrInsufficientAmount, delta, chl.AmountMicros)
	}
	if err := e.sessions.CheckAndDebit(proof.SessionID, chl.Asset, chl.Merchant, chl.PayToAddr, delta); err != nil {
		e.mu.Unlock()
		return PaymentReceipt{}, err
	}
	if e.replayWAL != nil {
		if err := e.replayWAL.RecordVoucher(proof.TabID, proof.Seq, int64(proof.CumulativeMicros)); err != nil {
			e.mu.Unlock()
			e.replayBlocks.Add(1)
			return PaymentReceipt{}, err
		}
	}
	tab.Seq = proof.Seq
	tab.CumulativeMicros = proof.CumulativeMicros
	tab.CallCount++
	e.mu.Unlock()

	e.vouchersVerified.Add(1)
	e.consumeChallenge(chl.ChallengeID)
	return e.signReceipt(chl, proof.Mode, proof.SessionID, "", proof.TabID, proof.Seq), nil
}

// CloseAndPrepareNetSettlement freezes a micropayment tab and emits a single L1 net transfer instruction.
func (e *Engine) CloseAndPrepareNetSettlement(tabID string) (NetSettlementInstruction, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	tab, ok := e.tabs[tabID]
	if !ok {
		return NetSettlementInstruction{}, ErrTabNotFound
	}
	if tab.Closed {
		return NetSettlementInstruction{}, ErrTabClosed
	}
	tab.Closed = true
	saved := uint64(0)
	if tab.CallCount > 1 {
		saved = tab.CallCount - 1
	}
	return NetSettlementInstruction{
		TabID:           tab.TabID,
		SessionID:       tab.SessionID,
		PayToAddr:       tab.PayToAddr,
		Asset:           tab.Asset,
		CurrencyHex:     e.currencyHex,
		MintAddr:        e.mintAddr,
		TokenProgram:    e.tokenProgram,
		Network:         e.network,
		CallsNetted:     tab.CallCount,
		NetAmountMicros: tab.CumulativeMicros,
		MemoDigestHex:   ExpectedMemoDigest(tab.TabID, "x402/tab-net"),
		TxSavedCount:    saved,
	}, nil
}

func (e *Engine) consumeChallenge(id string) {
	e.mu.Lock()
	delete(e.challenges, id)
	e.mu.Unlock()
}

func (e *Engine) signReceipt(chl PaymentChallenge, mode, sessionID, txHash, tabID string, seq uint64) PaymentReceipt {
	rec := PaymentReceipt{
		ReceiptID:     randomID("rcp"),
		ChallengeID:   chl.ChallengeID,
		Mode:          mode,
		SessionID:     sessionID,
		AmountMicros:  chl.AmountMicros,
		TxHash:        txHash,
		TabID:         tabID,
		TabSeq:        seq,
		SettledAtUnix: e.clock.Now().Unix(),
	}
	canonical := fmt.Sprintf("%s|%s|%s|%d|%s|%s|%d", rec.ReceiptID, rec.ChallengeID, rec.Mode, rec.AmountMicros, rec.TxHash, rec.TabID, rec.TabSeq)
	rec.GatewaySigHex = hex.EncodeToString(ed25519.Sign(e.gatewayPriv, []byte(canonical)))
	return rec
}

func (e *Engine) Stats() (challenges, direct, vouchers, replays int64) {
	return e.challengesIssued.Load(), e.directSettled.Load(), e.vouchersVerified.Load(), e.replayBlocks.Load()
}

func randomID(prefix string) string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return prefix + "_" + hex.EncodeToString(b)
}
