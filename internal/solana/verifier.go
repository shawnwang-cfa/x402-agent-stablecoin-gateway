package solana

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/x402"
)

const (
	DefaultDevnetRPC  = "https://api.devnet.solana.com"
	DefaultMainnetRPC = "https://api.mainnet-beta.solana.com"

	SPLTokenProgramID  = "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA"
	Token2022ProgramID = "TokenzQdBNbLqP5VEhdkAS6EPFLC1PHnBqCXEpPxuEb"
	MemoProgramV2ID    = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
	MemoProgramV1ID    = "Memo1UhkJRfHyvLMcVucJwxXeuD728EqVDDwQDxFMNo"
	SystemProgramID    = "11111111111111111111111111111111"

	MainnetUSDGMint  = "2u1tszSeqZ3qBWF3uNGPFc8TzMk2tdiwknnRMWGWjGWH"
	DevnetUSDGMint   = "4F6PM96JJxngmHnZLBh9n58RH4aTVNWvDs2nuwrT5BP7"
	MainnetUSDCMint  = "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v"
	DevnetUSDCMint   = "4zMMC9srt5Ri5X14GAgXhaHii3GnPAEERYPJgZJDncDU"
	MainnetPYUSDMint = "2b1kV6DkPAnxd5ixfnxCpjxmKwqjjaYmCZfHsFu24GXo"

	maxRPCResponseBytes = 4 << 20
	maxSupportedDecimal = 18
)

var (
	// ErrInvalidSignature is returned when a transaction signature is not valid 64-byte Base58.
	ErrInvalidSignature = errors.New("solana transaction signature is invalid")
	// ErrInvalidChallenge is returned when required challenge fields are missing or invalid.
	ErrInvalidChallenge = errors.New("solana payment challenge parameters are invalid")
	// ErrTxNotFound is returned when no RPC node has finalized metadata for the signature.
	ErrTxNotFound = errors.New("solana transaction not found or not yet finalized")
	// ErrTxFailed is returned when a finalized transaction recorded a runtime error.
	ErrTxFailed = errors.New("solana transaction failed on-chain")
	// ErrWrongMint is returned when recipient token balances do not include the expected mint.
	ErrWrongMint = errors.New("solana token mint does not match challenge mint_addr")
	// ErrWrongTokenProgram is returned when a matching token account uses an unexpected program ID.
	ErrWrongTokenProgram = errors.New("solana token program does not match expected SPL/Token-2022 program")
	// ErrWrongRecipient is returned when no matching token account belongs to pay_to_addr.
	ErrWrongRecipient = errors.New("solana payment recipient does not match challenge pay_to_addr")
	// ErrUnderpaid is returned when the net post-pre token balance delta is below the invoice amount.
	ErrUnderpaid = errors.New("solana net delivered token amount below challenge invoice amount")
	// ErrMemoMismatch is returned when no Memo Program instruction binds the expected x402 digest.
	ErrMemoMismatch = errors.New("solana memo program instruction missing expected x402 invoice digest")
	// ErrReferenceMissing is returned when the required Solana Pay reference key is absent from accountKeys.
	ErrReferenceMissing = errors.New("solana pay reference key missing from transaction account keys")
	// ErrInvalidAmount is returned when token amounts or decimal scales cannot be parsed safely.
	ErrInvalidAmount = errors.New("solana token balance amount or decimals is invalid")
	// ErrAllRPCsFailed is returned when every configured RPC endpoint errors during failover.
	ErrAllRPCsFailed = errors.New("all solana rpc endpoints failed")
)

var _ x402.ChainVerifier = (*Verifier)(nil)

// Verifier validates finalized SPL Token and Token-2022 direct payments over Solana JSON-RPC.
type Verifier struct {
	Endpoints             []string
	HTTPClient            *http.Client
	Commitment            string
	MaxSupportedTxVersion int
}

// NewVerifier constructs a Verifier with multi-RPC failover and finalized commitment defaults.
func NewVerifier(endpoints []string, client *http.Client) *Verifier {
	cleaned := make([]string, 0, len(endpoints))
	for _, ep := range endpoints {
		if trimmed := strings.TrimSpace(ep); trimmed != "" {
			cleaned = append(cleaned, trimmed)
		}
	}
	if len(cleaned) == 0 {
		cleaned = []string{DefaultDevnetRPC}
	}
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	return &Verifier{
		Endpoints:             cleaned,
		HTTPClient:            client,
		Commitment:            "finalized",
		MaxSupportedTxVersion: 0,
	}
}

// SignatureInfo summarizes a finalized signature returned by getSignaturesForAddress.
type SignatureInfo struct {
	Signature          string          `json:"signature"`
	Slot               uint64          `json:"slot"`
	ConfirmationStatus string          `json:"confirmationStatus"`
	Err                json.RawMessage `json:"err"`
}

type rpcRequest struct {
	JSONRPC string `json:"jsonrpc"`
	ID      int    `json:"id"`
	Method  string `json:"method"`
	Params  []any  `json:"params"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

type rpcEnvelope struct {
	Result json.RawMessage `json:"result"`
	Error  *rpcError       `json:"error"`
}

type getTransactionResult struct {
	Slot        uint64  `json:"slot"`
	Transaction txBody  `json:"transaction"`
	Meta        *txMeta `json:"meta"`
}

type txBody struct {
	Message txMessage `json:"message"`
}

type txMessage struct {
	AccountKeys  []accountKeyEntry `json:"accountKeys"`
	Instructions []txInstruction   `json:"instructions"`
}

type accountKeyEntry struct {
	Pubkey string `json:"pubkey"`
	Source string `json:"source"`
}

func (a *accountKeyEntry) UnmarshalJSON(data []byte) error {
	data = bytes.TrimSpace(data)
	if len(data) == 0 || bytes.Equal(data, []byte("null")) {
		return nil
	}
	if data[0] == '"' {
		var s string
		if err := json.Unmarshal(data, &s); err != nil {
			return err
		}
		a.Pubkey = s
		return nil
	}
	type rawKey accountKeyEntry
	var rk rawKey
	if err := json.Unmarshal(data, &rk); err != nil {
		return err
	}
	*a = accountKeyEntry(rk)
	return nil
}

type txInstruction struct {
	ProgramID string          `json:"programId"`
	Parsed    json.RawMessage `json:"parsed"`
	Data      string          `json:"data"`
}

type innerInstructionGroup struct {
	Index        int             `json:"index"`
	Instructions []txInstruction `json:"instructions"`
}

type loadedAddresses struct {
	Writable []string `json:"writable"`
	Readonly []string `json:"readonly"`
}

type uiTokenAmount struct {
	Amount   string `json:"amount"`
	Decimals uint8  `json:"decimals"`
}

type tokenBalance struct {
	AccountIndex  int           `json:"accountIndex"`
	Mint          string        `json:"mint"`
	Owner         string        `json:"owner"`
	ProgramID     string        `json:"programId"`
	UITokenAmount uiTokenAmount `json:"uiTokenAmount"`
}

type txMeta struct {
	Err               json.RawMessage         `json:"err"`
	PreTokenBalances  []tokenBalance          `json:"preTokenBalances"`
	PostTokenBalances []tokenBalance          `json:"postTokenBalances"`
	InnerInstructions []innerInstructionGroup `json:"innerInstructions"`
	LoadedAddresses   *loadedAddresses        `json:"loadedAddresses"`
}

// VerifyDirectPayment fetches a finalized transaction across configured RPC endpoints and
// validates runtime success, optional Solana Pay reference presence, exact integer SPL/Token-2022
// balance delta for pay_to_addr, and Memo Program x402 invoice digest binding.
func (v *Verifier) VerifyDirectPayment(ctx context.Context, signature string, chl x402.PaymentChallenge) error {
	sig := strings.TrimSpace(signature)
	if !IsValidSignature(sig) {
		return fmt.Errorf("%w: %q", ErrInvalidSignature, sig)
	}

	expectedMint := strings.TrimSpace(chl.MintAddr)
	if expectedMint == "" {
		expectedMint = strings.TrimSpace(chl.IssuerAddr)
	}
	payTo := strings.TrimSpace(chl.PayToAddr)
	digest := strings.TrimSpace(chl.MemoDigestHex)
	if expectedMint == "" || payTo == "" || chl.AmountMicros <= 0 || digest == "" {
		return ErrInvalidChallenge
	}

	commitment := v.commitment()
	reqBody, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "getTransaction",
		Params: []any{
			sig,
			map[string]any{
				"encoding":                       "jsonParsed",
				"commitment":                     commitment,
				"maxSupportedTransactionVersion": v.MaxSupportedTxVersion,
			},
		},
	})
	if err != nil {
		return err
	}

	rawResult, err := v.callWithFailover(ctx, reqBody, true)
	if err != nil {
		return err
	}

	var tx getTransactionResult
	if err := json.Unmarshal(rawResult, &tx); err != nil {
		return fmt.Errorf("decode solana getTransaction result: %w", err)
	}
	if tx.Meta == nil || tx.Slot == 0 {
		return ErrTxNotFound
	}
	if metaErr := bytes.TrimSpace(tx.Meta.Err); len(metaErr) > 0 && !bytes.Equal(metaErr, []byte("null")) {
		return fmt.Errorf("%w: %s", ErrTxFailed, string(metaErr))
	}

	resolvedKeys := resolveAccountKeys(tx.Transaction.Message.AccountKeys, tx.Meta.LoadedAddresses)

	if ref := strings.TrimSpace(chl.ReferenceKey); ref != "" {
		if !containsExact(resolvedKeys, ref) {
			return fmt.Errorf("%w: want %s", ErrReferenceMissing, ref)
		}
	}

	expectedProgram := strings.TrimSpace(chl.TokenProgram)
	netMicros, err := computeRecipientNetMicros(
		tx.Meta.PreTokenBalances,
		tx.Meta.PostTokenBalances,
		resolvedKeys,
		payTo,
		expectedMint,
		expectedProgram,
	)
	if err != nil {
		return err
	}
	if netMicros < chl.AmountMicros {
		return fmt.Errorf("%w: delivered %s < required %s", ErrUnderpaid, netMicros, chl.AmountMicros)
	}

	if !hasMatchingMemo(tx.Transaction.Message.Instructions, tx.Meta.InnerInstructions, digest) {
		return fmt.Errorf("%w: want %s", ErrMemoMismatch, digest)
	}
	return nil
}

// FindSignaturesByReference resolves finalized transaction signatures referencing a Solana Pay key.
func (v *Verifier) FindSignaturesByReference(ctx context.Context, reference string, limit int) ([]SignatureInfo, error) {
	ref := strings.TrimSpace(reference)
	if !IsValidPubkey(ref) {
		return nil, fmt.Errorf("%w: invalid reference pubkey %q", ErrInvalidChallenge, ref)
	}
	if limit <= 0 {
		limit = 10
	} else if limit > 1000 {
		limit = 1000
	}
	reqBody, err := json.Marshal(rpcRequest{
		JSONRPC: "2.0",
		ID:      1,
		Method:  "getSignaturesForAddress",
		Params: []any{
			ref,
			map[string]any{
				"limit":      limit,
				"commitment": v.commitment(),
			},
		},
	})
	if err != nil {
		return nil, err
	}
	rawResult, err := v.callWithFailover(ctx, reqBody, false)
	if err != nil {
		return nil, err
	}
	var infos []SignatureInfo
	if err := json.Unmarshal(rawResult, &infos); err != nil {
		return nil, fmt.Errorf("decode solana getSignaturesForAddress result: %w", err)
	}
	return infos, nil
}

func (v *Verifier) commitment() string {
	if c := strings.TrimSpace(v.Commitment); c != "" {
		return c
	}
	return "finalized"
}

func (v *Verifier) httpClient() *http.Client {
	if v.HTTPClient != nil {
		return v.HTTPClient
	}
	return &http.Client{Timeout: 10 * time.Second}
}

func (v *Verifier) endpoints() []string {
	if len(v.Endpoints) > 0 {
		return v.Endpoints
	}
	return []string{DefaultDevnetRPC}
}

func (v *Verifier) callWithFailover(ctx context.Context, reqBody []byte, treatNullAsNotFound bool) (json.RawMessage, error) {
	var lastErr error
	sawNull := false
	for _, endpoint := range v.endpoints() {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		res, err := v.callRPCEndpoint(ctx, endpoint, reqBody)
		if err != nil {
			lastErr = err
			continue
		}
		trimmed := bytes.TrimSpace(res)
		if treatNullAsNotFound && (len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null"))) {
			sawNull = true
			continue
		}
		return trimmed, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	if sawNull {
		return nil, ErrTxNotFound
	}
	if lastErr == nil {
		lastErr = ErrTxNotFound
	}
	return nil, fmt.Errorf("%w: %w", ErrAllRPCsFailed, lastErr)
}

func (v *Verifier) callRPCEndpoint(ctx context.Context, endpoint string, reqBody []byte) (json.RawMessage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(reqBody))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := v.httpClient().Do(req)
	if err != nil {
		return nil, fmt.Errorf("solana rpc %s failed: %w", endpoint, err)
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCResponseBytes))
	if err != nil {
		return nil, fmt.Errorf("read solana rpc %s response: %w", endpoint, err)
	}
	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return nil, fmt.Errorf("solana rpc %s returned HTTP %d", endpoint, resp.StatusCode)
	}
	var env rpcEnvelope
	if err := json.Unmarshal(body, &env); err != nil {
		return nil, fmt.Errorf("decode solana rpc %s envelope: %w", endpoint, err)
	}
	if env.Error != nil {
		return nil, fmt.Errorf("solana rpc %s error %d: %s", endpoint, env.Error.Code, env.Error.Message)
	}
	return env.Result, nil
}

// resolveAccountKeys flattens static and ALT-loaded account keys without duplicating lookup-table
// entries that Agave jsonParsed responses already inline inside message.accountKeys.
func resolveAccountKeys(accountKeys []accountKeyEntry, loaded *loadedAddresses) []string {
	hasLookupInKeys := false
	keys := make([]string, 0, len(accountKeys))
	for _, k := range accountKeys {
		keys = append(keys, k.Pubkey)
		if k.Source == "lookupTable" {
			hasLookupInKeys = true
		}
	}
	if !hasLookupInKeys && loaded != nil {
		keys = append(keys, loaded.Writable...)
		keys = append(keys, loaded.Readonly...)
	}
	return keys
}

func containsExact(items []string, target string) bool {
	for _, it := range items {
		if it == target {
			return true
		}
	}
	return false
}

func computeRecipientNetMicros(
	preBalances []tokenBalance,
	postBalances []tokenBalance,
	resolvedKeys []string,
	payTo string,
	expectedMint string,
	expectedProgram string,
) (fixed.MicroUSD, error) {
	preByIdx := make(map[int]*big.Int)
	postByIdx := make(map[int]*big.Int)
	indices := make(map[int]struct{})

	var (
		sawRecipientAnyMint        bool
		sawExpectedMintAtRecipient bool
		decimalsSet                bool
		decimals                   uint8
		badProgramErr              error
	)

	process := func(entries []tokenBalance, target map[int]*big.Int) error {
		for _, entry := range entries {
			isRecipient := entry.Owner == payTo ||
				(entry.AccountIndex >= 0 && entry.AccountIndex < len(resolvedKeys) && resolvedKeys[entry.AccountIndex] == payTo)
			isMint := entry.Mint == expectedMint

			if isRecipient {
				sawRecipientAnyMint = true
			}
			if !isRecipient || !isMint {
				continue
			}
			sawExpectedMintAtRecipient = true

			if expectedProgram != "" {
				if entry.ProgramID != expectedProgram {
					badProgramErr = fmt.Errorf("%w: got %q want %q", ErrWrongTokenProgram, entry.ProgramID, expectedProgram)
					continue
				}
			} else if entry.ProgramID != "" && entry.ProgramID != SPLTokenProgramID && entry.ProgramID != Token2022ProgramID {
				badProgramErr = fmt.Errorf("%w: got %q", ErrWrongTokenProgram, entry.ProgramID)
				continue
			}

			if entry.UITokenAmount.Decimals > maxSupportedDecimal {
				return fmt.Errorf("%w: unsupported decimals %d", ErrInvalidAmount, entry.UITokenAmount.Decimals)
			}
			if !decimalsSet {
				decimals = entry.UITokenAmount.Decimals
				decimalsSet = true
			} else if entry.UITokenAmount.Decimals != decimals {
				return fmt.Errorf("%w: inconsistent decimals %d vs %d", ErrInvalidAmount, entry.UITokenAmount.Decimals, decimals)
			}

			amt, err := parseRawUintAmount(entry.UITokenAmount.Amount)
			if err != nil {
				return err
			}
			target[entry.AccountIndex] = amt
			indices[entry.AccountIndex] = struct{}{}
		}
		return nil
	}

	if err := process(preBalances, preByIdx); err != nil {
		return 0, err
	}
	if err := process(postBalances, postByIdx); err != nil {
		return 0, err
	}

	if badProgramErr != nil {
		return 0, badProgramErr
	}
	if !sawExpectedMintAtRecipient {
		if sawRecipientAnyMint {
			return 0, fmt.Errorf("%w: expected %s", ErrWrongMint, expectedMint)
		}
		return 0, fmt.Errorf("%w: expected %s", ErrWrongRecipient, payTo)
	}

	netRaw := new(big.Int)
	delta := new(big.Int)
	zero := new(big.Int)
	for idx := range indices {
		pre := preByIdx[idx]
		if pre == nil {
			pre = zero
		}
		post := postByIdx[idx]
		if post == nil {
			post = zero
		}
		delta.Sub(post, pre)
		netRaw.Add(netRaw, delta)
	}

	return scaleRawToMicroUSD(netRaw, decimals)
}

func parseRawUintAmount(raw string) (*big.Int, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, fmt.Errorf("%w: empty amount", ErrInvalidAmount)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return nil, fmt.Errorf("%w: non-digit token amount %q", ErrInvalidAmount, raw)
		}
	}
	val, ok := new(big.Int).SetString(s, 10)
	if !ok || val.Sign() < 0 {
		return nil, fmt.Errorf("%w: %q", ErrInvalidAmount, raw)
	}
	return val, nil
}

func scaleRawToMicroUSD(raw *big.Int, decimals uint8) (fixed.MicroUSD, error) {
	scaled := new(big.Int).Set(raw)
	switch {
	case decimals < 6:
		factor := pow10(6 - int(decimals))
		scaled.Mul(scaled, factor)
	case decimals > 6:
		factor := pow10(int(decimals) - 6)
		// Truncating division toward zero rounds positive net amounts DOWN so the merchant is never over-credited.
		scaled.Quo(scaled, factor)
	}
	if !scaled.IsInt64() {
		return 0, fmt.Errorf("%w: scaled delta overflows int64", ErrInvalidAmount)
	}
	return fixed.MicroUSD(scaled.Int64()), nil
}

func pow10(n int) *big.Int {
	return new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
}

func hasMatchingMemo(topLevel []txInstruction, innerGroups []innerInstructionGroup, digest string) bool {
	want := strings.ToLower(strings.TrimSpace(digest))
	for _, inst := range topLevel {
		if instructionMatchesMemo(inst, want) {
			return true
		}
	}
	for _, grp := range innerGroups {
		for _, inst := range grp.Instructions {
			if instructionMatchesMemo(inst, want) {
				return true
			}
		}
	}
	return false
}

func instructionMatchesMemo(inst txInstruction, wantLower string) bool {
	if inst.ProgramID != MemoProgramV2ID && inst.ProgramID != MemoProgramV1ID {
		return false
	}
	memoText := extractMemoText(inst)
	if memoText == "" {
		return false
	}
	got := strings.ToLower(strings.TrimSpace(memoText))
	return got == wantLower || got == "x402:"+wantLower || got == "x402/invoice:"+wantLower
}

func extractMemoText(inst txInstruction) string {
	trimmed := bytes.TrimSpace(inst.Parsed)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err == nil {
			return s
		}
	}
	if data := strings.TrimSpace(inst.Data); data != "" {
		if decoded, err := DecodeBase58(data); err == nil && utf8.Valid(decoded) {
			return string(decoded)
		}
	}
	return ""
}
