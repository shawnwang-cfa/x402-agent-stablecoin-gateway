package session

import (
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/fnv"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
)

const DefaultShardCount = 64

var (
	ErrSessionNotFound       = errors.New("session mandate not found")
	ErrSessionExists         = errors.New("session mandate already exists")
	ErrInvalidSignature      = errors.New("invalid ed25519 session mandate signature")
	ErrInvalidMandate        = errors.New("invalid session mandate parameters")
	ErrSessionExpired        = errors.New("session mandate expired")
	ErrSessionFrozen         = errors.New("session mandate frozen by compliance kill-switch")
	ErrPerCallLimitExceeded  = errors.New("payment amount exceeds session per-call cap")
	ErrVelocityCapExceeded   = errors.New("payment would breach rolling 1h or 24h velocity cap")
	ErrCounterpartyNotAllow  = errors.New("merchant or pay-to address not permitted by mandate")
	ErrSanctionsBlocked      = errors.New("pay-to address matched sanctions/OFAC blocklist")
	ErrAssetMismatch         = errors.New("payment asset does not match mandate asset")
)

// Clock abstracts time so velocity ring-buffer expiry tests run deterministically.
type Clock interface {
	Now() time.Time
}

type SystemClock struct{}

func (SystemClock) Now() time.Time { return time.Now().UTC() }

type FakeClock struct {
	Current time.Time
}

func (f *FakeClock) Now() time.Time         { return f.Current }
func (f *FakeClock) Advance(d time.Duration) { f.Current = f.Current.Add(d) }

// SessionMandate is a cryptographically scoped authorization issued by an institutional
// root custody key to an autonomous AI agent worker.
type SessionMandate struct {
	SessionID          string         `json:"session_id"`
	AgentID            string         `json:"agent_id"`
	AgentPubKeyHex     string         `json:"agent_pubkey_hex"`
	Asset              string         `json:"asset"` // RLUSD | USDC | USDG | PYUSD
	MaxPerCallMicros   fixed.MicroUSD `json:"max_per_call_micros"`
	Rolling1hCapMicros fixed.MicroUSD `json:"rolling_1h_cap_micros"`
	Rolling24hCapMicro fixed.MicroUSD `json:"rolling_24h_cap_micros"`
	AllowedMerchants   []string       `json:"allowed_merchants"`
	AllowedPayToAddrs  []string       `json:"allowed_pay_to_addrs"`
	ExpiresAtUnix      int64          `json:"expires_at_unix"`
	SignatureHex       string         `json:"signature_hex"`
}

// canonicalPayload produces a deterministic JSON byte representation excluding SignatureHex.
func (m SessionMandate) canonicalPayload() ([]byte, error) {
	merchants := append([]string(nil), m.AllowedMerchants...)
	addrs := append([]string(nil), m.AllowedPayToAddrs...)
	sort.Strings(merchants)
	sort.Strings(addrs)
	body := struct {
		SessionID          string         `json:"session_id"`
		AgentID            string         `json:"agent_id"`
		AgentPubKeyHex     string         `json:"agent_pubkey_hex"`
		Asset              string         `json:"asset"`
		MaxPerCallMicros   fixed.MicroUSD `json:"max_per_call_micros"`
		Rolling1hCapMicros fixed.MicroUSD `json:"rolling_1h_cap_micros"`
		Rolling24hCapMicro fixed.MicroUSD `json:"rolling_24h_cap_micros"`
		AllowedMerchants   []string       `json:"allowed_merchants"`
		AllowedPayToAddrs  []string       `json:"allowed_pay_to_addrs"`
		ExpiresAtUnix      int64          `json:"expires_at_unix"`
	}{
		SessionID:          m.SessionID,
		AgentID:            m.AgentID,
		AgentPubKeyHex:     strings.ToLower(m.AgentPubKeyHex),
		Asset:              strings.ToUpper(m.Asset),
		MaxPerCallMicros:   m.MaxPerCallMicros,
		Rolling1hCapMicros: m.Rolling1hCapMicros,
		Rolling24hCapMicro: m.Rolling24hCapMicro,
		AllowedMerchants:   merchants,
		AllowedPayToAddrs:  addrs,
		ExpiresAtUnix:      m.ExpiresAtUnix,
	}
	return json.Marshal(body)
}

// SignMandate signs a SessionMandate with the institutional root custody Ed25519 private key.
func SignMandate(rootPriv ed25519.PrivateKey, m SessionMandate) (SessionMandate, error) {
	payload, err := m.canonicalPayload()
	if err != nil {
		return SessionMandate{}, err
	}
	sig := ed25519.Sign(rootPriv, payload)
	m.SignatureHex = hex.EncodeToString(sig)
	return m, nil
}

// VerifyMandate checks signature authenticity against the institutional root custody public key.
func VerifyMandate(rootPub ed25519.PublicKey, m SessionMandate) error {
	if m.SessionID == "" || m.AgentID == "" || m.AgentPubKeyHex == "" {
		return fmt.Errorf("%w: missing session_id, agent_id, or agent_pubkey_hex", ErrInvalidMandate)
	}
	switch strings.ToUpper(m.Asset) {
	case "RLUSD", "USDC", "USDG", "PYUSD":
	default:
		return fmt.Errorf("%w: unsupported asset %q", ErrInvalidMandate, m.Asset)
	}
	if m.MaxPerCallMicros <= 0 || m.Rolling1hCapMicros < m.MaxPerCallMicros || m.Rolling24hCapMicro < m.Rolling1hCapMicros {
		return fmt.Errorf("%w: caps must satisfy 0 < per_call <= 1h <= 24h", ErrInvalidMandate)
	}
	agentPub, err := hex.DecodeString(m.AgentPubKeyHex)
	if err != nil || len(agentPub) != ed25519.PublicKeySize {
		return fmt.Errorf("%w: invalid agent ed25519 public key", ErrInvalidMandate)
	}
	sig, err := hex.DecodeString(m.SignatureHex)
	if err != nil || len(sig) != ed25519.SignatureSize {
		return ErrInvalidSignature
	}
	payload, err := m.canonicalPayload()
	if err != nil {
		return err
	}
	if !ed25519.Verify(rootPub, payload, sig) {
		return ErrInvalidSignature
	}
	return nil
}

type spendEvent struct {
	timestampUnix int64
	amountMicros  fixed.MicroUSD
}

type sessionEntry struct {
	mandate      SessionMandate
	agentPubKey  ed25519.PublicKey
	allowedMerch map[string]struct{}
	allowedAddrs map[string]struct{}
	frozen       bool
	freezeReason string
	spends       []spendEvent
}

// SessionStatus exposes read-only risk headroom and rolling velocity metrics.
type SessionStatus struct {
	SessionID         string         `json:"session_id"`
	AgentID           string         `json:"agent_id"`
	Asset             string         `json:"asset"`
	Frozen            bool           `json:"frozen"`
	FreezeReason      string         `json:"freeze_reason,omitempty"`
	Spent1hMicros     fixed.MicroUSD `json:"spent_1h_micros"`
	Spent24hMicros    fixed.MicroUSD `json:"spent_24h_micros"`
	Headroom1hMicros  fixed.MicroUSD `json:"headroom_1h_micros"`
	Headroom24hMicros fixed.MicroUSD `json:"headroom_24h_micros"`
	ExpiresAtUnix     int64          `json:"expires_at_unix"`
}

type shard struct {
	mu       sync.RWMutex
	sessions map[string]*sessionEntry
}

// Manager enforces Ed25519 scoped session budgets, KYB allowlists, OFAC blocks,
// rolling 1h/24h velocity caps, and instant kill-switch freezes across 64 shards.
type Manager struct {
	rootPub   ed25519.PublicKey
	clock     Clock
	shards    []shard
	blockMu   sync.RWMutex
	blocklist map[string]struct{}

	sessionsTotal  atomic.Int64
	approvedTotal  atomic.Int64
	velocityBlocks atomic.Int64
	freezeBlocks   atomic.Int64
}

func NewManager(rootPub ed25519.PublicKey, clock Clock, shardCount int) *Manager {
	if clock == nil {
		clock = SystemClock{}
	}
	if shardCount <= 0 {
		shardCount = DefaultShardCount
	}
	shards := make([]shard, shardCount)
	for i := range shards {
		shards[i].sessions = make(map[string]*sessionEntry)
	}
	return &Manager{
		rootPub:   rootPub,
		clock:     clock,
		shards:    shards,
		blocklist: make(map[string]struct{}),
	}
}

func (m *Manager) shardFor(sessionID string) *shard {
	h := fnv.New32a()
	_, _ = h.Write([]byte(sessionID))
	return &m.shards[h.Sum32()%uint32(len(m.shards))]
}

func (m *Manager) AddBlockedAddress(addr string) {
	m.blockMu.Lock()
	defer m.blockMu.Unlock()
	m.blocklist[strings.ToLower(strings.TrimSpace(addr))] = struct{}{}
}

func (m *Manager) isSanctioned(addr string) bool {
	lower := strings.ToLower(strings.TrimSpace(addr))
	if strings.Contains(lower, "sanction") || strings.Contains(lower, "ofac") || strings.Contains(lower, "blacklist") {
		return true
	}
	m.blockMu.RLock()
	defer m.blockMu.RUnlock()
	_, hit := m.blocklist[lower]
	return hit
}

// Register verifies and stores a root-signed SessionMandate in its account shard.
func (m *Manager) Register(mandate SessionMandate) error {
	if err := VerifyMandate(m.rootPub, mandate); err != nil {
		return err
	}
	now := m.clock.Now().Unix()
	if mandate.ExpiresAtUnix <= now {
		return ErrSessionExpired
	}
	pubBytes, _ := hex.DecodeString(mandate.AgentPubKeyHex)
	merchSet := make(map[string]struct{}, len(mandate.AllowedMerchants))
	for _, k := range mandate.AllowedMerchants {
		merchSet[strings.ToLower(strings.TrimSpace(k))] = struct{}{}
	}
	addrSet := make(map[string]struct{}, len(mandate.AllowedPayToAddrs))
	for _, a := range mandate.AllowedPayToAddrs {
		addrSet[strings.TrimSpace(a)] = struct{}{}
	}

	sh := m.shardFor(mandate.SessionID)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	if _, exists := sh.sessions[mandate.SessionID]; exists {
		return ErrSessionExists
	}
	sh.sessions[mandate.SessionID] = &sessionEntry{
		mandate:      mandate,
		agentPubKey:  ed25519.PublicKey(pubBytes),
		allowedMerch: merchSet,
		allowedAddrs: addrSet,
	}
	m.sessionsTotal.Add(1)
	return nil
}

// FreezeSession immediately activates the compliance kill-switch for a session.
func (m *Manager) FreezeSession(sessionID, reason string) error {
	sh := m.shardFor(sessionID)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	entry, ok := sh.sessions[sessionID]
	if !ok {
		return ErrSessionNotFound
	}
	entry.frozen = true
	entry.freezeReason = reason
	return nil
}

// AgentPublicKey returns the verified Ed25519 public key bound to a session.
func (m *Manager) AgentPublicKey(sessionID string) (ed25519.PublicKey, error) {
	sh := m.shardFor(sessionID)
	sh.mu.RLock()
	defer sh.mu.RUnlock()
	entry, ok := sh.sessions[sessionID]
	if !ok {
		return nil, ErrSessionNotFound
	}
	cp := make(ed25519.PublicKey, len(entry.agentPubKey))
	copy(cp, entry.agentPubKey)
	return cp, nil
}

// CheckAndDebit atomically validates mandate constraints (freeze, expiry, asset,
// sanctions, KYB allowlist, per-call cap, and rolling 1h/24h velocity caps) and
// records the spend event when authorized.
func (m *Manager) CheckAndDebit(sessionID, asset, merchant, payToAddr string, amount fixed.MicroUSD) error {
	if m.isSanctioned(payToAddr) {
		m.velocityBlocks.Add(1)
		return ErrSanctionsBlocked
	}
	if amount <= 0 {
		return fmt.Errorf("%w: amount must be positive", ErrInvalidMandate)
	}

	sh := m.shardFor(sessionID)
	sh.mu.Lock()
	defer sh.mu.Unlock()

	entry, ok := sh.sessions[sessionID]
	if !ok {
		return ErrSessionNotFound
	}
	if entry.frozen {
		m.freezeBlocks.Add(1)
		return fmt.Errorf("%w: %s", ErrSessionFrozen, entry.freezeReason)
	}
	nowUnix := m.clock.Now().Unix()
	if entry.mandate.ExpiresAtUnix <= nowUnix {
		return ErrSessionExpired
	}
	if strings.ToUpper(asset) != strings.ToUpper(entry.mandate.Asset) {
		return ErrAssetMismatch
	}
	if len(entry.allowedMerch) > 0 {
		if _, ok := entry.allowedMerch[strings.ToLower(strings.TrimSpace(merchant))]; !ok {
			return fmt.Errorf("%w: merchant %q", ErrCounterpartyNotAllow, merchant)
		}
	}
	if len(entry.allowedAddrs) > 0 {
		if _, ok := entry.allowedAddrs[strings.TrimSpace(payToAddr)]; !ok {
			return fmt.Errorf("%w: address %q", ErrCounterpartyNotAllow, payToAddr)
		}
	}
	if amount > entry.mandate.MaxPerCallMicros {
		m.velocityBlocks.Add(1)
		return fmt.Errorf("%w: %s > %s", ErrPerCallLimitExceeded, amount, entry.mandate.MaxPerCallMicros)
	}

	spent1h, spent24h := pruneAndSumLocked(entry, nowUnix)
	next1h, err := fixed.CheckedAdd(spent1h, amount)
	if err != nil || next1h > entry.mandate.Rolling1hCapMicros {
		m.velocityBlocks.Add(1)
		return fmt.Errorf("%w: 1h spend %s > cap %s", ErrVelocityCapExceeded, next1h, entry.mandate.Rolling1hCapMicros)
	}
	next24h, err := fixed.CheckedAdd(spent24h, amount)
	if err != nil || next24h > entry.mandate.Rolling24hCapMicro {
		m.velocityBlocks.Add(1)
		return fmt.Errorf("%w: 24h spend %s > cap %s", ErrVelocityCapExceeded, next24h, entry.mandate.Rolling24hCapMicro)
	}

	entry.spends = append(entry.spends, spendEvent{timestampUnix: nowUnix, amountMicros: amount})
	m.approvedTotal.Add(1)
	return nil
}

// Status returns live rolling 1h/24h velocity headroom for a session.
func (m *Manager) Status(sessionID string) (SessionStatus, error) {
	sh := m.shardFor(sessionID)
	sh.mu.Lock()
	defer sh.mu.Unlock()
	entry, ok := sh.sessions[sessionID]
	if !ok {
		return SessionStatus{}, ErrSessionNotFound
	}
	spent1h, spent24h := pruneAndSumLocked(entry, m.clock.Now().Unix())
	return SessionStatus{
		SessionID:         entry.mandate.SessionID,
		AgentID:           entry.mandate.AgentID,
		Asset:             entry.mandate.Asset,
		Frozen:            entry.frozen,
		FreezeReason:      entry.freezeReason,
		Spent1hMicros:     spent1h,
		Spent24hMicros:    spent24h,
		Headroom1hMicros:  entry.mandate.Rolling1hCapMicros - spent1h,
		Headroom24hMicros: entry.mandate.Rolling24hCapMicro - spent24h,
		ExpiresAtUnix:     entry.mandate.ExpiresAtUnix,
	}, nil
}

func (m *Manager) Stats() (sessions, approved, velocityBlocks, freezeBlocks int64) {
	return m.sessionsTotal.Load(), m.approvedTotal.Load(), m.velocityBlocks.Load(), m.freezeBlocks.Load()
}

func pruneAndSumLocked(entry *sessionEntry, nowUnix int64) (fixed.MicroUSD, fixed.MicroUSD) {
	cutoff24h := nowUnix - 86_400
	cutoff1h := nowUnix - 3_600
	kept := entry.spends[:0]
	var sum1h, sum24h fixed.MicroUSD
	for _, ev := range entry.spends {
		if ev.timestampUnix <= cutoff24h {
			continue
		}
		kept = append(kept, ev)
		sum24h += ev.amountMicros
		if ev.timestampUnix > cutoff1h {
			sum1h += ev.amountMicros
		}
	}
	entry.spends = kept
	return sum1h, sum24h
}
