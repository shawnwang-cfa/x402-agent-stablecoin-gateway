package api

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/fixed"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/session"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/wal"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/x402"
)

// Server exposes the institutional HTTP 402 (x402) gateway REST endpoints and Prometheus metrics.
type Server struct {
	sessions   *session.Manager
	engine     *x402.Engine
	alphaPrice fixed.MicroUSD
	mux        *http.ServeMux
}

func NewServer(sessions *session.Manager, engine *x402.Engine, alphaPrice fixed.MicroUSD) *Server {
	if alphaPrice <= 0 {
		alphaPrice = 2_500_000 // $2.50 RLUSD default
	}
	s := &Server{
		sessions:   sessions,
		engine:     engine,
		alphaPrice: alphaPrice,
		mux:        http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.mux
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /metrics", s.handleMetrics)
	s.mux.HandleFunc("POST /v1/sessions", s.handleRegisterSession)
	s.mux.HandleFunc("GET /v1/sessions/{id}", s.handleSessionStatus)
	s.mux.HandleFunc("POST /v1/sessions/{id}/freeze", s.handleFreezeSession)
	s.mux.HandleFunc("POST /v1/tabs", s.handleOpenTab)
	s.mux.HandleFunc("POST /v1/tabs/{id}/settle", s.handleSettleTab)
	s.mux.HandleFunc("GET /v1/market/institutional-alpha", s.handleProtectedAlpha)
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{
		"status":  "ok",
		"service": "x402-agent-stablecoin-gateway",
		"version": "v1.0.0",
	})
}

func (s *Server) handleMetrics(w http.ResponseWriter, _ *http.Request) {
	sessCount, approved, velBlocks, freezeBlocks := s.sessions.Stats()
	challenges, direct, vouchers, replays := s.engine.Stats()
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	var b strings.Builder
	fmt.Fprintf(&b, "# TYPE x402_sessions_total gauge\nx402_sessions_total %d\n", sessCount)
	fmt.Fprintf(&b, "# TYPE x402_session_debits_approved_total counter\nx402_session_debits_approved_total %d\n", approved)
	fmt.Fprintf(&b, "# TYPE x402_velocity_blocks_total counter\nx402_velocity_blocks_total %d\n", velBlocks)
	fmt.Fprintf(&b, "# TYPE x402_freeze_blocks_total counter\nx402_freeze_blocks_total %d\n", freezeBlocks)
	fmt.Fprintf(&b, "# TYPE x402_challenges_issued_total counter\nx402_challenges_issued_total %d\n", challenges)
	fmt.Fprintf(&b, "# TYPE x402_direct_settlements_total counter\nx402_direct_settlements_total %d\n", direct)
	fmt.Fprintf(&b, "# TYPE x402_micropay_vouchers_verified_total counter\nx402_micropay_vouchers_verified_total %d\n", vouchers)
	fmt.Fprintf(&b, "# TYPE x402_replay_blocks_total counter\nx402_replay_blocks_total %d\n", replays)
	_, _ = w.Write([]byte(b.String()))
}

func (s *Server) handleRegisterSession(w http.ResponseWriter, r *http.Request) {
	var m session.SessionMandate
	if err := decodeJSON(r, &m); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid session mandate JSON")
		return
	}
	if err := s.sessions.Register(m); err != nil {
		writeDomainErr(w, err)
		return
	}
	st, _ := s.sessions.Status(m.SessionID)
	writeJSON(w, http.StatusCreated, st)
}

func (s *Server) handleSessionStatus(w http.ResponseWriter, r *http.Request) {
	st, err := s.sessions.Status(r.PathValue("id"))
	if err != nil {
		writeDomainErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleFreezeSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Reason string `json:"reason"`
	}
	_ = decodeJSON(r, &req)
	if req.Reason == "" {
		req.Reason = "manual compliance kill-switch"
	}
	id := r.PathValue("id")
	if err := s.sessions.FreezeSession(id, req.Reason); err != nil {
		writeDomainErr(w, err)
		return
	}
	st, _ := s.sessions.Status(id)
	writeJSON(w, http.StatusOK, st)
}

func (s *Server) handleOpenTab(w http.ResponseWriter, r *http.Request) {
	var req struct {
		SessionID string `json:"session_id"`
	}
	if err := decodeJSON(r, &req); err != nil || req.SessionID == "" {
		writeErr(w, http.StatusBadRequest, "session_id is required")
		return
	}
	tab, err := s.engine.OpenTab(req.SessionID)
	if err != nil {
		writeDomainErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, tab)
}

func (s *Server) handleSettleTab(w http.ResponseWriter, r *http.Request) {
	inst, err := s.engine.CloseAndPrepareNetSettlement(r.PathValue("id"))
	if err != nil {
		writeDomainErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, inst)
}

func (s *Server) handleProtectedAlpha(w http.ResponseWriter, r *http.Request) {
	proofHeader := strings.TrimSpace(r.Header.Get("X-Payment"))
	if proofHeader == "" {
		price := s.alphaPrice
		if r.URL.Query().Get("tier") == "micropay" {
			price = 250_000 // $0.25 RLUSD per tool call
		}
		chl := s.engine.IssueChallenge(r.URL.Path, []byte("institutional-alpha-snapshot-v1"), price, 5*time.Minute)
		encoded, _ := chl.EncodeHeader()
		w.Header().Set("X-Payment-Required", encoded)
		writeJSON(w, http.StatusPaymentRequired, chl)
		return
	}

	proof, err := x402.DecodeProofHeader(proofHeader)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	receipt, err := s.engine.VerifyAndSettle(r.Context(), proof)
	if err != nil {
		writeDomainErr(w, err)
		return
	}
	recJSON, _ := json.Marshal(receipt)
	w.Header().Set("X-Payment-Receipt", base64.StdEncoding.EncodeToString(recJSON))
	writeJSON(w, http.StatusOK, map[string]any{
		"resource": r.URL.Path,
		"receipt":  receipt,
		"alpha_signal": map[string]any{
			"pair":                    "RLUSD/USD",
			"xrpl_clob_mid":           1.0001,
			"ethereum_stableswap_mid": 0.9999,
			"cross_chain_basis_bps":   2.0,
			"regime":                  "LOW_DISPERSION_NORMAL",
		},
	})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(raw) == 0 {
		return nil
	}
	return json.Unmarshal(raw, dst)
}

func writeJSON(w http.ResponseWriter, code int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(payload)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func writeDomainErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, session.ErrSessionNotFound),
		errors.Is(err, x402.ErrTabNotFound),
		errors.Is(err, x402.ErrChallengeNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, wal.ErrReplayDetected),
		errors.Is(err, session.ErrSessionExists),
		errors.Is(err, x402.ErrTabClosed):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, session.ErrSessionFrozen),
		errors.Is(err, session.ErrSanctionsBlocked),
		errors.Is(err, session.ErrCounterpartyNotAllow),
		errors.Is(err, session.ErrPerCallLimitExceeded),
		errors.Is(err, session.ErrVelocityCapExceeded):
		writeErr(w, http.StatusForbidden, err.Error())
	case errors.Is(err, session.ErrInvalidSignature),
		errors.Is(err, x402.ErrInvalidVoucher),
		errors.Is(err, session.ErrSessionExpired):
		writeErr(w, http.StatusUnauthorized, err.Error())
	default:
		writeErr(w, http.StatusUnprocessableEntity, err.Error())
	}
}
