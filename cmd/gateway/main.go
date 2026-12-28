package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/api"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/session"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/wal"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/x402"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/xrpl"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	port := envOr("PORT", "8083")
	walPath := envOr("WAL_PATH", "data/x402.wal")
	rpcURL := envOr("XRPL_RPC_URL", xrpl.DefaultTestnetRPC)
	issuerAddr := envOr("RLUSD_ISSUER_ADDR", "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De")
	payToAddr := envOr("MERCHANT_PAY_TO", "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe")
	merchant := envOr("MERCHANT_DOMAIN", "alpha-api.institutional.local")

	rootPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		logger.Error("failed generating ephemeral root key", "error", err)
		os.Exit(1)
	}
	if pubHex := os.Getenv("ROOT_ED25519_PUB_HEX"); pubHex != "" {
		raw, decErr := hex.DecodeString(pubHex)
		if decErr != nil || len(raw) != ed25519.PublicKeySize {
			logger.Error("invalid ROOT_ED25519_PUB_HEX")
			os.Exit(1)
		}
		rootPub = ed25519.PublicKey(raw)
	}

	rw, err := wal.Open(walPath)
	if err != nil {
		logger.Error("failed opening replay WAL", "error", err)
		os.Exit(1)
	}
	defer rw.Close()

	mgr := session.NewManager(rootPub, nil, session.DefaultShardCount)
	verifier := xrpl.NewVerifier(rpcURL, nil)
	eng, err := x402.NewEngine(x402.Config{
		Sessions:   mgr,
		WAL:        rw,
		Verifier:   verifier,
		IssuerAddr: issuerAddr,
		Merchant:   merchant,
		PayToAddr:  payToAddr,
		Network:    "xrpl:testnet",
	})
	if err != nil {
		logger.Error("failed initializing x402 engine", "error", err)
		os.Exit(1)
	}

	srv := api.NewServer(mgr, eng, 2_500_000)
	httpSrv := &http.Server{
		Addr:              ":" + port,
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      15 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		logger.Info("x402 agent stablecoin gateway listening", "addr", httpSrv.Addr, "xrpl_rpc", rpcURL)
		if err := httpSrv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("server error", "error", err)
			os.Exit(1)
		}
	}()

	<-ctx.Done()
	logger.Info("shutting down gracefully")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
}

func envOr(key, fallback string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return fallback
}
