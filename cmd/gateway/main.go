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
	"strings"
	"syscall"
	"time"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/api"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/session"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/solana"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/wal"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/x402"
	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/xrpl"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	port := envOr("PORT", "8083")
	walPath := envOr("WAL_PATH", "data/x402.wal")
	chain := strings.ToLower(envOr("GATEWAY_CHAIN", "xrpl"))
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

	var (
		engCfg   x402.Config
		logAttrs []any
	)
	switch chain {
	case "solana":
		network := envOr("SOLANA_NETWORK", "solana:devnet")
		asset := strings.ToUpper(envOr("SOLANA_ASSET", "USDG"))
		rpcEndpoints := splitEndpoints(os.Getenv("SOLANA_RPC_URLS"), envOr("SOLANA_RPC_URL", solana.DefaultDevnetRPC))
		mintAddr := envOr("SOLANA_MINT_ADDR", defaultSolanaMint(asset, network))
		tokenProgram := envOr("SOLANA_TOKEN_PROGRAM", defaultSolanaTokenProgram(asset))
		payToAddr := envOr("MERCHANT_PAY_TO", "")
		verifier := solana.NewVerifier(rpcEndpoints, nil)
		engCfg = x402.Config{
			Sessions:     mgr,
			WAL:          rw,
			Verifier:     verifier,
			Merchant:     merchant,
			PayToAddr:    payToAddr,
			Network:      network,
			Asset:        asset,
			MintAddr:     mintAddr,
			TokenProgram: tokenProgram,
			DirectMode:   x402.ModeSolanaDirect,
		}
		logAttrs = []any{"chain", "solana", "network", network, "asset", asset, "mint", mintAddr, "token_program", tokenProgram, "solana_rpcs", rpcEndpoints}
	case "xrpl":
		rpcURL := envOr("XRPL_RPC_URL", xrpl.DefaultTestnetRPC)
		issuerAddr := envOr("RLUSD_ISSUER_ADDR", "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De")
		payToAddr := envOr("MERCHANT_PAY_TO", "rPT1Sjq2YGrBMTttX4GZHjKu9dyfzbpAYe")
		verifier := xrpl.NewVerifier(rpcURL, nil)
		engCfg = x402.Config{
			Sessions:   mgr,
			WAL:        rw,
			Verifier:   verifier,
			IssuerAddr: issuerAddr,
			Merchant:   merchant,
			PayToAddr:  payToAddr,
			Network:    "xrpl:testnet",
		}
		logAttrs = []any{"chain", "xrpl", "xrpl_rpc", rpcURL}
	default:
		logger.Error("unsupported GATEWAY_CHAIN (expected xrpl or solana)", "chain", chain)
		os.Exit(1)
	}

	eng, err := x402.NewEngine(engCfg)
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
		attrs := append([]any{"addr", httpSrv.Addr}, logAttrs...)
		logger.Info("x402 agent stablecoin gateway listening", attrs...)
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

func splitEndpoints(csv, singleFallback string) []string {
	raw := csv
	if strings.TrimSpace(raw) == "" {
		raw = singleFallback
	}
	parts := strings.Split(raw, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if trimmed := strings.TrimSpace(p); trimmed != "" {
			out = append(out, trimmed)
		}
	}
	return out
}

func defaultSolanaMint(asset, network string) string {
	isMainnet := strings.Contains(strings.ToLower(network), "mainnet")
	switch strings.ToUpper(asset) {
	case "USDC":
		if isMainnet {
			return solana.MainnetUSDCMint
		}
		return solana.DevnetUSDCMint
	case "PYUSD":
		if isMainnet {
			return solana.MainnetPYUSDMint
		}
		return ""
	default: // USDG
		if isMainnet {
			return solana.MainnetUSDGMint
		}
		return solana.DevnetUSDGMint
	}
}

func defaultSolanaTokenProgram(asset string) string {
	switch strings.ToUpper(asset) {
	case "USDG", "PYUSD":
		return solana.Token2022ProgramID
	default:
		return solana.SPLTokenProgramID
	}
}
