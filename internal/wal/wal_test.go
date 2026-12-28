package wal

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestReplayProtectionAcrossRestartAndTornTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "replay.wal")
	w1, err := Open(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := w1.RecordTxSettled("TX_HASH_ABC", "chl_1", 2_500_000); err != nil {
		t.Fatal(err)
	}
	if err := w1.RecordVoucher("tab_1", 5, 1_250_000); err != nil {
		t.Fatal(err)
	}
	if err := w1.Close(); err != nil {
		t.Fatal(err)
	}

	// Simulate SIGKILL torn write appended to WAL tail.
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.WriteString(`{"seq":3,"type":"TX_SETTLED","paylo`); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()

	w2, err := Open(path)
	if err != nil {
		t.Fatalf("reopen after torn tail failed: %v", err)
	}
	defer w2.Close()

	if w2.TruncatedTailCount() != 1 {
		t.Fatalf("expected 1 truncated torn tail line, got %d", w2.TruncatedTailCount())
	}
	if !w2.HasTx("TX_HASH_ABC") {
		t.Fatalf("expected TX_HASH_ABC to survive recovery")
	}
	if err := w2.RecordTxSettled("TX_HASH_ABC", "chl_2", 2_500_000); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected for replayed tx_hash, got %v", err)
	}
	if err := w2.RecordVoucher("tab_1", 5, 1_500_000); !errors.Is(err, ErrReplayDetected) {
		t.Fatalf("expected ErrReplayDetected for stale voucher seq, got %v", err)
	}
	if err := w2.RecordVoucher("tab_1", 6, 1_500_000); err != nil {
		t.Fatalf("expected strictly monotonic voucher seq 6 to succeed, got %v", err)
	}
}
