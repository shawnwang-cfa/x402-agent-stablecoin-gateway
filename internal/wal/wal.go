package wal

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	TypeTxSettled      = "TX_SETTLED"
	TypeVoucherApplied = "VOUCHER_APPLIED"
	TypeTabSettled     = "TAB_SETTLED"
)

var (
	ErrReplayDetected = errors.New("replay detected: settlement proof or nonce already consumed")
	crcTable          = crc32.MakeTable(crc32.IEEE)
)

// Record is a single CRC32-checksummed JSONL record persisted to disk with fsync.
type Record struct {
	Seq       uint64          `json:"seq"`
	Type      string          `json:"type"`
	Payload   json.RawMessage `json:"payload"`
	CRC32     uint32          `json:"crc32"`
	Timestamp time.Time       `json:"timestamp"`
}

// ReplayWAL provides durable crash-safe persistence for consumed XRPL tx hashes
// and monotonic micropayment tab voucher sequences. Torn trailing lines written
// during a hard crash (SIGKILL) are truncated automatically on startup.
type ReplayWAL struct {
	mu          sync.Mutex
	path        string
	file        *os.File
	nextSeq     uint64
	seenTx      map[string]struct{}
	tabHighSeq  map[string]uint64
	truncated   int
}

func Open(path string) (*ReplayWAL, error) {
	w := &ReplayWAL{
		path:       path,
		nextSeq:    1,
		seenTx:     make(map[string]struct{}),
		tabHighSeq: make(map[string]uint64),
	}
	if path == "" {
		return w, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, fmt.Errorf("create wal dir: %w", err)
	}
	if err := w.replayAndTruncate(); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("open wal: %w", err)
	}
	w.file = f
	return w, nil
}

func (w *ReplayWAL) replayAndTruncate() error {
	f, err := os.OpenFile(w.path, os.O_RDWR, 0o644)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return fmt.Errorf("open wal for replay: %w", err)
	}
	defer f.Close()

	var validBytes int64
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 32*1024), 2*1024*1024)
	for scanner.Scan() {
		line := scanner.Bytes()
		if len(line) == 0 {
			validBytes++
			continue
		}
		var rec Record
		if err := json.Unmarshal(line, &rec); err != nil {
			// Torn tail line from crash mid-write: truncate everything from here onward.
			w.truncated++
			break
		}
		if crc32.Checksum(rec.Payload, crcTable) != rec.CRC32 {
			w.truncated++
			break
		}
		w.applyDecoded(rec)
		validBytes += int64(len(line)) + 1
	}

	if w.truncated > 0 {
		if err := f.Truncate(validBytes); err != nil {
			return fmt.Errorf("truncate torn wal tail: %w", err)
		}
		if err := f.Sync(); err != nil {
			return fmt.Errorf("sync truncated wal: %w", err)
		}
	}
	return nil
}

func (w *ReplayWAL) applyDecoded(rec Record) {
	if rec.Seq >= w.nextSeq {
		w.nextSeq = rec.Seq + 1
	}
	switch rec.Type {
	case TypeTxSettled:
		var p struct {
			TxHash string `json:"tx_hash"`
		}
		if json.Unmarshal(rec.Payload, &p) == nil && p.TxHash != "" {
			w.seenTx[p.TxHash] = struct{}{}
		}
	case TypeVoucherApplied:
		var p struct {
			TabID string `json:"tab_id"`
			Seq   uint64 `json:"seq"`
		}
		if json.Unmarshal(rec.Payload, &p) == nil && p.TabID != "" {
			if p.Seq > w.tabHighSeq[p.TabID] {
				w.tabHighSeq[p.TabID] = p.Seq
			}
		}
	}
}

func (w *ReplayWAL) RecordTxSettled(txHash, challengeID string, amountMicros int64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if _, dup := w.seenTx[txHash]; dup {
		return fmt.Errorf("%w: tx_hash %s", ErrReplayDetected, txHash)
	}
	payload := map[string]any{
		"tx_hash":       txHash,
		"challenge_id":  challengeID,
		"amount_micros": amountMicros,
	}
	if err := w.appendLocked(TypeTxSettled, payload); err != nil {
		return err
	}
	w.seenTx[txHash] = struct{}{}
	return nil
}

func (w *ReplayWAL) HasTx(txHash string) bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	_, ok := w.seenTx[txHash]
	return ok
}

func (w *ReplayWAL) RecordVoucher(tabID string, seq uint64, cumulativeMicros int64) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if prev, ok := w.tabHighSeq[tabID]; ok && seq <= prev {
		return fmt.Errorf("%w: tab %s voucher seq %d <= %d", ErrReplayDetected, tabID, seq, prev)
	}
	payload := map[string]any{
		"tab_id":            tabID,
		"seq":               seq,
		"cumulative_micros": cumulativeMicros,
	}
	if err := w.appendLocked(TypeVoucherApplied, payload); err != nil {
		return err
	}
	w.tabHighSeq[tabID] = seq
	return nil
}

func (w *ReplayWAL) TabHighSeq(tabID string) uint64 {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.tabHighSeq[tabID]
}

func (w *ReplayWAL) TruncatedTailCount() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.truncated
}

func (w *ReplayWAL) appendLocked(recType string, payload any) error {
	raw, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	rec := Record{
		Seq:       w.nextSeq,
		Type:      recType,
		Payload:   raw,
		CRC32:     crc32.Checksum(raw, crcTable),
		Timestamp: time.Now().UTC(),
	}
	if w.file != nil {
		line, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		line = append(line, '\n')
		if _, err := w.file.Write(line); err != nil {
			return err
		}
		if err := w.file.Sync(); err != nil {
			return err
		}
	}
	w.nextSeq++
	return nil
}

func (w *ReplayWAL) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}
