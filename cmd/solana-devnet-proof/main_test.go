package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"testing"

	"github.com/shawnwang-cfa/x402-agent-stablecoin-gateway/internal/solana"
)

func TestSPLInstructionByteLayouts(t *testing.T) {
	prog := mustDecodePubkey(solana.Token2022ProgramID)
	payer := mustDecodePubkey(solana.EncodeBase58(bytes.Repeat([]byte{0x01}, 32)))
	mint := mustDecodePubkey(solana.EncodeBase58(bytes.Repeat([]byte{0x02}, 32)))
	acct := mustDecodePubkey(solana.EncodeBase58(bytes.Repeat([]byte{0x03}, 32)))
	dest := mustDecodePubkey(solana.EncodeBase58(bytes.Repeat([]byte{0x04}, 32)))
	auth := mustDecodePubkey(solana.EncodeBase58(bytes.Repeat([]byte{0x05}, 32)))
	ref := mustDecodePubkey(solana.EncodeBase58(bytes.Repeat([]byte{0x06}, 32)))

	create := createAccountIx(payer, mint, prog, 1_461_600, 82)
	if len(create.data) != 52 || binary.LittleEndian.Uint32(create.data[0:4]) != 0 || binary.LittleEndian.Uint64(create.data[12:20]) != 82 {
		t.Fatalf("unexpected CreateAccount layout: len=%d", len(create.data))
	}

	initMint := initializeMint2Ix(prog, mint, auth, auth, 6)
	if len(initMint.data) != 67 || initMint.data[0] != 20 || initMint.data[1] != 6 || initMint.data[34] != 1 {
		t.Fatalf("unexpected InitializeMint2 layout: len=%d first=%v", len(initMint.data), initMint.data[:2])
	}

	initAcct := initializeAccount3Ix(prog, acct, mint, auth)
	if len(initAcct.data) != 33 || initAcct.data[0] != 18 {
		t.Fatalf("unexpected InitializeAccount3 layout: len=%d", len(initAcct.data))
	}

	mintTo := mintToIx(prog, mint, acct, auth, 10_000_000_000)
	if len(mintTo.data) != 9 || mintTo.data[0] != 7 || binary.LittleEndian.Uint64(mintTo.data[1:9]) != 10_000_000_000 {
		t.Fatalf("unexpected MintTo layout: len=%d", len(mintTo.data))
	}

	xfer := transferCheckedIx(prog, acct, mint, dest, auth, 2_500_000, 6, &ref)
	if len(xfer.data) != 10 || xfer.data[0] != 12 || binary.LittleEndian.Uint64(xfer.data[1:9]) != 2_500_000 || xfer.data[9] != 6 {
		t.Fatalf("unexpected TransferChecked layout: len=%d", len(xfer.data))
	}
	if len(xfer.accounts) != 5 || xfer.accounts[4].pubkey != ref || xfer.accounts[4].isSigner || xfer.accounts[4].isWritable {
		t.Fatalf("expected trailing readonly non-signer reference account on TransferChecked")
	}

	freeze := freezeAccountIx(prog, acct, mint, auth)
	if !bytes.Equal(freeze.data, []byte{10}) {
		t.Fatalf("unexpected FreezeAccount data: %v", freeze.data)
	}
}

func TestBuildAndSignLegacyTxHeaderAndSignature(t *testing.T) {
	payer, err := newKeypair()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := newKeypair()
	if err != nil {
		t.Fatal(err)
	}
	mint, err := newKeypair()
	if err != nil {
		t.Fatal(err)
	}
	src, err := newKeypair()
	if err != nil {
		t.Fatal(err)
	}
	dst, err := newKeypair()
	if err != nil {
		t.Fatal(err)
	}
	ref, err := newKeypair()
	if err != nil {
		t.Fatal(err)
	}
	var bh [32]byte
	copy(bh[:], bytes.Repeat([]byte{0xaa}, 32))

	tok := mustDecodePubkey(solana.Token2022ProgramID)
	raw, sigB58, err := buildAndSignLegacyTx(payer, []keypair{agent}, bh, []instruction{
		transferCheckedIx(tok, src.pub, mint.pub, dst.pub, agent.pub, 2_500_000, 6, &ref.pub),
		memoV2Ix(payer.pub, "x402:deadbeef"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if !solana.IsValidSignature(sigB58) {
		t.Fatalf("invalid base58 tx signature: %s", sigB58)
	}
	// First byte = compact-u16 signature count (2 signers: payer + agent).
	if raw[0] != 2 {
		t.Fatalf("expected 2 signatures, got %d", raw[0])
	}
	msgOffset := 1 + 2*64
	msg := raw[msgOffset:]
	if msg[0] != 2 || msg[1] != 1 {
		t.Fatalf("unexpected header: numReq=%d numReadonlySigned=%d", msg[0], msg[1])
	}
	sig1 := raw[1 : 1+64]
	if !ed25519.Verify(ed25519.PublicKey(payer.pub[:]), msg, sig1) {
		t.Fatalf("fee payer signature failed verification")
	}
	sig2 := raw[1+64 : 1+128]
	if !ed25519.Verify(ed25519.PublicKey(agent.pub[:]), msg, sig2) {
		t.Fatalf("agent signature failed verification")
	}
}
