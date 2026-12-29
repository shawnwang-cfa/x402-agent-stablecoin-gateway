package solana

import (
	"errors"
)

const base58Alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

var base58DecodeTable = func() [128]int8 {
	var tbl [128]int8
	for i := range tbl {
		tbl[i] = -1
	}
	for i := 0; i < len(base58Alphabet); i++ {
		tbl[base58Alphabet[i]] = int8(i)
	}
	return tbl
}()

// ErrInvalidBase58 is returned when a string contains non-Base58 characters or is empty.
var ErrInvalidBase58 = errors.New("invalid base58 encoding")

// EncodeBase58 encodes raw bytes using the standard Solana/Bitcoin Base58 alphabet,
// preserving leading zero bytes as '1' characters.
func EncodeBase58(input []byte) string {
	if len(input) == 0 {
		return ""
	}
	zeros := 0
	for zeros < len(input) && input[zeros] == 0 {
		zeros++
	}
	// log(256) / log(58) ~= 1.36566; 138/100 + 1 safely bounds output length.
	size := (len(input)-zeros)*138/100 + 1
	buf := make([]byte, size)
	length := 0
	for i := zeros; i < len(input); i++ {
		carry := int(input[i])
		j := 0
		for k := size - 1; (carry != 0 || j < length) && k >= 0; k-- {
			carry += 256 * int(buf[k])
			buf[k] = byte(carry % 58)
			carry /= 58
			j++
		}
		length = j
	}
	start := size - length
	out := make([]byte, zeros+length)
	for i := 0; i < zeros; i++ {
		out[i] = '1'
	}
	for i := 0; i < length; i++ {
		out[zeros+i] = base58Alphabet[buf[start+i]]
	}
	return string(out)
}

// DecodeBase58 decodes a Solana/Bitcoin Base58 string into raw bytes, rejecting
// empty strings and any byte outside the Base58 alphabet.
func DecodeBase58(s string) ([]byte, error) {
	if len(s) == 0 {
		return nil, ErrInvalidBase58
	}
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	// log(58) / log(256) ~= 0.733; 733/1000 + 1 safely bounds output length.
	size := (len(s)-zeros)*733/1000 + 1
	buf := make([]byte, size)
	length := 0
	for i := zeros; i < len(s); i++ {
		ch := s[i]
		if ch >= 128 {
			return nil, ErrInvalidBase58
		}
		digit := base58DecodeTable[ch]
		if digit < 0 {
			return nil, ErrInvalidBase58
		}
		carry := int(digit)
		j := 0
		for k := size - 1; (carry != 0 || j < length) && k >= 0; k-- {
			carry += 58 * int(buf[k])
			buf[k] = byte(carry % 256)
			carry /= 256
			j++
		}
		length = j
	}
	start := size - length
	out := make([]byte, zeros+length)
	copy(out[zeros:], buf[start:])
	return out, nil
}

// IsValidPubkey reports whether s is a canonical Base58-encoded 32-byte Solana public key.
func IsValidPubkey(s string) bool {
	b, err := DecodeBase58(s)
	return err == nil && len(b) == 32
}

// IsValidSignature reports whether s is a canonical Base58-encoded 64-byte Ed25519 Solana signature.
func IsValidSignature(s string) bool {
	b, err := DecodeBase58(s)
	return err == nil && len(b) == 64
}
