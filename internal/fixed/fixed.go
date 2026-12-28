package fixed

import (
	"errors"
	"fmt"
	"math"
	"math/bits"
	"strconv"
	"strings"
)

const (
	// ScaleUSD represents $1.000000 in fixed-point integer micro-units.
	ScaleUSD int64 = 1_000_000
	// ScaleBps represents 100.00% (10,000 basis points).
	ScaleBps int64 = 10_000
)

var (
	ErrOverflow      = errors.New("fixed-point integer overflow")
	ErrInvalidFormat = errors.New("invalid decimal USD amount format")
)

// MicroUSD represents a USD/stablecoin amount scaled by 1e6.
type MicroUSD int64

// USD converts a whole dollar amount to MicroUSD.
func USD(whole int64) MicroUSD {
	return MicroUSD(whole * ScaleUSD)
}

// ParseDecimalMicros parses a base-10 decimal string (e.g. "2.50", "12.5", "10000")
// into exact MicroUSD without ever touching IEEE 754 floating point.
func ParseDecimalMicros(raw string) (MicroUSD, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, ErrInvalidFormat
	}
	neg := false
	if strings.HasPrefix(s, "-") {
		neg = true
		s = s[1:]
	} else if strings.HasPrefix(s, "+") {
		s = s[1:]
	}
	parts := strings.Split(s, ".")
	if len(parts) > 2 {
		return 0, fmt.Errorf("%w: %q", ErrInvalidFormat, raw)
	}
	wholeStr := parts[0]
	if wholeStr == "" {
		wholeStr = "0"
	}
	whole, err := strconv.ParseInt(wholeStr, 10, 64)
	if err != nil || whole < 0 {
		return 0, fmt.Errorf("%w: %q", ErrInvalidFormat, raw)
	}
	var frac int64
	if len(parts) == 2 {
		fracStr := parts[1]
		if len(fracStr) > 6 {
			fracStr = fracStr[:6]
		}
		for len(fracStr) < 6 {
			fracStr += "0"
		}
		frac, err = strconv.ParseInt(fracStr, 10, 64)
		if err != nil || frac < 0 {
			return 0, fmt.Errorf("%w: %q", ErrInvalidFormat, raw)
		}
	}
	hi, lo := bits.Mul64(uint64(whole), uint64(ScaleUSD))
	if hi != 0 || lo > uint64(math.MaxInt64)-uint64(frac) {
		return 0, fmt.Errorf("%w: %q", ErrOverflow, raw)
	}
	val := int64(lo) + frac
	if neg {
		val = -val
	}
	return MicroUSD(val), nil
}

// CheckedAdd adds two MicroUSD values with overflow detection.
func CheckedAdd(a, b MicroUSD) (MicroUSD, error) {
	ai, bi := int64(a), int64(b)
	if (bi > 0 && ai > math.MaxInt64-bi) || (bi < 0 && ai < math.MinInt64-bi) {
		return 0, fmt.Errorf("%w: %d + %d", ErrOverflow, ai, bi)
	}
	return MicroUSD(ai + bi), nil
}

// MulDiv computes (a * b) / denom using 128-bit intermediate precision.
func MulDiv(a, b, denom int64) (int64, error) {
	if denom == 0 {
		return 0, fmt.Errorf("%w: division by zero", ErrOverflow)
	}
	neg := (a < 0) != (b < 0) != (denom < 0)
	ua, ub, ud := absUint64(a), absUint64(b), absUint64(denom)
	hi, lo := bits.Mul64(ua, ub)
	if hi >= ud {
		return 0, fmt.Errorf("%w: (%d * %d) / %d", ErrOverflow, a, b, denom)
	}
	q, _ := bits.Div64(hi, lo, ud)
	if neg {
		if q > uint64(math.MaxInt64)+1 {
			return 0, ErrOverflow
		}
		if q == uint64(math.MaxInt64)+1 {
			return math.MinInt64, nil
		}
		return -int64(q), nil
	}
	if q > uint64(math.MaxInt64) {
		return 0, ErrOverflow
	}
	return int64(q), nil
}

func absUint64(v int64) uint64 {
	if v < 0 {
		return uint64(-(v + 1)) + 1
	}
	return uint64(v)
}

func (m MicroUSD) DecimalString() string {
	neg := m < 0
	abs := absUint64(int64(m))
	whole := abs / uint64(ScaleUSD)
	frac := abs % uint64(ScaleUSD)
	out := fmt.Sprintf("%d.%06d", whole, frac)
	out = strings.TrimRight(out, "0")
	out = strings.TrimRight(out, ".")
	if neg {
		return "-" + out
	}
	return out
}

func (m MicroUSD) String() string {
	neg := m < 0
	abs := absUint64(int64(m))
	whole := abs / uint64(ScaleUSD)
	cents := (abs % uint64(ScaleUSD)) / 10_000
	if neg {
		return fmt.Sprintf("-$%d.%02d", whole, cents)
	}
	return fmt.Sprintf("$%d.%02d", whole, cents)
}
