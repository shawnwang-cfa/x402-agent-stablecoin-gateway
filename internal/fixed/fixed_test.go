package fixed

import (
	"errors"
	"math"
	"testing"
)

func TestParseDecimalMicros(t *testing.T) {
	cases := []struct {
		in   string
		want MicroUSD
	}{
		{"0", 0},
		{"2.50", 2_500_000},
		{"12.5", 12_500_000},
		{"10000", 10_000_000_000},
		{"0.000001", 1},
		{"0.25000099", 250_000},
		{"-3.75", -3_750_000},
	}
	for _, tc := range cases {
		got, err := ParseDecimalMicros(tc.in)
		if err != nil {
			t.Fatalf("ParseDecimalMicros(%q) unexpected error: %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("ParseDecimalMicros(%q): got %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestCheckedAddAndMulDivOverflow(t *testing.T) {
	if _, err := CheckedAdd(MicroUSD(math.MaxInt64), 1); !errors.Is(err, ErrOverflow) {
		t.Fatalf("expected ErrOverflow, got %v", err)
	}
	got, err := MulDiv(5_000_000_000*ScaleUSD, 250, ScaleBps)
	if err != nil || got != 125_000_000*ScaleUSD {
		t.Fatalf("unexpected MulDiv result: got=%d err=%v", got, err)
	}
}

func TestDecimalString(t *testing.T) {
	if s := MicroUSD(2_500_000).DecimalString(); s != "2.5" {
		t.Fatalf("expected 2.5, got %s", s)
	}
	if s := MicroUSD(12_000_000).DecimalString(); s != "12" {
		t.Fatalf("expected 12, got %s", s)
	}
}
