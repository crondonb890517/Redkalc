package domain

import (
	"math/big"
	"net/netip"
	"strings"
	"testing"
)

func TestAnalyzeIPv6Basic(t *testing.T) {
	r, err := AnalyzeIPv6("2001:db8:1234:5678::abcd/64")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Network.String(); got != "2001:db8:1234:5678::" {
		t.Errorf("Network = %s", got)
	}
	if got := r.Last.String(); got != "2001:db8:1234:5678:ffff:ffff:ffff:ffff" {
		t.Errorf("Last = %s", got)
	}
	want := new(big.Int).Lsh(big.NewInt(1), 64)
	if r.Total.Cmp(want) != 0 {
		t.Errorf("Total = %s want 2^64", r.Total)
	}
	// 2^64 > uint64 máximo: verificar que no se ha truncado.
	if r.Total.BitLen() != 65 {
		t.Errorf("Total bitlen = %d, want 65", r.Total.BitLen())
	}
}

func TestAnalyzeIPv6ZeroAndMax(t *testing.T) {
	r, err := AnalyzeIPv6("::/0")
	if err != nil {
		t.Fatal(err)
	}
	want := new(big.Int).Lsh(big.NewInt(1), 128)
	if r.Total.Cmp(want) != 0 {
		t.Errorf("/0 total = %s", r.Total)
	}
	if got := r.Last.String(); got != "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff" {
		t.Errorf("/0 last = %s", got)
	}
	r, err = AnalyzeIPv6("2001:db8::1/128")
	if err != nil {
		t.Fatal(err)
	}
	if r.Total.Cmp(big.NewInt(1)) != 0 {
		t.Errorf("/128 total = %s", r.Total)
	}
	if r.Network != r.Input {
		t.Errorf("/128 network %s != input %s", r.Network, r.Input)
	}
}

func TestAnalyzeIPv6Invalid(t *testing.T) {
	for _, in := range []string{"", "not-an-ipv6", "10.0.0.0/8", "2001:db8::/129", "::x/64"} {
		if _, err := AnalyzeIPv6(in); err == nil {
			t.Errorf("expected error for %q", in)
		}
	}
}

func TestExpanded(t *testing.T) {
	got, err := Expanded(netip.MustParseAddr("2001:db8::1"))
	if err != nil {
		t.Fatal(err)
	}
	want := "2001:0db8:0000:0000:0000:0000:0000:0001"
	if got != want {
		t.Errorf("Expanded = %s want %s", got, want)
	}
}

func TestBinaryView128(t *testing.T) {
	s, err := BinaryView128(netip.MustParseAddr("2001:db8::"), 48)
	if err != nil {
		t.Fatal(err)
	}
	// Debe contener el separador y 128 caracteres de bits.
	if !strings.Contains(s, "|") {
		t.Errorf("no separator in %q", s)
	}
	count := strings.Count(s, "0") + strings.Count(s, "1")
	if count != 128 {
		t.Errorf("bit count = %d want 128 in %q", count, s)
	}
}

func TestMaskValue(t *testing.T) {
	m := maskValue(64, 128)
	want := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 128), big.NewInt(1))
	want.Rsh(want, 64)
	want.Lsh(want, 64)
	if m.Cmp(want) != 0 {
		t.Errorf("maskValue(64,128) = %s", m.Text(16))
	}
}
