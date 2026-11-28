package domain

import (
	"math/big"
	"net/netip"
	"strings"
	"testing"
)

func TestAnalyzeIPv4Basic(t *testing.T) {
	r, err := AnalyzeIPv4("192.168.1.10/24")
	if err != nil {
		t.Fatal(err)
	}
	if got := r.Network.String(); got != "192.168.1.0" {
		t.Errorf("Network = %s, want 192.168.1.0", got)
	}
	if got := r.Input.String(); got != "192.168.1.10" {
		t.Errorf("Input = %s, want 192.168.1.10", got)
	}
	if got := r.Mask.String(); got != "255.255.255.0" {
		t.Errorf("Mask = %s", got)
	}
	if got := r.Wildcard.String(); got != "0.0.0.255" {
		t.Errorf("Wildcard = %s", got)
	}
	if got := r.Broadcast.String(); got != "192.168.1.255" {
		t.Errorf("Broadcast = %s", got)
	}
	if r.Total.Cmp(big.NewInt(256)) != 0 {
		t.Errorf("Total = %s", r.Total)
	}
	if r.HostUsable.Cmp(big.NewInt(254)) != 0 {
		t.Errorf("HostUsable = %s", r.HostUsable)
	}
	if got := r.UsableFirst.String(); got != "192.168.1.1" {
		t.Errorf("UsableFirst = %s", got)
	}
	if got := r.UsableLast.String(); got != "192.168.1.254" {
		t.Errorf("UsableLast = %s", got)
	}
}

func TestAnalyzeIPv4SpecialPrefixes(t *testing.T) {
	cases := []struct {
		cidr   string
		total  int64
		usable int64
	}{
		{"10.0.0.0/30", 4, 2},
		{"10.0.0.0/31", 2, 2}, // RFC 3021
		{"10.0.0.5/32", 1, 1}, // host individual
		{"0.0.0.0/0", 0, 0},   // total desborda int64; se comprueba aparte
	}
	for _, c := range cases {
		r, err := AnalyzeIPv4(c.cidr)
		if err != nil {
			t.Fatalf("%s: %v", c.cidr, err)
		}
		if c.total != 0 && r.Total.Int64() != c.total {
			t.Errorf("%s: Total=%s want %d", c.cidr, r.Total, c.total)
		}
		if c.usable != 0 && r.HostUsable.Int64() != c.usable {
			t.Errorf("%s: HostUsable=%s want %d", c.cidr, r.HostUsable, c.usable)
		}
	}
	r, _ := AnalyzeIPv4("0.0.0.0/0")
	want := new(big.Int).Lsh(big.NewInt(1), 32)
	if r.Total.Cmp(want) != 0 {
		t.Errorf("/0 Total = %s, want %s", r.Total, want)
	}
	if r.HostUsable.Cmp(want) != 0 {
		t.Errorf("/0 HostUsable = %s, want total", r.HostUsable)
	}
	if got := r.Broadcast.String(); got != "255.255.255.255" {
		t.Errorf("/0 Broadcast = %s", got)
	}
}

func TestAnalyzeIPv4NoSlashDefaultsTo32(t *testing.T) {
	r, err := AnalyzeIPv4("8.8.8.8")
	if err != nil {
		t.Fatal(err)
	}
	if r.Prefix != 32 || r.HostUsable.Int64() != 1 {
		t.Errorf("got prefix %d usable %s", r.Prefix, r.HostUsable)
	}
}

func TestAnalyzeIPv4MaskForm(t *testing.T) {
	r, err := AnalyzeIPv4Mask("192.168.1.10", "255.255.254.0")
	if err != nil {
		t.Fatal(err)
	}
	if r.Prefix != 23 {
		t.Errorf("prefix = %d, want 23", r.Prefix)
	}
	if got := r.Network.String(); got != "192.168.0.0" {
		t.Errorf("network = %s", got)
	}
}

func TestAnalyzeIPv4NonContiguousMask(t *testing.T) {
	if _, err := AnalyzeIPv4Mask("10.0.0.1", "255.0.255.0"); err == nil {
		t.Fatal("expected error for non-contiguous mask")
	}
}

func TestAnalyzeIPv4Invalid(t *testing.T) {
	for _, in := range []string{"", "not-an-ip", "10.0.0.0/33", "10.0.0.256/8", "2001:db8::/32"} {
		if _, err := AnalyzeIPv4(in); err == nil {
			t.Errorf("expected error for %q", in)
		}
	}
}

func TestBinaryView(t *testing.T) {
	addr := netip.MustParseAddr("192.168.1.10")
	got := BinaryView(addr, 24)
	want := "11000000.10101000.00000001|00001010"
	if got != want {
		t.Errorf("BinaryView = %q want %q", got, want)
	}
	// Prefijo dentro de un octeto: /20.
	got = BinaryView(addr, 20)
	want = "11000000.10101000.0000|0001.00001010"
	if got != want {
		t.Errorf("BinaryView /20 = %q want %q", got, want)
	}
	// /32 no añade separador.
	if got := BinaryView(netip.MustParseAddr("1.2.3.4"), 32); strings.Contains(got, "|") {
		t.Errorf("/32 should have no separator: %q", got)
	}
}
