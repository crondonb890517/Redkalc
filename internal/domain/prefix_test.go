package domain

import (
	"math/big"
	"net/netip"
	"testing"
)

func TestParseNetwork(t *testing.T) {
	p, is4, err := ParseNetwork("192.168.1.0/24")
	if err != nil || !is4 || p.String() != "192.168.1.0/24" {
		t.Fatalf("got %v %v %v", p, is4, err)
	}
	p, is4, err = ParseNetwork("2001:db8::/32")
	if err != nil || is4 || p.String() != "2001:db8::/32" {
		t.Fatalf("got %v %v %v", p, is4, err)
	}
	// Máscara decimal en lugar de prefijo.
	p, is4, err = ParseNetwork("10.0.0.0/255.255.255.0")
	if err != nil || !is4 || p.Bits() != 24 {
		t.Fatalf("mask form: got %v %v %v", p, is4, err)
	}
	// Sin prefijo.
	p, _, err = ParseNetwork("8.8.8.8")
	if err != nil || p.Bits() != 32 {
		t.Fatalf("no slash: got %v %v", p, err)
	}
	for _, bad := range []string{"", "hello", "10.0.0.0/33", "10.0.0.0/255.0.255.0"} {
		if _, _, err := ParseNetwork(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestPrefixContainsAndOverlap(t *testing.T) {
	a := netip.MustParsePrefix("10.0.0.0/8")
	b := netip.MustParsePrefix("10.1.0.0/16")
	c := netip.MustParsePrefix("192.168.0.0/16")
	d := netip.MustParsePrefix("10.1.0.0/16")

	if !PrefixContains(a, b) {
		t.Error("/8 should contain /16")
	}
	if PrefixContains(b, a) {
		t.Error("/16 should not contain /8")
	}
	if got := ClassifyOverlap(a, b); got != Contains {
		t.Errorf("a,b = %v want Contains", got)
	}
	if got := ClassifyOverlap(b, a); got != Contained {
		t.Errorf("b,a = %v want Contained", got)
	}
	if got := ClassifyOverlap(b, d); got != Equal {
		t.Errorf("b,d = %v want Equal", got)
	}
	if got := ClassifyOverlap(a, c); got != Disjoint {
		t.Errorf("a,c = %v want Disjoint", got)
	}
	// Direcciones no alineadas se enmascarano antes de comparar.
	e := netip.MustParsePrefix("10.1.2.3/16")
	if got := ClassifyOverlap(b, e); got != Equal {
		t.Errorf("b,e = %v want Equal (both mask to 10.1.0.0/16)", got)
	}
}

func TestLastAddr(t *testing.T) {
	cases := map[string]string{
		"192.168.1.0/24": "192.168.1.255",
		"10.0.0.0/31":    "10.0.0.1",
		"0.0.0.0/0":      "255.255.255.255",
		// 2001:db8::/48 deja libres los últimos 80 bits: el cuarto
		// grupo (bits 32..47, aún dentro del prefijo) sigue a 0; solo
		// se llenan de unos los bits de host.
		"2001:db8::/48": "2001:db8:0:ffff:ffff:ffff:ffff:ffff",
		"::/0":          "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
	}
	for in, want := range cases {
		got := LastAddr(netip.MustParsePrefix(in)).String()
		if got != want {
			t.Errorf("LastAddr(%s) = %s want %s", in, got, want)
		}
	}
}

func TestCommonPrefix(t *testing.T) {
	// 192.168.0.0/24 y 192.168.1.0/24 -> 192.168.0.0/23
	ps := []netip.Prefix{
		netip.MustParsePrefix("192.168.0.0/24"),
		netip.MustParsePrefix("192.168.1.0/24"),
	}
	got, err := CommonPrefix(ps)
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != "192.168.0.0/23" {
		t.Errorf("summary = %s want 192.168.0.0/23", got)
	}
	// El resumen debe contener de verdad a todas las redes: se comparan
	// los extremos del bloque (red enmascarada y última dirección), no la
	// dirección cruda del prefijo.
	if !PrefixContains(got, ps[0]) || !PrefixContains(got, ps[1]) {
		t.Errorf("summary %s must contain both inputs", got)
	}
	// Resumen incremental correcto: cuatro /24 consecutivos alineados.
	ps = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("10.0.1.0/24"),
		netip.MustParsePrefix("10.0.2.0/24"),
		netip.MustParsePrefix("10.0.3.0/24"),
	}
	got, _ = CommonPrefix(ps)
	if got.String() != "10.0.0.0/22" {
		t.Errorf("aligned summary = %s want 10.0.0.0/22", got)
	}
	// Redes no contiguas: el resumen es la menor red que las contiene.
	ps = []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/24"),
		netip.MustParsePrefix("10.0.2.0/24"),
	}
	got, _ = CommonPrefix(ps)
	if got.String() != "10.0.0.0/22" {
		t.Errorf("summary = %s want 10.0.0.0/22", got)
	}
	// Una sola red: se devuelve ella misma.
	one := []netip.Prefix{netip.MustParsePrefix("172.16.5.0/24")}
	got, _ = CommonPrefix(one)
	if got.String() != "172.16.5.0/24" {
		t.Errorf("single = %s", got)
	}
	// IPv6: 2001:db8:1::/48 y 2001:db8:2::/48 no son adyacentes; la menor
	// CIDR que los contiene es /46 (cubre 1..3).
	ps = []netip.Prefix{
		netip.MustParsePrefix("2001:db8:1::/48"),
		netip.MustParsePrefix("2001:db8:2::/48"),
	}
	got, _ = CommonPrefix(ps)
	if got.String() != "2001:db8::/46" {
		t.Errorf("ipv6 summary = %s want 2001:db8::/46", got)
	}
	if !PrefixContains(got, ps[0]) || !PrefixContains(got, ps[1]) {
		t.Errorf("ipv6 summary %s must contain both", got)
	}
	// Familias mezcladas: error.
	if _, err := CommonPrefix([]netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("2001:db8::/32"),
	}); err == nil {
		t.Error("expected mixed-family error")
	}
}

func TestBigIntToIPRoundtrip(t *testing.T) {
	n := AddrBigInt(netip.MustParseAddr("203.0.113.42"))
	a, err := BigIntToIP(n, 32)
	if err != nil || a.String() != "203.0.113.42" {
		t.Errorf("roundtrip = %s %v", a, err)
	}
	if _, err := BigIntToIP(big.NewInt(-1), 32); err == nil {
		t.Error("negative should fail")
	}
	over := new(big.Int).Lsh(big.NewInt(1), 32)
	if _, err := BigIntToIP(over, 32); err == nil {
		t.Error("overflow should fail")
	}
}

func TestMaskHelpers(t *testing.T) {
	m, err := MaskFromPrefixBits(0)
	if err != nil || m.String() != "0.0.0.0" {
		t.Errorf("/0 mask = %s %v", m, err)
	}
	m, _ = MaskFromPrefixBits(32)
	if m.String() != "255.255.255.255" {
		t.Errorf("/32 mask = %s", m)
	}
	if _, err := MaskToPrefixBits(netip.MustParseAddr("255.192.0.0")); err != nil {
		t.Errorf("contiguous mask rejected: %v", err)
	}
	if bits, err := MaskToPrefixBits(netip.MustParseAddr("255.192.0.0")); err != nil || bits != 10 {
		t.Errorf("bits = %d %v", bits, err)
	}
}

// TestCommonPrefix4In6 cubre el caso de una dirección IPv4 escrita en forma
// mapeada IPv6 (::ffff:10.0.0.0) como entrada de usuario. ParseNetwork debe
// normalizarla a IPv4 (/24), de modo que CommonPrefix pueda compararla con
// otra red IPv4 sin desajustes de longitud en AsSlice() (cmpBytes opera sobre
// slices de 4 vs 16 bytes según la familia).
func TestCommonPrefix4In6(t *testing.T) {
	mapped, is4, err := ParseNetwork("::ffff:10.0.0.0/24")
	if err != nil {
		t.Fatal(err)
	}
	if !is4 || mapped.String() != "10.0.0.0/24" {
		t.Fatalf("normalización 4in6 = (%s, is4=%v) want (10.0.0.0/24, true)", mapped, is4)
	}
	other := netip.MustParsePrefix("10.0.1.0/24")
	got, err := CommonPrefix([]netip.Prefix{mapped, other})
	if err != nil {
		t.Fatal(err)
	}
	// 10.0.0.0 y 10.0.1.0 difieren en el bit 15: prefijo común /23.
	if got.String() != "10.0.0.0/23" {
		t.Errorf("CommonPrefix = %s want 10.0.0.0/23", got)
	}
}
