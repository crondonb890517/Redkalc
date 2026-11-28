package domain

import (
	"fmt"
	"math/big"
	"net/netip"
	"strings"
)

// IPv6Result contiene el análisis de un bloque IPv6.
//
// Nota: en IPv6 no existe broadcast; no se calcula ni se muestra, y no se
// aplican las fórmulas de hosts de IPv4. La cantidad total puede superar
// uint64 (hasta 2^128), por eso se usa *big.Int.
type IPv6Result struct {
	Input   netip.Addr // dirección introducida
	Network netip.Addr // dirección de red normalizada
	Prefix  int        // 0..128
	First   netip.Addr // primera dirección del bloque (== Network)
	Last    netip.Addr // última dirección del bloque
	Total   *big.Int   // número total de direcciones (2^(128-prefix))
}

// AnalyzeIPv6 calcula la red a partir de un CIDR IPv6 (por ejemplo
// "2001:db8::/32"). Acepta forma comprimida o expandida y una dirección
// sin prefijo (se interpreta como /128).
func AnalyzeIPv6(cidr string) (IPv6Result, error) {
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		return IPv6Result{}, fmt.Errorf("entrada vacía")
	}
	if !strings.Contains(cidr, "/") {
		cidr += "/128"
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return IPv6Result{}, fmt.Errorf("CIDR IPv6 inválido: %q", cidr)
	}
	addr := p.Addr()
	if addr.Is4() || addr.Is4In6() {
		return IPv6Result{}, fmt.Errorf("la dirección es IPv4, no IPv6: %s", addr)
	}
	bits := p.Bits()
	if bits < 0 || bits > 128 {
		return IPv6Result{}, fmt.Errorf("prefijo fuera de rango: /%d", bits)
	}
	nVal := new(big.Int).And(AddrBigInt(addr), maskValue(bits, 128))
	total := new(big.Int).Lsh(big.NewInt(1), uint(128-bits))
	last := new(big.Int).Add(nVal, new(big.Int).Sub(total, big.NewInt(1)))

	var r IPv6Result
	r.Input = addr
	r.Prefix = bits
	r.Network, err = BigIntToIP(nVal, 128)
	if err != nil {
		return r, err
	}
	r.First = r.Network
	r.Last, err = BigIntToIP(last, 128)
	r.Total = total
	return r, err
}

// Canonical returns the canonical textual form (RFC 5952 style: lowercase,
// longest-run compression) of an address. Go's netip.String already follows
// RFC 5952 recommendations.
func Canonical(addr netip.Addr) string { return addr.String() }

// Expanded devuelve la forma expandida de 128 bits en notación hexadecimal
// con dos puntos y 4 dígitos por grupo (8 grupos), sin comprimir.
func Expanded(addr netip.Addr) (string, error) {
	if AddrBits(addr) != 128 {
		return "", fmt.Errorf("domain: se esperaba una dirección IPv6")
	}
	b := addr.AsSlice()
	groups := make([]string, 8)
	for i := 0; i < 8; i++ {
		groups[i] = fmt.Sprintf("%02x%02x", b[2*i], b[2*i+1])
	}
	return strings.Join(groups, ":"), nil
}

// BinaryView128 devuelve los 128 bits agrupados en 8 bloques de 16 bits
// separados por espacios, con un "|" entre la parte de red y la de host.
func BinaryView128(addr netip.Addr, prefix int) (string, error) {
	if AddrBits(addr) != 128 {
		return "", fmt.Errorf("domain: se esperaba una dirección IPv6")
	}
	var bitsSB strings.Builder
	for _, o := range addr.AsSlice() {
		bitsSB.WriteString(fmt.Sprintf("%08b", o))
	}
	s := bitsSB.String()
	if prefix >= 0 && prefix <= len(s) {
		s = s[:prefix] + "|" + s[prefix:]
	}
	var out strings.Builder
	count := 0
	for _, ch := range s {
		if ch == '|' {
			out.WriteByte('|')
			count = 0
			continue
		}
		if count == 16 {
			out.WriteByte(' ')
			count = 0
		}
		out.WriteRune(ch)
		count++
	}
	return out.String(), nil
}

// maskValue devuelve 2^bits-1 cuando ones==bits, o los "ones" bits altos
// dentro de un campo de "bits" bits (máscara de hosts).
func maskValue(ones, bits int) *big.Int {
	shift := uint(bits - ones)
	m := new(big.Int).Lsh(big.NewInt(1), uint(bits))
	m.Sub(m, big.NewInt(1)) // 2^bits - 1
	m.Rsh(m, shift)
	m.Lsh(m, shift)
	return m
}
