package domain

import (
	"fmt"
	"math/big"
	"net/netip"
	"strings"
)

// ParseNetwork acepta una red en texto, IPv4 o IPv6, con o sin prefijo.
// Devuelve el netip.Prefix normalizado (Bits() siempre válido) y si es
// IPv4 (true) o IPv6 (false). Los prefijos fuera de rango o las máscaras
// inválidas producen error.
func ParseNetwork(s string) (netip.Prefix, bool, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Prefix{}, false, fmt.Errorf("entrada vacía")
	}
	hasSlash := strings.Contains(s, "/")
	if !hasSlash {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return netip.Prefix{}, false, fmt.Errorf("dirección inválida: %q", s)
		}
		bits := AddrBits(addr)
		return netip.PrefixFrom(addr, bits), bits == 32, nil
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		// Podría ser "a.b.c.d/máscara_decimal": intentarlo.
		i := strings.LastIndex(s, "/")
		addrPart, maskPart := s[:i], s[i+1:]
		if a, e := netip.ParseAddr(addrPart); e == nil && a.Is4() {
			if m, e2 := netip.ParseAddr(maskPart); e2 == nil && m.Is4() {
				bits, e3 := MaskToPrefixBits(m)
				if e3 != nil {
					return netip.Prefix{}, false, e3
				}
				return netip.PrefixFrom(a, bits), true, nil
			}
		}
		return netip.Prefix{}, false, fmt.Errorf("red inválida: %q", s)
	}
	addr := p.Addr()
	bits := p.Bits()
	is4 := addr.Is4() || addr.Is4In6()
	maxBits := 128
	if is4 {
		maxBits = 32
		addr = Unmap(addr)
	}
	if bits < 0 || bits > maxBits {
		return netip.Prefix{}, false, fmt.Errorf("prefijo fuera de rango: /%d", bits)
	}
	return netip.PrefixFrom(addr, bits), is4, nil
}

// Contains reports whether outer fully includes inner.
func PrefixContains(outer, inner netip.Prefix) bool {
	oa, ia := outer.Addr(), inner.Addr()
	if AddrBits(oa) != AddrBits(ia) {
		return false
	}
	if outer.Bits() > inner.Bits() {
		return false
	}
	ob := outer.Masked()
	ib := inner.Masked()
	// Comparar los primeros outer.Bits() bits.
	return prefixRangeEquals(ob, ib, outer.Bits())
}

func prefixRangeEquals(a, b netip.Prefix, bits int) bool {
	as, bs := a.Addr().AsSlice(), b.Addr().AsSlice()
	for i := 0; i < bits/8; i++ {
		if as[i] != bs[i] {
			return false
		}
	}
	if rem := bits % 8; rem != 0 {
		m := byte(0xff) << uint(8-rem)
		if as[bits/8]&m != bs[bits/8]&m {
			return false
		}
	}
	return true
}

// OverlapKind clasifica la relación entre dos redes.
type OverlapKind int

const (
	Disjoint  OverlapKind = iota // no se solapan
	Equal                        // idénticas (duplicadas)
	Contains                     // la primera contiene a la segunda
	Contained                    // la primera está contenida en la segunda
)

func (k OverlapKind) String() string {
	switch k {
	case Disjoint:
		return "disjuntas"
	case Equal:
		return "duplicadas"
	case Contains:
		return "contiene"
	case Contained:
		return "contenida en"
	}
	return "?"
}

// ClassifyOverlap determina la relación entre dos prefijos.
func ClassifyOverlap(a, b netip.Prefix) OverlapKind {
	if AddrBits(a.Addr()) != AddrBits(b.Addr()) {
		return Disjoint
	}
	am, bm := a.Masked(), b.Masked()
	switch {
	case am.String() == bm.String():
		return Equal
	case PrefixContains(a, b):
		return Contains
	case PrefixContains(b, a):
		return Contained
	default:
		return Disjoint
	}
}

// CommonPrefix devuelve el resumen (agregación) más específica que cubre
// exactamente las redes dadas: la red común más corta que contiene a todas.
// Todas las entradas deben ser de la misma familia. Si las redes ya están
// contenidas en otra de la lista, el resultado puede ser menos específico
// de lo necesario, pero nunca incluye direcciones ajenas al conjunto:
// el resumen es siempre la menor red CIDR que contiene la unión.
func CommonPrefix(prefixes []netip.Prefix) (netip.Prefix, error) {
	if len(prefixes) == 0 {
		return netip.Prefix{}, fmt.Errorf("no hay redes para resumir")
	}
	fam := AddrBits(prefixes[0].Addr())
	for _, p := range prefixes {
		if AddrBits(p.Addr()) != fam {
			return netip.Prefix{}, fmt.Errorf("mezcla de familias IPv4/IPv6 en el resumen")
		}
	}
	// Extremos de la unión: primera y última dirección enmascaradas.
	// La familia se normaliza (IPv4-in-IPv6 → IPv4) para que AsSlice()
	// devuelva siempre 4 u 16 bytes y la comparación sea correcta.
	first := make([]byte, fam/8)
	last := make([]byte, fam/8)
	for i, p := range prefixes {
		p = normalizePrefix(p)
		if i == 0 {
			copy(first, p.Masked().Addr().AsSlice())
			copy(last, LastAddr(p).AsSlice())
			continue
		}
		if a := p.Masked().Addr().AsSlice(); cmpBytes(a, first) < 0 {
			first = append([]byte(nil), a...)
		}
		if b := LastAddr(p).AsSlice(); cmpBytes(b, last) > 0 {
			last = append([]byte(nil), b...)
		}
	}
	// Máscara con los `common` primeros bits a 1; la base es first & mask,
	// requisito para que netip.PrefixFrom acepte el prefijo normalizado.
	common := commonBitsLen(first, last)
	mask := make([]byte, fam/8)
	for i := 0; i < common/8; i++ {
		mask[i] = 0xff
	}
	if rem := common % 8; rem != 0 {
		mask[common/8] = byte(0xff) << uint(8-rem)
	}
	baseBytes := make([]byte, fam/8)
	for i := range baseBytes {
		baseBytes[i] = first[i] & mask[i]
	}
	base, ok := netip.AddrFromSlice(baseBytes)
	if !ok {
		return netip.Prefix{}, fmt.Errorf("domain: base de resumen inválida")
	}
	if fam == 32 {
		base = Unmap(base)
	}
	return netip.PrefixFrom(base, common), nil
}

// normalizePrefix convierte una dirección IPv4-in-IPv6 (::ffff:a.b.c.d) a
// IPv4 nativa dejando el prefijo intacto.
func normalizePrefix(p netip.Prefix) netip.Prefix {
	a := p.Addr()
	if a.Is4In6() {
		return netip.PrefixFrom(Unmap(a), p.Bits())
	}
	return p
}

// LastAddr devuelve la última dirección del bloque de un prefijo: la
// dirección de red con todos los bits de host a 1. Se calcula con
// aritmética de 128 bits vía math/big para no desbordar nunca.
func LastAddr(p netip.Prefix) netip.Addr {
	p = normalizePrefix(p)
	bits := AddrBits(p.Addr())
	nVal := AddrBigInt(p.Masked().Addr())
	hostBits := uint(bits - p.Bits())
	var last *big.Int
	if hostBits == 0 {
		last = new(big.Int).Set(nVal)
	} else {
		hostMask := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), hostBits), big.NewInt(1))
		// Suma en lugar de Or: nVal (bits de red) y hostMask (bits de
		// host) no comparten posiciones, así que Add equivale al OR bit
		// a bit esperado sobre 32/128 bits, pero sin las sorpresas del
		// OR aritmético de math/big con operandos de longitudes
		// internas distintas.
		last = new(big.Int).Add(nVal, hostMask)
	}
	a, _ := BigIntToIP(last, bits)
	return a
}

func cmpBytes(a, b []byte) int {
	n := len(a)
	if len(b) < n {
		n = len(b)
	}
	for i := 0; i < n; i++ {
		if a[i] != b[i] {
			if a[i] < b[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case len(a) < len(b):
		return -1
	case len(a) > len(b):
		return 1
	}
	return 0
}

func commonBitsLen(a, b []byte) int {
	bits := 0
	for i := 0; i < len(a) && i < len(b); i++ {
		x := a[i] ^ b[i]
		if x == 0 {
			bits += 8
			continue
		}
		for bit := 7; bit >= 0; bit-- {
			if x&(1<<uint(bit)) != 0 {
				return bits
			}
			bits++
		}
	}
	return bits
}

func cloneAndPad(b []byte, fam int) []byte {
	out := make([]byte, fam/8)
	copy(out, b)
	return out
}
