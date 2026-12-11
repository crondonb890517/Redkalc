// Package domain contiene los tipos y operaciones de bajo nivel sobre
// direcciones y prefijos IPv4/IPv6. No depende de la interfaz gráfica ni
// del sistema operativo: todos los cálculos son deterministas y locales.
//
// Convenciones generales del paquete:
//
//   - Se distingue siempre entre la dirección introducida por el usuario
//     (Input) y la dirección de red normalizada (Network), que resulta de
//     enmascarar la primera con el prefijo.
//   - Las cantidades de direcciones se representan con *big.Int para no
//     desbordar nunca (IPv6 /0 tiene 2^128 direcciones, muy por encima de
//     uint64).
//   - "Hosts utilizables" sigue la convención descrita en IPv4Result.
//     HostUsable; los casos especiales /31 (RFC 3021) y /32 se tratan de
//     forma explícita.
package domain

import (
	"fmt"
	"math/big"
	"net/netip"
)

// BigIntToIP convierte un entero no negativo en una dirección IP.
// Si bits es 32 se produce un IPv4; si es 128, un IPv6. El valor debe
// estar en [0, 2^bits).
func BigIntToIP(n *big.Int, bits int) (netip.Addr, error) {
	switch bits {
	case 32, 128:
	default:
		return netip.Addr{}, fmt.Errorf("domain: número de bits inválido %d", bits)
	}
	if n.Sign() < 0 {
		return netip.Addr{}, fmt.Errorf("domain: valor negativo fuera de rango")
	}
	limit := new(big.Int).Lsh(big.NewInt(1), uint(bits))
	if n.Cmp(limit) >= 0 {
		return netip.Addr{}, fmt.Errorf("domain: valor fuera de rango para %d bits", bits)
	}
	octets := bits / 8
	b := n.Bytes() // big-endian, sin signo
	buf := make([]byte, octets)
	copy(buf[octets-len(b):], b)
	a, ok := netip.AddrFromSlice(buf)
	if !ok {
		return netip.Addr{}, fmt.Errorf("domain: conversión inválida a IP de %d bits", bits)
	}
	// AddrFromSlice(4 bytes) devuelve una dirección IPv4-in-IPv6; se
	// normaliza siempre a IPv4 nativa para que String() y las comparisons
	// sean los de la familia pedida.
	if bits == 32 {
		a = Unmap(a)
	}
	return a, nil
}

// AddrBits devuelve 32 o 128 según la familia de la dirección.
// Una dirección IPv4-in-IPv6 (::ffff:a.b.c.d) se trata como IPv4.
func AddrBits(addr netip.Addr) int {
	if addr.Is4() || addr.Is4In6() {
		return 32
	}
	return 128
}

// AddrBigInt devuelve el valor numérico de una dirección como *big.Int.
func AddrBigInt(addr netip.Addr) *big.Int {
	return new(big.Int).SetBytes(addr.AsSlice())
}

// MaskFromPrefixBits devuelve la máscara IPv4 correspondiente a un prefijo
// de n bits (0..32).
func MaskFromPrefixBits(bits int) (netip.Addr, error) {
	if bits < 0 || bits > 32 {
		return netip.Addr{}, fmt.Errorf("domain: prefijo IPv4 fuera de rango: %d", bits)
	}
	m := new(big.Int).Lsh(big.NewInt(1), uint(bits))
	m.Sub(m, big.NewInt(1))
	m.Lsh(m, uint(32-bits))
	return BigIntToIP(m, 32)
}

// Unmap devuelve la dirección IPv4 subyacente si addr es una dirección
// IPv4-in-IPv6 (::ffff:a.b.c.d); en otro caso la devuelve igual.
// (Equivalente a netip.Addr.As4Unmapped, añadido en Go 1.22.)
func Unmap(addr netip.Addr) netip.Addr {
	if !addr.Is4In6() {
		return addr
	}
	sl := addr.AsSlice() // 16 bytes para 4in6
	a, _ := netip.AddrFromSlice(sl[12:])
	return a
}

// MaskToPrefixBits valida que una máscara IPv4 sea contigua (unos seguidos
// de ceros) y devuelve su longitud de prefijo. Rechaza máscaras no
// contiguas como 255.0.255.0.
func MaskToPrefixBits(mask netip.Addr) (int, error) {
	if !mask.Is4() {
		return 0, fmt.Errorf("domain: la máscara debe ser IPv4")
	}
	bits := 0
	seenZero := false
	for _, o := range mask.AsSlice() {
		for i := 7; i >= 0; i-- {
			if o&(1<<uint(i)) != 0 {
				if seenZero {
					return 0, fmt.Errorf("domain: máscara no contigua: %s", mask.String())
				}
				bits++
			} else {
				seenZero = true
			}
		}
	}
	return bits, nil
}
