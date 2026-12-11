package domain

import (
	"fmt"
	"math/big"
	"net/netip"
	"strings"
)

// IPv4Result contiene el análisis completo de una red IPv4.
type IPv4Result struct {
	Input     netip.Addr // dirección introducida por el usuario
	Network   netip.Addr // dirección de red normalizada (input & máscara)
	Prefix    int        // longitud de prefijo 0..32
	Mask      netip.Addr // máscara de hosts
	Wildcard  netip.Addr // máscara wildcard (~máscara)
	Broadcast netip.Addr // última dirección del bloque
	First     netip.Addr // primera dirección del rango (== Network)
	Last      netip.Addr // última dirección del rango (== Broadcast)

	Total       *big.Int // número total de direcciones del bloque (2^(32-prefix))
	HostUsable  *big.Int // hosts utilizables según convención (ver debajo)
	UsableFirst netip.Addr
	UsableLast  netip.Addr

	// Convention describe en texto la convención aplicada para HostUsable,
	// pensada para mostrarse en la interfaz junto al resultado.
	Convention string
}

// AnalyzeIPv4 calcula todos los parámetros de una red IPv4 a partir de un
// CIDR (por ejemplo "192.168.1.10/24"). Acepta también una dirección sin
// prefijo, que se interpreta como host individual (/32).
//
// Convención de hosts utilizables:
//   - /32: 1 host utilizable (el propio host; no se restan red y broadcast).
//   - /31: 2 hosts utilizables (RFC 3021, enlaces punto a punto).
//   - <=30: Total - 2 (se excluyen dirección de red y broadcast), con un
//     mínimo de 0 para /0 y /1 donde la resta no aplica realmente pero se
//     mantiene la fórmula clásica: para /0 y /1 el rango completo es
//     utilizable en la práctica; documentamos que NetCalc muestra Total-2
//     solo para /2../30 y Total para /0 y /1.
func AnalyzeIPv4(cidr string) (IPv4Result, error) {
	cidr = strings.TrimSpace(cidr)
	if cidr == "" {
		return IPv4Result{}, fmt.Errorf("entrada vacía")
	}
	// Sin prefijo: interpretar como /32.
	if !strings.Contains(cidr, "/") {
		cidr += "/32"
	}
	p, err := netip.ParsePrefix(cidr)
	if err != nil {
		return IPv4Result{}, fmt.Errorf("CIDR IPv4 inválido: %q", cidr)
	}
	addr := p.Addr()
	if !addr.Is4() && !addr.Is4In6() {
		return IPv4Result{}, fmt.Errorf("la dirección no es IPv4: %s", addr)
	}
	addr = Unmap(addr)
	bits := p.Bits()
	if bits < 0 || bits > 32 {
		return IPv4Result{}, fmt.Errorf("prefijo fuera de rango: /%d", bits)
	}
	return analyzeIPv4AddrBits(addr, bits)
}

// AnalyzeIPv4Mask calcula la red a partir de dirección + máscara decimal
// punteada (por ejemplo "192.168.1.10" y "255.255.254.0"). Rechaza
// máscaras no contiguas.
func AnalyzeIPv4Mask(addrStr, maskStr string) (IPv4Result, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(addrStr))
	if err != nil {
		return IPv4Result{}, fmt.Errorf("dirección IPv4 inválida: %q", addrStr)
	}
	if !addr.Is4() && !addr.Is4In6() {
		return IPv4Result{}, fmt.Errorf("la dirección no es IPv4: %s", addr)
	}
	mask, err := netip.ParseAddr(strings.TrimSpace(maskStr))
	if err != nil {
		return IPv4Result{}, fmt.Errorf("máscara inválida: %q", maskStr)
	}
	bits, err := MaskToPrefixBits(Unmap(mask))
	if err != nil {
		return IPv4Result{}, err
	}
	return analyzeIPv4AddrBits(Unmap(addr), bits)
}

func analyzeIPv4AddrBits(addr netip.Addr, bits int) (IPv4Result, error) {
	var r IPv4Result
	mask, err := MaskFromPrefixBits(bits)
	if err != nil {
		return r, err
	}
	nVal := new(big.Int).And(AddrBigInt(addr), AddrBigInt(mask))
	r.Input = addr
	r.Prefix = bits
	r.Mask = mask
	r.Network, _ = BigIntToIP(nVal, 32)

	// Wildcard: los bits bajos (de host) a 1; los de red a 0.
	hostBits := uint(32 - bits)
	var wild *big.Int
	if hostBits == 0 {
		wild = big.NewInt(0)
	} else {
		wild = new(big.Int).Lsh(big.NewInt(1), hostBits)
		wild.Sub(wild, big.NewInt(1))
	}
	r.Wildcard, _ = BigIntToIP(wild, 32)

	total := new(big.Int).Lsh(big.NewInt(1), uint(32-bits))
	r.Total = total
	last := new(big.Int).Add(nVal, new(big.Int).Sub(total, big.NewInt(1)))
	r.Last, _ = BigIntToIP(last, 32)
	r.First = r.Network
	r.Broadcast = r.Last

	switch {
	case bits == 32:
		r.HostUsable = big.NewInt(1)
		r.Convention = "/32: dirección individual; 1 host utilizable (no se restan red/broadcast)."
		r.UsableFirst = r.Network
		r.UsableLast = r.Network
	case bits == 31:
		r.HostUsable = big.NewInt(2)
		r.Convention = "/31: enlace punto a punto según RFC 3021; ambos extremos son utilizables."
		r.UsableFirst = r.Network
		r.UsableLast = r.Last
	case bits <= 1:
		// Para /0 y /1 la fórmula Total-2 pierde sentido; mostramos el
		// rango completo como utilizable y lo documentamos.
		r.HostUsable = new(big.Int).Set(total)
		r.Convention = "/0 y /1: la regla de restar red y broadcast no aplica; se muestra el total."
		r.UsableFirst = r.Network
		r.UsableLast = r.Last
	default:
		r.HostUsable = new(big.Int).Sub(total, big.NewInt(2))
		r.Convention = "Se excluyen dirección de red y broadcast (Total - 2)."
		r.UsableFirst, _ = BigIntToIP(new(big.Int).Add(nVal, big.NewInt(1)), 32)
		r.UsableLast, _ = BigIntToIP(new(big.Int).Sub(last, big.NewInt(1)), 32)
	}
	return r, nil
}

// BinaryView devuelve la representación binaria de 32 bits agrupada en
// octetos separados por puntos, con un separador "|" entre la parte de red
// (primeros bits) y la de host. El '|' se inserta inmediatamente antes del
// primer bit de host; cuando el prefijo no cae en frontera de octeto, los
// grupos de ocho se recalculan alrededor del separador para que cada lado
// siga mostrando sus bits alineados. Ejemplo (/24):
// "11000000.10101000.00000001|00001010". Para /32 no hay parte de host y
// no se añade '|'.
func BinaryView(addr netip.Addr, prefix int) string {
	b := addr.AsSlice()
	if len(b) != 4 {
		// Dirección fuera de la familia IPv4: se muestra en binario por
		// octetos sin separador de red/host.
		return group8(strings.Join(octetBits(b), "."))
	}
	groups := octetBits(b)
	if prefix <= 0 || prefix >= 32 {
		return strings.Join(groups, ".") // /0 y /32: sin separador interno
	}
	// Vista binaria continua (sin puntos): el prefijo son los primeros
	// `prefix` bits. Los grupos de ocho bits se recalculan alrededor del
	// separador '|': la parte de red se agrupa alineada desde su primer bit
	// y la parte de host se agrupa alineada desde su último bit hacia atrás.
	//
	//	/24 -> "11000000.10101000.00000001|00001010"
	//	/20 -> "11000000.10101000.0000|0001.00001010"
	full := strings.Join(groups, "")
	network, host := full[:prefix], full[prefix:]
	var parts []string
	for i := 0; i < len(network); i += 8 {
		end := i + 8
		if end > len(network) {
			end = len(network)
		}
		parts = append(parts, network[i:end])
	}
	net := strings.Join(parts, ".")
	parts = parts[:0]
	for i := len(host); i > 0; i -= 8 {
		start := i - 8
		if start < 0 {
			start = 0
		}
		parts = append(parts, host[start:i])
	}
	// parts quedó en orden inverso (se recorrió de derecha a izquierda).
	for l, r := 0, len(parts)-1; l < r; l, r = l+1, r-1 {
		parts[l], parts[r] = parts[r], parts[l]
	}
	return net + "|" + strings.Join(parts, ".")
}

// octetBits devuelve cada byte de b como cadena de 8 bits.
func octetBits(b []byte) []string {
	out := make([]string, 0, len(b))
	for _, o := range b {
		out = append(out, fmt.Sprintf("%08b", o))
	}
	return out
}

// group8 agrupa una cadena de bits en bloques de 8 separados por '.'.
func group8(bits string) string {
	var out strings.Builder
	for i := 0; i < len(bits); i++ {
		if i > 0 && i%8 == 0 {
			out.WriteByte('.')
		}
		out.WriteByte(bits[i])
	}
	return out.String()
}
