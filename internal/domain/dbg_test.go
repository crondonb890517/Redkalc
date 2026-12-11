package domain

import (
	"fmt"
	"math/big"
	"testing"
)

func TestDbgA(t *testing.T) {
	x := new(big.Int).Lsh(big.NewInt(1), 80)
	x.Sub(x, big.NewInt(1))
	fmt.Printf("2^80-1 bytes (%d): %x\n", len(x.Bytes()), x.Bytes())
}
