package leap

import "math/big"

func IsLeap(year *big.Int) bool {
	if year == nil {
		panic("nil year")
	}
	var rem big.Int
	if rem.Mod(year, big.NewInt(4)).Sign() != 0 {
		return false
	}
	if rem.Mod(year, big.NewInt(100)).Sign() != 0 {
		return true
	}
	return rem.Mod(year, big.NewInt(400)).Sign() == 0
}
