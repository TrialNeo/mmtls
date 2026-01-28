package mmtls

import (
	util "GuMiniChat/utils"
	"GuMiniChat/utils/GuBuffer"
	"fmt"
)

/*
extEcdsaSigHandler 直接读就是了

	00 46
	30 44 02 20 5D FD A3 7C 8C CB 05 9A 48 33 F5 C1 3A 7A FF E4 B4 09 47 65 BA 35 4A 8A 4D BC AF 55 04 5F A0 F3 02 20 42 50 F5 4B 15 5A B7 7E 1D 4E
	43 13 7C A3 BF E3 63 5B 25 08 0B 4C EE 75 D6 8A C8 DD 77 A1 A3 7F
*/
func (m *MMTLS) extEcdsaSigHandler(pack *GuBuffer.GuUnPacket) {
	pack.Skip(1)
	m.ecdsaSignature = pack.GetToken()
	fmt.Println(util.BinToHex2(&m.ecdsaSignature))
	if !m.verifyEcdsa(m.ecdsaSignature) {
		panic("verify signature failed")
	}
}
