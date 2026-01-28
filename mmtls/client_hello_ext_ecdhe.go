package mmtls

import (
	util "GuMiniChat/utils"
	"GuMiniChat/utils/GuBuffer"
	"crypto/tls"
	"time"
)

func (m *MMTLS) ecdheHello() GuBuffer.GuPackFun {
	return func(buf *GuBuffer.GuPacket) {
		cipherSuites := []uint16{tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256}
		buf.SetUint8(clientHello).
			SetUint16(protocolVer).
			SetUint8(uint8(len(cipherSuites)))
		for _, cipherSuite := range cipherSuites {
			buf.SetUint16(cipherSuite)
		}
		buf.SetBytes(util.GenerateRandom(32)).
			SetUint32(uint32(time.Now().Unix())). //timestamp
			SetTokenInt32Len(GuBuffer.NewGuPacketFun(func(pack *GuBuffer.GuPacket) {
				pack.SetUint8(1).
					SetTokenInt32Len(m.ecdsaExtensionBuild())
			}))

	}
}
