package mmtls

import (
	"time"

	"GuMiniChat/utils/GuBuffer"
)

// ecdheHello builds the ClientHello body (already length-prefixed) offering two
// fresh P-256 key shares. The hello version is little-endian, unlike the
// big-endian version in record headers.
func (m *MMTLS) ecdheHello() ([]byte, error) {
	extension, err := m.ecdheExtensionBuild()
	if err != nil {
		return nil, err
	}
	random, err := randomBytes(32)
	if err != nil {
		return nil, err
	}
	now := uint32(time.Now().Unix())
	inner := GuBuffer.NewGuPacketFun(func(buf *GuBuffer.GuPacket) {
		buf.SetUint8(handshakeTypeClientHello).
			SetUint16LE(clientHelloVersion).
			SetUint8(1).
			SetUint16(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256).
			SetBytes(random).
			SetUint32(now).
			SetTokenInt32Len(GuBuffer.NewGuPacketFun(func(pack *GuBuffer.GuPacket) {
				pack.SetUint8(1).
					SetTokenInt32Len(extension)
			}))
	})
	return section(inner), nil
}
