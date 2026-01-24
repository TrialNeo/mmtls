package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
)

/*
/
extKeyExgHandler 用于处理0x11的情况
*/
func (m *MMTLS) extKeyExgHandler(pack *GuBuffer.GuUnPacket) {
	pack.Skip(10)
	ecPoint := pack.GetToken()
	x, y := elliptic.Unmarshal(curve, ecPoint)
	m.serverPublicKey = &ecdsa.PublicKey{
		Curve: curve,
		X:     x,
		Y:     y,
	}
	m.connectKey = m.computeEphemeralSecret(
		m.serverPublicKey.X,
		m.serverPublicKey.Y,
		m.privateKey.D,
	)
	trafficKey, err := m.computeTrafficKey(
		m.connectKey,
		m.hkdfExpand("handshake key expansion", m.handshakeHasher))
	if err != nil {
		return
	}
	fmt.Println("hash extKeyExgHandler", m.handshakeHasher.Sum(nil))

	m.trafficKey = trafficKey
}
