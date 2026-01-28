package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
	"crypto/ecdsa"
	"crypto/elliptic"
)

/*
/
extKeyExgHandler 密钥交换
*/
func (m *MMTLS) extKeyExgHandler(pack *GuBuffer.GuUnPacket) {
	pack.Skip(15)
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
		m.hkdfExpand("handshake key expansion", m.handshakeHasher),
	)
	if err != nil {
		return
	}

	m.trafficKey = trafficKey
}
