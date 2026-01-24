package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
	"crypto/elliptic"
)

func (m *MMTLS) pskExtensionBuild() []byte {
	sessionTicket := sessionTicket{
		ticketType:     0,
		ticketLifeTime: 0,
		ticketAgeAdd:   nil,
		reversed:       0,
		nonce:          nil,
		ticket:         nil,
	}
	return GuBuffer.NewGuPacketFun(func(pack *GuBuffer.GuPacket) {
		pack.SetBytes([]byte{0x00, 0x0F, 0x01}) //PSK Identity
		pack.SetTokenInt32Len(GuBuffer.NewGuPacketFun(func(pack *GuBuffer.GuPacket) {
			pack.SetUint8(sessionTicket.ticketType).
				SetUint32(sessionTicket.ticketLifeTime).
				SetBytes(sessionTicket.ticketAgeAdd).
				SetUint16(uint16(sessionTicket.reversed)).
				SetToken(sessionTicket.nonce).
				SetToken(sessionTicket.ticket)
		}))
	})
}

func (m *MMTLS) ecdsaExtensionBuild() []byte {
	pubPart := GuBuffer.NewGuPacketFun(func(pack *GuBuffer.GuPacket) {
		pack.SetUint32(0x5).
			SetToken(elliptic.Marshal(
				m.privateKey.PublicKey.Curve,
				m.privateKey.PublicKey.X,
				m.privateKey.PublicKey.Y,
			))
	})
	vefPart := GuBuffer.NewGuPacketFun(func(pack *GuBuffer.GuPacket) {
		pack.SetUint32(0x6).
			SetToken(elliptic.Marshal(
				m.verifyEcdh.PublicKey.Curve,
				m.verifyEcdh.PublicKey.X,
				m.verifyEcdh.PublicKey.Y,
			))
	})
	return GuBuffer.NewGuPacketFun(func(pack *GuBuffer.GuPacket) {
		pack.SetBytes([]byte{0x00, 0x10, 0x02}) //PSK Identity
		pack.SetBytes(GuBuffer.NewGuPacketFun(func(pack *GuBuffer.GuPacket) {
			pack.SetTokenInt32Len(pubPart).
				SetTokenInt32Len(vefPart).
				SetUint8(0).
				SetUint32(a1_RTT_PSK).
				SetUint32(a1_RTT_ECDH).
				SetUint32(a0_RTT_PSK)
		}))
	})
}
