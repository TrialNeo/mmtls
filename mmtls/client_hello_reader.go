package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
	"sync/atomic"
)

//goland:noinspection ALL
func (m *MMTLS) ReadClientHello(bin []byte) {

	step := uint8(0)
	pack := GuBuffer.NewGuUnPacket(bin)

	for pack.GetLen() > 0 {
		pack.Skip(1) //magic
		pack.Skip(2) //mmtlsVer
		buffer := pack.GetToken()
		switch step {
		case 0:
			m.handshakeHasher.Write(buffer)
			GuBuffer.NewGuUnPacketFun(buffer, func(buf *GuBuffer.GuUnPacket) {
				buf.Skip(4)
				buf.Skip(1)  //cmd
				buf.Skip(2)  //protocolVer
				buf.Skip(2)  //cipSuits
				buf.Skip(32) //randombytes32
				m.extKeyExgHandler(buf)
			})

		case 1:
			buffer = aesGcmDecrypt(magicHandshake,
				m.trafficKey,
				atomic.LoadUint32(m.serverSeqNum),
				buffer,
				uint16(len(buffer)),
			)
			GuBuffer.NewGuUnPacketFun(buffer, func(buf *GuBuffer.GuUnPacket) {
				m.extEcdsaSigHandler(GuBuffer.NewGuUnPacket(buf.GetTokenForU32Len()))
			})
			m.handshakeHasher.Write(buffer)
		case 2:
			buffer = aesGcmDecrypt(magicHandshake,
				m.trafficKey,
				atomic.LoadUint32(m.serverSeqNum),
				buffer,
				uint16(len(buffer)),
			)
			GuBuffer.NewGuUnPacketFun(buffer, func(buf *GuBuffer.GuUnPacket) {
				m.extNewSessionTicketHandler(GuBuffer.NewGuUnPacket(buf.GetTokenForU32Len()))
			})
			m.handshakeHasher.Write(buffer)
		case 3:
			buffer = aesGcmDecrypt(magicHandshake,
				m.trafficKey,
				atomic.LoadUint32(m.serverSeqNum),
				buffer,
				uint16(len(buffer)),
			)
			GuBuffer.NewGuUnPacketFun(buffer, func(buf *GuBuffer.GuUnPacket) {
				m.extSfHandler(GuBuffer.NewGuUnPacket(buf.GetTokenForU32Len()))
			})
		}

		step++
		m.serverSeqIota()
	}

}
