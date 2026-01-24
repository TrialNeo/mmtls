package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
	"fmt"
	"sync/atomic"
)

var hashCount = 0

//goland:noinspection ALL
func (m *MMTLS) ReadClientHello(bin []byte) {
	pack := GuBuffer.NewGuUnPacket(bin)
	for pack.GetLen() > 0 {
		fmt.Println("hash1", m.handshakeHasher.Sum(nil))
		pack.Skip(1)                    //magic
		pack.Skip(2)                    //mmtlsVer
		length := int(pack.GetUint16()) //length
		buffer := pack.GetBin(length)
		if m.hasRecord {
			buffer = aesGcmDecrypt(magicHandshake, m.trafficKey, atomic.LoadUint32(m.serverSeqNum), buffer, uint16(len(buffer)))
		}
		hashCount++
		if hashCount < 4 {
			fmt.Printf("record.data\n%X\n", buffer)
			m.handshakeHasher.Write(buffer)
		}
		if !m.hasRecord {
			GuBuffer.NewGuUnPacketFun(buffer, func(buf *GuBuffer.GuUnPacket) {
				buf.Skip(4)
				buf.Skip(1)  //cmd
				buf.Skip(2)  //protocolVer
				buf.Skip(2)  //cipSuits
				buf.Skip(32) //randombytes32
				length := int(buf.GetUint32())
				m.readExtension(buf.GetBin(length))
				m.hasRecord = true
			})
		} else {
			GuBuffer.NewGuUnPacketFun(buffer, func(buf *GuBuffer.GuUnPacket) {
				length := int(buf.GetUint32())
				m.readExtension(buf.GetBin(length))
			})
		}
		m.serverSeqIota()

	}

}
