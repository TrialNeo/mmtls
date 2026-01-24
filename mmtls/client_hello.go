package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
	"fmt"
)

const (
	clientHello = uint8(0x01)
)

func (m *MMTLS) ClientHello() []byte {
	err := m.genKeyPairs()
	if err != nil {
		return nil
	}
	payloadData := GuBuffer.NewGuPacketFun(func(buf *GuBuffer.GuPacket) {
		data := GuBuffer.NewGuPacketFun(m.ecdheHello())
		buf.SetUint32(uint32(len(data))).
			SetBytes(data)
	})
	fmt.Printf("record.data.sender\n%X\n", payloadData)
	m.handshakeHasher.Write(payloadData)
	m.clientSeqIota()

	return GuBuffer.NewGuPacketFun(func(buf *GuBuffer.GuPacket) {
		buf.SetUint8(magicHandshake).
			SetUint16(MMTLSVer).
			SetToken(payloadData)
	})

}
