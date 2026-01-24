package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
	"fmt"
)

type (
	extensionType    uint8
	extensionHandler func(*GuBuffer.GuUnPacket)
)

const (
	extNewSessionTicket     = 0x04
	extensionEcdsaSignature = 0x0F
	extensionKeyExchange    = 0x02
	extSF                   = 0x14
)

func (m *MMTLS) extReg() {
	if m.extensionReader == nil {
		m.extensionReader = make(map[extensionType]extensionHandler)
	}
	m.extensionReader[extensionKeyExchange] = m.extKeyExgHandler
	m.extensionReader[extensionEcdsaSignature] = m.extEcdsaSigHandler
	m.extensionReader[extNewSessionTicket] = m.extNewSessionTicketHandler
	m.extensionReader[extSF] = m.extSfHandler
}

func (m *MMTLS) readExtension(buf []byte) {
	fmt.Printf("read Raw = %X\n", buf)
	GuBuffer.NewGuUnPacketFun(buf, func(pack *GuBuffer.GuUnPacket) {
		extType := extensionType(pack.GetUint8())
		fmt.Printf("extensionType = %X\ndata=%s\n", int(extType), pack.GetAllHexTmp())
		handler := m.extensionReader[extType]
		if handler == nil {
			return
		}
		handler(pack)
	})

	//GuBuffer.NewGuUnPacketFun(buf, func(pack *GuBuffer.GuUnPacket) {
	//	cipherSuitesCount := int(pack.GetUint8())
	//	for i := 0; i < cipherSuitesCount; i++ {
	//		size := int(pack.GetUint32())
	//		//readEcdsaExtension
	//		buffer := pack.GetBin(size)
	//		GuBuffer.NewGuUnPacketFun(buffer, func(pack *GuBuffer.GuUnPacket) {
	//			extType := extensionType(pack.GetUint16())
	//			fmt.Printf("extensionType = %X\ndata=%s\n", int(extType), pack.GetAllHexTmp())
	//			handler := m.extensionReader[extType]
	//			if handler == nil {
	//				return
	//			}
	//			handler(pack)
	//		})
	//	}
	//})
}
