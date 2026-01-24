package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
	"fmt"
)

func (m *MMTLS) clientAppPacketBuild(dataType uint32, seq uint32, fun GuBuffer.GuPackFun) []byte {
	raw := GuBuffer.NewGuPacketFun(fun)
	bin := GuBuffer.NewGuPacketFun(func(pack *GuBuffer.GuPacket) {
		pack.SetUint32(uint32(len(raw) + 16)).
			SetUint16(16).
			SetUint16(1).
			SetUint32(dataType).
			SetUint32(seq).
			SetBytes(raw)
	})
	fmt.Println("appKey2", m.appKey)
	fmt.Println("m.clientSeqLoad()", m.clientSeqLoad())
	bin = aesGcmEncrypt(m.appKey, m.clientSeqLoad(), magicRecord, bin)
	m.clientSeqIota()

	return GuBuffer.NewGuPacketFun(func(pack *GuBuffer.GuPacket) {
		pack.SetUint8(magicRecord).
			SetUint16(MMTLSVer).
			SetToken(bin)
	})
}
