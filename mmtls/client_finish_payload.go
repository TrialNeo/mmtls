package mmtls

import "GuMiniChat/utils/GuBuffer"

func (m *MMTLS) clientFinishPayload(clientKey []byte) GuBuffer.GuPackFun {
	return func(buf *GuBuffer.GuPacket) {
		buf.SetUint8(0x14)
		buf.SetToken(clientKey)
	}
}
