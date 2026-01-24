package mmtls

import "GuMiniChat/utils/GuBuffer"

const (
	TCP_NoopRequest = 0x06
	NoopSeq         = 0xFFFFFFFF
)

func (m *MMTLS) ClientNoop() []byte {
	return m.clientAppPacketBuild(
		TCP_NoopRequest,
		NoopSeq,
		func(pack *GuBuffer.GuPacket) {},
	)
}
