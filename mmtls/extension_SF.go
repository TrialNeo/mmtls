package mmtls

import "GuMiniChat/utils/GuBuffer"

func (m *MMTLS) extSfHandler(pack *GuBuffer.GuUnPacket) {
	pack.Skip(1)
	m.sf = pack.GetToken()
}
