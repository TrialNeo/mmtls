package mmtls

import "GuMiniChat/utils/GuBuffer"

func (m *MMTLS) extSfHandler(pack *GuBuffer.GuUnPacket) {
	m.sf = pack.GetToken()
}
