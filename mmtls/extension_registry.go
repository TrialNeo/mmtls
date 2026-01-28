package mmtls

import (
	"GuMiniChat/utils/GuBuffer"
)

type (
	extensionType    uint8
	extensionHandler func(*GuBuffer.GuUnPacket)
)
