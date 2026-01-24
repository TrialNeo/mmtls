package mmtls

const (
	protocolVer            = uint16(0x04F1)
	MMTLSVer               = uint16(0xF104)
	TLS_PSK_CBC_128_SHA256 = uint16(0xA8)
	a1_RTT_PSK             = uint32(2)
	a1_RTT_ECDH            = uint32(3)
	a0_RTT_PSK             = uint32(4)
)

var (
	magicHandshake = uint8(0x16)
	magicRecord    = uint8(0x17)
	magicSystem    = uint8(0x19)
)
