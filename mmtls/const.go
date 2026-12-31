package mmtls

import "time"

const (
	// MMTLSVer is written big-endian in every MMTLS record header.
	MMTLSVer = uint16(0xF104)
	// clientHelloVersion is written little-endian inside ClientHello and
	// ServerHello, matching the native Linux profile.
	clientHelloVersion = uint16(0xF104)

	TLS_PSK_CBC_128_SHA256                  = uint16(0xA8)
	TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 = uint16(0xC02B)

	// MaxMessageBytes is the largest accepted plaintext business message.
	MaxMessageBytes = 16 * 1024 * 1024

	// maxRecordPlaintext is the largest plaintext that fits one MMTLS record
	// after the 16-byte AES-GCM tag and the 5-byte record header are counted.
	maxRecordPlaintext = 65535 - 16
	// maxLonglinkPayload is the largest payload of a single-record application frame.
	maxLonglinkPayload = maxRecordPlaintext - 16
	// maxFragmentedPayload bounds SendFragmentedApplication. It covers the
	// 128 KiB long-link sticker chunks used by the native client.
	maxFragmentedPayload = 144 * 1024
	// maxPendingRecordBytes allows at most one incomplete record to wait for more bytes.
	maxPendingRecordBytes = 131080

	defaultTimeout       = 30 * time.Second
	maxTimeout           = 120 * time.Second
	defaultReceiveBudget = MaxMessageBytes
)

const (
	handshakeTypeClientHello             = uint8(0x01)
	handshakeTypeServerHello             = uint8(0x02)
	handshakeTypeNewSessionTicket        = uint8(0x04)
	handshakeTypeSignature               = uint8(0x0F)
	handshakeTypeFinished                = uint8(0x14)
	extensionKeyExchange                 = uint16(0x11)
	extensionCertificateSelection        = uint16(0x13)
	extensionClientECDHE                 = uint16(0x10)
	extensionClientPSK                   = uint16(0x0F)
	extensionShortTimestamp              = uint16(0x12)
	firstECDHKeyID                       = uint32(5)
	ecdhKeyCount                         = 2
	noopCommand                   uint32 = 0x06
	noopSequence                  uint32 = 0xFFFFFFFF
	// replyOffset is added by the server to the command of its reply.
	replyOffset      uint32 = 1_000_000_000
	noopReplyCommand        = replyOffset + noopCommand
)

var (
	magicAlert     = uint8(0x15)
	magicHandshake = uint8(0x16)
	magicRecord    = uint8(0x17)
	magicSystem    = uint8(0x19)
)

// versionLE is the two-byte hello version as observed on the wire.
func versionLE() []byte {
	return []byte{byte(clientHelloVersion & 0xFF), byte((clientHelloVersion >> 8) & 0xFF)}
}
