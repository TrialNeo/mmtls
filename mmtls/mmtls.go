package mmtls

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"hash"
	"sync/atomic"
)

type MMTLS struct {
	privateKey      *ecdsa.PrivateKey
	verifyEcdh      *ecdsa.PrivateKey
	serverPublicKey *ecdsa.PublicKey

	trafficKey     *trafficKeyPair
	appKey         *trafficKeyPair
	ecdsaSignature []byte
	connectKey     []byte
	sf             []byte
	SessionTickets []sessionTicket

	handshakeHasher hash.Hash

	serverSeqNum *uint32
	clientSeqNum *uint32

	hasRecord bool

	extensionReader map[extensionType]extensionHandler
}
type trafficKeyPair struct {
	clientKey   []byte
	serverKey   []byte
	clientNonce []byte
	serverNonce []byte
}

func NewMMTLS() *MMTLS {
	m := &MMTLS{
		serverSeqNum:    new(uint32),
		clientSeqNum:    new(uint32),
		handshakeHasher: sha256.New(),
	}
	m.extReg()
	return m
}

func (m *MMTLS) serverSeqIota() {
	atomic.AddUint32(m.serverSeqNum, 1)
}

func (m *MMTLS) serverSeqLoad() uint32 {
	return atomic.LoadUint32(m.serverSeqNum)
}

func (m *MMTLS) clientSeqIota() {
	atomic.AddUint32(m.clientSeqNum, 1)
}
func (m *MMTLS) clientSeqLoad() uint32 {
	return atomic.LoadUint32(m.clientSeqNum)
}
