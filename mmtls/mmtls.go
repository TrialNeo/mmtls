package mmtls

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
)

type handshakeState uint8

const (
	stateInit handshakeState = iota
	stateHelloSent
	stateServerHello
	stateServerSignature
	stateServerTickets
	stateServerFinished
	stateClientFinished
	stateEstablished
)

// MMTLS owns one long-link handshake and the traffic keys derived from it.
// ClientHello/ReadClientHello/ClientFinish/ClientNoop keep the original
// step-by-step API; Dial drives the same steps over a net.Conn and returns a
// Session for continuous application traffic.
type MMTLS struct {
	privateKeys [ecdhKeyCount]*ecdh.PrivateKey
	hello       []byte

	trafficKey *trafficKeyPair
	appKey     *trafficKeyPair

	// transcript is the running handshake transcript. Only SHA-256 digests of
	// it are given to HKDF, HMAC and ECDSA verification.
	transcript []byte
	connectKey []byte

	accessPSK []byte
	// SessionTickets is the ticket list from the long-link handshake. The
	// first ticket and accessPSK form the ShortSession.
	SessionTickets []Ticket
	certRegion     uint32
	certVersion    uint32
	selectedKeyID  uint32

	ecdsaSignature      []byte
	serverFinished      []byte
	pendingClientFinish []byte

	clientSeq uint64
	serverSeq uint64
	state     handshakeState

	// pins overrides the embedded public pins in tests only. Production
	// handshakes leave it nil and always use pinnedPublicKey.
	pins map[uint32]*ecdsa.PublicKey
}

func NewMMTLS() *MMTLS {
	return &MMTLS{}
}

func (m *MMTLS) transcriptHash() []byte {
	sum := sha256.Sum256(m.transcript)
	return sum[:]
}

func (m *MMTLS) pinFor(version uint32) (*ecdsa.PublicKey, error) {
	if m.pins != nil {
		if pin, ok := m.pins[version]; ok {
			return pin, nil
		}
	}
	return pinnedPublicKey(version)
}

// ShortSession returns a copy of the resumption material issued by the
// long-link handshake. The caller may keep it after this MMTLS is wiped.
func (m *MMTLS) ShortSession() (ShortSession, error) {
	if m.accessPSK == nil || len(m.SessionTickets) == 0 || m.state < stateServerFinished {
		return ShortSession{}, errors.New("mmtls: short-link session is not available yet")
	}
	return ShortSession{AccessPSK: cloneBytes(m.accessPSK), Ticket: m.SessionTickets[0].clone()}, nil
}

// CertificateRegion reports the certificate region selected by the server.
func (m *MMTLS) CertificateRegion() uint32 {
	return m.certRegion
}

// CertificateVersion reports the certificate pin version selected by the server.
func (m *MMTLS) CertificateVersion() uint32 {
	return m.certVersion
}

// wipe clears secret state owned by this handshake. Go's garbage collector
// gives no general zeroization guarantee; this is the best-effort equivalent
// of the Rust Drop implementations for the owned slices.
func (m *MMTLS) wipe() {
	for i := range m.privateKeys {
		m.privateKeys[i] = nil
	}
	zeroBytes(m.hello)
	m.hello = nil
	m.trafficKey.wipe()
	m.trafficKey = nil
	m.appKey.wipe()
	m.appKey = nil
	zeroBytes(m.transcript)
	m.transcript = nil
	zeroBytes(m.connectKey)
	m.connectKey = nil
	zeroBytes(m.accessPSK)
	m.accessPSK = nil
	for i := range m.SessionTickets {
		m.SessionTickets[i].wipe()
	}
	m.SessionTickets = nil
	zeroBytes(m.ecdsaSignature)
	m.ecdsaSignature = nil
	zeroBytes(m.serverFinished)
	m.serverFinished = nil
	zeroBytes(m.pendingClientFinish)
	m.pendingClientFinish = nil
	m.clientSeq = 0
	m.serverSeq = 0
	m.state = stateInit
}
