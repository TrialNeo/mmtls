package mmtls

import (
	"errors"
)

// ClientHello generates two fresh ephemeral ECDH keys and returns one complete
// plaintext handshake record. Calling it starts a new handshake only.
func (m *MMTLS) ClientHello() ([]byte, error) {
	if m.state != stateInit {
		return nil, errors.New("mmtls: handshake already started")
	}
	for i := range m.privateKeys {
		key, err := generateECDHKey()
		if err != nil {
			m.wipe()
			return nil, err
		}
		m.privateKeys[i] = key
	}
	hello, err := m.ecdheHello()
	if err != nil {
		m.wipe()
		return nil, err
	}
	wire, err := frameRecord(magicHandshake, hello)
	if err != nil {
		m.wipe()
		return nil, err
	}
	m.hello = hello
	m.transcript = append(m.transcript, hello...)
	// Record 0 is the plaintext hello; encrypted client handshake records start at 1.
	m.clientSeq = 1
	m.state = stateHelloSent
	return wire, nil
}
