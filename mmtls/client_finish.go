package mmtls

import "errors"

// ClientFinish returns the encrypted client Finished record prepared after the
// server's flight was verified. The caller submits it once and then uses
// ClientNoop or a Session for application traffic.
func (m *MMTLS) ClientFinish() ([]byte, error) {
	if m.state != stateServerFinished || m.pendingClientFinish == nil {
		return nil, errors.New("mmtls: server handshake is not complete")
	}
	wire := m.pendingClientFinish
	m.pendingClientFinish = nil
	// Record sequence 1 was reserved for this message when it was sealed.
	m.clientSeq = 2
	m.state = stateClientFinished
	return wire, nil
}
