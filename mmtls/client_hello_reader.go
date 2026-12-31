package mmtls

import (
	"errors"
	"fmt"
)

// ReadClientHello consumes the complete server handshake flight
// (ServerHello, Signature, Tickets, ServerFinished) in one byte slice.
// Dial uses consumeServerHandshakeRecord so records can arrive one at a time
// from any stream.
func (m *MMTLS) ReadClientHello(bin []byte) error {
	records, err := parseAllRecords(bin)
	if err != nil {
		return err
	}
	if len(records) == 0 {
		return errors.New("mmtls: empty server handshake")
	}
	for _, rec := range records {
		if err := m.consumeServerHandshakeRecord(rec); err != nil {
			return err
		}
	}
	if m.state != stateServerFinished {
		return errors.New("mmtls: incomplete server handshake")
	}
	return nil
}

func (m *MMTLS) consumeServerHandshakeRecord(rec record) error {
	var err error
	switch m.state {
	case stateHelloSent:
		err = m.extKeyExgHandler(rec)
	case stateServerHello:
		err = m.extEcdsaSigHandler(rec)
	case stateServerSignature:
		err = m.extNewSessionTicketHandler(rec)
	case stateServerTickets:
		err = m.extSfHandler(rec)
	default:
		return fmt.Errorf("mmtls: unexpected server handshake record in state %d", m.state)
	}
	if err != nil {
		return fmt.Errorf("mmtls: server handshake: %w", err)
	}
	return nil
}
