package mmtls

import "errors"

// ClientNoop returns one encrypted application record carrying the empty
// long-link NOOP command (6, sequence 0xFFFFFFFF) that completes the handshake.
func (m *MMTLS) ClientNoop() ([]byte, error) {
	if m.state != stateClientFinished {
		return nil, errors.New("mmtls: client Finished has not been produced")
	}
	return m.sealApplication(noopCommand, noopSequence, nil)
}

// verifyNoopReply checks the server's encrypted reply to ClientNoop and moves
// the session to the established state. The reply is command 1_000_000_006,
// sequence 0xFFFFFFFF and an empty payload.
func (m *MMTLS) verifyNoopReply(rec record) error {
	if m.state != stateClientFinished {
		return errors.New("mmtls: unexpected NOOP reply state")
	}
	if rec.typ != magicRecord {
		return errors.New("mmtls: expected NOOP reply record")
	}
	if m.serverSeq != 4 {
		return errors.New("mmtls: unexpected NOOP reply sequence")
	}
	plain, err := openRecord(rec, m.appKey.serverKey, m.appKey.serverNonce, m.serverSeq)
	if err != nil {
		return err
	}
	packet, err := UnpackLonglink(plain)
	if err != nil {
		return err
	}
	if packet.Command != noopReplyCommand || packet.Sequence != noopSequence || len(packet.Payload) != 0 {
		return errors.New("mmtls: unexpected NOOP reply")
	}
	m.serverSeq++
	m.state = stateEstablished
	return nil
}
