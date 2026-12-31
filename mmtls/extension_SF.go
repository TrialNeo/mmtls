package mmtls

import (
	"crypto/hmac"
	"errors"
	"fmt"
)

// extSfHandler verifies the server's Finished MAC, builds this client's
// Finished record, and derives the application traffic keys. The server
// Finished message itself is deliberately not appended to the transcript.
func (m *MMTLS) extSfHandler(rec record) error {
	if m.state != stateServerTickets {
		return errors.New("mmtls: unexpected Finished state")
	}
	if rec.typ != magicHandshake {
		return errors.New("mmtls: expected Finished record")
	}
	if m.serverSeq != 3 {
		return errors.New("mmtls: unexpected Finished record sequence")
	}
	plain, err := openRecord(rec, m.trafficKey.serverKey, m.trafficKey.serverNonce, m.serverSeq)
	if err != nil {
		return fmt.Errorf("mmtls: finished record authentication failed: %w", err)
	}
	finish, err := signedPayload(plain, handshakeTypeFinished)
	if err != nil {
		return err
	}
	transcriptHash := m.transcriptHash()

	serverKey, err := expandLabel(m.connectKey, "server finished", nil, 32)
	if err != nil {
		return err
	}
	expected := hmacSHA256(serverKey, transcriptHash)
	zeroBytes(serverKey)
	if !hmac.Equal(finish, expected) {
		return errors.New("mmtls: server Finished verification failed")
	}

	if m.clientSeq != 1 {
		return errors.New("mmtls: unexpected client sequence before Finished")
	}
	clientKey, err := expandLabel(m.connectKey, "client finished", nil, 32)
	if err != nil {
		return err
	}
	clientFinish := hmacSHA256(clientKey, transcriptHash)
	zeroBytes(clientKey)
	payload, err := clientFinishPayload(clientFinish)
	zeroBytes(clientFinish)
	if err != nil {
		return err
	}
	finishWire, err := sealRecord(magicHandshake, payload, m.trafficKey.clientKey, m.trafficKey.clientNonce, m.clientSeq)
	if err != nil {
		return err
	}

	expanded, err := expandLabel(m.connectKey, "expanded secret", transcriptHash, 32)
	if err != nil {
		return err
	}
	appKey, err := deriveTrafficKeys(expanded, "application data key expansion", m.transcript)
	zeroBytes(expanded)
	if err != nil {
		return err
	}

	m.appKey = appKey
	m.pendingClientFinish = finishWire
	m.serverFinished = cloneBytes(finish)
	m.serverSeq++
	m.state = stateServerFinished
	return nil
}
