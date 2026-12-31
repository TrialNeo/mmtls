package mmtls

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"errors"
	"fmt"
)

// extEcdsaSigHandler authenticates the server's ECDSA signature record. The
// pin is chosen by the certificate version announced in ServerHello, and the
// signed digest covers the whole transcript received so far (ClientHello,
// ServerHello and this signature record's plaintext once verified).
func (m *MMTLS) extEcdsaSigHandler(rec record) error {
	if m.state != stateServerHello {
		return errors.New("mmtls: unexpected signature state")
	}
	if rec.typ != magicHandshake {
		return errors.New("mmtls: expected signature record")
	}
	if m.serverSeq != 1 {
		return errors.New("mmtls: unexpected signature record sequence")
	}
	plain, err := openRecord(rec, m.trafficKey.serverKey, m.trafficKey.serverNonce, m.serverSeq)
	if err != nil {
		return fmt.Errorf("mmtls: signature record authentication failed: %w", err)
	}
	signature, err := signedPayload(plain, handshakeTypeSignature)
	if err != nil {
		return err
	}
	pin, err := m.pinFor(m.certVersion)
	if err != nil {
		return err
	}
	// The native profile signs SHA-256(transcript) as a message, which ECDSA
	// then hashes again. Go's VerifyASN1 takes the final 32-byte digest.
	transcriptHash := m.transcriptHash()
	digest := sha256.Sum256(transcriptHash)
	if !ecdsa.VerifyASN1(pin, digest[:], signature) {
		return errors.New("mmtls: pinned server signature verification failed")
	}
	m.ecdsaSignature = cloneBytes(signature)
	m.transcript = append(m.transcript, plain...)
	m.serverSeq++
	m.state = stateServerSignature
	return nil
}
