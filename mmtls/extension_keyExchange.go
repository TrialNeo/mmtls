package mmtls

import (
	"bytes"
	"crypto/ecdh"
	"errors"
	"fmt"
)

type serverHello struct {
	keyID   uint32
	point   []byte
	region  uint32
	version uint32
}

// parseServerHello validates the selected ECDH key id, certificate region and
// version in a ServerHello body. Unknown extensions are skipped; duplicates
// and malformed points are rejected.
func parseServerHello(body []byte) (serverHello, error) {
	var hello serverHello
	top := newCursor(body)
	inner, err := top.sized(4)
	if err != nil {
		return hello, err
	}
	if err := top.end(); err != nil {
		return hello, err
	}
	c := newCursor(inner)
	kind, err := c.uint(1)
	if err != nil || kind != uint64(handshakeTypeServerHello) {
		return hello, errors.New("mmtls: unsupported ServerHello")
	}
	version, err := c.take(2)
	if err != nil || !bytes.Equal(version, versionLE()) {
		return hello, errors.New("mmtls: unsupported ServerHello version")
	}
	cipherSuite, err := c.uint(2)
	if err != nil || cipherSuite != uint64(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) {
		return hello, errors.New("mmtls: unsupported ServerHello cipher")
	}
	if _, err := c.take(32); err != nil {
		return hello, err
	}
	extensions, err := c.sized(4)
	if err != nil {
		return hello, err
	}
	if err := c.end(); err != nil {
		return hello, err
	}

	e := newCursor(extensions)
	count, err := e.uint(1)
	if err != nil {
		return hello, err
	}
	seen := make(map[uint16]bool)
	var haveShare, haveCert bool
	for i := uint64(0); i < count; i++ {
		data, err := e.sized(4)
		if err != nil {
			return hello, err
		}
		x := newCursor(data)
		extKind, err := x.uint(2)
		if err != nil {
			return hello, err
		}
		kind16 := uint16(extKind)
		if seen[kind16] {
			return hello, errors.New("mmtls: duplicate ServerHello extension")
		}
		seen[kind16] = true
		switch kind16 {
		case extensionKeyExchange:
			id, err := x.uint(4)
			if err != nil {
				return hello, err
			}
			point, err := x.sized(2)
			if err != nil {
				return hello, err
			}
			if len(point) != 65 || point[0] != 4 {
				return hello, errors.New("mmtls: invalid ECDH point")
			}
			if err := x.end(); err != nil {
				return hello, err
			}
			hello.keyID = uint32(id)
			hello.point = cloneBytes(point)
			haveShare = true
		case extensionCertificateSelection:
			region, err := x.uint(4)
			if err != nil {
				return hello, err
			}
			certVersion, err := x.uint(4)
			if err != nil {
				return hello, err
			}
			if err := x.end(); err != nil {
				return hello, err
			}
			hello.region = uint32(region)
			hello.version = uint32(certVersion)
			haveCert = true
		}
	}
	if err := e.end(); err != nil {
		return hello, err
	}
	if !haveShare {
		return hello, errors.New("mmtls: missing ECDH selection")
	}
	if !haveCert {
		return hello, errors.New("mmtls: missing certificate selection")
	}
	return hello, nil
}

// extKeyExgHandler consumes the server key share. Only key ids 5 and 6 were
// offered; the matching private key derives the fixed-width shared secret.
func (m *MMTLS) extKeyExgHandler(rec record) error {
	if m.state != stateHelloSent {
		return errors.New("mmtls: unexpected ServerHello state")
	}
	if rec.typ != magicHandshake {
		return errors.New("mmtls: expected handshake record")
	}
	// The ServerHello body is part of the transcript even if parsing fails.
	m.transcript = append(m.transcript, rec.body...)
	hello, err := parseServerHello(rec.body)
	if err != nil {
		return err
	}
	if hello.keyID < firstECDHKeyID || hello.keyID >= firstECDHKeyID+ecdhKeyCount {
		return fmt.Errorf("mmtls: server selected unoffered key id %d", hello.keyID)
	}
	privateKey := m.privateKeys[hello.keyID-firstECDHKeyID]
	if privateKey == nil {
		return errors.New("mmtls: missing private key for selected key id")
	}
	peerKey, err := ecdh.P256().NewPublicKey(hello.point)
	if err != nil {
		return fmt.Errorf("mmtls: invalid server ECDH point: %w", err)
	}
	shared, err := privateKey.ECDH(peerKey)
	if err != nil {
		return fmt.Errorf("mmtls: shared secret derivation: %w", err)
	}
	secret, err := handshakeSecret(shared)
	zeroBytes(shared)
	if err != nil {
		return err
	}
	trafficKey, err := deriveTrafficKeys(secret, "handshake key expansion", m.transcript)
	if err != nil {
		zeroBytes(secret)
		return err
	}
	m.connectKey = secret
	m.trafficKey = trafficKey
	m.selectedKeyID = hello.keyID
	m.certRegion = hello.region
	m.certVersion = hello.version
	m.serverSeq = 1
	m.state = stateServerHello
	return nil
}
