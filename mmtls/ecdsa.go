package mmtls

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"golang.org/x/crypto/hkdf"
)

// Public MMTLS verification pins from the Linux 4.1.13.26 profile. They are
// public protocol constants, not account credentials.
const pinVersion5PEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvDq9RQg9ho32ctJGZ1+KtEFksBSF
EECOCnuhqRPPXQtmvUrUtVvfIdFommkrg/Iyd8vYMdDdtO8GkeoCkJ6FBA==
-----END PUBLIC KEY-----
`

const pinVersion1000PEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvNO5sjEzAoQpX1WVHmJEM7sNn4d5
GRix7PLXtaU+wrQ5LgCEwxu6s7hcEUHMMTc9Tc2I+1cuJMaLgST3Q3yKXg==
-----END PUBLIC KEY-----
`

// pinnedPublicKey returns the certificate pin selected by the server's
// certificate version. Only the offered versions are accepted.
func pinnedPublicKey(version uint32) (*ecdsa.PublicKey, error) {
	var pemText string
	switch version {
	case 5:
		pemText = pinVersion5PEM
	case 1000:
		pemText = pinVersion1000PEM
	default:
		return nil, fmt.Errorf("mmtls: unsupported certificate version %d", version)
	}
	block, _ := pem.Decode([]byte(pemText))
	if block == nil {
		return nil, errors.New("mmtls: invalid embedded pin")
	}
	key, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("mmtls: parse embedded pin: %w", err)
	}
	publicKey, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("mmtls: embedded pin is not an ECDSA key")
	}
	return publicKey, nil
}

func generateECDHKey() (*ecdh.PrivateKey, error) {
	return ecdh.P256().GenerateKey(rand.Reader)
}

// handshakeSecret hashes the fixed-width P-256 shared secret coordinate. A
// leading zero byte is part of the coordinate and must not be dropped.
func handshakeSecret(shared []byte) ([]byte, error) {
	if len(shared) != 32 {
		return nil, errors.New("mmtls: invalid P256 shared secret width")
	}
	secret := sha256.Sum256(shared)
	return secret[:], nil
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("mmtls: random source: %w", err)
	}
	return b, nil
}

func hmacSHA256(key, data []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(data)
	return mac.Sum(nil)
}

func hmacEqual(a, b []byte) bool {
	return hmac.Equal(a, b)
}

func hkdfExpand(secret, info []byte, size int) ([]byte, error) {
	out := make([]byte, size)
	if _, err := io.ReadFull(hkdf.Expand(sha256.New, secret, info), out); err != nil {
		return nil, fmt.Errorf("mmtls: HKDF expand: %w", err)
	}
	return out, nil
}

// expandLabel computes HKDF-Expand(secret, label || transcriptHash, size).
func expandLabel(secret []byte, label string, transcriptHash []byte, size int) ([]byte, error) {
	info := make([]byte, 0, len(label)+len(transcriptHash))
	info = append(info, label...)
	info = append(info, transcriptHash...)
	return hkdfExpand(secret, info, size)
}

// computeTrafficKey splits 56 bytes of HKDF output into the client/server
// AES-128 keys and 12-byte nonce bases used by one direction pair.
func computeTrafficKey(secret, info []byte) (*trafficKeyPair, error) {
	material, err := hkdfExpand(secret, info, 56)
	if err != nil {
		return nil, err
	}
	pair := &trafficKeyPair{
		clientKey:   cloneBytes(material[:16]),
		serverKey:   cloneBytes(material[16:32]),
		clientNonce: cloneBytes(material[32:44]),
		serverNonce: cloneBytes(material[44:56]),
	}
	zeroBytes(material)
	return pair, nil
}

func deriveTrafficKeys(secret []byte, label string, transcript []byte) (*trafficKeyPair, error) {
	transcriptHash := sha256.Sum256(transcript)
	return computeTrafficKey(secret, append([]byte(label), transcriptHash[:]...))
}
