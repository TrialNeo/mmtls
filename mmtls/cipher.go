package mmtls

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

// trafficKeyPair is one direction pair of AES-128-GCM keys and IVs.
type trafficKeyPair struct {
	clientKey   []byte
	serverKey   []byte
	clientNonce []byte
	serverNonce []byte
}

func (t *trafficKeyPair) wipe() {
	if t == nil {
		return
	}
	zeroBytes(t.clientKey)
	zeroBytes(t.serverKey)
	zeroBytes(t.clientNonce)
	zeroBytes(t.serverNonce)
	t.clientKey, t.serverKey, t.clientNonce, t.serverNonce = nil, nil, nil, nil
}

// record is one MMTLS record: the exact 5-byte header plus its body.
type record struct {
	typ    uint8
	header [5]byte
	body   []byte
}

func recordHeader(kind uint8, bodyLen int) ([5]byte, error) {
	var header [5]byte
	if kind < magicAlert || kind > magicSystem {
		return header, fmt.Errorf("mmtls: invalid record type 0x%02x", kind)
	}
	if bodyLen < 0 || bodyLen > math.MaxUint16 {
		return header, errors.New("mmtls: invalid record length")
	}
	header[0] = kind
	binary.BigEndian.PutUint16(header[1:3], MMTLSVer)
	binary.BigEndian.PutUint16(header[3:5], uint16(bodyLen))
	return header, nil
}

// frameRecord wraps an unencrypted body in one MMTLS record.
func frameRecord(kind uint8, body []byte) ([]byte, error) {
	header, err := recordHeader(kind, len(body))
	if err != nil {
		return nil, err
	}
	out := make([]byte, 5+len(body))
	copy(out, header[:])
	copy(out[5:], body)
	return out, nil
}

func recordNonce(iv []byte, seq uint64) ([]byte, error) {
	if len(iv) != 12 {
		return nil, errors.New("mmtls: invalid IV")
	}
	nonce := make([]byte, 12)
	copy(nonce, iv)
	xorNonce(nonce, seq)
	return nonce, nil
}

// sealRecord encrypts plain into a complete MMTLS record. The sequence number
// is both folded into the nonce and authenticated as AAD together with the header.
func sealRecord(kind uint8, plain []byte, key, iv []byte, seq uint64) ([]byte, error) {
	if len(plain) > maxRecordPlaintext {
		return nil, errors.New("mmtls: record plaintext too large")
	}
	header, err := recordHeader(kind, len(plain)+16)
	if err != nil {
		return nil, err
	}
	nonce, err := recordNonce(iv, seq)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("mmtls: record key: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("mmtls: record GCM: %w", err)
	}
	var aad [13]byte
	binary.BigEndian.PutUint64(aad[:8], seq)
	copy(aad[8:], header[:])
	sealed := aead.Seal(nil, nonce, plain, aad[:])
	out := make([]byte, 5+len(sealed))
	copy(out, header[:])
	copy(out[5:], sealed)
	return out, nil
}

// openRecord authenticates and decrypts one already-framed record.
func openRecord(rec record, key, iv []byte, seq uint64) ([]byte, error) {
	if len(rec.body) < 16 {
		return nil, errors.New("mmtls: missing authentication tag")
	}
	nonce, err := recordNonce(iv, seq)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("mmtls: record key: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("mmtls: record GCM: %w", err)
	}
	var aad [13]byte
	binary.BigEndian.PutUint64(aad[:8], seq)
	copy(aad[8:], rec.header[:])
	plain, err := aead.Open(nil, nonce, rec.body, aad[:])
	if err != nil {
		return nil, errors.New("mmtls: record authentication failed")
	}
	return plain, nil
}

// parseRecord reads one record from the front of wire and returns its length.
func parseRecord(wire []byte) (record, int, error) {
	var rec record
	if len(wire) < 5 {
		return rec, 0, errors.New("mmtls: truncated record header")
	}
	if wire[0] < magicAlert || wire[0] > magicSystem || binary.BigEndian.Uint16(wire[1:3]) != MMTLSVer {
		return rec, 0, errors.New("mmtls: unexpected MMTLS header")
	}
	n := int(binary.BigEndian.Uint16(wire[3:5]))
	if len(wire) < 5+n {
		return rec, 0, errors.New("mmtls: truncated record body")
	}
	rec.typ = wire[0]
	copy(rec.header[:], wire[:5])
	rec.body = wire[5 : 5+n]
	return rec, 5 + n, nil
}

// parseAllRecords splits a complete byte slice into MMTLS records.
func parseAllRecords(wire []byte) ([]record, error) {
	var records []record
	for offset := 0; offset < len(wire); {
		rec, n, err := parseRecord(wire[offset:])
		if err != nil {
			return nil, err
		}
		records = append(records, rec)
		offset += n
	}
	return records, nil
}

// readRecord reads one complete record from r while charging every received
// byte, including its header, to the handshake receive budget.
func readRecord(r io.Reader, received *int, budget int) (record, error) {
	var rec record
	var header [5]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return rec, err
	}
	if header[0] < magicAlert || header[0] > magicSystem || binary.BigEndian.Uint16(header[1:3]) != MMTLSVer {
		return rec, errors.New("mmtls: unexpected MMTLS header")
	}
	n := int(binary.BigEndian.Uint16(header[3:5]))
	charge := n + 5
	if received != nil {
		if charge > budget-*received {
			return rec, errors.New("mmtls: receive budget exceeded")
		}
		*received += charge
	}
	body := make([]byte, n)
	if _, err := io.ReadFull(r, body); err != nil {
		return rec, err
	}
	if header[0] == magicAlert {
		return rec, errors.New("mmtls: server returned an alert")
	}
	rec.typ = header[0]
	rec.header = header
	rec.body = body
	return rec, nil
}

// writeFull writes all bytes, tolerating short writes.
func writeFull(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		if err != nil {
			return err
		}
		if n <= 0 || n > len(data) {
			return io.ErrShortWrite
		}
		data = data[n:]
	}
	return nil
}
