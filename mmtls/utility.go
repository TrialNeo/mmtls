package mmtls

import (
	"encoding/binary"
	"errors"
)

// section prefixes b with its 4-byte big-endian length.
func section(b []byte) []byte {
	out := make([]byte, 4+len(b))
	binary.BigEndian.PutUint32(out, uint32(len(b)))
	copy(out[4:], b)
	return out
}

// sized prefixes b with its 2-byte big-endian length.
func sized(b []byte) ([]byte, error) {
	if len(b) > 0xFFFF {
		return nil, errors.New("mmtls: section too large")
	}
	out := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(out, uint16(len(b)))
	copy(out[2:], b)
	return out, nil
}

// cursor is a bounds-checked reader over one wire structure.
type cursor struct {
	bytes  []byte
	offset int
}

func newCursor(b []byte) *cursor {
	return &cursor{bytes: b}
}

func (c *cursor) take(n int) ([]byte, error) {
	if n < 0 || n > len(c.bytes)-c.offset {
		return nil, errors.New("mmtls: truncated structure")
	}
	b := c.bytes[c.offset : c.offset+n]
	c.offset += n
	return b, nil
}

func (c *cursor) uint(n int) (uint64, error) {
	if n < 0 || n > 8 {
		return 0, errors.New("mmtls: integer too wide")
	}
	b, err := c.take(n)
	if err != nil {
		return 0, err
	}
	var v uint64
	for _, x := range b {
		v = v<<8 | uint64(x)
	}
	return v, nil
}

// sized reads a length prefix of width bytes (2 or 4) followed by that many bytes.
func (c *cursor) sized(width int) ([]byte, error) {
	if width != 2 && width != 4 {
		return nil, errors.New("mmtls: invalid length width")
	}
	n, err := c.uint(width)
	if err != nil {
		return nil, err
	}
	if n > uint64(len(c.bytes)-c.offset) {
		return nil, errors.New("mmtls: truncated structure")
	}
	return c.take(int(n))
}

func (c *cursor) rest() []byte {
	b := c.bytes[c.offset:]
	c.offset = len(c.bytes)
	return b
}

func (c *cursor) end() error {
	if c.offset != len(c.bytes) {
		return errors.New("mmtls: trailing structure bytes")
	}
	return nil
}

// xorNonce folds an 8-byte big-endian record sequence into the last eight
// bytes of a 12-byte nonce.
func xorNonce(nonce []byte, seq uint64) {
	var seqBytes [8]byte
	binary.BigEndian.PutUint64(seqBytes[:], seq)
	start := len(nonce) - len(seqBytes)
	for i := range seqBytes {
		nonce[start+i] ^= seqBytes[i]
	}
}
