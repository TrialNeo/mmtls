package mmtls

import (
	"bytes"
	"encoding/binary"
	"errors"
)

// Longlink is one plaintext long-link application frame carried inside an
// MMTLS application record.
type Longlink struct {
	Command  uint32
	Sequence uint32
	Payload  []byte
}

// PackLonglink builds a long-link frame small enough to fit in one MMTLS
// record. Use Session.SendFragmentedApplication for larger payloads.
func PackLonglink(command, sequence uint32, payload []byte) ([]byte, error) {
	if len(payload) > maxLonglinkPayload {
		return nil, errors.New("mmtls: longlink body too large for one record")
	}
	return longlinkEnvelope(command, sequence, payload)
}

func longlinkEnvelope(command, sequence uint32, payload []byte) ([]byte, error) {
	if len(payload) > MaxMessageBytes {
		return nil, errors.New("mmtls: longlink body too large")
	}
	out := make([]byte, 16, 16+len(payload))
	binary.BigEndian.PutUint32(out[0:4], uint32(16+len(payload)))
	binary.BigEndian.PutUint16(out[4:6], 0x10)
	binary.BigEndian.PutUint16(out[6:8], 1)
	binary.BigEndian.PutUint32(out[8:12], command)
	binary.BigEndian.PutUint32(out[12:16], sequence)
	return append(out, payload...), nil
}

// UnpackLonglink validates one complete long-link frame.
func UnpackLonglink(input []byte) (*Longlink, error) {
	if len(input) < 16 {
		return nil, errors.New("mmtls: invalid longlink envelope")
	}
	c := newCursor(input)
	total, err := c.uint(4)
	if err != nil {
		return nil, err
	}
	magic1, err := c.uint(2)
	if err != nil {
		return nil, err
	}
	magic2, err := c.uint(2)
	if err != nil {
		return nil, err
	}
	command, err := c.uint(4)
	if err != nil {
		return nil, err
	}
	sequence, err := c.uint(4)
	if err != nil {
		return nil, err
	}
	if total != uint64(len(input)) || magic1 != 0x10 || magic2 != 1 {
		return nil, errors.New("mmtls: invalid longlink envelope")
	}
	payload := make([]byte, len(input)-16)
	copy(payload, input[16:])
	return &Longlink{Command: uint32(command), Sequence: uint32(sequence), Payload: payload}, nil
}

// longlinkDecoder reassembles long-link frames from decrypted stream bytes.
// A frame may span several MMTLS records and one record may carry several frames.
type longlinkDecoder struct {
	pending    []byte
	maxPayload int
}

func newLonglinkDecoder(maxPayload int) *longlinkDecoder {
	return &longlinkDecoder{maxPayload: maxPayload}
}

func (d *longlinkDecoder) feed(chunk []byte) error {
	if len(chunk) > d.maxPayload+65540-len(d.pending) {
		return errors.New("mmtls: longlink pending packet limit")
	}
	d.pending = append(d.pending, chunk...)
	return nil
}

func (d *longlinkDecoder) nextPacket() (*Longlink, error) {
	if len(d.pending) < 4 {
		return nil, nil
	}
	n := int(binary.BigEndian.Uint32(d.pending[:4]))
	if n < 16 || n > d.maxPayload+16 {
		return nil, errors.New("mmtls: invalid longlink packet length")
	}
	if len(d.pending) >= 8 && !bytes.Equal(d.pending[4:8], []byte{0, 16, 0, 1}) {
		return nil, errors.New("mmtls: invalid longlink envelope")
	}
	if len(d.pending) < n {
		return nil, nil
	}
	packet, err := UnpackLonglink(d.pending[:n])
	if err != nil {
		return nil, err
	}
	remaining := copy(d.pending, d.pending[n:])
	d.pending = d.pending[:remaining]
	return packet, nil
}
