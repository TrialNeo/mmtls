package mmtls

import (
	"errors"
	"fmt"
)

// signedPayload extracts a handshake message from one encrypted record's
// plaintext: section( kind(1) || sized(2) value ).
func signedPayload(bytes []byte, kind uint8) ([]byte, error) {
	top := newCursor(bytes)
	body, err := top.sized(4)
	if err != nil {
		return nil, err
	}
	if err := top.end(); err != nil {
		return nil, err
	}
	c := newCursor(body)
	got, err := c.uint(1)
	if err != nil {
		return nil, err
	}
	if got != uint64(kind) {
		return nil, fmt.Errorf("mmtls: unexpected handshake message 0x%02x", got)
	}
	value, err := c.sized(2)
	if err != nil {
		return nil, err
	}
	if err := c.end(); err != nil {
		return nil, err
	}
	return cloneBytes(value), nil
}

func clientFinishPayload(finish []byte) ([]byte, error) {
	value, err := sized(finish)
	if err != nil {
		return nil, err
	}
	body := make([]byte, 0, 1+len(value))
	body = append(body, handshakeTypeFinished)
	body = append(body, value...)
	return section(body), nil
}

var errHandshakeState = errors.New("mmtls: unexpected handshake state")
