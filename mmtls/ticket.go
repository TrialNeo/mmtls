package mmtls

// Ticket is the resumption ticket issued by the server at the end of a
// long-link handshake. Opaque and Nonce are secret material.
type Ticket struct {
	Type     uint8
	Lifetime uint32
	Reserved uint32
	Nonce    []byte
	Opaque   []byte
}

// ShortSession is everything needed to perform MMTLS short-link early-data
// requests: the access PSK and the ticket issued by the same handshake.
type ShortSession struct {
	AccessPSK []byte
	Ticket    Ticket
}

func (t Ticket) clone() Ticket {
	return Ticket{
		Type:     t.Type,
		Lifetime: t.Lifetime,
		Reserved: t.Reserved,
		Nonce:    cloneBytes(t.Nonce),
		Opaque:   cloneBytes(t.Opaque),
	}
}

func (t *Ticket) wipe() {
	zeroBytes(t.Nonce)
	zeroBytes(t.Opaque)
	t.Nonce = nil
	t.Opaque = nil
}

func (s ShortSession) clone() ShortSession {
	return ShortSession{
		AccessPSK: cloneBytes(s.AccessPSK),
		Ticket:    s.Ticket.clone(),
	}
}

// Wipe clears the short-session secret material in place.
func (s *ShortSession) Wipe() {
	zeroBytes(s.AccessPSK)
	s.AccessPSK = nil
	s.Ticket.wipe()
}

func cloneBytes(src []byte) []byte {
	if src == nil {
		return nil
	}
	dst := make([]byte, len(src))
	copy(dst, src)
	return dst
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
