package mmtls

import (
	"errors"
	"fmt"
)

// parseTickets decodes the decrypted NewSessionTicket record. One to four
// tickets are accepted; each needs a 12-byte nonce and non-empty opaque data.
func parseTickets(input []byte) ([]Ticket, error) {
	top := newCursor(input)
	inner, err := top.sized(4)
	if err != nil {
		return nil, err
	}
	if err := top.end(); err != nil {
		return nil, err
	}
	c := newCursor(inner)
	kind, err := c.uint(1)
	if err != nil || kind != uint64(handshakeTypeNewSessionTicket) {
		return nil, errors.New("mmtls: expected tickets")
	}
	count, err := c.uint(1)
	if err != nil || count < 1 || count > 4 {
		return nil, errors.New("mmtls: invalid ticket count")
	}
	tickets := make([]Ticket, 0, count)
	for i := uint64(0); i < count; i++ {
		data, err := c.sized(4)
		if err != nil {
			return nil, err
		}
		t := newCursor(data)
		ticketType, err := t.uint(1)
		if err != nil {
			return nil, err
		}
		lifetime, err := t.uint(4)
		if err != nil {
			return nil, err
		}
		if _, err := t.sized(2); err != nil { // ticket age add
			return nil, err
		}
		reserved, err := t.uint(4)
		if err != nil {
			return nil, err
		}
		nonce, err := t.sized(2)
		if err != nil {
			return nil, err
		}
		opaque, err := t.sized(2)
		if err != nil {
			return nil, err
		}
		if err := t.end(); err != nil {
			return nil, err
		}
		if len(nonce) != 12 || len(opaque) == 0 {
			return nil, errors.New("mmtls: invalid shortlink ticket")
		}
		tickets = append(tickets, Ticket{
			Type:     uint8(ticketType),
			Lifetime: uint32(lifetime),
			Reserved: uint32(reserved),
			Nonce:    cloneBytes(nonce),
			Opaque:   cloneBytes(opaque),
		})
	}
	if err := c.end(); err != nil {
		return nil, err
	}
	return tickets, nil
}

// extNewSessionTicketHandler decrypts the ticket record, keeps the tickets and
// derives PSK_ACCESS from the transcript through the signature record. The
// ticket plaintext joins the transcript afterwards.
func (m *MMTLS) extNewSessionTicketHandler(rec record) error {
	if m.state != stateServerSignature {
		return errors.New("mmtls: unexpected tickets state")
	}
	if rec.typ != magicHandshake {
		return errors.New("mmtls: expected ticket record")
	}
	if m.serverSeq != 2 {
		return errors.New("mmtls: unexpected ticket record sequence")
	}
	plain, err := openRecord(rec, m.trafficKey.serverKey, m.trafficKey.serverNonce, m.serverSeq)
	if err != nil {
		return fmt.Errorf("mmtls: ticket record authentication failed: %w", err)
	}
	tickets, err := parseTickets(plain)
	if err != nil {
		return err
	}
	transcriptHash := m.transcriptHash()
	accessPSK, err := expandLabel(m.connectKey, "PSK_ACCESS", transcriptHash, 32)
	if err != nil {
		return err
	}
	// Replace any prior state; the first ticket is the short-link session.
	for i := range m.SessionTickets {
		m.SessionTickets[i].wipe()
	}
	m.SessionTickets = tickets
	m.accessPSK = accessPSK
	m.transcript = append(m.transcript, plain...)
	m.serverSeq++
	m.state = stateServerTickets
	return nil
}
