//go:build livedump

package mmtls

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"
)

// dumpConn logs every byte read from or written to the TCP stream. It is a
// diagnostic helper for the live handshake, enabled only with -tags livedump.
type dumpConn struct {
	net.Conn
	mu       sync.Mutex
	sent     int
	recv     int
	received []byte
}

func (c *dumpConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	if n > 0 {
		fmt.Printf("\n[%s] client -> server  %d bytes  (sent stream offset %d)\n%s",
			time.Now().Format("15:04:05.000"), n, c.sent, hex.Dump(p[:n]))
		c.sent += n
	}
	return n, err
}

func (c *dumpConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	c.mu.Lock()
	defer c.mu.Unlock()
	if n > 0 {
		fmt.Printf("\n[%s] server -> client  %d bytes  (received stream offset %d)\n%s",
			time.Now().Format("15:04:05.000"), n, c.recv, hex.Dump(p[:n]))
		c.recv += n
		c.received = append(c.received, p[:n]...)
	}
	return n, err
}

func dumpServerBreakdown(t *testing.T, m *MMTLS, raw []byte) {
	t.Helper()
	records, err := parseAllRecords(raw)
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("\n=== server -> client record breakdown (%d bytes) ===\n", len(raw))
	for i, rec := range records {
		var plain []byte
		var label string
		switch i {
		case 0:
			plain = rec.body
			label = "ServerHello (plaintext)"
		case 1:
			if plain, err = openRecord(rec, m.trafficKey.serverKey, m.trafficKey.serverNonce, 1); err == nil {
				sig, _ := signedPayload(plain, handshakeTypeSignature)
				label = fmt.Sprintf("Signature: signedPayload 0x0f, DER signature %d bytes", len(sig))
			}
		case 2:
			if plain, err = openRecord(rec, m.trafficKey.serverKey, m.trafficKey.serverNonce, 2); err == nil {
				tickets, e := parseTickets(plain)
				if e != nil {
					err = e
				} else {
					tk := tickets[0]
					label = fmt.Sprintf("NewSessionTicket: count=%d type=%d lifetime=%d reserved=%d nonce=%d opaque=%d", len(tickets), tk.Type, tk.Lifetime, tk.Reserved, len(tk.Nonce), len(tk.Opaque))
				}
			}
		case 3:
			if plain, err = openRecord(rec, m.trafficKey.serverKey, m.trafficKey.serverNonce, 3); err == nil {
				mac, _ := signedPayload(plain, handshakeTypeFinished)
				label = fmt.Sprintf("Finished: signedPayload 0x14, HMAC %d bytes", len(mac))
			}
		case 4:
			if plain, err = openRecord(rec, m.appKey.serverKey, m.appKey.serverNonce, 4); err == nil {
				packet, e := UnpackLonglink(plain)
				if e != nil {
					err = e
				} else {
					label = fmt.Sprintf("NOOP reply: command=0x%08x sequence=0x%08x payload=%d", packet.Command, packet.Sequence, len(packet.Payload))
				}
			}
		}
		if err != nil {
			t.Fatalf("server record %d: %v", i, err)
		}
		fmt.Printf("record %d: type=0x%02x body=%d total=%d plaintext=%d  %s\n", i, rec.typ, len(rec.body), len(rec.body)+5, len(plain), label)
	}
}

// TestLiveDump prints the raw TCP byte stream of one live MMTLS long-link
// handshake. Run with: go test -tags livedump -count=1 -run TestLiveDump -v ./mmtls
func TestLiveDump(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	raw, err := (&net.Dialer{}).DialContext(ctx, "tcp", "long.weixin.qq.com:80")
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Close()
	conn := &dumpConn{Conn: raw}

	session, err := negotiate(ctx, conn, NewMMTLS(), Options{Timeout: 8 * time.Second, ReceiveBudget: MaxMessageBytes})
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	dumpServerBreakdown(t, session.mmtls, conn.received)
	short, err := session.ShortSession()
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("\n=== handshake complete: region=%d certVersion=%d ticketLifetime=%d pskBytes=%d ticketBytes=%d ===\n",
		session.CertificateRegion(), session.CertificateVersion(), short.Ticket.Lifetime, len(short.AccessPSK), len(short.Ticket.Opaque))
	if err := session.Close(); err != nil {
		t.Logf("close: %v", err)
	}
}
