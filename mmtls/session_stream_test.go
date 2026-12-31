package mmtls

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"
)

func TestReadApplicationKeepsPartialRecordAcrossTimeout(t *testing.T) {
	clientConn, peerConn := net.Pipe()
	defer peerConn.Close()
	serverKeys := &trafficKeyPair{
		serverKey:   bytes.Repeat([]byte{0x66}, 16),
		serverNonce: bytes.Repeat([]byte{0x77}, 12),
	}
	handshake := &MMTLS{appKey: serverKeys, serverSeq: 5, state: stateEstablished}
	session := &Session{
		conn:    clientConn,
		mmtls:   handshake,
		options: Options{Timeout: 120 * time.Millisecond, ReceiveBudget: MaxMessageBytes},
		decoder: newLonglinkDecoder(MaxMessageBytes),
	}
	defer clientConn.Close()

	envelope, err := longlinkEnvelope(271, 42, []byte("split across reads"))
	if err != nil {
		t.Fatal(err)
	}
	wire, err := sealRecord(magicRecord, envelope, serverKeys.serverKey, serverKeys.serverNonce, 5)
	if err != nil {
		t.Fatal(err)
	}
	peerDone := make(chan error, 1)
	go func() {
		if _, err := peerConn.Write(wire[:12]); err != nil {
			peerDone <- err
			return
		}
		time.Sleep(200 * time.Millisecond)
		_, err := peerConn.Write(wire[12:])
		peerDone <- err
	}()

	if _, err := session.ReadApplication(context.Background()); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first read error = %v, want deadline exceeded", err)
	}
	if len(session.recordPending) != 12 {
		t.Fatalf("partial record lost: pending=%d", len(session.recordPending))
	}
	if handshake.serverSeq != 5 {
		t.Fatalf("incoming sequence advanced on an incomplete record: %d", handshake.serverSeq)
	}

	packet, err := session.ReadApplication(context.Background())
	if err != nil {
		t.Fatalf("second read: %v", err)
	}
	if packet.Command != 271 || packet.Sequence != 42 || string(packet.Payload) != "split across reads" {
		t.Fatalf("unexpected packet %+v", packet)
	}
	if handshake.serverSeq != 6 {
		t.Fatalf("incoming sequence = %d, want 6", handshake.serverSeq)
	}
	if err := <-peerDone; err != nil {
		t.Fatalf("peer write: %v", err)
	}
	if len(session.recordPending) != 0 || len(session.decoder.pending) != 0 {
		t.Fatal("buffers not drained after complete packet")
	}
}

func TestReadApplicationRejectsWrongRecordType(t *testing.T) {
	clientConn, peerConn := net.Pipe()
	defer peerConn.Close()
	handshake := &MMTLS{
		appKey: &trafficKeyPair{
			serverKey:   bytes.Repeat([]byte{0x66}, 16),
			serverNonce: bytes.Repeat([]byte{0x77}, 12),
		},
		serverSeq: 5,
		state:     stateEstablished,
	}
	session := &Session{
		conn:    clientConn,
		mmtls:   handshake,
		options: Options{Timeout: time.Second, ReceiveBudget: MaxMessageBytes},
		decoder: newLonglinkDecoder(MaxMessageBytes),
	}
	defer clientConn.Close()
	go func() {
		recordBytes, _ := frameRecord(magicAlert, []byte("not application data"))
		_, _ = peerConn.Write(recordBytes)
	}()
	if _, err := session.ReadApplication(context.Background()); err == nil {
		t.Fatal("accepted a non-application record on the persistent connection")
	}
	if handshake.serverSeq != 5 {
		t.Fatalf("incoming sequence advanced on a rejected record: %d", handshake.serverSeq)
	}
}
