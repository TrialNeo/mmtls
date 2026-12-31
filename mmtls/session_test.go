package mmtls

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"net"
	"testing"
	"time"
)

type mockServerConfig struct {
	keyID           uint32
	certVersion     uint32
	region          uint32
	lifetime        uint32
	tamperSignature bool
	tamperFinished  bool
}

type mockServerState struct {
	accessPSK        []byte
	ticket           Ticket
	appTraffic       *trafficKeyPair
	region           uint32
	version          uint32
	clientRecordSeqs []uint64
	receivedPackets  []*Longlink
}

// parseTestClientHello checks the client offer and returns both ECDH points.
// It deliberately parses the bytes from scratch rather than calling client helpers.
func parseTestClientHello(body []byte) ([2][]byte, error) {
	var points [2][]byte
	top := newCursor(body)
	inner, err := top.sized(4)
	if err != nil || top.end() != nil {
		return points, errorsNew("client hello framing")
	}
	c := newCursor(inner)
	kind, err := c.uint(1)
	if err != nil || kind != uint64(handshakeTypeClientHello) {
		return points, errorsNew("client hello type")
	}
	version, err := c.take(2)
	if err != nil || !bytes.Equal(version, versionLE()) {
		return points, errorsNew("client hello version")
	}
	count, err := c.uint(1)
	if err != nil || count != 1 {
		return points, errorsNew("client hello cipher count")
	}
	cipherSuite, err := c.uint(2)
	if err != nil || cipherSuite != uint64(TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256) {
		return points, errorsNew("client hello cipher")
	}
	if _, err := c.take(32); err != nil {
		return points, err
	}
	if _, err := c.uint(4); err != nil {
		return points, err
	}
	extensionList, err := c.sized(4)
	if err != nil || c.end() != nil {
		return points, errorsNew("client hello extensions")
	}
	e := newCursor(extensionList)
	n, err := e.uint(1)
	if err != nil || n != 1 {
		return points, errorsNew("client hello extension count")
	}
	content, err := e.sized(4)
	if err != nil || e.end() != nil {
		return points, errorsNew("client hello extension framing")
	}
	y := newCursor(content)
	extKind, err := y.uint(2)
	if err != nil || extKind != uint64(extensionClientECDHE) {
		return points, errorsNew("client hello extension type")
	}
	n, err = y.uint(1)
	if err != nil || n != 2 {
		return points, errorsNew("client hello share count")
	}
	for i := 0; i < 2; i++ {
		shareData, err := y.sized(4)
		if err != nil {
			return points, err
		}
		s := newCursor(shareData)
		id, err := s.uint(4)
		if err != nil || id != uint64(firstECDHKeyID)+uint64(i) {
			return points, errorsNew("client hello share id")
		}
		point, err := s.sized(2)
		if err != nil || s.end() != nil {
			return points, errorsNew("client hello share point")
		}
		if len(point) != 65 || point[0] != 4 {
			return points, errorsNew("client hello point encoding")
		}
		points[i] = cloneBytes(point)
	}
	return points, nil
}

func errorsNew(text string) error {
	return fmt.Errorf("mmtls test: %s", text)
}

func buildTestServerHello(keyID, region, version uint32, point []byte) []byte {
	pointField, _ := sized(point)
	share := binary.BigEndian.AppendUint32(nil, keyID)
	share = append(share, pointField...)
	shareExtension := section(append([]byte{0x00, 0x11}, share...))

	cert := binary.BigEndian.AppendUint32(nil, region)
	cert = binary.BigEndian.AppendUint32(cert, version)
	certExtension := section(append([]byte{0x00, 0x13}, cert...))

	extensionList := append([]byte{2}, shareExtension...)
	extensionList = append(extensionList, certExtension...)
	inner := []byte{handshakeTypeServerHello}
	inner = append(inner, versionLE()...)
	inner = binary.BigEndian.AppendUint16(inner, TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256)
	inner = append(inner, bytes.Repeat([]byte{0x55}, 32)...)
	inner = append(inner, section(extensionList)...)
	return section(inner)
}

// mockServerHandshake is an independent synthetic server for offline tests. It
// signs with a test key injected into MMTLS.pins and emits a valid ticket.
func mockServerHandshake(conn net.Conn, signer *ecdsa.PrivateKey, cfg mockServerConfig) (*mockServerState, error) {
	received := 0
	helloRecord, err := readRecord(conn, &received, MaxMessageBytes)
	if err != nil {
		return nil, fmt.Errorf("mock read ClientHello: %w", err)
	}
	if helloRecord.typ != magicHandshake {
		return nil, errorsNew("client hello record type")
	}
	points, err := parseTestClientHello(helloRecord.body)
	if err != nil {
		return nil, err
	}
	if cfg.keyID < firstECDHKeyID || cfg.keyID >= firstECDHKeyID+ecdhKeyCount {
		return nil, errorsNew("mock key id")
	}
	clientPublic, err := ecdh.P256().NewPublicKey(points[cfg.keyID-firstECDHKeyID])
	if err != nil {
		return nil, err
	}
	serverKey, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	shared, err := serverKey.ECDH(clientPublic)
	if err != nil {
		return nil, err
	}
	secret, err := handshakeSecret(shared)
	if err != nil {
		return nil, err
	}

	serverHello := buildTestServerHello(cfg.keyID, cfg.region, cfg.certVersion, serverKey.PublicKey().Bytes())
	helloRecordBytes, err := frameRecord(magicHandshake, serverHello)
	if err != nil {
		return nil, err
	}
	transcript := append(append([]byte{}, helloRecord.body...), serverHello...)
	handshakeTraffic, err := deriveTrafficKeys(secret, "handshake key expansion", transcript)
	if err != nil {
		return nil, err
	}

	transcriptHash := sha256.Sum256(transcript)
	digest := sha256.Sum256(transcriptHash[:])
	signature, err := ecdsa.SignASN1(rand.Reader, signer, digest[:])
	if err != nil {
		return nil, err
	}
	if cfg.tamperSignature {
		signature[len(signature)-1] ^= 1
	}
	sigPlain := section(append([]byte{handshakeTypeSignature}, mustSizedBytesForTest(signature)...))
	sigRecord, err := sealRecord(magicHandshake, sigPlain, handshakeTraffic.serverKey, handshakeTraffic.serverNonce, 1)
	if err != nil {
		return nil, err
	}
	transcript = append(transcript, sigPlain...)

	nonce := bytes.Repeat([]byte{0x33}, 12)
	opaque := bytes.Repeat([]byte{0x44}, 32)
	ticketEncoded := []byte{1}
	ticketEncoded = binary.BigEndian.AppendUint32(ticketEncoded, cfg.lifetime)
	ticketEncoded = append(ticketEncoded, 0, 0) // empty ticket age add
	ticketEncoded = binary.BigEndian.AppendUint32(ticketEncoded, 0)
	ticketEncoded = append(ticketEncoded, mustSizedBytesForTest(nonce)...)
	ticketEncoded = append(ticketEncoded, mustSizedBytesForTest(opaque)...)
	ticketsPlain := section(append([]byte{handshakeTypeNewSessionTicket, 1}, section(ticketEncoded)...))

	transcriptHash = sha256.Sum256(transcript)
	accessPSK, err := expandLabel(secret, "PSK_ACCESS", transcriptHash[:], 32)
	if err != nil {
		return nil, err
	}
	ticketsRecord, err := sealRecord(magicHandshake, ticketsPlain, handshakeTraffic.serverKey, handshakeTraffic.serverNonce, 2)
	if err != nil {
		return nil, err
	}
	transcript = append(transcript, ticketsPlain...)

	transcriptHash = sha256.Sum256(transcript)
	finishKey, err := expandLabel(secret, "server finished", nil, 32)
	if err != nil {
		return nil, err
	}
	finish := hmacSHA256(finishKey, transcriptHash[:])
	if cfg.tamperFinished {
		finish[0] ^= 1
	}
	finishPlain := section(append([]byte{handshakeTypeFinished}, mustSizedBytesForTest(finish)...))
	finishRecord, err := sealRecord(magicHandshake, finishPlain, handshakeTraffic.serverKey, handshakeTraffic.serverNonce, 3)
	if err != nil {
		return nil, err
	}

	expanded, err := expandLabel(secret, "expanded secret", transcriptHash[:], 32)
	if err != nil {
		return nil, err
	}
	appTraffic, err := deriveTrafficKeys(expanded, "application data key expansion", transcript)
	if err != nil {
		return nil, err
	}
	for _, recordBytes := range [][]byte{helloRecordBytes, sigRecord, ticketsRecord, finishRecord} {
		if err := writeFull(conn, recordBytes); err != nil {
			return nil, err
		}
	}

	// Client Finished: handshake keys, client sequence 1.
	finishReply, err := readRecord(conn, &received, MaxMessageBytes)
	if err != nil {
		return nil, fmt.Errorf("mock read ClientFinish: %w", err)
	}
	if finishReply.typ != magicHandshake {
		return nil, errorsNew("ClientFinish record type")
	}
	finishPlaintext, err := openRecord(finishReply, handshakeTraffic.clientKey, handshakeTraffic.clientNonce, 1)
	if err != nil {
		return nil, fmt.Errorf("mock open ClientFinish: %w", err)
	}
	if _, err := signedPayload(finishPlaintext, handshakeTypeFinished); err != nil {
		return nil, err
	}

	// Client NOOP: application keys, client sequence 2.
	noopRecord, err := readRecord(conn, &received, MaxMessageBytes)
	if err != nil {
		return nil, fmt.Errorf("mock read ClientNoop: %w", err)
	}
	if noopRecord.typ != magicRecord {
		return nil, errorsNew("ClientNoop record type")
	}
	noopPlain, err := openRecord(noopRecord, appTraffic.clientKey, appTraffic.clientNonce, 2)
	if err != nil {
		return nil, fmt.Errorf("mock open ClientNoop: %w", err)
	}
	noop, err := UnpackLonglink(noopPlain)
	if err != nil || noop.Command != noopCommand || noop.Sequence != noopSequence || len(noop.Payload) != 0 {
		return nil, errorsNew("ClientNoop payload")
	}

	replyEnvelope, err := longlinkEnvelope(noopReplyCommand, noopSequence, nil)
	if err != nil {
		return nil, err
	}
	replyRecord, err := sealRecord(magicRecord, replyEnvelope, appTraffic.serverKey, appTraffic.serverNonce, 4)
	if err != nil {
		return nil, err
	}
	if err := writeFull(conn, replyRecord); err != nil {
		return nil, err
	}
	return &mockServerState{
		accessPSK:  accessPSK,
		appTraffic: appTraffic,
		region:     cfg.region,
		version:    cfg.certVersion,
		ticket: Ticket{
			Type:     1,
			Lifetime: cfg.lifetime,
			Reserved: 0,
			Nonce:    nonce,
			Opaque:   opaque,
		},
	}, nil
}

func mustSizedBytesForTest(b []byte) []byte {
	out, err := sized(b)
	if err != nil {
		panic(err)
	}
	return out
}

func TestNegotiateAndSessionRoundTrip(t *testing.T) {
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	const (
		region      = uint32(7)
		certVersion = uint32(1000)
		lifetime    = uint32(7200)
	)
	cfg := mockServerConfig{keyID: 6, certVersion: certVersion, region: region, lifetime: lifetime}
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()

	var serverState *mockServerState
	serverDone := make(chan error, 1)
	go func() {
		defer serverConn.Close()
		state, err := mockServerHandshake(serverConn, signer, cfg)
		if err != nil {
			serverDone <- err
			return
		}
		serverState = state

		// Server push with application sequence 5.
		pushEnvelope, err := longlinkEnvelope(121, 7, []byte("server push"))
		if err != nil {
			serverDone <- err
			return
		}
		pushRecord, err := sealRecord(magicRecord, pushEnvelope, state.appTraffic.serverKey, state.appTraffic.serverNonce, 5)
		if err != nil {
			serverDone <- err
			return
		}
		if err := writeFull(serverConn, pushRecord); err != nil {
			serverDone <- err
			return
		}

		// Read the client's fragmented send followed by a single-record send.
		decoder := newLonglinkDecoder(MaxMessageBytes)
		var packets []*Longlink
		expectedSeq := uint64(3)
		for len(packets) < 2 {
			rec, err := readRecord(serverConn, new(int), MaxMessageBytes)
			if err != nil {
				serverDone <- err
				return
			}
			if rec.typ != magicRecord {
				serverDone <- errorsNew("client application record type")
				return
			}
			plain, err := openRecord(rec, state.appTraffic.clientKey, state.appTraffic.clientNonce, expectedSeq)
			if err != nil {
				serverDone <- fmt.Errorf("server open client record seq %d: %w", expectedSeq, err)
				return
			}
			state.clientRecordSeqs = append(state.clientRecordSeqs, expectedSeq)
			expectedSeq++
			if err := decoder.feed(plain); err != nil {
				serverDone <- err
				return
			}
			for {
				packet, err := decoder.nextPacket()
				if err != nil {
					serverDone <- err
					return
				}
				if packet == nil {
					break
				}
				packets = append(packets, packet)
			}
		}
		state.receivedPackets = packets
		serverDone <- nil
	}()
	clientHandshake := NewMMTLS()
	clientHandshake.pins = map[uint32]*ecdsa.PublicKey{certVersion: &signer.PublicKey}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	options := Options{Timeout: 5 * time.Second, ReceiveBudget: MaxMessageBytes}
	session, err := negotiate(ctx, clientConn, clientHandshake, options)
	if err != nil {
		t.Fatalf("negotiate: %v", err)
	}
	if session.CertificateRegion() != region || session.CertificateVersion() != certVersion {
		t.Fatalf("certificate selection = region %d version %d", session.CertificateRegion(), session.CertificateVersion())
	}

	short, err := session.ShortSession()
	if err != nil {
		t.Fatal(err)
	}
	if len(short.AccessPSK) != 32 || short.Ticket.Lifetime != lifetime || len(short.Ticket.Nonce) != 12 || len(short.Ticket.Opaque) == 0 {
		t.Fatalf("unexpected ShortSession %+v", short.Ticket)
	}

	push, err := session.ReadApplication(ctx)
	if err != nil {
		t.Fatalf("read server push: %v", err)
	}
	if push.Command != 121 || push.Sequence != 7 || string(push.Payload) != "server push" {
		t.Fatalf("unexpected push %+v", push)
	}

	payload := make([]byte, 131072)
	for i := range payload {
		payload[i] = byte(i % 251)
	}
	if err := session.SendFragmentedApplication(ctx, 68, 9, payload); err != nil {
		t.Fatalf("send fragmented: %v", err)
	}
	if err := session.SendApplication(ctx, 33, 10, []byte("second")); err != nil {
		t.Fatalf("send second: %v", err)
	}

	select {
	case err := <-serverDone:
		if err != nil {
			t.Fatalf("mock server: %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("mock server did not finish")
	}
	if serverState == nil {
		t.Fatal("missing server state")
	}
	if !bytes.Equal(short.AccessPSK, serverState.accessPSK) {
		t.Fatal("client and server access PSK differ")
	}
	if !bytes.Equal(short.Ticket.Nonce, serverState.ticket.Nonce) || !bytes.Equal(short.Ticket.Opaque, serverState.ticket.Opaque) {
		t.Fatal("client and server tickets differ")
	}
	if got, want := fmt.Sprint(serverState.clientRecordSeqs), "[3 4 5 6]"; got != want {
		t.Fatalf("client record sequence numbers = %s, want %s", got, want)
	}
	packets := serverState.receivedPackets
	if len(packets) != 2 {
		t.Fatalf("server received %d packets, want 2", len(packets))
	}
	if packets[0].Command != 68 || packets[0].Sequence != 9 || !bytes.Equal(packets[0].Payload, payload) {
		t.Fatal("fragmented packet mismatch")
	}
	if packets[1].Command != 33 || packets[1].Sequence != 10 || string(packets[1].Payload) != "second" {
		t.Fatalf("second packet mismatch: %+v", packets[1])
	}
	if err := session.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

func TestNegotiateRejectsTamperedHandshake(t *testing.T) {
	for _, tc := range []struct {
		name string
		cfg  mockServerConfig
	}{
		{"signature", mockServerConfig{keyID: 5, certVersion: 5, region: 1, lifetime: 3600, tamperSignature: true}},
		{"finished", mockServerConfig{keyID: 6, certVersion: 1000, region: 2, lifetime: 3600, tamperFinished: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			if err != nil {
				t.Fatal(err)
			}
			clientConn, serverConn := net.Pipe()
			done := make(chan error, 1)
			go func() {
				defer serverConn.Close()
				_, err := mockServerHandshake(serverConn, signer, tc.cfg)
				done <- err
			}()
			clientHandshake := NewMMTLS()
			clientHandshake.pins = map[uint32]*ecdsa.PublicKey{tc.cfg.certVersion: &signer.PublicKey}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err = negotiate(ctx, clientConn, clientHandshake, Options{Timeout: 2 * time.Second, ReceiveBudget: MaxMessageBytes})
			_ = clientConn.Close()
			if err == nil {
				t.Fatalf("tampered %s handshake was accepted", tc.name)
			}
			select {
			case <-done:
			case <-time.After(3 * time.Second):
				t.Fatal("mock server did not stop after client rejection")
			}
		})
	}
}

func TestClientHelloUsesFreshKeysAndState(t *testing.T) {
	first := NewMMTLS()
	helloA, err := first.ClientHello()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := first.ClientHello(); err == nil {
		t.Fatal("second ClientHello on one handshake was accepted")
	}
	second := NewMMTLS()
	helloB, err := second.ClientHello()
	if err != nil {
		t.Fatal(err)
	}
	if len(helloA) < 5 || len(helloB) < 5 {
		t.Fatal("short hello")
	}
	if bytes.Equal(helloA[50:100], helloB[50:100]) {
		t.Fatal("two handshakes embedded identical key shares")
	}
}

func TestDialRejectsInvalidInputsBeforeNetwork(t *testing.T) {
	ctx := context.Background()
	good := "long.weixin.qq.com"
	if _, err := Dial(ctx, "127.0.0.1", nil); err == nil {
		t.Fatal("Dial accepted an IP literal")
	}
	if _, err := Dial(ctx, good, &Options{Timeout: time.Second, ReceiveBudget: 512}); err == nil {
		t.Fatal("Dial accepted a tiny receive budget")
	}
	if _, err := Dial(ctx, good, &Options{Timeout: maxTimeout + time.Second, ReceiveBudget: MaxMessageBytes}); err == nil {
		t.Fatal("Dial accepted an overlong timeout")
	}
	if _, err := Dial(ctx, good, &Options{Timeout: -time.Second}); err == nil {
		t.Fatal("Dial accepted a negative timeout")
	}
}
