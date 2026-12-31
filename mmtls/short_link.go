package mmtls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

// HTTPDoer is the subset of *http.Client used by short-link exchanges.
type HTTPDoer interface {
	Do(*http.Request) (*http.Response, error)
}

var defaultShortHTTPClient = &http.Client{
	Timeout: defaultTimeout,
	Transport: &http.Transport{
		Proxy:               nil,
		DisableCompression:  true,
		ForceAttemptHTTP2:   false,
		MaxIdleConns:        2,
		IdleConnTimeout:     60 * time.Second,
		TLSHandshakeTimeout: 10 * time.Second,
	},
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

func shortHTTPDoer(client *http.Client) HTTPDoer {
	if client == nil {
		return defaultShortHTTPClient
	}
	// Never follow a redirect for a request that carries a ticket.
	copied := *client
	copied.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &copied
}

// ShortExchange performs one MMTLS short-link early-data request to host at
// path and returns the decrypted response plaintext. Redirects and non-200
// responses are refused. A nil client uses a private no-proxy HTTP client.
func ShortExchange(ctx context.Context, client *http.Client, session ShortSession, host, path string, payload []byte) ([]byte, error) {
	return shortExchange(ctx, shortHTTPDoer(client), session, host, path, payload, false)
}

// ShortExchangeRaw is ShortExchange for opt-in raw authenticated RPCs. Its
// path follows the raw RPC syntax instead of the standard route allowlist.
func ShortExchangeRaw(ctx context.Context, client *http.Client, session ShortSession, host, path string, payload []byte) ([]byte, error) {
	return shortExchange(ctx, shortHTTPDoer(client), session, host, path, payload, true)
}

func shortExchange(ctx context.Context, doer HTTPDoer, session ShortSession, host, path string, payload []byte, allowRaw bool) ([]byte, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultTimeout)
		defer cancel()
	}
	hello, extensions, wire, err := prepareShortExchange(session, host, path, payload, uint32(time.Now().Unix()), allowRaw)
	if err != nil {
		return nil, err
	}
	routeRandom, err := randomBytes(4)
	if err != nil {
		return nil, err
	}
	url := fmt.Sprintf("http://%s/mmtls/%s", host, hex.EncodeToString(routeRandom))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(wire))
	if err != nil {
		return nil, fmt.Errorf("mmtls: shortlink request: %w", err)
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "MicroMessenger Client")
	req.Header.Set("Upgrade", "mmtls")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("Cache-Control", "no-cache")
	req.Header.Set("Connection", "close")
	req.Close = true

	resp, err := doer.Do(req)
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, fmt.Errorf("mmtls: shortlink HTTP: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("mmtls: shortlink HTTP status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxMessageBytes+1))
	if err != nil {
		return nil, fmt.Errorf("mmtls: shortlink response read: %w", err)
	}
	if len(body) > MaxMessageBytes {
		return nil, errors.New("mmtls: shortlink receive budget exceeded")
	}
	return decodeShortReply(body, session, hello, extensions)
}

// earlyHello builds the PSK ClientHello (with the ticket in extension 0x0f)
// and the timestamp extension sent as the first encrypted early-data record.
func earlyHello(ticket Ticket, now uint32) (hello, extensions []byte, err error) {
	if len(ticket.Nonce) != 12 || len(ticket.Opaque) == 0 {
		return nil, nil, errors.New("mmtls: invalid shortlink ticket")
	}
	encoded := make([]byte, 0, 1+4+2+4+2+len(ticket.Nonce)+2+len(ticket.Opaque))
	encoded = append(encoded, ticket.Type)
	encoded = binary.BigEndian.AppendUint32(encoded, ticket.Lifetime)
	encoded = append(encoded, 0, 0) // empty ticket age add
	encoded = binary.BigEndian.AppendUint32(encoded, ticket.Reserved)
	nonceField, err := sized(ticket.Nonce)
	if err != nil {
		return nil, nil, err
	}
	opaqueField, err := sized(ticket.Opaque)
	if err != nil {
		return nil, nil, err
	}
	encoded = append(encoded, nonceField...)
	encoded = append(encoded, opaqueField...)

	ticketExtension := append([]byte{0x00, 0x0f, 0x01}, section(encoded)...)
	ext := section(ticketExtension)
	random, err := randomBytes(32)
	if err != nil {
		return nil, nil, err
	}
	inner := []byte{handshakeTypeClientHello}
	inner = binary.LittleEndian.AppendUint16(inner, clientHelloVersion)
	inner = append(inner, 1)
	inner = binary.BigEndian.AppendUint16(inner, TLS_PSK_CBC_128_SHA256)
	inner = append(inner, random...)
	inner = binary.BigEndian.AppendUint32(inner, now)
	inner = append(inner, section(append([]byte{1}, ext...))...)
	hello = section(inner)

	timestamp := binary.BigEndian.AppendUint32([]byte{0x00, 0x12}, now)
	step := append([]byte{1}, section(timestamp)...)
	extensions = section(append([]byte{8}, section(step)...))
	return hello, extensions, nil
}

func prepareShortExchange(session ShortSession, host, path string, payload []byte, now uint32, allowRaw bool) (hello, extensions, wire []byte, err error) {
	if err := ValidateHost(host); err != nil {
		return nil, nil, nil, err
	}
	if allowRaw {
		if err := validateRawRPCPath(path); err != nil {
			return nil, nil, nil, err
		}
	} else if err := ValidateShortRoute(path); err != nil {
		return nil, nil, nil, err
	}
	if len(payload) > MaxMessageBytes {
		return nil, nil, nil, errors.New("mmtls: shortlink payload too large")
	}
	if len(session.AccessPSK) == 0 {
		return nil, nil, nil, errors.New("mmtls: missing shortlink access PSK")
	}
	hello, extensions, err = earlyHello(session.Ticket, now)
	if err != nil {
		return nil, nil, nil, err
	}
	helloHash := sha256.Sum256(hello)
	earlyKeyMaterial, err := expandLabel(session.AccessPSK, "early data key expansion", helloHash[:], 28)
	if err != nil {
		return nil, nil, nil, err
	}
	defer zeroBytes(earlyKeyMaterial)
	key, iv := earlyKeyMaterial[:16], earlyKeyMaterial[16:28]

	pathField, err := sized([]byte(path))
	if err != nil {
		return nil, nil, nil, err
	}
	hostField, err := sized([]byte(host))
	if err != nil {
		return nil, nil, nil, err
	}
	routeInner := make([]byte, 0, len(pathField)+len(hostField)+4+len(payload))
	routeInner = append(routeInner, pathField...)
	routeInner = append(routeInner, hostField...)
	routeInner = append(routeInner, section(payload)...)
	route := section(routeInner)

	helloRecord, err := frameRecord(magicSystem, hello)
	if err != nil {
		return nil, nil, nil, err
	}
	extensionRecord, err := sealRecord(magicSystem, extensions, key, iv, 1)
	if err != nil {
		return nil, nil, nil, err
	}
	wire = append(wire, helloRecord...)
	wire = append(wire, extensionRecord...)
	var sequence uint64 = 2
	for offset := 0; offset < len(route); offset += maxRecordPlaintext {
		end := offset + maxRecordPlaintext
		if end > len(route) {
			end = len(route)
		}
		part, err := sealRecord(magicRecord, route[offset:end], key, iv, sequence)
		if err != nil {
			return nil, nil, nil, err
		}
		wire = append(wire, part...)
		sequence++
	}
	// The encrypted close is part of the authenticated record sequence.
	closePart, err := sealRecord(magicAlert, section([]byte{0, 1, 1}), key, iv, sequence)
	if err != nil {
		return nil, nil, nil, err
	}
	wire = append(wire, closePart...)
	return hello, extensions, wire, nil
}

// decodeShortReply authenticates the early-data reply and returns the
// concatenated application plaintext. Record layout is:
// ServerHello(0x16 plain) || Finished(0x16) || Data(0x17)* || Close(0x15).
func decodeShortReply(input []byte, session ShortSession, hello, extensions []byte) ([]byte, error) {
	records, err := parseAllRecords(input)
	if err != nil {
		return nil, err
	}
	if len(records) < 4 || records[0].typ != magicHandshake || records[1].typ != magicHandshake || records[len(records)-1].typ != magicAlert {
		return nil, errors.New("mmtls: invalid shortlink sequence")
	}
	for _, rec := range records[2 : len(records)-1] {
		if rec.typ != magicRecord {
			return nil, errors.New("mmtls: invalid shortlink sequence")
		}
	}

	// ServerHello: type 2, little-endian version, PSK cipher 0xA8, random and no extensions.
	top := newCursor(records[0].body)
	inner, err := top.sized(4)
	if err != nil {
		return nil, err
	}
	if err := top.end(); err != nil {
		return nil, err
	}
	c := newCursor(inner)
	kind, err := c.uint(1)
	if err != nil || kind != uint64(handshakeTypeServerHello) {
		return nil, errors.New("mmtls: unsupported shortlink selection")
	}
	version, err := c.take(2)
	if err != nil || !bytes.Equal(version, versionLE()) {
		return nil, errors.New("mmtls: unsupported shortlink selection")
	}
	cipherSuite, err := c.uint(2)
	if err != nil || cipherSuite != uint64(TLS_PSK_CBC_128_SHA256) {
		return nil, errors.New("mmtls: unsupported shortlink selection")
	}
	if _, err := c.take(32); err != nil {
		return nil, err
	}
	serverExtensions, err := c.sized(4)
	if err != nil {
		return nil, err
	}
	if err := c.end(); err != nil {
		return nil, err
	}
	e := newCursor(serverExtensions)
	count, err := e.uint(1)
	if err != nil || count != 0 {
		return nil, errors.New("mmtls: unsupported shortlink extensions")
	}
	if err := e.end(); err != nil {
		return nil, err
	}

	transcript := make([]byte, 0, len(hello)+len(extensions)+len(records[0].body))
	transcript = append(transcript, hello...)
	transcript = append(transcript, extensions...)
	transcript = append(transcript, records[0].body...)
	transcriptHash := sha256.Sum256(transcript)
	keyMaterial, err := expandLabel(session.AccessPSK, "handshake key expansion", transcriptHash[:], 28)
	if err != nil {
		return nil, err
	}
	defer zeroBytes(keyMaterial)
	key, iv := keyMaterial[:16], keyMaterial[16:28]

	finishPlain, err := openRecord(records[1], key, iv, 1)
	if err != nil {
		return nil, fmt.Errorf("mmtls: shortlink Finished record authentication failed: %w", err)
	}
	finish, err := signedPayload(finishPlain, handshakeTypeFinished)
	if err != nil {
		return nil, err
	}
	finishedKey, err := expandLabel(session.AccessPSK, "server finished", nil, 32)
	if err != nil {
		return nil, err
	}
	expected := hmacSHA256(finishedKey, transcriptHash[:])
	zeroBytes(finishedKey)
	if !hmacEqual(finish, expected) {
		return nil, errors.New("mmtls: shortlink Finished verification failed")
	}

	var plain []byte
	for i, rec := range records[2 : len(records)-1] {
		part, err := openRecord(rec, key, iv, uint64(i)+2)
		if err != nil {
			return nil, fmt.Errorf("mmtls: shortlink data record authentication failed: %w", err)
		}
		if len(plain)+len(part) > MaxMessageBytes {
			return nil, errors.New("mmtls: shortlink plaintext too large")
		}
		plain = append(plain, part...)
	}
	closePlain, err := openRecord(records[len(records)-1], key, iv, uint64(len(records)-1))
	if err != nil {
		return nil, fmt.Errorf("mmtls: shortlink close record authentication failed: %w", err)
	}
	if !bytes.Equal(closePlain, section([]byte{0, 1, 1})) {
		return nil, errors.New("mmtls: unexpected shortlink close")
	}
	return plain, nil
}
