package mmtls

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func mustSized(t *testing.T, b []byte) []byte {
	t.Helper()
	out, err := sized(b)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func testShortSession() ShortSession {
	return ShortSession{
		AccessPSK: bytes.Repeat([]byte{0x42}, 32),
		Ticket: Ticket{
			Type:     1,
			Lifetime: 7200,
			Reserved: 0,
			Nonce:    bytes.Repeat([]byte{0x24}, 12),
			Opaque:   bytes.Repeat([]byte{0x17}, 32),
		},
	}
}

// handleMockShortExchange independently decrypts one client early-data request
// and builds an authenticated synthetic server reply, mirroring the Rust test
// helper. It returns the decrypted route plus the raw HTTP response body.
func handleMockShortExchange(t *testing.T, session ShortSession, wire, replyPayload []byte) (path, host string, payload, out []byte) {
	t.Helper()
	records, err := parseAllRecords(wire)
	if err != nil || len(records) < 4 {
		t.Fatalf("short request records: %v len=%d", err, len(records))
	}
	hello := records[0].body
	helloHash := sha256.Sum256(hello)
	early, err := expandLabel(session.AccessPSK, "early data key expansion", helloHash[:], 28)
	if err != nil {
		t.Fatal(err)
	}
	key, iv := early[:16], early[16:]
	extensions, err := openRecord(records[1], key, iv, 1)
	if err != nil {
		t.Fatalf("open extensions: %v", err)
	}
	var routeBytes []byte
	for i, rec := range records[2 : len(records)-1] {
		part, err := openRecord(rec, key, iv, uint64(i)+2)
		if err != nil {
			t.Fatalf("open route chunk %d: %v", i, err)
		}
		routeBytes = append(routeBytes, part...)
	}
	closePlain, err := openRecord(records[len(records)-1], key, iv, uint64(len(records)-1))
	if err != nil || !bytes.Equal(closePlain, section([]byte{0, 1, 1})) {
		t.Fatalf("bad client close: err=%v plain=%x", err, closePlain)
	}
	top := newCursor(routeBytes)
	routeBody, err := top.sized(4)
	if err != nil || top.end() != nil {
		t.Fatalf("route framing: %v", err)
	}
	r := newCursor(routeBody)
	pathBytes, err := r.sized(2)
	if err != nil {
		t.Fatal(err)
	}
	hostBytes, err := r.sized(2)
	if err != nil {
		t.Fatal(err)
	}
	payloadBytes, err := r.sized(4)
	if err != nil || r.end() != nil {
		t.Fatalf("route fields: %v", err)
	}

	helloInner := []byte{handshakeTypeServerHello}
	helloInner = append(helloInner, versionLE()...)
	helloInner = binary.BigEndian.AppendUint16(helloInner, TLS_PSK_CBC_128_SHA256)
	helloInner = append(helloInner, bytes.Repeat([]byte{0x55}, 32)...)
	helloInner = append(helloInner, section([]byte{0})...)
	serverHello := section(helloInner)
	transcript := append(append(append([]byte{}, hello...), extensions...), serverHello...)
	transcriptHash := sha256.Sum256(transcript)
	replyKeys, err := expandLabel(session.AccessPSK, "handshake key expansion", transcriptHash[:], 28)
	if err != nil {
		t.Fatal(err)
	}
	finishedKey, err := expandLabel(session.AccessPSK, "server finished", nil, 32)
	if err != nil {
		t.Fatal(err)
	}
	finish := hmacSHA256(finishedKey, transcriptHash[:])
	finishBody := section(append([]byte{handshakeTypeFinished}, mustSized(t, finish)...))

	out, err = frameRecord(magicHandshake, serverHello)
	if err != nil {
		t.Fatal(err)
	}
	finishRecord, err := sealRecord(magicHandshake, finishBody, replyKeys[:16], replyKeys[16:], 1)
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, finishRecord...)
	seq := uint64(2)
	if len(replyPayload) == 0 {
		empty, err := sealRecord(magicRecord, []byte{}, replyKeys[:16], replyKeys[16:], seq)
		if err != nil {
			t.Fatal(err)
		}
		out = append(out, empty...)
		seq++
	} else {
		for offset := 0; offset < len(replyPayload); offset += maxRecordPlaintext {
			end := offset + maxRecordPlaintext
			if end > len(replyPayload) {
				end = len(replyPayload)
			}
			part, err := sealRecord(magicRecord, replyPayload[offset:end], replyKeys[:16], replyKeys[16:], seq)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, part...)
			seq++
		}
	}
	closeRecord, err := sealRecord(magicAlert, section([]byte{0, 1, 1}), replyKeys[:16], replyKeys[16:], seq)
	if err != nil {
		t.Fatal(err)
	}
	out = append(out, closeRecord...)
	return string(pathBytes), string(hostBytes), cloneBytes(payloadBytes), out
}

func TestShortExchangeRoundTrip(t *testing.T) {
	session := testShortSession()
	for _, size := range []int{0, 1024, 60000, 98400, 200000} {
		payload := bytes.Repeat([]byte{0xa5}, size)
		reply := make([]byte, size)
		for i := range reply {
			reply[i] = byte(i*7 + 3)
		}
		var gotPath, gotHost string
		var gotPayload []byte
		calls := 0
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			calls++
			if req.Method != http.MethodPost || req.URL.Scheme != "http" || req.URL.Host != "short.weixin.qq.com" {
				return nil, fmt.Errorf("unexpected request target %s %s", req.Method, req.URL)
			}
			if !strings.HasPrefix(req.URL.Path, "/mmtls/") || len(req.URL.Path) != len("/mmtls/")+8 {
				return nil, fmt.Errorf("unexpected mmtls path %q", req.URL.Path)
			}
			if req.Header.Get("Upgrade") != "mmtls" || req.Header.Get("Content-Type") != "application/octet-stream" {
				return nil, fmt.Errorf("unexpected headers %v", req.Header)
			}
			body, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			var respBody []byte
			gotPath, gotHost, gotPayload, respBody = handleMockShortExchange(t, session, body, reply)
			return &http.Response{
				StatusCode: http.StatusOK,
				Body:       io.NopCloser(bytes.NewReader(respBody)),
				Header:     make(http.Header),
				Request:    req,
			}, nil
		})}
		out, err := ShortExchange(context.Background(), client, session, "short.weixin.qq.com", "/cgi-bin/micromsg-bin/heartbeat", payload)
		if err != nil {
			t.Fatalf("size %d: %v", size, err)
		}
		if calls != 1 {
			t.Fatalf("size %d: HTTP calls = %d", size, calls)
		}
		if !bytes.Equal(out, reply) {
			t.Fatalf("size %d: reply mismatch (got %d bytes)", size, len(out))
		}
		if !bytes.Equal(gotPayload, payload) {
			t.Fatalf("size %d: request payload mismatch", size)
		}
		if gotPath != "/cgi-bin/micromsg-bin/heartbeat" || gotHost != "short.weixin.qq.com" {
			t.Fatalf("size %d: route=%q host=%q", size, gotPath, gotHost)
		}
	}
}

func TestShortExchangeRejectsTamperedReply(t *testing.T) {
	session := testShortSession()
	for _, where := range []string{"finished", "close"} {
		client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			body, err := io.ReadAll(req.Body)
			if err != nil {
				return nil, err
			}
			var respBody []byte
			_, _, _, respBody = handleMockShortExchange(t, session, body, []byte("reply"))
			if where == "finished" {
				first, _, err := parseRecord(respBody)
				if err != nil {
					return nil, err
				}
				secondStart := 5 + len(first.body)
				respBody[secondStart+5] ^= 1
			} else {
				respBody[len(respBody)-1] ^= 1
			}
			return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(respBody)), Header: make(http.Header), Request: req}, nil
		})}
		if _, err := ShortExchange(context.Background(), client, session, "short.weixin.qq.com", "/cgi-bin/micromsg-bin/heartbeat", []byte("hello")); err == nil {
			t.Fatalf("tampered %s reply was accepted", where)
		}
	}
}

func TestShortExchangeValidatesBeforeSending(t *testing.T) {
	session := testShortSession()
	called := false
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		called = true
		return nil, fmt.Errorf("must not be called")
	})}
	if _, err := ShortExchange(context.Background(), client, session, "short.weixin.qq.com", "/cgi-bin/other", []byte("x")); err == nil {
		t.Fatal("invalid route accepted")
	}
	if _, err := ShortExchange(context.Background(), client, session, "127.0.0.1", "/cgi-bin/micromsg-bin/heartbeat", []byte("x")); err == nil {
		t.Fatal("invalid host accepted")
	}
	if _, err := ShortExchangeRaw(context.Background(), client, session, "short.weixin.qq.com", "/custom?x=1", []byte("x")); err == nil {
		t.Fatal("invalid raw path accepted")
	}
	if _, err := ShortExchange(context.Background(), client, session, "short.weixin.qq.com", "/cgi-bin/micromsg-bin/heartbeat", make([]byte, MaxMessageBytes+1)); err == nil {
		t.Fatal("oversized payload accepted")
	}
	if called {
		t.Fatal("a rejected request reached the HTTP transport")
	}
}

func TestShortExchangeRawUsesRawPath(t *testing.T) {
	session := testShortSession()
	var gotPath string
	client := &http.Client{Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return nil, err
		}
		var respBody []byte
		gotPath, _, _, respBody = handleMockShortExchange(t, session, body, []byte("raw-ok"))
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(respBody)), Header: make(http.Header), Request: req}, nil
	})}
	out, err := ShortExchangeRaw(context.Background(), client, session, "short.weixin.qq.com", "/custom/path_1", []byte("raw"))
	if err != nil {
		t.Fatal(err)
	}
	if string(out) != "raw-ok" || gotPath != "/custom/path_1" {
		t.Fatalf("raw exchange got path=%q reply=%q", gotPath, out)
	}
}
