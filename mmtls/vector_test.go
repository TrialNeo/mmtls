package mmtls

import (
	"bytes"
	"crypto/ecdh"
	"encoding/hex"
	"testing"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad test hex: %v", err)
	}
	return b
}

// TestPublishedMMTLSVector checks the record layer against the published
// known-answer vector also used by the Rust implementation.
func TestPublishedMMTLSVector(t *testing.T) {
	key := mustHex(t, "29b37affd98238fb0370c564d8fa992e")
	wireNonce := mustHex(t, "36ee037a258fbb83ca1f9762")
	baseIV := cloneBytes(wireNonce)
	xorNonce(baseIV, 1) // sealRecord applies sequence 1 again, yielding wireNonce.
	plain := mustHex(t, "0000002314002009d6fc43a65a48dd64e3b6846562d13752f5abc2cb254539906ecd429df71082")
	expected := mustHex(t, "16f1040037e4bdea652cd80a273fd2ef549df4c87c1083c23f658fcc2d4152d163bc809f35a56fd0f4a62caa138d765a086eec02e21704892a981cf7")

	got, err := sealRecord(magicHandshake, plain, key, baseIV, 1)
	if err != nil {
		t.Fatalf("seal: %v", err)
	}
	if !bytes.Equal(got, expected) {
		t.Fatalf("seal mismatch\ngot  %x\nwant %x", got, expected)
	}
	rec, n, err := parseRecord(expected)
	if err != nil || n != len(expected) {
		t.Fatalf("parse record: n=%d err=%v", n, err)
	}
	opened, err := openRecord(rec, key, baseIV, 1)
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	if !bytes.Equal(opened, plain) {
		t.Fatal("opened plaintext mismatch")
	}
	if _, err := openRecord(rec, key, baseIV, 2); err == nil {
		t.Fatal("record opened under the wrong sequence")
	}
	tampered := rec
	tampered.body = cloneBytes(rec.body)
	tampered.body[len(tampered.body)-1] ^= 1
	if _, err := openRecord(tampered, key, baseIV, 1); err == nil {
		t.Fatal("tampered record authenticated")
	}
}

// TestZeroPrefixedP256Secret checks the fixed-width shared coordinate and the
// handshake key schedule against an independently generated vector.
func TestZeroPrefixedP256Secret(t *testing.T) {
	scalar := func(v ...byte) []byte {
		b := make([]byte, 32)
		copy(b[32-len(v):], v)
		return b
	}
	own, err := ecdh.P256().NewPrivateKey(scalar(1))
	if err != nil {
		t.Fatal(err)
	}
	peer, err := ecdh.P256().NewPrivateKey(scalar(1, 123))
	if err != nil {
		t.Fatal(err)
	}
	shared, err := own.ECDH(peer.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	if got, want := hex.EncodeToString(shared), "005543894af3d00ed7d740abdbd75c96b06877b787db5f70eea78b90a8d7c00a"; got != want {
		t.Fatalf("shared coordinate = %s, want %s", got, want)
	}
	secret, err := handshakeSecret(shared)
	if err != nil {
		t.Fatal(err)
	}
	transcript := []byte("synthetic client hellosynthetic server hello")
	keys, err := deriveTrafficKeys(secret, "handshake key expansion", transcript)
	if err != nil {
		t.Fatal(err)
	}
	wire := mustHex(t, "16f10400314bbd4e0fa2f28903e143496cf3f42dd756b3e792e8359afb180b5bfaff820fcb03742b63ba60e98e9e3ac32f99f851f031")
	rec, _, err := parseRecord(wire)
	if err != nil {
		t.Fatal(err)
	}
	plain, err := openRecord(rec, keys.serverKey, keys.serverNonce, 1)
	if err != nil {
		t.Fatalf("open independent server record: %v", err)
	}
	if string(plain) != "synthetic server signature record" {
		t.Fatalf("unexpected plaintext %q", plain)
	}
	if _, err := openRecord(rec, keys.serverKey, keys.serverNonce, 2); err == nil {
		t.Fatal("opened under wrong sequence")
	}
	if err := handshakeSecretCheck([]byte{1}); err == nil {
		t.Fatal("accepted a short shared secret")
	}
}

func handshakeSecretCheck(b []byte) error {
	_, err := handshakeSecret(b)
	return err
}

func TestHostValidation(t *testing.T) {
	for _, host := range []string{"long.weixin.qq.com", "short.weixin.qq.com", "x.wechat.com"} {
		if err := ValidateHost(host); err != nil {
			t.Errorf("ValidateHost(%q) = %v", host, err)
		}
	}
	for _, host := range []string{"", "localhost", "127.0.0.1", "long.weixin.qq.com.attacker.org", "-x.wechat.com", "x.wechat.com:80", "X.wechat.com", "foo.wechat.com."} {
		if err := ValidateHost(host); err == nil {
			t.Errorf("ValidateHost(%q) accepted", host)
		}
	}
}

func TestShortRouteValidation(t *testing.T) {
	valid := []string{
		"/cgi-bin/micromsg-bin/heartbeat",
		"/cgi-bin/micromsg-bin/mm_ilink_cloud_app_auth",
		"/cgi-bin/mmbiz-bin/wxaattr/wxaattrsync",
		"/cgi-bin/mmbiz-bin/wxaapp/getwxacdndownloadurl",
		"/cgi-bin/mmbiz-bin/bizattr/bizattrsync",
		"/cgi-bin/mmbiz-bin/bizattr/subscribemsg",
		"/cgi-bin/mmpay-bin/receivewxhb",
		"/cgi-bin/mmpay-bin/openwxhb",
		"/cgi-bin/mmpay-bin/qrydetailwxhb",
		"/cgi-bin/spr-bin/textlangdetect",
	}
	for _, path := range valid {
		if err := ValidateShortRoute(path); err != nil {
			t.Errorf("ValidateShortRoute(%q) = %v", path, err)
		}
	}
	invalid := []string{
		"",
		"/cgi-bin/micromsg-bin/another_route",
		"/cgi-bin/micromsg-bin/mm_ilink_cloud_app_auth/extra",
		"/cgi-bin/micromsg-bin/mm_ilink_cloud_app_auth?x=1",
		"/cgi-bin/micromsg-bin/mm_ilink_cloud_app_auth#x",
		"/cgi-bin/micromsg-bin/mm_ilink_cloud_app_auth\r\nX: y",
		"/cgi-bin/micromsg-bin/mm_ilink_cloud_app_auth\x00",
		"/cgi-bin/micromsg-bin/%2e%2e",
		"/cgi-bin/micromsg-bin/../x",
		"/cgi-bin/micromsg-bin/\\x",
		"/cgi-bin/micromsg-bin/音",
		"http://example.test/cgi-bin/micromsg-bin/heartbeat",
		"/cgi-bin/mmbiz-bin/",
		"/cgi-bin/mmbiz-bin/js-login",
		"/cgi-bin/mmbiz-bin/wxaattr/wxaattrsync/",
		"/cgi-bin/mmpay-bin/other",
		"/cgi-bin/mmpay-bin/Openwxhb",
		"/cgi-bin/spr-bin/webtranslationh5",
	}
	for _, path := range invalid {
		if err := ValidateShortRoute(path); err == nil {
			t.Errorf("ValidateShortRoute(%q) accepted", path)
		}
	}
}

func TestRawRPCPathValidation(t *testing.T) {
	for _, path := range []string{"/", "/custom/path_1", "/cgi-bin/other.json", "/a//b"} {
		if err := validateRawRPCPath(path); err != nil {
			t.Errorf("validateRawRPCPath(%q) = %v", path, err)
		}
	}
	long := "/" + string(bytes.Repeat([]byte{'a'}, maxRawRPCPathBytes))
	for _, path := range []string{"", "relative", "/a?x=1", "/a#f", "/a\\b", "/a/../b", "/a b", "/音", long} {
		if err := validateRawRPCPath(path); err == nil {
			t.Errorf("validateRawRPCPath(%q) accepted", path)
		}
	}
}
