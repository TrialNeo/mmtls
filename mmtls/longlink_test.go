package mmtls

import (
	"bytes"
	"encoding/binary"
	"math"
	"testing"
)

func TestLonglinkFramesCanSplitOrShareRecords(t *testing.T) {
	a, err := PackLonglink(24, 0, []byte{0, 0, 0, 6})
	if err != nil {
		t.Fatal(err)
	}
	b, err := PackLonglink(1000000238, 23, bytes.Repeat([]byte{2}, 256))
	if err != nil {
		t.Fatal(err)
	}
	both := append(append([]byte{}, a...), b...)
	for cut := 0; cut < len(a); cut++ {
		d := newLonglinkDecoder(MaxMessageBytes)
		if err := d.feed(both[:cut]); err != nil {
			t.Fatal(err)
		}
		if p, err := d.nextPacket(); err != nil || p != nil {
			t.Fatalf("cut %d: early packet=%v err=%v", cut, p, err)
		}
		if err := d.feed(both[cut:]); err != nil {
			t.Fatal(err)
		}
		p, err := d.nextPacket()
		if err != nil || p == nil || p.Command != 24 || p.Sequence != 0 {
			t.Fatalf("cut %d: first packet=%v err=%v", cut, p, err)
		}
		p, err = d.nextPacket()
		if err != nil || p == nil || p.Command != 1000000238 || p.Sequence != 23 || len(p.Payload) != 256 {
			t.Fatalf("cut %d: second packet=%v err=%v", cut, p, err)
		}
		if p, err := d.nextPacket(); err != nil || p != nil {
			t.Fatalf("cut %d: trailing packet=%v err=%v", cut, p, err)
		}
	}

	for _, n := range []uint32{0, 15, MaxMessageBytes + 17, math.MaxUint32} {
		d := newLonglinkDecoder(MaxMessageBytes)
		var head [4]byte
		binary.BigEndian.PutUint32(head[:], n)
		if err := d.feed(head[:]); err != nil {
			t.Fatal(err)
		}
		if _, err := d.nextPacket(); err == nil {
			t.Fatalf("accepted invalid longlink length %d", n)
		}
	}

	invalid := cloneBytes(a)
	invalid[7] = 2
	d := newLonglinkDecoder(MaxMessageBytes)
	if err := d.feed(invalid[:8]); err != nil {
		t.Fatal(err)
	}
	if _, err := d.nextPacket(); err == nil {
		t.Fatal("accepted invalid longlink magic")
	}

	limited := newLonglinkDecoder(128)
	if err := limited.feed(b[:4]); err != nil {
		t.Fatal(err)
	}
	if _, err := limited.nextPacket(); err == nil {
		t.Fatal("accepted a packet above the receive budget")
	}

	payload := bytes.Repeat([]byte{7}, 200000)
	large, err := longlinkEnvelope(1000000121, 9, payload)
	if err != nil {
		t.Fatal(err)
	}
	d = newLonglinkDecoder(MaxMessageBytes)
	for offset := 0; offset < len(large); offset += 20000 {
		end := offset + 20000
		if end > len(large) {
			end = len(large)
		}
		if err := d.feed(large[offset:end]); err != nil {
			t.Fatal(err)
		}
	}
	p, err := d.nextPacket()
	if err != nil || p == nil || p.Command != 1000000121 || p.Sequence != 9 || !bytes.Equal(p.Payload, payload) {
		t.Fatalf("large packet mismatch: p=%v err=%v", p, err)
	}
}

func TestMalformedEnvelopes(t *testing.T) {
	if _, err := UnpackLonglink(nil); err == nil {
		t.Fatal("accepted empty envelope")
	}
	if _, err := parseServerHello([]byte{0, 0, 0, 0}); err == nil {
		t.Fatal("accepted malformed ServerHello")
	}
	v, err := PackLonglink(6, 123, []byte{1, 2})
	if err != nil {
		t.Fatal(err)
	}
	v[3] ^= 1
	if _, err := UnpackLonglink(v); err == nil {
		t.Fatal("accepted envelope with inconsistent length")
	}
	if _, err := PackLonglink(1, 1, bytes.Repeat([]byte{1}, maxLonglinkPayload+1)); err == nil {
		t.Fatal("PackLonglink accepted more than one record can carry")
	}
}

// TestSealApplicationFragmentation mirrors the Rust record-splitting cases:
// each long-link frame spans consecutive records and the following command
// keeps its own long-link sequence while MMTLS counters stay in sync.
func TestSealApplicationFragmentation(t *testing.T) {
	cases := []struct {
		size      int
		plaintext []int
	}{
		{8192, []int{8208}},
		{65503, []int{65519}},
		{65504, []int{65519, 1}},
		{131072, []int{65519, 65519, 50}},
	}
	for _, tc := range cases {
		m := &MMTLS{
			appKey: &trafficKeyPair{
				clientKey:   bytes.Repeat([]byte{1}, 16),
				serverKey:   bytes.Repeat([]byte{3}, 16),
				clientNonce: bytes.Repeat([]byte{2}, 12),
				serverNonce: bytes.Repeat([]byte{4}, 12),
			},
			clientSeq: 3,
			state:     stateEstablished,
		}
		payload := make([]byte, tc.size)
		for i := range payload {
			payload[i] = byte(i % 251)
		}
		large, err := m.sealFragmentedApplication(68, 9, payload)
		if err != nil {
			t.Fatalf("size %d: %v", tc.size, err)
		}
		tail, err := m.sealApplication(6, 10, nil)
		if err != nil {
			t.Fatalf("size %d tail: %v", tc.size, err)
		}
		records, err := parseAllRecords(append(large, tail...))
		if err != nil {
			t.Fatalf("size %d parse: %v", tc.size, err)
		}
		if len(records) != len(tc.plaintext)+1 {
			t.Fatalf("size %d: got %d records, want %d", tc.size, len(records), len(tc.plaintext)+1)
		}
		decoder := newLonglinkDecoder(MaxMessageBytes)
		var packets []*Longlink
		for i, rec := range records {
			if rec.typ != magicRecord {
				t.Fatalf("size %d record %d type %x", tc.size, i, rec.typ)
			}
			if i < len(tc.plaintext) && len(rec.body) != tc.plaintext[i]+16 {
				t.Fatalf("size %d record %d body len %d, want %d", tc.size, i, len(rec.body), tc.plaintext[i]+16)
			}
			plain, err := openRecord(rec, m.appKey.clientKey, m.appKey.clientNonce, uint64(3+i))
			if err != nil {
				t.Fatalf("size %d record %d open: %v", tc.size, i, err)
			}
			if i < len(tc.plaintext) && len(plain) != tc.plaintext[i] {
				t.Fatalf("size %d record %d plain len %d, want %d", tc.size, i, len(plain), tc.plaintext[i])
			}
			if _, err := openRecord(rec, m.appKey.clientKey, m.appKey.clientNonce, uint64(4+i)); err == nil {
				t.Fatalf("size %d record %d opened with next sequence", tc.size, i)
			}
			if err := decoder.feed(plain); err != nil {
				t.Fatal(err)
			}
			for {
				p, err := decoder.nextPacket()
				if err != nil {
					t.Fatal(err)
				}
				if p == nil {
					break
				}
				packets = append(packets, p)
			}
		}
		if len(packets) != 2 {
			t.Fatalf("size %d: got %d packets, want 2", tc.size, len(packets))
		}
		if packets[0].Command != 68 || packets[0].Sequence != 9 || !bytes.Equal(packets[0].Payload, payload) {
			t.Fatalf("size %d: large packet mismatch", tc.size)
		}
		if packets[1].Command != 6 || packets[1].Sequence != 10 || len(packets[1].Payload) != 0 {
			t.Fatalf("size %d: following packet mismatch: %+v", tc.size, packets[1])
		}
		if want := uint64(4 + len(tc.plaintext)); m.clientSeq != want {
			t.Fatalf("size %d: clientSeq=%d want %d", tc.size, m.clientSeq, want)
		}
	}
}

func TestOversizedOrExhaustedSendWritesNothing(t *testing.T) {
	m := &MMTLS{
		appKey: &trafficKeyPair{
			clientKey:   bytes.Repeat([]byte{1}, 16),
			clientNonce: bytes.Repeat([]byte{2}, 12),
		},
		clientSeq: 3,
		state:     stateEstablished,
	}
	if _, err := m.sealApplication(68, 9, bytes.Repeat([]byte{1}, 65504)); err == nil {
		t.Fatal("single-record send accepted 65504 bytes")
	}
	if _, err := m.sealFragmentedApplication(68, 9, bytes.Repeat([]byte{1}, maxFragmentedPayload+1)); err == nil {
		t.Fatal("fragmented send accepted more than 144 KiB")
	}
	if m.clientSeq != 3 {
		t.Fatalf("failed sends changed clientSeq to %d", m.clientSeq)
	}
	m.clientSeq = math.MaxUint64 - 1
	if _, err := m.sealFragmentedApplication(68, 9, bytes.Repeat([]byte{1}, 65504)); err == nil {
		t.Fatal("exhausted sequence accepted a two-record send")
	}
	if m.clientSeq != math.MaxUint64-1 {
		t.Fatalf("exhausted send changed clientSeq to %d", m.clientSeq)
	}
}
