package mmtls

import (
	"bytes"
	"testing"
	"time"
)

func TestShortLinkCacheReuseRules(t *testing.T) {
	base := time.Unix(1700000000, 0)
	now := base
	cache := &ShortLinkCache{now: func() time.Time { return now }}
	host := "long.weixin.qq.com"

	session := testShortSession()
	session.Ticket.Lifetime = 7200
	cache.PutIssued(host, session)

	if _, ok := cache.Get(host); !ok {
		t.Fatal("fresh ticket not reusable")
	}
	if _, ok := cache.Get("other.weixin.qq.com"); ok {
		t.Fatal("ticket reusable for another host")
	}
	// 7200s lifetime minus 60s margin is capped at one hour.
	now = base.Add(time.Hour - time.Millisecond)
	if _, ok := cache.Get(host); !ok {
		t.Fatal("ticket expired before the one-hour cap")
	}
	now = base.Add(time.Hour)
	if _, ok := cache.Get(host); ok {
		t.Fatal("ticket reusable at the one-hour cap")
	}

	// Call requests additionally require both clocks to be younger than 15 minutes.
	now = base
	cache.PutIssued(host, session)
	now = base.Add(callShortLinkMaxReuse - time.Millisecond)
	if _, ok := cache.GetForCall(host); !ok {
		t.Fatal("call ticket expired before 15 minutes")
	}
	now = base.Add(callShortLinkMaxReuse)
	if _, ok := cache.GetForCall(host); ok {
		t.Fatal("call ticket reusable at 15 minutes")
	}
	if _, ok := cache.Get(host); !ok {
		t.Fatal("call limit should not evict the ticket for ordinary requests")
	}

	// A shorter server lifetime still applies: 600s - 60s margin = 540s.
	shortLifetime := testShortSession()
	shortLifetime.Ticket.Lifetime = 600
	now = base
	cache.PutIssued(host, shortLifetime)
	now = base.Add(540*time.Second - time.Millisecond)
	if _, ok := cache.Get(host); !ok {
		t.Fatal("600s ticket expired before 540s")
	}
	now = base.Add(540 * time.Second)
	if _, ok := cache.Get(host); ok {
		t.Fatal("600s ticket reusable at 540s")
	}

	// Tickets that expire within the margin are never reused.
	tooShort := testShortSession()
	tooShort.Ticket.Lifetime = 60
	now = base
	cache.PutIssued(host, tooShort)
	if _, ok := cache.Get(host); ok {
		t.Fatal("ticket with lifetime <= expiry margin reused")
	}

	// A clock set back before issuance does not make the ticket fresh.
	now = base
	cache.PutIssued(host, session)
	now = base.Add(-time.Second)
	if _, ok := cache.Get(host); ok {
		t.Fatal("ticket reusable after clock moved backwards")
	}

	// Invalidate drops the cached secret material.
	now = base
	cache.PutIssued(host, session)
	cache.Invalidate()
	if _, ok := cache.Get(host); ok {
		t.Fatal("invalidated ticket still reusable")
	}

	// Get and PutIssued copy the secret slices.
	cache.PutIssued(host, session)
	first, _ := cache.Get(host)
	first.AccessPSK[0] ^= 0xFF
	first.Ticket.Opaque[0] ^= 0xFF
	second, _ := cache.Get(host)
	if !bytes.Equal(second.AccessPSK, session.AccessPSK) || !bytes.Equal(second.Ticket.Opaque, session.Ticket.Opaque) {
		t.Fatal("mutating a returned ShortSession changed cache state")
	}
	original := session.clone()
	cache.PutIssued(host, session)
	session.AccessPSK[0] ^= 0xFF
	third, _ := cache.Get(host)
	if !bytes.Equal(third.AccessPSK, original.AccessPSK) {
		t.Fatal("mutating the caller's ShortSession changed cache state")
	}
}
