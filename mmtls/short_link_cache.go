package mmtls

import (
	"sync"
	"time"
)

const (
	// shortLinkMaxReuse bounds reuse of one ticket even if its lifetime is longer.
	shortLinkMaxReuse = time.Hour
	// shortLinkExpiryMargin stops using a ticket this long before it expires.
	shortLinkExpiryMargin = 60 * time.Second
	// callShortLinkMaxReuse is stricter for call requests: an uncertain call
	// request is never retried automatically.
	callShortLinkMaxReuse = 15 * time.Minute
)

type cachedShortLink struct {
	host         string
	session      ShortSession
	issuedAt     time.Time
	issuedUnixMs int64
}

func (c *cachedShortLink) reusable(host string, now time.Time) bool {
	if c.host != host {
		return false
	}
	lifetimeMs := uint64(c.session.Ticket.Lifetime) * 1000
	marginMs := uint64(shortLinkExpiryMargin / time.Millisecond)
	usableMs := uint64(0)
	if lifetimeMs > marginMs {
		usableMs = lifetimeMs - marginMs
	}
	if maxMs := uint64(shortLinkMaxReuse / time.Millisecond); usableMs > maxMs {
		usableMs = maxMs
	}
	age := now.Sub(c.issuedAt)
	return age >= 0 && age < time.Duration(usableMs)*time.Millisecond
}

// youngerThan requires the ticket to be younger than maxAge on both the
// monotonic and wall clocks. A clock that stopped during sleep or was set
// back never makes a ticket look fresh.
func (c *cachedShortLink) youngerThan(maxAge time.Duration, now time.Time) bool {
	age := now.Sub(c.issuedAt)
	if age < 0 || age >= maxAge {
		return false
	}
	wallAge := now.UnixMilli() - c.issuedUnixMs
	return wallAge >= 0 && wallAge < maxAge.Milliseconds()
}

// ShortLinkCache remembers the short-link resumption material issued by the
// latest long-link handshake for one host. It is safe for concurrent use and
// holds secret material only in memory.
type ShortLinkCache struct {
	mu    sync.Mutex
	entry *cachedShortLink
	now   func() time.Time // test hook; nil uses time.Now
}

func (c *ShortLinkCache) clockNow() time.Time {
	if c.now != nil {
		return c.now()
	}
	return time.Now()
}

// Get returns a copy of the cached session for host while it is reusable for
// ordinary short-link requests.
func (c *ShortLinkCache) Get(host string) (ShortSession, bool) {
	now := c.clockNow()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entry == nil || !c.entry.reusable(host, now) {
		return ShortSession{}, false
	}
	return c.entry.session.clone(), true
}

// GetForCall is Get with the stricter 15-minute freshness bound on both
// monotonic and wall clocks.
func (c *ShortLinkCache) GetForCall(host string) (ShortSession, bool) {
	now := c.clockNow()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entry == nil || !c.entry.reusable(host, now) || !c.entry.youngerThan(callShortLinkMaxReuse, now) {
		return ShortSession{}, false
	}
	return c.entry.session.clone(), true
}

// PutIssued stores the session issued by a long-link handshake to host.
func (c *ShortLinkCache) PutIssued(host string, session ShortSession) {
	now := c.clockNow()
	next := &cachedShortLink{
		host:         host,
		session:      session.clone(),
		issuedAt:     now,
		issuedUnixMs: now.UnixMilli(),
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entry != nil {
		c.entry.session.Wipe()
	}
	c.entry = next
}

// Invalidate forgets the cached session so the next request performs a fresh
// long-link handshake.
func (c *ShortLinkCache) Invalidate() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.entry != nil {
		c.entry.session.Wipe()
		c.entry = nil
	}
}
