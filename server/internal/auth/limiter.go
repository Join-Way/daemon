package auth

import (
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Failed guesses allowed per client: a burst for typos, then one per refill.
// That is at most 120 guesses an hour from one address.
const (
	limiterBurst  = 10
	limiterRefill = 30 * time.Second
	// limiterMaxClients bounds memory when many addresses send wrong tokens.
	limiterMaxClients = 10_000
)

// Result is the outcome of one guess.
type Result int

// Outcomes of Limiter.Try.
const (
	Accepted     Result = iota
	Rejected            // wrong secret
	LimitReached        // wrong secret, and the last guess this client had
	Limited             // not checked: the client has no guesses left
)

// Limiter slows down guessing of one secret. Only wrong guesses count, so a
// client with the right secret is never limited by its own traffic. State is
// in memory: it is lost on restart and not shared between replicas.
type Limiter struct {
	now func() time.Time

	mu      sync.Mutex
	clients map[netip.Prefix]*bucket
}

// bucket holds the guesses left at a point in time.
type bucket struct {
	left float64
	at   time.Time
}

// NewLimiter returns an empty limiter that reads time from now.
func NewLimiter(now func() time.Time) *Limiter {
	return &Limiter{now: now, clients: map[netip.Prefix]*bucket{}}
}

// Try compares given with expected unless the client is out of guesses. The
// second value is how long to wait, set only for Limited. While limited, even
// the right secret is refused: answering differently would reveal it.
//
// The comparison runs under the lock, so parallel requests cannot get more
// guesses than sequential ones.
func (l *Limiter) Try(client netip.Addr, given, expected string) (Result, time.Duration) {
	key := clientKey(client)
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()

	b, known := l.clients[key]
	left := float64(limiterBurst)
	if known {
		left = b.leftAt(now)
	}
	if left < 1 {
		return Limited, time.Duration((1 - left) * float64(limiterRefill))
	}
	if Equal(given, expected) {
		return Accepted, 0
	}
	if !known {
		l.makeRoom(now)
		b = &bucket{}
		l.clients[key] = b
	}
	// A clock that steps back must not move at back: when it recovers, the
	// time between would refill guesses that were never waited for.
	b.left, b.at = left-1, laterOf(b.at, now)
	if b.left < 1 {
		return LimitReached, 0
	}
	return Rejected, 0
}

func laterOf(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}

func (b *bucket) leftAt(now time.Time) float64 {
	elapsed := max(now.Sub(b.at), 0)
	return min(b.left+float64(elapsed)/float64(limiterRefill), limiterBurst)
}

// makeRoom keeps the map under its cap: it drops clients that have all their
// guesses back and, if there are none, an arbitrary one.
func (l *Limiter) makeRoom(now time.Time) {
	if len(l.clients) < limiterMaxClients {
		return
	}
	for key, b := range l.clients {
		if b.leftAt(now) >= limiterBurst {
			delete(l.clients, key)
		}
	}
	for key := range l.clients {
		if len(l.clients) < limiterMaxClients {
			return
		}
		delete(l.clients, key)
	}
}

// clientKey groups IPv6 clients by /64: one host usually owns a whole /64.
func clientKey(ip netip.Addr) netip.Prefix {
	bits := ip.BitLen()
	if ip.Is6() {
		bits = 64
	}
	p, _ := ip.Prefix(bits) // the zero Addr gives the zero Prefix, one shared key
	return p
}

// ClientIP returns the address to limit by. Behind a reverse proxy that is the
// last X-Forwarded-For entry, the one the proxy itself added; earlier entries
// come from the client and can be forged. The header counts only when the
// direct peer is loopback or private, as a proxy on the same host or Docker
// network is, so clients that reach the server from the internet cannot use it.
func ClientIP(r *http.Request) netip.Addr {
	peer := parseIP(r.RemoteAddr)
	if !peer.IsLoopback() && !peer.IsPrivate() {
		return peer
	}
	values := r.Header.Values("X-Forwarded-For")
	if len(values) == 0 {
		return peer
	}
	last := values[len(values)-1]
	if ip := parseIP(last[strings.LastIndex(last, ",")+1:]); ip.IsValid() {
		return ip
	}
	return peer
}

// parseIP reads "ip" or "ip:port" and returns the zero Addr for anything else.
func parseIP(s string) netip.Addr {
	s = strings.TrimSpace(s)
	ip, err := netip.ParseAddr(s)
	if err != nil {
		ap, err := netip.ParseAddrPort(s)
		if err != nil {
			return netip.Addr{}
		}
		ip = ap.Addr()
	}
	return ip.Unmap().WithZone("")
}
