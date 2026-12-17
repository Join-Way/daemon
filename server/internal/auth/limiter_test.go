package auth

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const secret = "the-right-secret"

func newTestLimiter() (*Limiter, *time.Time) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return NewLimiter(func() time.Time { return now }), &now
}

func TestLimiterRefusesEvenTheRightSecretWhenOutOfGuesses(t *testing.T) {
	l, now := newTestLimiter()
	ip := netip.MustParseAddr("203.0.113.7")
	for i := 1; i <= limiterBurst; i++ {
		want := Rejected
		if i == limiterBurst {
			want = LimitReached
		}
		if got, _ := l.Try(ip, "wrong", secret); got != want {
			t.Fatalf("guess %d: got %v, want %v", i, got, want)
		}
	}
	got, wait := l.Try(ip, secret, secret)
	if got != Limited || wait != limiterRefill {
		t.Fatalf("out of guesses: got %v, wait %v", got, wait)
	}
	if got, _ := l.Try(netip.MustParseAddr("203.0.113.8"), secret, secret); got != Accepted {
		t.Fatalf("another client must not be limited, got %v", got)
	}
	*now = now.Add(limiterRefill)
	if got, _ := l.Try(ip, secret, secret); got != Accepted {
		t.Fatalf("after a refill: got %v", got)
	}
	// The right secret costs nothing, a wrong one uses up the single refill.
	if got, _ := l.Try(ip, "wrong", secret); got != LimitReached {
		t.Fatalf("after a refill, wrong secret: got %v", got)
	}
}

func TestLimiterClockStepBackGivesNoFreeGuesses(t *testing.T) {
	l, now := newTestLimiter()
	ip := netip.MustParseAddr("203.0.113.7")
	start := *now
	for range limiterBurst - 2 { // two guesses are left
		l.Try(ip, "wrong", secret)
	}
	*now = start.Add(-time.Hour)
	if got, _ := l.Try(ip, "wrong", secret); got != Rejected { // recorded while the clock is back
		t.Fatalf("got %v", got)
	}
	*now = start
	checked := 0
	for range 2 * limiterBurst {
		if got, _ := l.Try(ip, "wrong", secret); got != Limited {
			checked++
		}
	}
	if checked != 1 {
		t.Fatalf("%d guesses were checked after the clock came back, want 1", checked)
	}
}

func TestLimiterNeverCountsTheRightSecret(t *testing.T) {
	l, _ := newTestLimiter()
	for range 10 * limiterBurst {
		if got, _ := l.Try(netip.MustParseAddr("203.0.113.7"), secret, secret); got != Accepted {
			t.Fatalf("got %v", got)
		}
	}
	if len(l.clients) != 0 {
		t.Fatal("a client without failures must not be stored")
	}
}

func TestLimiterParallelGuessesGetNoExtraTries(t *testing.T) {
	l, _ := newTestLimiter()
	var checked atomic.Int32
	var wg sync.WaitGroup
	for range 20 * limiterBurst {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if got, _ := l.Try(netip.MustParseAddr("203.0.113.7"), "wrong", secret); got != Limited {
				checked.Add(1)
			}
		}()
	}
	wg.Wait()
	if checked.Load() != limiterBurst {
		t.Fatalf("%d guesses were checked, want %d", checked.Load(), limiterBurst)
	}
}

func TestLimiterGroupsIPv6By64(t *testing.T) {
	l, _ := newTestLimiter()
	a, b := netip.MustParseAddr("2001:db8::1"), netip.MustParseAddr("2001:db8::ffff:2")
	for range limiterBurst {
		l.Try(a, "wrong", secret)
	}
	if got, _ := l.Try(b, "wrong", secret); got != Limited {
		t.Fatalf("same /64: got %v", got)
	}
	if got, _ := l.Try(netip.MustParseAddr("2001:db8:0:1::1"), "wrong", secret); got != Rejected {
		t.Fatalf("another /64: got %v", got)
	}
}

func TestLimiterMemoryIsBounded(t *testing.T) {
	l, _ := newTestLimiter()
	ip := netip.MustParseAddr("10.0.0.0")
	for range limiterMaxClients + 50 {
		ip = ip.Next()
		l.Try(ip, "wrong", secret)
	}
	if len(l.clients) > limiterMaxClients {
		t.Fatalf("%d clients stored", len(l.clients))
	}
}

func TestClientIP(t *testing.T) {
	for name, tc := range map[string]struct {
		remote string
		xff    []string
		want   string
	}{
		"direct":                              {"203.0.113.7:4000", nil, "203.0.113.7"},
		"public peer cannot forge the header": {"203.0.113.7:4000", []string{"198.51.100.1"}, "203.0.113.7"},
		"proxy on the same host":              {"127.0.0.1:4000", []string{"198.51.100.1"}, "198.51.100.1"},
		"proxy through the Docker network":    {"172.18.0.1:4000", []string{"198.51.100.1"}, "198.51.100.1"},
		"only the proxy's own entry counts":   {"127.0.0.1:4000", []string{"1.1.1.1, 198.51.100.1"}, "198.51.100.1"},
		"several headers":                     {"127.0.0.1:4000", []string{"1.1.1.1", "2.2.2.2,198.51.100.1"}, "198.51.100.1"},
		"entry with a port":                   {"127.0.0.1:4000", []string{"198.51.100.1:555"}, "198.51.100.1"},
		"IPv6":                                {"[::1]:4000", []string{"2001:db8::1"}, "2001:db8::1"},
		"IPv4-mapped peer":                    {"[::ffff:203.0.113.7]:4000", nil, "203.0.113.7"},
		"garbage falls back to the peer":      {"127.0.0.1:4000", []string{"unknown"}, "127.0.0.1"},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = tc.remote
			for _, v := range tc.xff {
				r.Header.Add("X-Forwarded-For", v)
			}
			if got := ClientIP(r).String(); got != tc.want {
				t.Fatalf("got %s, want %s", got, tc.want)
			}
		})
	}
}
