package jobs

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/join-way/daemon/server/internal/checks"
	"github.com/join-way/daemon/server/internal/db"
)

// How often the certificate and the domain are looked up again. The HTTP
// probe runs every interval; these change rarely and cost more.
const (
	CertRecheck   = 6 * time.Hour
	DomainRecheck = 24 * time.Hour
)

// Probes are the network probes a check runs. Tests replace them.
type Probes struct {
	HTTP         func(ctx context.Context, url string) checks.HTTPResult
	CertExpiry   func(ctx context.Context, url string) (time.Time, error)
	DomainExpiry func(ctx context.Context, domain string) (time.Time, error)
}

// RunCheck probes one site and records the result. A check deleted while it
// was being probed is ignored.
func RunCheck(ctx context.Context, pool *pgxpool.Pool, probes Probes, failuresToDown int, id uuid.UUID, now time.Time) error {
	c, err := db.New(pool).GetCheck(ctx, id)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}

	res := probes.HTTP(ctx, c.Url)

	u, err := url.Parse(c.Url)
	if err != nil {
		return fmt.Errorf("check %s: stored URL does not parse: %w", id, err)
	}
	var cert, domain *lookup
	if u.Scheme == "https" && due(c.CertCheckedAt, now, CertRecheck) {
		t, err := probes.CertExpiry(ctx, c.Url)
		cert = newLookup(t, err)
	}
	domainName := checks.RegistrableDomain(u.Hostname())
	if domainName != "" && due(c.DomainCheckedAt, now, DomainRecheck) {
		t, err := probes.DomainExpiry(ctx, domainName)
		domain = newLookup(t, err)
	}

	return db.InTx(ctx, pool, func(q *db.Queries, _ pgx.Tx) error {
		cur, err := q.LockCheck(ctx, id)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil // deleted while probing
		}
		if err != nil {
			return err
		}
		status, failures := cur.Status, cur.ConsecutiveFailures
		if res.OK {
			status, failures = "up", 0
		} else {
			failures++
			if int(failures) >= failuresToDown {
				status = "down"
			}
		}
		if err := q.RecordCheckRun(ctx, db.RecordCheckRunParams{
			ID: id, Status: status, ConsecutiveFailures: failures, LastCheckedAt: &now,
			LastHttpStatus: int32Ptr(res.Status), LastLatencyMs: int32Ptr(res.LatencyMS), LastError: res.Error,
		}); err != nil {
			return err
		}
		if cert != nil {
			if err := q.RecordCertResult(ctx, db.RecordCertResultParams{
				ID: id, CertExpiresAt: cert.expires, CertError: cert.err, CertCheckedAt: &now,
			}); err != nil {
				return err
			}
		}
		if domain != nil {
			if err := q.RecordDomainResult(ctx, db.RecordDomainResultParams{
				ID: id, Domain: &domainName, DomainExpiresAt: domain.expires, DomainError: domain.err, DomainCheckedAt: &now,
			}); err != nil {
				return err
			}
		}
		return q.InsertCheckResult(ctx, db.InsertCheckResultParams{
			CheckID: id, CheckedAt: now, Ok: res.OK,
			HttpStatus: int32Ptr(res.Status), LatencyMs: int32Ptr(res.LatencyMS), Error: res.Error,
		})
	})
}

// lookup is a cert or domain result. On failure the previous expiry is kept:
// a WHOIS hiccup must not erase a known date.
type lookup struct {
	expires *time.Time
	err     *string
}

func newLookup(t time.Time, err error) *lookup {
	if err != nil {
		msg := checks.ShortError(err)
		return &lookup{err: &msg}
	}
	t = t.UTC()
	return &lookup{expires: &t}
}

func due(last *time.Time, now time.Time, every time.Duration) bool {
	return last == nil || now.Sub(*last) >= every
}

func int32Ptr(v *int) *int32 {
	if v == nil {
		return nil
	}
	n := int32(*v) //nolint:gosec // HTTP status codes and latencies in ms fit in int32
	return &n
}
