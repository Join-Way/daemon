package vulnscan

import (
	"context"
	"errors"
	"sync"
	"time"

	"github.com/join-way/daemon/server/internal/db"
)

const (
	// CoverageTTL is how long "the data covers this release" is believed.
	CoverageTTL = 24 * time.Hour
	// The opposite is asked again sooner: releases get added.
	uncoveredTTL = time.Hour
	// CoverageGrace is how long after its last successful scan a host keeps
	// its findings when its release seems to have lost its records.
	CoverageGrace = 72 * time.Hour
)

var errNoLongerCovered = errors.New("the vulnerability data no longer covers this release")

type coverageCache struct {
	mu   sync.Mutex
	seen map[string]coverage
}

type coverage struct {
	covered bool
	at      time.Time
}

// covers is OSVClient.Covers, asked once a while per ecosystem.
func (s *Scanner) covers(ctx context.Context, ecosystem string) (bool, error) {
	now := s.now()
	s.coverage.mu.Lock()
	c, ok := s.coverage.seen[ecosystem]
	s.coverage.mu.Unlock()
	ttl := uncoveredTTL
	if c.covered {
		ttl = CoverageTTL
	}
	if ok && now.Sub(c.at) < ttl {
		return c.covered, nil
	}
	covered, err := s.OSV.Covers(ctx, ecosystem)
	if err != nil {
		return false, err
	}
	s.coverage.mu.Lock()
	defer s.coverage.mu.Unlock()
	if s.coverage.seen == nil {
		s.coverage.seen = map[string]coverage{}
	}
	s.coverage.seen[ecosystem] = coverage{covered: covered, at: now}
	return covered, nil
}

// recentlyCovered tells whether the host's findings are a fresh scan of this
// same release.
func (s *Scanner) recentlyCovered(host db.NextDueVulnAgentRow, ecosystem string) bool {
	return host.VulnEcosystem != nil && *host.VulnEcosystem == ecosystem &&
		host.VulnScannedAt != nil && s.now().Sub(*host.VulnScannedAt) < CoverageGrace
}
