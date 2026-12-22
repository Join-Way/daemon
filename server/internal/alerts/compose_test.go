package alerts

import (
	"strings"
	"testing"
	"time"

	"github.com/join-way/daemon/server/internal/db"
)

// A new alert kind gets the combined and the late message without more code:
// its titles are all that is needed.
func TestEveryKindCanBeToldAfterwards(t *testing.T) {
	opened := time.Date(2026, 12, 23, 10, 0, 0, 0, time.UTC)
	resolved := opened.Add(42 * time.Minute)
	group := []db.Notification{
		{Event: EventOpened, CreatedAt: opened},
		{Event: EventResolved, CreatedAt: resolved},
	}
	for lang, kinds := range titles {
		for key := range kinds {
			m := Message{
				Kind: key.kind, Severity: SeverityWarning, Subject: "web<1>",
				Details: []byte(`{"days_left": 2}`), OpenedAt: opened, ResolvedAt: &resolved,
			}
			got := compose(m, group, lang, resolved.Add(3*time.Hour))
			for _, want := range []string{deliveryTexts[lang].over, "web&lt;1&gt;", "2026-12-23 10:00 UTC", "2026-12-23 10:42 UTC"} {
				if !strings.Contains(got, want) {
					t.Errorf("%s %s lacks %q:\n%s", lang, key.kind, want, got)
				}
			}
			if strings.Contains(got, "%!") {
				t.Errorf("%s %s:\n%s", lang, key.kind, got)
			}
		}
	}
}
