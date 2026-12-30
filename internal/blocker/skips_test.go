package blocker

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Braedach/zoraxy-cloudflare-waf/internal/ipfilter"
)

func skipBlocker(t *testing.T) (*Blocker, *HistoryStore) {
	t.Helper()
	hs := OpenHistoryStore(filepath.Join(t.TempDir(), "actions.jsonl"), 5<<20)
	return New(Deps{History: hs, GetEnabled: func() bool { return false }}, ipfilter.NewChecker()), hs
}

func probe(b *Blocker, ip string) {
	b.Submit(context.Background(), Candidate{IP: ip, Reason: "sensitive-path probe (vcs): /.git/config", Source: "logtail"})
}

func TestSkips_ALocalAddressProbingAllDayDoesNotPushOutRealActions(t *testing.T) {
	b, hs := skipBlocker(t)
	b.record(Action{Time: time.Now(), IP: "203.0.113.9", Result: "blocked"})
	for i := 0; i < 5000; i++ {
		probe(b, "127.0.0.10")
	}
	saved := hs.Load(0)
	if len(saved) != 2 || saved[0].Result != "blocked" || saved[1].Result != "skipped-invalid-ip" || saved[1].IP != "127.0.0.10" {
		t.Fatalf("want the ban and one skip, got %d action(s)", len(saved))
	}
	if h := b.History(); len(h) != 2 || h[0].Result != "blocked" {
		t.Fatalf("the ban must still be in the table: %+v", h)
	}

	b.FlushSkipped(time.Now().Add(30 * time.Minute))
	if n := len(b.History()); n != 2 {
		t.Fatalf("too early for a summary, got %d actions", n)
	}
	later := time.Now().Add(61 * time.Minute)
	b.FlushSkipped(later)
	h := b.History()
	if len(h) != 3 || h[2].IP != "127.0.0.10" || !strings.HasPrefix(h[2].Detail, "4999 more since ") || !strings.Contains(h[2].Reason, ".git") {
		t.Fatalf("the probing must stay visible: %+v", h[len(h)-1])
	}

	// Quiet for an hour: no empty summary, and a new probe is listed at once again.
	b.FlushSkipped(later.Add(61 * time.Minute))
	probe(b, "127.0.0.10")
	if h := b.History(); len(h) != 4 {
		t.Fatalf("got %d actions, want 4", len(h))
	}
}

func TestSkips_ManyInventedAddressesAreBounded(t *testing.T) {
	b, hs := skipBlocker(t)
	for i := 0; i < 3000; i++ {
		probe(b, fmt.Sprintf("127.0.%d.%d", i/250, i%250))
	}
	if n := len(hs.Load(0)); n != maxSkips+1 {
		t.Errorf("got %d actions, want %d", n, maxSkips+1)
	}
	if n := len(b.skips); n != maxSkips+1 {
		t.Errorf("got %d addresses in memory, want %d", n, maxSkips+1)
	}
	b.FlushSkipped(time.Now().Add(2 * time.Hour))
	h := b.History()
	if a := h[len(h)-1]; a.IP != skipRest || !strings.HasPrefix(a.Detail, fmt.Sprintf("%d more since", 3000-maxSkips-1)) {
		t.Errorf("got %+v", a)
	}
}
