package blocker

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// drain does the background worker's due work synchronously, so a test sees the finished action.
func drain(b *Blocker) { drainAt(b, time.Now()) }

func drainAt(b *Blocker, now time.Time) {
	for {
		if _, worked := b.stepCloudflare(context.Background(), now); !worked {
			return
		}
	}
}

func (h *harness) only(ip string) {
	h.b.Submit(context.Background(), Candidate{IP: ip, Reason: "sensitive-path probe (vcs): /.git/config", Source: "logtail"})
}

func (h *harness) results() string {
	var out []string
	for _, a := range h.b.History() {
		out = append(out, a.IP+"="+a.Result)
	}
	return strings.Join(out, " ")
}

const zxAdd = "/plugin/api/blacklist/ip/add"
const cfAdd = "/accounts/a/rules/lists/L1/items"

func withList(routes map[string]http.HandlerFunc, ips string) map[string]http.HandlerFunc {
	routes["GET /plugin/api/blacklist/list"] = zxOK(ips)
	return routes
}

func TestSubmit_BansInZoraxyWhileCloudflareHangs(t *testing.T) {
	s := live()
	s.zoraxyOn = true
	release := make(chan struct{})
	entered := make(chan struct{}, 10)
	cf := happyCF()
	list := cf["GET /accounts/a/rules/lists"]
	cf["GET /accounts/a/rules/lists"] = func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		list(w, r)
	}
	h := build(t, cf, zxRoutes(defaultRule, `"OK"`), s)
	ctx, cancel := context.WithCancel(context.Background())
	stopped := make(chan struct{})
	go func() { h.b.RunCloudflare(ctx); close(stopped) }()

	h.only("203.0.113.9")
	<-entered // the worker is now stuck inside a Cloudflare call
	done := make(chan struct{})
	go func() { h.only("203.0.113.10"); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Error("a second scanner's ban must not wait for Cloudflare")
	}
	if n := h.zx.count("POST", zxAdd); n != 2 {
		t.Errorf("both must be banned in Zoraxy while Cloudflare hangs, got %d", n)
	}
	close(release)
	for i := 0; i < 500 && len(h.b.History()) < 2; i++ {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-stopped
	if got := h.results(); got != "203.0.113.9=blocked 203.0.113.10=blocked" {
		t.Errorf("one action each once Cloudflare answers, got %q", got)
	}
}

func TestSubmit_BansBeforeItReadsTheRuleNames(t *testing.T) {
	s := live()
	s.zoraxyOn = true
	h := build(t, happyCF(), zxRoutes(defaultRule, `"OK"`), s)
	h.only("203.0.113.9")
	h.zx.mu.Lock()
	defer h.zx.mu.Unlock()
	if len(h.zx.reqs) != 2 || h.zx.reqs[0].Path != zxAdd {
		t.Fatalf("the ban must be the first call: %+v", h.zx.reqs)
	}
}

func TestSubmit_AnEndedCallerDoesNotCancelTheBan(t *testing.T) {
	s := live()
	s.zoraxyOn = true
	h := build(t, happyCF(), zxRoutes(defaultRule, `"OK"`), s)
	ctx, cancel := context.WithCancel(context.Background())
	cancel() // Zoraxy's event request has already gone away
	h.b.Submit(ctx, Candidate{IP: "203.0.113.9", Reason: "x", Source: "blacklist-event"})
	drain(h.b)
	if got := h.results(); got != "203.0.113.9=blocked" {
		t.Fatalf("got %q", got)
	}
}

func TestQueue_RetriesUntilCloudflareTakesIt(t *testing.T) {
	s := live()
	s.zoraxyOn = true
	h := build(t, happyCF(), withList(zxRoutes(defaultRule, `"OK"`), `["203.0.113.9","203.0.113.10"]`), s)
	good := h.cf.routes["GET /accounts/a/rules/lists"]
	h.cf.routes["GET /accounts/a/rules/lists"] = cfFail(403, 10000)
	start := time.Now()
	h.only("203.0.113.9")
	h.only("203.0.113.10")
	drainAt(h.b, start)
	if got := h.results(); got != "203.0.113.9=partial 203.0.113.10=partial" {
		t.Fatalf("got %q", got)
	}
	if d := h.b.History()[0].Detail; !strings.Contains(d, "will be retried") {
		t.Errorf("the action must say it will be retried: %q", d)
	}

	calls := h.cf.total()
	drainAt(h.b, start.Add(30*time.Second))
	if h.cf.total() != calls {
		t.Error("nothing may be retried before the back-off ends")
	}
	drainAt(h.b, start.Add(2*time.Minute))
	if n := h.cf.total() - calls; n != 1 {
		t.Errorf("while Cloudflare is down one address is enough to find out, got %d calls", n)
	}
	if len(h.b.History()) != 2 {
		t.Error("a failed retry must not add an action")
	}

	h.cf.routes["GET /accounts/a/rules/lists"] = good
	drainAt(h.b, start.Add(time.Hour))
	if n := h.cf.count("POST", cfAdd); n != 2 {
		t.Errorf("both must reach Cloudflare after it recovers, got %d", n)
	}
	if got := h.results(); !strings.Contains(got, "203.0.113.9=synced") || !strings.Contains(got, "203.0.113.10=synced") || h.b.queue.len() != 0 {
		t.Errorf("got %q, %d left", got, h.b.queue.len())
	}
	if n := h.zx.count("POST", zxAdd); n != 2 {
		t.Errorf("a retry must not ban in Zoraxy again, got %d", n)
	}
}

func TestQueue_WithoutZoraxyALateSuccessIsABlock(t *testing.T) {
	h := build(t, happyCF(), nil, live())
	good := h.cf.routes["GET /accounts/a/rules/lists"]
	h.cf.routes["GET /accounts/a/rules/lists"] = cfFail(500, 1)
	h.only("203.0.113.9")
	drain(h.b)
	h.cf.routes["GET /accounts/a/rules/lists"] = good
	drainAt(h.b, time.Now().Add(time.Hour))
	if got := h.results(); got != "203.0.113.9=error 203.0.113.9=blocked" {
		t.Fatalf("got %q", got)
	}
}

func TestQueue_NeverBlocksWhatTheOperatorHasLiftedOrSwitchedOff(t *testing.T) {
	for name, tc := range map[string]struct {
		listed string
		change func(*settings)
		after  time.Duration
	}{
		"unbanned by hand in Zoraxy": {`[]`, func(*settings) {}, time.Hour},
		"switched off":               {`["203.0.113.9"]`, func(s *settings) { s.enabled = false }, time.Hour},
		"switched to dry run":        {`["203.0.113.9"]`, func(s *settings) { s.dryRun = true }, time.Hour},
		"older than the expiry":      {`["203.0.113.9"]`, func(*settings) {}, 15 * 24 * time.Hour},
	} {
		t.Run(name, func(t *testing.T) {
			s := live()
			s.zoraxyOn = true
			h := build(t, happyCF(), withList(zxRoutes(defaultRule, `"OK"`), tc.listed), s)
			good := h.cf.routes["GET /accounts/a/rules/lists"]
			h.cf.routes["GET /accounts/a/rules/lists"] = cfFail(403, 10000)
			h.only("203.0.113.9")
			drain(h.b)
			h.cf.routes["GET /accounts/a/rules/lists"] = good
			tc.change(s)
			drainAt(h.b, time.Now().Add(tc.after))
			if h.cf.count("POST", cfAdd) != 0 || h.b.queue.len() != 0 {
				t.Fatalf("must be dropped, not sent: %d sent, %d waiting", h.cf.count("POST", cfAdd), h.b.queue.len())
			}
		})
	}
}

func TestQueue_AnUnreadableZoraxyBlacklistPostponesTheRetry(t *testing.T) {
	s := live()
	s.zoraxyOn = true
	h := build(t, happyCF(), withList(zxRoutes(defaultRule, `"OK"`), `{"error":"boom"}`), s)
	good := h.cf.routes["GET /accounts/a/rules/lists"]
	h.cf.routes["GET /accounts/a/rules/lists"] = cfFail(403, 10000)
	h.only("203.0.113.9")
	drain(h.b)
	h.cf.routes["GET /accounts/a/rules/lists"] = good
	drainAt(h.b, time.Now().Add(time.Hour))
	if h.cf.count("POST", cfAdd) != 0 || h.b.queue.len() != 1 {
		t.Fatal("a failed read must neither send nor drop the block")
	}
}

func TestQueue_RetriesOnlyTheAccountThatFailed(t *testing.T) {
	bad := acctRoutes("b", "z3")
	good := bad["GET /accounts/b/rules/lists"]
	bad["GET /accounts/b/rules/lists"] = cfFail(403, 10000)
	m := buildMulti(t, live(),
		tspec{label: "primary", account: "a", zones: []string{"z1"}, routes: acctRoutes("a", "z1")},
		tspec{label: "Account 2", account: "b", zones: []string{"z3"}, routes: bad})
	if a := m.submit("203.0.113.9"); a.Result != "partial" {
		t.Fatalf("got %+v", a)
	}
	bad["GET /accounts/b/rules/lists"] = good
	drainAt(m.b, time.Now().Add(time.Hour))
	if n := m.fakes["b"].count("POST", "/accounts/b/rules/lists/L1/items"); n != 1 {
		t.Errorf("the failed account must be retried, got %d", n)
	}
	// adding it again would refresh its date there and so delay its expiry
	if n := m.fakes["a"].count("POST", "/accounts/a/rules/lists/L1/items"); n != 1 {
		t.Errorf("the account that worked must be left alone, got %d", n)
	}
}

func TestQueue_SurvivesARestartAndACorruptFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pending.json")
	s := live()
	h := build(t, happyCF(), nil, s)
	h.b.queue = loadCFQueue(path)
	h.only("203.0.113.9") // the plugin stops before the worker gets to it

	fi, err := os.Stat(path)
	if err != nil || fi.Mode().Perm() != 0600 {
		t.Fatalf("queue file: %v %v", fi, err)
	}
	h2 := build(t, happyCF(), nil, s)
	h2.b.queue = loadCFQueue(path)
	drain(h2.b)
	if got := h2.results(); got != "203.0.113.9=blocked" {
		t.Fatalf("after the restart got %q", got)
	}
	if q := loadCFQueue(path); q.len() != 0 {
		t.Error("a finished block must leave the file")
	}

	if err := writeFile(path, "{not json"); err != nil {
		t.Fatal(err)
	}
	if q := loadCFQueue(path); q.len() != 0 {
		t.Error("a corrupt file must start empty")
	}
	if m, _ := filepath.Glob(path + ".corrupt-*"); len(m) != 1 {
		t.Errorf("the corrupt file should be kept aside, found %v", m)
	}
}

func TestQueue_BackoffGrowsToItsCap(t *testing.T) {
	q := loadCFQueue("")
	at := time.Now()
	var got []time.Duration
	for i := 0; i < 7; i++ {
		q.failed(at, "x")
		got = append(got, q.retryAt.Sub(at)/time.Minute)
		at = q.retryAt
	}
	want := []time.Duration{1, 2, 4, 8, 16, 30, 30}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("minutes: got %v, want %v", got, want)
		}
	}
}

func TestBanStore_StillOlderSeesARenewedBan(t *testing.T) {
	s := LoadBanStore(filepath.Join(t.TempDir(), "bans.json"))
	cutoff := time.Now()
	_ = s.Record("203.0.113.1", []string{"default"}, cutoff.Add(-time.Hour))
	if !s.StillOlder("203.0.113.1", cutoff) {
		t.Error("an old ban is older")
	}
	_ = s.Record("203.0.113.1", []string{"default"}, cutoff.Add(time.Hour))
	if s.StillOlder("203.0.113.1", cutoff) || s.StillOlder("203.0.113.2", cutoff) {
		t.Error("a renewed or unknown ban must not be lifted")
	}
}
