package logtail

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func missingLines(ip, host string, status int, paths ...string) []string {
	var out []string
	for _, p := range paths {
		l := line(ip, "UA", "GET", p, status)
		out = append(out, strings.Replace(l, "[origin:app.example.com]", "[origin:"+host+"]", 1))
	}
	return out
}

func numbered(format string, n int) []string {
	var out []string
	for i := 0; i < n; i++ {
		out = append(out, fmt.Sprintf(format, i))
	}
	return out
}

func reasons(got []Candidate) string {
	var r []string
	for _, c := range got {
		r = append(r, c.Reason)
	}
	return strings.Join(r, "; ")
}

// A sweep of 54 different pages is stopped at the tenth, long before the 30 errors of the older rule.
func TestMissingPages_SweepIsBannedAtTheTenthDifferentPage(t *testing.T) {
	var fired []int
	tl := New(Config{WindowSeconds: 60, Threshold: 30}, func(Candidate) {})
	tl.onEvent = func(Candidate) { fired = append(fired, int(tl.linesRead.Load())) }
	for _, l := range missingLines("198.51.100.7", "app.example.com", 404, numbered("/guess-%d.php", 54)...) {
		tl.handleLine(l)
	}
	if len(fired) != 2 || fired[0] != 10 || fired[1] != 30 {
		t.Errorf("want a ban at request 10 (different pages) and again at request 30 (the older rule), got %v", fired)
	}
	got := collect(missingLines("198.51.100.7", "app.example.com", 404, numbered("/guess-%d.php", 10)...)...)
	if len(got) != 1 || got[0].Reason != "10 different missing pages (404) within 60s" {
		t.Errorf("reason: %s", reasons(got))
	}
}

func TestMissingPages_NineDifferentPagesAreNotEnough(t *testing.T) {
	if got := collect(missingLines("198.51.100.8", "app.example.com", 404, numbered("/gone-%d", 9)...)...); len(got) != 0 {
		t.Errorf("nine missing pages banned: %s", reasons(got))
	}
}

// What a person or a broken page produces must never count.
func TestMissingPages_OrdinaryTrafficIsNeverBanned(t *testing.T) {
	cases := map[string][]string{
		"one dead page asked again and again (a retrying client)": missingLines("198.51.100.9", "app.example.com", 404, strings.Split(strings.Repeat("/old-page,", 25), ",")[:25]...),
		"the same page with different queries":                    missingLines("198.51.100.9", "app.example.com", 404, numbered("/search?page=%d", 25)...),
		"the same page in other letter case":                      missingLines("198.51.100.9", "app.example.com", 404, "/Old", "/OLD", "/old", "/oLd"),
		"a page with twenty missing images, scripts and fonts": missingLines("198.51.100.9", "app.example.com", 404,
			append(append(numbered("/img/photo-%d.jpg", 8), numbered("/static/chunk-%d.js", 6)...), numbered("/fonts/f%d.woff2", 6)...)...),
		"files every browser and crawler asks for": missingLines("198.51.100.9", "app.example.com", 404, "/favicon.ico", "/robots.txt", "/sitemap.xml",
			"/apple-touch-icon.png", "/apple-touch-icon-precomposed.png", "/apple-touch-icon-120x120.png", "/ads.txt", "/manifest.json", "/browserconfig.xml", "/sw.js", "/"),
		"answers that are not 404": append(append(missingLines("198.51.100.9", "app.example.com", 401, numbered("/api/private-%d", 9)...),
			missingLines("198.51.100.9", "app.example.com", 403, numbered("/folder-%d/", 9)...)...), missingLines("198.51.100.9", "app.example.com", 200, numbered("/page-%d", 60)...)...),
		"a few dead links followed in a minute": missingLines("198.51.100.9", "app.example.com", 404, numbered("/news/2019/story-%d", 4)...),
	}
	for name, lines := range cases {
		if got := collect(lines...); len(got) != 0 {
			t.Errorf("%s: banned (%s)", name, reasons(got))
		}
	}
}

func TestMissingPages_CountIsPerClientAndAcrossHosts(t *testing.T) {
	var lines []string
	// two clients share the work: nobody reaches ten
	lines = append(lines, missingLines("198.51.100.1", "app.example.com", 404, numbered("/a-%d", 6)...)...)
	lines = append(lines, missingLines("198.51.100.2", "app.example.com", 404, numbered("/b-%d", 6)...)...)
	if got := collect(lines...); len(got) != 0 {
		t.Errorf("two clients with six pages each: %s", reasons(got))
	}
	// one client spreading its guesses over host names is one sweep
	var spread []string
	for i := 0; i < 10; i++ {
		spread = append(spread, missingLines("198.51.100.3", fmt.Sprintf("site%d.example.com", i%3), 404, fmt.Sprintf("/probe-%d", i))...)
	}
	if got := collect(spread...); len(got) != 1 {
		t.Errorf("a sweep over three hosts: want one ban, got %d (%s)", len(got), reasons(got))
	}
	// the same path on different hosts counts as different pages
	var same []string
	for i := 0; i < 10; i++ {
		same = append(same, missingLines("198.51.100.4", fmt.Sprintf("site%d.example.com", i), 404, "/x")...)
	}
	if got := collect(same...); len(got) != 1 {
		t.Errorf("the same path on ten hosts: want one ban, got %d", len(got))
	}
}

func TestMissingPages_WindowSlides(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	m := newMissingTracker(60 * time.Second)
	m.now = func() time.Time { return now }
	for i := 0; i < 9; i++ {
		if m.add("c", fmt.Sprintf("h/p%d", i)) {
			t.Fatalf("fired at %d", i+1)
		}
	}
	now = now.Add(61 * time.Second) // the nine are forgotten
	if m.add("c", "h/p9") {
		t.Error("pages older than the window still counted")
	}
	for i := 10; i < 18; i++ {
		m.add("c", fmt.Sprintf("h/p%d", i))
	}
	if !m.add("c", "h/p18") {
		t.Error("ten different pages inside one window must fire")
	}
	if m.add("c", "h/p19") || m.add("c", "h/p20") {
		t.Error("fires once per crossing")
	}
}

func TestMissingPages_MemoryIsBounded(t *testing.T) {
	m := newMissingTracker(time.Hour)
	for i := 0; i < maxMissingClients*2; i++ {
		m.add(fmt.Sprintf("client-%d", i), "h/p")
	}
	if len(m.seen) > maxMissingClients {
		t.Errorf("%d clients remembered, cap %d", len(m.seen), maxMissingClients)
	}
	for i := 0; i < 1000; i++ {
		m.add("one-client", fmt.Sprintf("h/p%d", i))
	}
	if n := len(m.seen["one-client"]); n > maxMissingPerClient {
		t.Errorf("%d pages remembered for one client, cap %d", n, maxMissingPerClient)
	}
}
