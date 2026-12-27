package logtail

import (
	"path"
	"strings"
	"sync"
	"time"
)

// A visitor who asks for many DIFFERENT pages that do not exist is looking for something: a person follows a link or two that has died, a scanner works through a list.
// This is the second route of the error rule. The first counts every 4xx/5xx answer (default 30 in 60 s), which a small sweep stays under and which a broken
// client retrying one address can reach; this one counts different pages, so it needs no list of paths and fires after a handful.
//
// It needs the status, so it works from the access log only (not before the request is served). What it ignores, so that a page with broken links
// or missing images is not mistaken for a sweep:
//   - everything but 404 (a login that answers 401, a forbidden folder, a server error say nothing about what the visitor was looking for),
//   - the same page asked again, with or without a query,
//   - images, scripts, styles, fonts and media, and the few files every browser and crawler asks for.
//
// The count is per client address over the same window as the error rule, and counts the host with the page, so a sweep that spreads its guesses over several
// host names is still one sweep.
const (
	// missingPageThreshold is how many different pages (host and path) a client may find missing within the window before it is banned. Ten is what
	// CrowdSec's http-probing scenario uses; a person rarely finds ten dead links within a minute, and a sweep of fifty pages is stopped after the tenth
	// instead of the thirtieth.
	missingPageThreshold = 10

	// Bounds, so that a flood from many addresses cannot make the plugin grow without limit.
	maxMissingPerClient = 64
	maxMissingClients   = 20000
)

// staticExt are files a page loads on its own, so that one broken page produces several 404s at once.
var staticExt = map[string]bool{
	".js": true, ".mjs": true, ".css": true, ".map": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".ico": true,
	".webp": true, ".avif": true, ".bmp": true, ".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true,
	".mp4": true, ".webm": true, ".mp3": true, ".ogg": true, ".wav": true,
}

// commonFiles are asked for by browsers and crawlers on every site, whether or not it has them.
var commonFiles = map[string]bool{
	"/robots.txt": true, "/sitemap.xml": true, "/favicon.ico": true, "/ads.txt": true, "/manifest.json": true, "/manifest.webmanifest": true,
	"/browserconfig.xml": true, "/service-worker.js": true, "/sw.js": true,
}

// countsAsMissingPage reports whether a 404 for this request path says anything about what the client is looking for.
func countsAsMissingPage(reqPath string) bool {
	p := reqPath
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	p = strings.ToLower(p)
	if p == "" || p == "/" || commonFiles[p] || strings.HasPrefix(p, "/apple-touch-icon") {
		return false
	}
	return !staticExt[path.Ext(p)]
}

// missingKey is what makes a page "different": the host with the path, case-folded, without the query.
func missingKey(host, reqPath string) string {
	p := reqPath
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	return strings.ToLower(host) + strings.ToLower(p)
}

type missingTracker struct {
	mu     sync.Mutex
	window time.Duration
	seen   map[string]map[string]time.Time // client -> page key -> when it was last asked for
	sweep  int
	now    func() time.Time // replaced in tests
}

func newMissingTracker(window time.Duration) *missingTracker {
	return &missingTracker{window: window, seen: map[string]map[string]time.Time{}, now: time.Now}
}

// add records one missing page for a client and reports true on the request that makes the count reach the threshold, once per crossing: the
// blocker's own memory prevents a second ban for the same address.
func (m *missingTracker) add(client, key string) bool {
	now := m.now()
	cutoff := now.Add(-m.window)
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.sweep++; m.sweep >= 1024 || len(m.seen) > maxMissingClients {
		m.sweep = 0
		for c, pages := range m.seen {
			dropOld(pages, cutoff)
			if len(pages) == 0 {
				delete(m.seen, c)
			}
		}
		if len(m.seen) > maxMissingClients { // still too many live clients: start over rather than grow
			m.seen = map[string]map[string]time.Time{}
		}
	}

	pages := m.seen[client]
	if pages == nil {
		pages = map[string]time.Time{}
		m.seen[client] = pages
	}
	dropOld(pages, cutoff)
	if _, again := pages[key]; again {
		pages[key] = now
		return false
	}
	if len(pages) >= maxMissingPerClient {
		return false // an address that has already crossed the threshold long ago and keeps going: nothing more to learn
	}
	pages[key] = now
	return len(pages) == missingPageThreshold // exactly once per crossing, as the error rule does
}

func dropOld(pages map[string]time.Time, cutoff time.Time) {
	for k, ts := range pages {
		if !ts.After(cutoff) {
			delete(pages, k)
		}
	}
}
