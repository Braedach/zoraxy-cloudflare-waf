// Package inline refuses a scanner's request before Zoraxy passes it on, instead of after it shows up in the access log.
//
// Zoraxy (3.3.6 and later) can ask a plugin about every request on the hosts whose tag the plugin is assigned to, and answers the client
// itself when the plugin says no (its "dynamic capture" sniff with the DENY status). The log tailer keeps running beside this: it still
// covers hosts that are not assigned. An older Zoraxy does not know DENY and serves the request, but the ban still starts at once.
//
// This is the only part of the plugin in the live request path, so two rules hold here. Nothing in the handler may wait for anything
// (no Zoraxy or Cloudflare call, no disk): Zoraxy holds the visitor's request until it answers, and sets no time limit. And every doubt
// ends in "let it through": a request that cannot be read, an address that is not a public one, a full queue.
package inline

import (
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const (
	statusDeny = 286                       // Zoraxy's ControlStatusCode_DENY
	statusSkip = http.StatusNotImplemented // anything but 200 and 286 means "not mine, carry on"

	// holdFor is how long an address stays refused after a probe without Zoraxy's own blacklist: it bridges the moment until the ban is
	// in place. Short on purpose, so that lifting a ban by hand works within minutes.
	holdFor = 2 * time.Minute

	maxHeld    = 10000   // addresses remembered at once
	queueSize  = 256     // detections waiting for the ban; when full the request is still refused, only the ban waits for the next probe
	maxPayload = 1 << 20 // Zoraxy sends the request's headers and address, never its body
)

// Detection is one refused probe, on its way to the blocker.
type Detection struct {
	IP     string
	Reason string
}

// Guard answers Zoraxy's question "may this request pass?".
type Guard struct {
	// Active reports whether requests may be refused now (the switch is on, the plugin is live).
	Active func() bool
	// Match judges a request URI and gives the ban reason.
	Match func(uri string) (reason string, probe bool)
	// MatchHeaders does the same for the request's headers. Its reason must not hold any of their content.
	MatchHeaders func(headers map[string][]string) (reason string, probe bool)
	// Eligible turns a client address into its normal form and reports whether it may be refused at all. Private addresses and
	// Cloudflare's own must not be: behind a tunnel that Zoraxy does not trust, every visitor has the tunnel's address.
	Eligible func(ip string) (normal string, ok bool)

	queue chan Detection

	asked, refused atomic.Int64

	mu   sync.Mutex
	held map[string]time.Time // address -> refused until

	now func() time.Time // replaced in tests
}

// New returns a Guard and starts the goroutine that hands detections to submit (which bans, and may take its time).
func New(active func() bool, match func(string) (string, bool), matchHeaders func(map[string][]string) (string, bool), eligible func(string) (string, bool), submit func(Detection)) *Guard {
	g := &Guard{Active: active, Match: match, MatchHeaders: matchHeaders, Eligible: eligible, queue: make(chan Detection, queueSize), held: map[string]time.Time{}, now: time.Now}
	go func() {
		for d := range g.queue {
			submit(d)
		}
	}()
	return g
}

// judge decides about one request. The reason is a short token for Zoraxy's access log.
func (g *Guard) judge(clientIP, uri string, headers map[string][]string) (reason string, deny bool) {
	if !g.Active() {
		return "", false
	}
	ip, ok := g.Eligible(clientIP)
	if !ok {
		return "", false
	}
	why, probe := g.Match(uri)
	if !probe {
		why, probe = g.MatchHeaders(headers)
	}
	if probe {
		g.hold(ip)
		select {
		case g.queue <- Detection{IP: ip, Reason: why}:
		default:
		}
		return "probe", true
	}
	if g.isHeld(ip) {
		return "after-probe", true
	}
	return "", false
}

// Counts gives how many requests Zoraxy asked about and how many were refused, since the plugin started. Zero asked means the plugin
// is not assigned to any host's tag.
func (g *Guard) Counts() (asked, refused int64) { return g.asked.Load(), g.refused.Load() }

func (g *Guard) hold(ip string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	if len(g.held) >= maxHeld {
		for k, until := range g.held {
			if now.After(until) {
				delete(g.held, k)
			}
		}
		if len(g.held) >= maxHeld {
			return
		}
	}
	g.held[ip] = now.Add(holdFor)
}

func (g *Guard) isHeld(ip string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	until, ok := g.held[ip]
	if ok && g.now().After(until) {
		delete(g.held, ip)
		return false
	}
	return ok
}

// ServeSniff is the endpoint Zoraxy calls for each request.
func (g *Guard) ServeSniff(w http.ResponseWriter, r *http.Request) {
	if r.Header.Get("X-Zoraxy-RequestID") != "" { // not our own watchdog
		g.asked.Add(1)
	}
	// The payload carries the visitor's headers, cookies included: never log or keep it.
	var req struct {
		ClientIP   string              `json:"client_ip"`
		RequestURI string              `json:"request_uri"`
		Header     map[string][]string `json:"header"`
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxPayload))
	if err == nil {
		err = json.Unmarshal(body, &req)
	}
	if err == nil && strings.HasPrefix(req.RequestURI, "/") {
		if reason, deny := g.judge(req.ClientIP, req.RequestURI, req.Header); deny {
			g.refused.Add(1)
			w.Header().Set("X-Zoraxy-Deny-Status", "403")
			w.Header().Set("X-Zoraxy-Deny-Reason", reason)
			w.WriteHeader(statusDeny)
			return
		}
	}
	w.WriteHeader(statusSkip)
}

// ServeCapture exists only because Zoraxy asks a plugin about requests only if it also names a capture endpoint. ServeSniff never
// accepts a request, so Zoraxy has no reason to call this.
func ServeCapture(w http.ResponseWriter, _ *http.Request) {
	log.Printf("inline: unexpected call to the capture endpoint")
	http.Error(w, "not found", http.StatusNotFound)
}
