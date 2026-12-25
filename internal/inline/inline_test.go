package inline

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const scanner, visitor = "203.0.113.9", "203.0.113.10"

func newGuard(t *testing.T, submit func(Detection)) *Guard {
	t.Helper()
	return New(
		func() bool { return true },
		func(uri string) (string, bool) { return "probe: " + uri, strings.HasPrefix(uri, "/.env") },
		func(h map[string][]string) (string, bool) { return "header probe", len(h["X-Bad"]) > 0 },
		func(ip string) (string, bool) { return ip, !strings.HasPrefix(ip, "127.") && ip != "" },
		submit)
}

func ask(g *Guard, ip, uri string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	body := fmt.Sprintf(`{"method":"GET","client_ip":%q,"request_uri":%q,"header":{"Cookie":["secret"]}}`, ip, uri)
	g.ServeSniff(w, httptest.NewRequest(http.MethodPost, "/sniff/", strings.NewReader(body)))
	return w
}

func TestTheFirstProbeIsRefusedAndSoIsWhatFollows(t *testing.T) {
	got := make(chan Detection, 10)
	g := newGuard(t, func(d Detection) { got <- d })
	if c := ask(g, scanner, "/").Code; c != statusSkip {
		t.Fatalf("an ordinary request was answered %d", c)
	}
	w := ask(g, scanner, "/.env")
	if w.Code != statusDeny || w.Header().Get("X-Zoraxy-Deny-Status") != "403" {
		t.Fatalf("probe answered %d %v", w.Code, w.Header())
	}
	if d := <-got; d.IP != scanner || d.Reason != "probe: /.env" {
		t.Fatalf("submitted %+v", d)
	}
	if c := ask(g, scanner, "/harmless").Code; c != statusDeny {
		t.Errorf("the request after a probe was answered %d", c)
	}
	if c := ask(g, visitor, "/harmless").Code; c != statusSkip {
		t.Errorf("another visitor was answered %d", c)
	}
}

func TestAProbeInAHeaderIsRefused(t *testing.T) {
	got := make(chan Detection, 10)
	g := newGuard(t, func(d Detection) { got <- d })
	w := httptest.NewRecorder()
	body := fmt.Sprintf(`{"client_ip":%q,"request_uri":"/","header":{"X-Bad":["x"]}}`, scanner)
	g.ServeSniff(w, httptest.NewRequest(http.MethodPost, "/sniff/", strings.NewReader(body)))
	if w.Code != statusDeny {
		t.Fatalf("answered %d", w.Code)
	}
	if d := <-got; d.IP != scanner || d.Reason != "header probe" {
		t.Fatalf("submitted %+v", d)
	}
}

func TestTheHoldEnds(t *testing.T) {
	g := newGuard(t, func(Detection) {})
	now := time.Now()
	g.now = func() time.Time { return now }
	ask(g, scanner, "/.env")
	now = now.Add(holdFor + time.Second)
	if c := ask(g, scanner, "/").Code; c != statusSkip {
		t.Errorf("still refused after the hold: %d", c)
	}
}

func TestDoubtLetsTheRequestThrough(t *testing.T) {
	g := newGuard(t, func(Detection) { t.Error("submitted") })
	for _, c := range [][2]string{{"127.0.0.1", "/.env"}, {"", "/.env"}, {scanner, ""}} {
		if code := ask(g, c[0], c[1]).Code; code != statusSkip {
			t.Errorf("%v answered %d", c, code)
		}
	}
	for _, body := range []string{"", "{", "null", `{"client_ip":5}`} {
		w := httptest.NewRecorder()
		g.ServeSniff(w, httptest.NewRequest(http.MethodPost, "/sniff/", strings.NewReader(body)))
		if w.Code != statusSkip {
			t.Errorf("body %q answered %d", body, w.Code)
		}
	}
	g.Active = func() bool { return false }
	if c := ask(g, scanner, "/.env").Code; c != statusSkip {
		t.Errorf("refused while the plugin is off or in dry run: %d", c)
	}
}

// Zoraxy holds the visitor's request until the plugin answers, so a ban that hangs must never hold up an answer.
func TestASlowBanNeverDelaysAnAnswer(t *testing.T) {
	block := make(chan struct{})
	defer close(block)
	g := newGuard(t, func(Detection) { <-block })
	done := make(chan struct{})
	go func() {
		for i := 0; i < queueSize+50; i++ {
			if c := ask(g, fmt.Sprintf("203.0.113.%d", i%250), "/.env").Code; c != statusDeny {
				t.Errorf("probe %d answered %d", i, c)
			}
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("answers wait for the ban")
	}
}

func TestTheHeldListIsBounded(t *testing.T) {
	g := newGuard(t, func(Detection) {})
	for i := 0; i < maxHeld+100; i++ {
		g.hold(fmt.Sprint(i))
	}
	if n := len(g.held); n > maxHeld {
		t.Errorf("%d addresses held", n)
	}
}

func TestWatchEndsAStuckPluginOnly(t *testing.T) {
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer hang.Close()
	defer close(release)
	healthy := httptest.NewServer(http.HandlerFunc(newGuard(t, func(Detection) {}).ServeSniff))
	defer healthy.Close()

	stuck, wrong := make(chan error, 1), make(chan error, 1)
	go Watch(healthy.URL, 5*time.Millisecond, time.Second, func(err error) { wrong <- err })
	go Watch(hang.URL, 5*time.Millisecond, 50*time.Millisecond, func(err error) { stuck <- err })
	select {
	case <-stuck:
	case <-time.After(5 * time.Second):
		t.Fatal("a stuck plugin was not noticed")
	}
	select {
	case err := <-wrong:
		t.Fatalf("a healthy plugin was called stuck: %v", err)
	default:
	}
}
