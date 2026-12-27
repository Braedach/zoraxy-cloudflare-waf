package logtail

import (
	"strings"
	"testing"
)

const exploitReason = "exploit-pattern-match in request line"

// Every probe must be recognised both before the request is served and in the log line written after it.
func TestInjection_ProbesAreFlagged(t *testing.T) {
	random := strings.Repeat("c9x2", 6)
	for label, uris := range map[string][]string{
		"sql-union": {
			"/?q=1%20UNION%20SELECT%201,2", "/?q=1+union+all+select+null,null--", "/?q=1%27union%0aselect%0a%27a%27",
			"/?q=1/**/union/**/select/**/user,pass/**/from/**/users", "/?q=1%2F*!50000union*%2F%2F*!50000select*%2F1",
			"/?q=union%20select%20name%20from%20users", "/?q=union(select(1))", "/?q=1%2520union%2520select%25201",
			"/?q=union+select+concat(a,b)", "/?q=100%&x=1%20union%20select%201",
		},
		"traversal": {
			"/?f=..%2F..%2Fboot.ini", "/?f=..%5c..%5cwindows%5cwin.ini", "/?f=..%252f..%252fx", "/?f=%2Fetc%2Fpasswd",
			"/?f=/etc/shadow", "/?f=/proc/self/environ", "/?f=%2Fproc%2Fself%2Fenviron",
		},
		"ssrf-scheme": {"/?u=gopher://x:70/_", "/?u=gopher%3A%2F%2Fx", "/?u=dict://x:11211/stat", "/?u=file:%2F%2F%2Fetc%2Fhosts"},
		"cloud-metadata": {
			"/?u=http://metadata.google.internal/computeMetadata/v1/", "/?u=http%3A%2F%2Fmetadata.google.internal%2F",
			"/?host=metadata.google.internal", "/?u=http://a@metadata.google.internal/",
		},
		"callback-domain": {
			"/?u=http://" + random + ".oast.fun", "/?u=https%3A%2F%2Fx." + random + ".oast.site%2Fa",
			"/?u=" + random + ".burpcollaborator.net", "/?u=//" + random + ".oastify.com/",
		},
		"jndi":               {"/?q=${jndi:ldap://x/a}", "/?q=%24%7Bjndi%3Aldap%3A%2F%2Fx%7D", "/?q=${${lower:j}ndi:ldap://x}", "/?q=$%7B$%7B::-j%7Dndi:rmi://x%7D"},
		"shellshock":         {"/cgi-bin/x?a=()%20%7B%20:;%7D;%20/bin/id", "/?a=%28%29%20%7B%20%3A%3B%7D%3B%20id"},
		"php-wrapper":        {"/?page=php://filter/convert.base64-encode/resource=index", "/?f=php%3A%2F%2Finput", "/?f=phar://x.jpg/a", "/?f=expect://id"},
		"windows-file":       {"/?f=/windows/win.ini", "/?f=C:%5Cwindows%5Cwin.ini", "/?file=boot.ini", "/?f=winnt/win.ini"},
		"sql-delay":          {"/?id=1'+and+sleep(5)--", "/?id=1)%20or%20pg_sleep(5)--", "/?id=1;waitfor%20delay%20'0:0:5'--", "/?id=1'+and+benchmark(1000000,md5(1))--"},
		"spring-classloader": {"/?class.module.classLoader.resources.context.parent.pipeline.first.pattern=x", "/?class%5B%27module%27%5D%5B%27classLoader%27%5D=x"},
		"php-cgi-args":       {"/index.php?-d+allow_url_include%3d1+-d+auto_prepend_file%3dphp://input", "/index.php?%ADd+allow_url_include=1", "/?-d+allow_url_include=1"},
	} {
		for _, uri := range uris {
			if got, ok := matchInjection(uri); !ok || got != label {
				t.Errorf("%s: want %s, got %q %v", uri, label, got, ok)
			}
			tl := New(Config{Threshold: 30, WindowSeconds: 60}, func(Candidate) {})
			reason, ok := tl.MatchURI(uri)
			if !ok || !strings.HasPrefix(reason, exploitReason) {
				t.Errorf("%s: not refused: %q", uri, reason)
			}
			if got := collect(line("203.0.113.9", "x", "GET", uri, 200)); len(got) != 1 || got[0].Reason != reason {
				t.Errorf("%s: the log gives %+v, the question gives %q", uri, got, reason)
			}
		}
	}
}

func TestInjection_OrdinaryRequestsAreNeverFlagged(t *testing.T) {
	for _, uri := range []string{
		// the words of the old union.*select pattern in ordinary use
		"/student-union/selection", "/search?q=trade%20union%20may%20select", "/search?q=trade+union+select+committee",
		"/search?q=Trade+Union+Select+Committee,+minutes", "/union/list?select=all", "/reunion?sort=1&select=name",
		// what network tools, search boxes and pasted code send
		"/subnetting?ip=127.0.0.1", "/?host=localhost:8080", "/?a=1;b=2", "/?q=a|b", "/?q=%7B%7Bname%7D%7D", "/?q=$(id)", "/?q=${name}",
		"/?tpl=${a}-${b}", "/?next=..%2Fhome", "/?q=100%25+sure", "/?q=50%+off", "/dict/word", "/?q=profile://x", "/?q=dictionary",
		// talking about the services is not using them
		"/?q=what+is+metadata.google.internal", "/?u=https://interact.sh/", "/?u=https://docs.oast.fun/", "/?q=burpcollaborator.net",
		"/etc/passwords-guide", "/?q=jndi:+how+it+works", "/", "/?redirect=https%3A%2F%2Fapp.example.com%2Fa%2Fb",
		// words of the new patterns in ordinary use
		"/?q=sleep(5)+hours+a+night", "/?q=how+to+sleep+well", "/?q=benchmark(s)+2026", "/?q=php+wrapper+docs", "/docs/phpwrapper", "/?q=what+is+php://+in+urls",
		"/win.ini-explained", "/wiki/boot.ini-file", "/?q=class+module+loader", "/?t=-debug", "/?x=a-d+allow+me", "/?x=() => {}", "/?cb=function() { return 1; }",
	} {
		tl := New(Config{Threshold: 30, WindowSeconds: 60}, func(Candidate) {})
		if reason, ok := tl.MatchURI(uri); ok {
			t.Errorf("%s refused: %s", uri, reason)
		}
		if got := collect(line("203.0.113.9", "x", "GET", uri, 200)); len(got) != 0 {
			t.Errorf("%s banned from the log: %+v", uri, got)
		}
	}
}

// A host or browser name must not complete a pattern: this one was banned for its host name plus an ordinary path.
func TestInjection_OnlyTheRequestCounts(t *testing.T) {
	l := "[2026-09-21 06:00:00.000000] [router:host-http] [origin:creditunion.example.com] [client: 203.0.113.9] " +
		"[useragent: gopher://x ${jndi:ldap://x}] GET /select 200\n"
	if got := collect(l); len(got) != 0 {
		t.Errorf("text outside the request must not match, got %+v", got)
	}
}

func TestMatchHeaders(t *testing.T) {
	random := strings.Repeat("c9x2", 6)
	for _, c := range []struct{ name, value, want string }{
		{"User-Agent", "${jndi:ldap://x/a}", "jndi"},
		{"X-Api-Version", "${${lower:j}ndi:ldap://x}", "jndi"},
		{"Referer", "http://" + random + ".oast.fun/a", "callback-domain"},
		{"X-Forwarded-Host", random + ".oastify.com", "callback-domain"},
		{"X-Forwarded-Host", "metadata.google.internal", "cloud-metadata"},
		{"User-Agent", "() { :;}; /bin/bash -c 'id'", "shellshock"},
		{"Cookie-Test", "() { :; }; echo", "shellshock"},
		{"X-Middleware-Subrequest", "middleware:middleware:middleware", "next-middleware"},
		{"x-middleware-subrequest", "", "next-middleware"},
		{"X-Original-Url", "http://metadata.google.internal/", "cloud-metadata"},
		// ordinary headers, and patterns that count in a request but not in a header
		{"User-Agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko)", ""},
		{"Referer", "https://app.example.com/?next=..%2F..%2Fhome&q=union+select+1", ""},
		{"Referer", "file:///home/me/start.html", ""},
		{"Accept", "text/html;q=0.9,*/*;q=0.8", ""},
		// a visitor's own credentials are not looked at
		{"Cookie", "a=${jndi:x}", ""},
		{"authorization", "${jndi:x}", ""},
	} {
		reason, ok := MatchHeaders(map[string][]string{c.name: {"", c.value}})
		want := ""
		if c.want != "" {
			want = "exploit-pattern-match in request header (" + c.want + ")"
		}
		if reason != want || ok != (want != "") {
			t.Errorf("%s: %s: got %q, want %q", c.name, c.value, reason, want)
		}
	}
}
