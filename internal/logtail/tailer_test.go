package logtail

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Real Zoraxy access-log line shape:
// [ts] [router:...] [origin:host] [client: ip] [useragent: ...] METHOD /path STATUS
func line(ip, ua, method, path string, status int) string {
	return fmt.Sprintf("[2026-09-21 06:00:00.000000] [router:host-http] [origin:app.example.com] [client: %s] [useragent: %s] %s %s %d\n",
		ip, ua, method, path, status)
}

func collect(lines ...string) []Candidate {
	var got []Candidate
	t := New(Config{WindowSeconds: 60, Threshold: 30}, func(c Candidate) { got = append(got, c) })
	for _, l := range lines {
		t.handleLine(l)
	}
	return got
}

func TestProbePaths_Flagged_RegardlessOfStatus(t *testing.T) {
	paths := []string{
		"/.git/config", "/.git/HEAD", "/.git/config?x=1", "/.svn/entries", "/.hg/store",
		"/.env", "/.env.local", "/.env.production", "/.env/",
		"/.aws/credentials", "/.docker/config.json", "/.kube/config", "/.ssh/id_rsa",
		"/.config/gcloud/application_default_credentials.json", "/.anthropic/config.json", "/.vscode/sftp.json",
		"/.netrc", "/.npmrc", "/.pypirc", "/.htpasswd", "/.bash_history", "/.DS_Store",
		"/.boto", "/.s3cfg", "/.amplifyrc",
		"/.claude/settings.json", "/.claude/settings.local.json", "/.claude.json", "/.cursor/mcp.json", "/.cursor/", "/.mcp.json",
		"/.github/workflows/ci.yml", "/.github/", "/.gitlab/ci", "/.circleci/config.yml", "/.gitlab-ci.yml", "/.travis.yml",
		"/%2eclaude/settings.json", "/.claude/settings.json?x=1",
		"/credentials.json", "/gcp-credentials.json", "/google-credentials.json", "/client_secret.json",
		"/service-account.json", "/serviceaccount.yaml", "/id_rsa", "/id_ed25519",
		"/%2e%67it/config",     // percent-encoded ".git"
		"/%2E%65nv",            // percent-encoded ".env"
		"/sub/dir/.git/config", // not only at the root
		"/php.php", "/i.php", "/pi.php?x=1",
		"/app/config/parameters.yml", "/config/database.yml", "/config/secrets.yml", "/config/settings.inc.php", "/sites/default/settings.php",
		"/app/etc/env.php", "/app/etc/local.xml", "/.my.cnf", "/.dev.vars", "/dump.rdb", "/config.php.bak", "/old/wp-config.php~",
	}
	for _, status := range []int{200, 307, 404} { // SPA fallbacks answer 200/307, real 404s answer 404
		for _, p := range paths {
			got := collect(line("203.0.113.9", "Mozilla/5.0", "GET", p, status))
			if len(got) != 1 {
				t.Errorf("%s (status %d): expected 1 candidate, got %d", p, status, len(got))
				continue
			}
			// (a few paths, e.g. /.env.production, are also caught by the older exploit-pattern rule first - either is fine)
			isProbe := strings.HasPrefix(got[0].Reason, "sensitive-path probe (") || got[0].Reason == "exploit-pattern-match in request line"
			if got[0].IP != "203.0.113.9" || !isProbe {
				t.Errorf("%s: unexpected candidate %+v", p, got[0])
			}
		}
	}
}

func TestProbePaths_LegitimatePathsAreNeverFlagged(t *testing.T) {
	paths := []string{
		"/", "/index.html", "/api/items?filter=1", "/login", "/static/app.js", "/favicon.ico", "/robots.txt",
		"/.well-known/webfinger?resource=acct:a@b", "/.well-known/nodeinfo", "/.well-known/acme-challenge/abc123",
		"/.well-known/security.txt", "/.well-known/matrix/server",
		"/.gitignore", "/.gitattributes", "/.gitlab-ci", "/claude/settings.json", "/cursor/mcp.json", "/github/workflows",
		"/owner/repo/src/branch/main/.github/workflows/ci.yml", "/group/project/-/blob/main/.gitlab-ci.yml",
		"/o/r/raw/branch/main/.claude/settings.json", "/o/r/src/branch/main/.cursor/rules/x.mdc", "/o/r/blob/main/.mcp.json",
		"/o/r/src/branch/main/.boto", "/o/r/tree/main/.circleci/config.yml", // a git forge showing a repository: not a scanner
		"/.claudeish", "/.cursorrules-doc", "/mcp.json", "/.githubusercontent", "/s3cfg", "/.boto3",
		"/environment", "/.environment", "/.envrc", "/app.env.js",
		"/config.json", "/manifest.json", "/package.json", "/config.yaml", "/console/", "/server", "/test.php", "/blog/i.php", "/api.php",
		"/config/app.yml", "/settings.php", "/docs/redis.conf", "/o/r/src/branch/main/config/database.yml", "/o/r/raw/main/app/etc/env.php",
		"/wp-login.php", "/xmlrpc.php", // deliberately not covered - see probePatterns (phpinfo moved to the php-diagnostics family in v0.3.6)
		"/backup.zip", "/dump.tar.gz", "/db.sql.gz",
		"/api/credentialsbackup", "/users/credentials", // no .json/.xml/... extension
		"/ssh/keys", "/identity", "/docs/ssh-keys-guide",
	}
	for _, p := range paths {
		if got := collect(line("203.0.113.9", "Mozilla/5.0", "GET", p, 200)); len(got) != 0 {
			t.Errorf("%s must not be flagged, got %+v", p, got)
		}
	}
}

func TestProbePaths_OnlyTheRequestPathCounts(t *testing.T) {
	// the sensitive string sits in the user agent / origin, not in the request
	l := "[2026-09-21 06:00:00.000000] [router:host-http] [origin:x.example.com/.git/config] [client: 203.0.113.9] " +
		"[useragent: scanner (GET /.git/config 200)] GET / 200\n"
	if got := collect(l); len(got) != 0 {
		t.Errorf("text outside the request must not match, got %+v", got)
	}
}

func TestProbePaths_ReasonIsInformativeAndBounded(t *testing.T) {
	got := collect(line("203.0.113.9", "x", "GET", "/.git/config", 200))
	if len(got) != 1 || got[0].Reason != "sensitive-path probe (vcs): /.git/config" {
		t.Fatalf("unexpected reason: %+v", got)
	}
	long := "/.env/" + strings.Repeat("a", 500)
	got = collect(line("203.0.113.9", "x", "GET", long, 404))
	if len(got) != 1 || len(got[0].Reason) > 120 || !strings.HasSuffix(got[0].Reason, "...") {
		t.Fatalf("reason must be truncated: %+v", got)
	}
}

func TestExistingDetectionsStillWork(t *testing.T) {
	// exploit pattern in the request line
	got := collect(line("203.0.113.9", "x", "GET", "/../../etc/passwd", 404))
	if len(got) != 1 || got[0].Reason != "exploit-pattern-match in request line" {
		t.Errorf("exploit pattern: %+v", got)
	}

	// 4xx/5xx threshold: exactly one candidate when the 30th error lands, none for 2xx traffic
	var lines []string
	for i := 0; i < 35; i++ {
		lines = append(lines, line("198.51.100.4", "x", "GET", fmt.Sprintf("/failing-%d", i), 500))
	}
	got = collect(lines...)
	if len(got) != 1 || !strings.HasPrefix(got[0].Reason, "more than 30 4xx/5xx") {
		t.Errorf("threshold: %+v", got)
	}
	lines = nil
	for i := 0; i < 100; i++ {
		lines = append(lines, line("198.51.100.5", "x", "GET", fmt.Sprintf("/page-%d", i), 200))
	}
	if got := collect(lines...); len(got) != 0 {
		t.Errorf("clean traffic flagged: %+v", got)
	}
}

func TestPrivateAndOddLinesAreHandledWithoutPanic(t *testing.T) {
	for _, l := range []string{"", "garbage\n", "[client: ]\n", "[client: 1.2.3.4] no request here\n"} {
		_ = collect(l) // must not panic
	}
}

// n8n's editor requests /types/credentials.json on every page load; that must not get its user banned.
// The exception is exact: lookalikes are still flagged.
func TestKnownLegitimatePaths_N8nTypesFileIsNotFlagged(t *testing.T) {
	for _, p := range []string{"/types/credentials.json", "/types/credentials.json?v=1"} {
		if got := collect(line("203.0.113.9", "Mozilla/5.0", "GET", p, 200)); len(got) != 0 {
			t.Errorf("%s is n8n's own file and must not be flagged, got %+v", p, got)
		}
	}
}

func TestKnownLegitimatePaths_LookalikesAreStillFlagged(t *testing.T) {
	for _, p := range []string{
		"/credentials.json",            // the classic scanner target
		"/x/types/credentials.json",    // different directory
		"/api/types/credentials.json",  // different directory
		"/types/Credentials.json",      // case variant is not n8n's path
		"/types/credentials.yaml",      // different extension
		"/types/credentials.json.yaml", // longer name
		"/types/service-account.json",  // other credential-named file in the same directory
		"/types/%63redentials.json",    // encoded form: judged on the decoded path, not exempt
		"/types/credentials.json/../../credentials.json",
	} {
		got := collect(line("203.0.113.9", "Mozilla/5.0", "GET", p, 200))
		if len(got) != 1 {
			t.Errorf("%s must still be flagged, got %+v", p, got)
		}
	}
}

// ---- operator settings: category switches and the never-ban list ----

func collectWith(ps *ProbeSettings, lines ...string) []Candidate {
	var got []Candidate
	t := New(Config{WindowSeconds: 60, Threshold: 30}, func(c Candidate) { got = append(got, c) })
	t.SetProbeSettings(ps)
	for _, l := range lines {
		t.handleLine(l)
	}
	return got
}

func mustSettings(t *testing.T, disabled, allow []string) *ProbeSettings {
	t.Helper()
	d, a, err := NormaliseProbeSettings(disabled, allow)
	if err != nil {
		t.Fatalf("NormaliseProbeSettings(%v, %v): %v", disabled, allow, err)
	}
	return NewProbeSettings(d, a)
}

func TestProbeCategories_ListIsStableAndComplete(t *testing.T) {
	want := []string{"vcs", "dotenv", "tool-or-cloud-dir", "credential-dotfile", "agent-config", "ci-config", "credential-file", "ssh-key", "exploit-endpoints", "php-diagnostics", "app-config", "panel-and-debug", "edge-and-server-exploits", "attack-strings"}
	got := ProbeCategories()
	if len(got) != len(want) {
		t.Fatalf("categories = %v, want %v (the settings page lists these; update both)", got, want)
	}
	seen := map[string]bool{}
	for _, g := range got {
		seen[g] = true
	}
	for _, w := range want {
		if !seen[w] {
			t.Errorf("category %q missing from %v", w, got)
		}
	}
}

func TestProbeSettings_NilAndZeroBehaveAsBefore(t *testing.T) {
	for name, ps := range map[string]*ProbeSettings{"nil": nil, "empty": mustSettings(t, nil, nil)} {
		for _, p := range []string{"/.git/config", "/.env", "/.docker/config.json", "/.npmrc", "/.claude/settings.json", "/.github/workflows/ci.yml", "/credentials.json", "/id_rsa"} {
			if got := collectWith(ps, line("203.0.113.9", "UA", "GET", p, 200)); len(got) != 1 {
				t.Errorf("%s settings: %s should still be flagged, got %d candidates", name, p, len(got))
			}
		}
	}
}

func TestProbeSettings_DisablingACategorySkipsOnlyThatCategory(t *testing.T) {
	ps := mustSettings(t, []string{"ci-config", "agent-config"}, nil)
	for _, p := range []string{"/.github/workflows/ci.yml", "/.gitlab-ci.yml", "/.claude/settings.json", "/.mcp.json"} {
		if got := collectWith(ps, line("203.0.113.9", "UA", "GET", p, 200)); len(got) != 0 {
			t.Errorf("%s is in a switched-off category and must not be flagged, got %+v", p, got)
		}
	}
	for _, p := range []string{"/.git/config", "/.env", "/.npmrc", "/.aws/credentials", "/id_rsa", "/credentials.json", "/%2eclaude/x"} {
		want := 1
		if p == "/%2eclaude/x" {
			want = 0 // decoded form is agent-config, which is off
		}
		if got := collectWith(ps, line("203.0.113.9", "UA", "GET", p, 200)); len(got) != want {
			t.Errorf("%s: want %d candidate(s) with only ci-config and agent-config off, got %d", p, want, len(got))
		}
	}
}

func TestProbeSettings_NeverBanListExactAndPrefix(t *testing.T) {
	ps := mustSettings(t, nil, []string{"/.github/workflows/ci.yml", "/portal/.docker/*", "/.well-known-ish/.env"})
	allowed := []string{
		"/.github/workflows/ci.yml", "/.github/workflows/ci.yml?ref=main",
		"/portal/.docker/config.json", "/portal/.docker/a/b/c",
	}
	for _, p := range allowed {
		if got := collectWith(ps, line("203.0.113.9", "UA", "GET", p, 200)); len(got) != 0 {
			t.Errorf("%s is on the never-ban list and must not be flagged, got %+v", p, got)
		}
	}
	stillFlagged := []string{
		"/.github/workflows/ci.yml/extra", // exact entry is not a prefix
		"/.github/workflows/other.yml",    // a different file
		"/.GITHUB/workflows/ci.yml",       // matching is on the raw path, case-sensitive
		"/%2egithub/workflows/ci.yml",     // encoded variant is never allow-listed
		"/portal/.docker",                 // the prefix needs the slash
		"/other/.docker/config.json",      // different prefix
		"/.git/config", "/.env", "/.docker/config.json",
	}
	for _, p := range stillFlagged {
		if got := collectWith(ps, line("203.0.113.9", "UA", "GET", p, 200)); len(got) != 1 {
			t.Errorf("%s must still be flagged, got %d candidates", p, len(got))
		}
	}
}

func TestProbeSettings_NeverBanDoesNotCoverExploitPatterns(t *testing.T) {
	ps := mustSettings(t, nil, []string{"/app/*"})
	for _, p := range []string{"/app/../../etc/passwd", "/app/x?cmd=id", "/app/actuator/env"} {
		got := collectWith(ps, line("203.0.113.9", "UA", "GET", p, 200))
		if len(got) != 1 || got[0].Reason != "exploit-pattern-match in request line" {
			t.Errorf("%s: exploit patterns are outside the never-ban list, got %+v", p, got)
		}
	}
}

func TestProbeSettings_NeverBanDoesNotStopTheErrorThreshold(t *testing.T) {
	ps := mustSettings(t, nil, []string{"/app/*"})
	var lines []string
	for i := 0; i < 30; i++ {
		lines = append(lines, line("203.0.113.9", "UA", "GET", "/app/missing", 404))
	}
	got := collectWith(ps, lines...)
	if len(got) != 1 || !strings.Contains(got[0].Reason, "4xx/5xx") {
		t.Errorf("30 errors from one client must still trip the threshold, got %+v", got)
	}
}

func TestProbeSettings_LiveReloadTakesEffectOnTheNextLine(t *testing.T) {
	var got []Candidate
	tl := New(Config{WindowSeconds: 60, Threshold: 30}, func(c Candidate) { got = append(got, c) })
	l := line("203.0.113.9", "UA", "GET", "/.github/workflows/ci.yml", 200)
	tl.handleLine(l)
	tl.SetProbeSettings(mustSettings(t, []string{"ci-config"}, nil))
	tl.handleLine(l)
	tl.SetProbeSettings(mustSettings(t, nil, nil))
	tl.handleLine(l)
	if len(got) != 2 {
		t.Errorf("flagged, switched off, flagged again: want 2 candidates, got %d", len(got))
	}
}

func TestProbeSettings_ConcurrentReloadIsRaceFree(t *testing.T) {
	tl := New(Config{WindowSeconds: 60, Threshold: 1000000}, func(Candidate) {})
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 500; i++ {
			if i%2 == 0 {
				tl.SetProbeSettings(NewProbeSettings([]string{"vcs"}, []string{"/a/*"}))
			} else {
				tl.SetProbeSettings(nil)
			}
		}
	}()
	for i := 0; i < 500; i++ {
		tl.handleLine(line("203.0.113.9", "UA", "GET", "/.git/config", 200))
	}
	<-done
}

func TestNormaliseProbeSettings_Validation(t *testing.T) {
	bad := []struct {
		name     string
		disabled []string
		allow    []string
	}{
		{"unknown category", []string{"vcss"}, nil},
		{"relative path", nil, []string{"myapp/x"}},
		{"bare wildcard", nil, []string{"/*"}},
		{"bare star", nil, []string{"*"}},
		{"slash only prefix", nil, []string{"/*"}},
		{"wildcard in the middle", nil, []string{"/a/*/b"}},
		{"query string", nil, []string{"/a?x=1"}},
		{"fragment", nil, []string{"/a#x"}},
		{"space", nil, []string{"/a b"}},
		{"control character", nil, []string{"/a\x00b"}},
		{"too long", nil, []string{"/" + strings.Repeat("a", maxProbeAllowLen)}},
	}
	for _, c := range bad {
		if _, _, err := NormaliseProbeSettings(c.disabled, c.allow); err == nil {
			t.Errorf("%s: expected an error", c.name)
		}
	}
	var many []string
	for i := 0; i <= maxProbeAllowEntries; i++ {
		many = append(many, fmt.Sprintf("/p%d/x", i))
	}
	if _, _, err := NormaliseProbeSettings(nil, many); err == nil {
		t.Errorf("%d entries should be refused", len(many))
	}

	d, a, err := NormaliseProbeSettings([]string{" ci-config ", "ci-config", "", "vcs"}, []string{" /a/b ", "/a/b", "", "/c/*"})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(d, ",") != "ci-config,vcs" || strings.Join(a, ",") != "/a/b,/c/*" {
		t.Errorf("trim and de-duplicate failed: %v %v", d, a)
	}
	if d, a, err := NormaliseProbeSettings(nil, nil); err != nil || len(d) != 0 || len(a) != 0 {
		t.Errorf("empty input must be valid and empty: %v %v %v", d, a, err)
	}
}

func BenchmarkHandleLine_Probe(b *testing.B) {
	for name, ps := range map[string]*ProbeSettings{
		"no-settings":      nil,
		"4-off-20-allowed": NewProbeSettings([]string{"vcs", "dotenv", "ci-config", "agent-config"}, []string{"/a/*", "/b/*", "/c/*", "/d/*", "/e/*", "/f/*", "/g/*", "/h/*", "/i/*", "/j/*", "/k/x", "/l/x", "/m/x", "/n/x", "/o/x", "/p/x", "/q/x", "/r/x", "/s/x", "/t/x"}),
	} {
		for kind, l := range map[string]string{
			"ordinary": line("203.0.113.9", "Mozilla/5.0", "GET", "/static/app.js", 200),
			"probe":    line("203.0.113.9", "Mozilla/5.0", "GET", "/.claude/settings.json", 200),
		} {
			b.Run(name+"/"+kind, func(b *testing.B) {
				tl := New(Config{WindowSeconds: 60, Threshold: 1 << 30}, func(Candidate) {})
				tl.SetProbeSettings(ps)
				for i := 0; i < b.N; i++ {
					tl.handleLine(l)
				}
			})
		}
	}
}

// ---- families added from the analysis of real traffic ----

func TestNewFamilies_RealScannerPathsAreFlaggedWithTheRightLabel(t *testing.T) {
	cases := map[string][]string{
		"exploit-endpoints": {
			"/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php", "/vendor/phpunit/", "/sub/vendor/phpunit/phpunit/x.php",
			"/_ignition/execute-solution", "/laravel/_ignition/health-check", "/debug/default/view", "/debug/default/index",
			"/vendor/laravel-filemanager/js/script.js", "/public/vendor/laravel-filemanager/js/script.js",
			"/wp-json/gravitysmtp/v1/tests/mock-data?page=gravitysmtp-settings",
			"/ps-18dad9886074beaa-1904a0-notfound", "/ps-18d8c4ff4eec5aa6-20029-notfound",
			"/Telerik.Web.UI.WebResource.axd?type=rau", "/telerik.web.ui.webresource.axd",
		},
		"edge-and-server-exploits": {
			"/invoker/JMXInvokerServlet", "/jmx-console/HtmlAdaptor?action=x", "/web-console/ServerInfo.jsp", "/mgmt/tm/util/bash", "/mgmt/shared/authn/login",
			"/tmui/login.jsp/..;/tmui/locallb/workspace/fileRead.jsp", "/+CSCOE+/logon.html", "/+CSCOT+/translation-table", "/remote/fgt_lang?lang=x",
			"/remote/logincheck", "/dana-na/auth/url_default/welcome.cgi", "/dana-ws/saml20.ws", "/vpns/portal/scripts/newbm.pl", "/CFIDE/adminapi/accessmanager.cfc",
			"/CFIDE/wizards/common/_logintowizard.cfm", "/cf_scripts/scripts/ajax/ckeditor/ckeditor.js", "/wls-wsat/CoordinatorPortType", "/_async/AsyncResponseService",
			"/bea_wls_internal/classes/", "/boaform/admin/formLogin", "/GponForm/diag_Form?images/", "/goform/setMac", "/cgi-bin/luci/;stok=/locale",
			"/cgi-bin/ViewLog.asp", "/cgi-bin/mainfunction.cgi?action=login", "/setup.cgi?next_file=netgear.cfg", "/apply_sec.cgi", "/web.config", "/WEB-INF/web.xml",
			"/elmah.axd", "/ui/vropspluginui/rest/services/uploadova", "/analytics/ceip/sdk/..;/..;/", "/sites/x/_layouts/15/ToolPane.aspx?DisplayMode=Edit",
			"/webtools/control/main/", "/api/jsonws/invoke", "/pages/createpage-entervariables.action?SpaceKey=x", "/template/aui/text-inline.vm",
			"/index.php?s=/Index/\\think\\app/invokefunction&function=call_user_func_array", "/?s=index/think%5Capp/invokefunction",
		},
		"php-diagnostics": {
			"/phpinfo.php", "/php-info.php", "/php_info.php", "/_phpinfo.php", "/pinfo.php", "/info.php", "/phpinfo", "/phpinfo/", "/phpinfo?x=1",
			"/_profiler/phpinfo", "/api/phpinfo.php", "/admin/phpinfo.php", "/public/phpinfo.php", "/PHPINFO.PHP",
		},
		"panel-and-debug": {
			"/___proxy_subdomain_cpanel", "/___proxy_subdomain_whm/login", "/___proxy_subdomain_webmail",
			"/server-status", "/server-status?auto", "/server-status/", "/_profiler", "/_profiler/", "/telescope/requests", "/trace.axd", "/@vite/env",
		},
	}
	for want, paths := range cases {
		for _, status := range []int{200, 307, 404} {
			for _, p := range paths {
				got := collect(line("203.0.113.9", "UA", "GET", p, status))
				if len(got) != 1 {
					t.Errorf("%s (status %d): expected 1 candidate, got %d", p, status, len(got))
					continue
				}
				// (a path caught first by the older exploit-pattern rule is fine too)
				if got[0].Reason != "sensitive-path probe ("+want+"): "+p && got[0].Reason != "exploit-pattern-match in request line" &&
					!strings.HasPrefix(got[0].Reason, "sensitive-path probe ("+want+")") {
					t.Errorf("%s: want label %q, got %q", p, want, got[0].Reason)
				}
			}
		}
	}
}

func TestNewFamilies_OrdinaryPathsAreNeverFlagged(t *testing.T) {
	paths := []string{
		"/vendor/", "/vendors/app.js", "/vendor/bootstrap/css/site.css", "/assets/vendor/jquery.js", "/phpunit-guide", "/wp-json/wp/v2/posts",
		"/ignition", "/debug", "/debug/default", "/debugging/default/view", "/notfound", "/ps-notfound", "/ps-123-notfound",
		"/about/info.php", "/information.php", "/info", "/information", "/phpinfo-explained", "/blog/phpinfo-explained", "/php-info-article",
		"/docs/server-status", "/blog/server-status-page", "/server-status-page", "/server-statuses", "/_profilerx", "/api/_profiler",
		"/telescope", "/Telerik", "/trace", "/vite/env", "/@vite/client", "/___proxy", "/cpanel",
		// pages of the products themselves, which a real site may serve, and look-alikes of the new family
		"/remote/", "/remote.php/dav", "/remote/login", "/dana/", "/dana-nasa/", "/vpn/", "/vpns", "/mgmt/", "/mgmt/tm", "/tmuix/", "/jmx-console/", "/web-console/", "/console/login",
		"/owa/", "/autodiscover/autodiscover.xml", "/phpmyadmin/", "/jolokia/", "/h2-console/", "/solr/", "/manager/html", "/cgi-bin/", "/cgi-bin/printenv.cgi", "/goforms/", "/setup.cgi.html",
		"/owner/repo/src/branch/main/web.config", "/owner/repo/src/main/WEB-INF/web.xml", "/blog/elmah.axd-guide", "/docs/think-app", "/analytics/", "/ui/", "/webtools/", "/_async", "/_asyncio/",
		"/.config-guide", "/blog/.vscode-tips", "/owner/repo/src/branch/main/.vscode/settings.json", "/owner/repo/src/main/.idea/workspace.xml", "/owner/repo/src/main/.config/app.toml",
		"/graphql", "/login", "/api", "/about", "/config.json", "/config.js", "/env.js", "/runtime-config.js", "/env", "/console/",
	}
	for _, p := range paths {
		if got := collect(line("203.0.113.9", "Mozilla/5.0", "GET", p, 200)); len(got) != 0 {
			t.Errorf("%s must not be flagged, got %+v", p, got)
		}
	}
}

func TestNewFamilies_EachHasItsOwnSwitch(t *testing.T) {
	for fam, p := range map[string]string{
		"exploit-endpoints":        "/_ignition/execute-solution",
		"php-diagnostics":          "/phpinfo.php",
		"app-config":               "/config/database.yml",
		"panel-and-debug":          "/server-status",
		"edge-and-server-exploits": "/mgmt/tm/util/bash",
	} {
		l := line("203.0.113.9", "UA", "GET", p, 200)
		if got := collectWith(mustSettings(t, []string{fam}, nil), l); len(got) != 0 {
			t.Errorf("%s: family %s is switched off, must not be flagged, got %+v", p, fam, got)
		}
		others := []string{}
		for _, c := range ProbeCategories() {
			if c != fam {
				others = append(others, c)
			}
		}
		if got := collectWith(mustSettings(t, others, nil), l); len(got) != 1 {
			t.Errorf("%s: only family %s on, must be flagged, got %d", p, fam, len(got))
		}
		if got := collectWith(mustSettings(t, nil, []string{p}), l); len(got) != 0 {
			t.Errorf("%s is on the never-ban list, must not be flagged", p)
		}
	}
}

func TestPollInterval_DefaultIsHalfASecond(t *testing.T) {
	if got := New(Config{}, func(Candidate) {}).cfg.PollInterval; got != 500*time.Millisecond {
		t.Errorf("default poll interval = %v, want 500ms", got)
	}
	if got := New(Config{PollInterval: 3 * time.Second}, func(Candidate) {}).cfg.PollInterval; got != 3*time.Second {
		t.Errorf("an explicit poll interval must be kept, got %v", got)
	}
}

// The question asked before a request is served must get the same answer as the log line written after it, settings included.
func TestMatchURIAgreesWithTheLog(t *testing.T) {
	tl := New(Config{Threshold: 30, WindowSeconds: 60}, func(Candidate) {})
	for uri, want := range map[string]string{
		"/.git/config":       "sensitive-path probe (vcs): /.git/config",
		"/x?f=../etc/passwd": "exploit-pattern-match in request line",
		"/":                  "",
		"/config.json":       "",
	} {
		reason, ok := tl.MatchURI(uri)
		if reason != want || ok != (want != "") {
			t.Errorf("%s: %q %v", uri, reason, ok)
		}
	}
	tl.SetProbeSettings(NewProbeSettings([]string{"vcs"}, []string{"/.env"}))
	for _, uri := range []string{"/.git/config", "/.env"} {
		if _, ok := tl.MatchURI(uri); ok {
			t.Errorf("%s flagged against the operator's settings", uri)
		}
	}
}

func TestAttackStrings_HaveTheirOwnSwitch(t *testing.T) {
	uris := []string{"/app/../../x", "/?f=/etc/passwd", "/actuator/health", "/?q=1+union+select+1", "/?u=gopher://x", "/?q=${jndi:ldap://x}", "/?f=php://input", "/?id=1'+and+sleep(5)--", "/dump.sql"}
	off := mustSettings(t, []string{AttackStringsCategory}, nil)
	for _, u := range uris {
		l := line("203.0.113.9", "UA", "GET", u, 200)
		if got := collect(l); len(got) != 1 {
			t.Errorf("%s: with the switch on it must be flagged, got %+v", u, got)
		}
		if got := collectWith(off, l); len(got) != 0 {
			t.Errorf("%s: with attack-strings switched off it must not be flagged, got %+v", u, got)
		}
		tl := New(Config{Threshold: 30, WindowSeconds: 60}, func(Candidate) {})
		tl.SetProbeSettings(off)
		if reason, ok := tl.MatchURI(u); ok {
			t.Errorf("%s: the question before serving ignores the switch: %s", u, reason)
		}
	}
	// the path families are untouched by it, and the header checks stay on
	if got := collectWith(off, line("203.0.113.9", "UA", "GET", "/.git/config", 200)); len(got) != 1 {
		t.Errorf("a path family must stay on, got %+v", got)
	}
	if _, ok := MatchHeaders(map[string][]string{"User-Agent": {"${jndi:ldap://x/a}"}}); !ok {
		t.Error("header checks are not part of the switch")
	}
}

// Names added on 30 Dec 2026 after replaying real September and October logs: scanners ask for these at the site root.
func TestProbePaths_RootFileNamesFromTheLogReplay(t *testing.T) {
	flagged := map[string]string{
		"/docker-compose.yml": "app-config", "/Dockerfile": "app-config", "/config/aws.yml": "app-config", "/serverless.yaml": "app-config",
		"/terraform.tfvars": "app-config", "/vendor/composer/installed.json": "app-config", "/rclone.conf": "app-config",
		"/secrets.json": "credential-file", "/secrets.yml?x=1": "credential-file", "/credentials.ini": "credential-file", "/key.pem": "credential-file",
		"/server.key": "credential-file", "/ssl/server.key": "credential-file", "/config/master.key": "credential-file", "/gcp-key.json": "credential-file",
		"/firebase-adminsdk.json": "credential-file", "/sa.json": "credential-file",
		"/.git-credentials": "vcs", "/.gitconfig": "vcs", "/.gitmodules": "vcs",
		"/.bashrc": "credential-dotfile", "/.terraform.lock.hcl": "credential-dotfile",
		"/.codex/config.toml": "agent-config", "/claude_desktop_config.json": "agent-config",
		"/wp-content/debug.log": "panel-and-debug", "/storage/logs/laravel.log": "panel-and-debug", "/_environment": "panel-and-debug", "/_debugbar/open": "panel-and-debug",
		"/ecp/Current/exporttool/microsoft.exchange.ediscovery.exporttool.application":                      "edge-and-server-exploits",
		"/s/33e27393e2431313e2838313/_/;/META-INF/maven/com.atlassian.jira/jira-webapp-dist/pom.properties": "edge-and-server-exploits",
	}
	for p, want := range flagged {
		got, ok := matchProbePathWith(p, nil)
		if !ok || got != want {
			t.Errorf("%s: got %q,%v want %q", p, got, ok, want)
		}
	}
	// Real applications and git forges serve these; none may be flagged.
	for _, p := range []string{"/config.json", "/config.js", "/env.js", "/settings.json", "/appsettings.json", "/graphql", "/credentials", "/key",
		"/owner/repo/src/branch/main/Dockerfile", "/owner/repo/raw/branch/main/docker-compose.yml", "/owner/repo/src/main/.gitmodules",
		"/docs/secrets.json", "/app/_environment-setup", "/.well-known/secrets.json"} {
		if got, ok := matchProbePathWith(p, nil); ok {
			t.Errorf("%s was flagged as %s", p, got)
		}
	}
}
