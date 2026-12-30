// Package logtail follows Zoraxy's own monthly access log and turns suspicious activity
// into blocker.Candidate values. It never touches the live proxy path - this is a
// read-only file follower, so a bug here can slow down its own detection, never break
// serving traffic.
//
// Log format and field names (zr_YYYY-M.log, [client: ip], [origin: ...], [useragent:
// ...], [router:ratelimit], [router:whitelist], trailing "METHOD /path STATUS") are
// Zoraxy's own access-log format, taken from real Zoraxy output.
package logtail

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var (
	clientRe = regexp.MustCompile(`\[client: ([^\]]+)\]`)
	originRe = regexp.MustCompile(`\[origin:([^\]]*)\]`)
	statusRe = regexp.MustCompile(`\b(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) (\d{3})\b`)

	// reqRe anchors on the END of the line ("METHOD /path STATUS"), so text inside the origin or user-agent
	// fields can never be mistaken for the request.
	reqRe = regexp.MustCompile(`\b(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) (\d{3})\s*$`)

	// exploitRe is matched against the raw log line; injectionPatterns (injection.go) covers the decoded request. The forensic report
	// script's "Exploit / Probe Attempts" section keeps a wider list: it only displays lines, while a match here bans.
	exploitRe = regexp.MustCompile(`(?i)(\.\./|%2e%2e|cmd=|exec=|eval\(|<script|/etc/passwd|/bin/sh|169\.254\.169\.254|\.azure/credentials|\.azure/accessTokens|/actuator/env|/actuator/|\.env\.backup|\.env\.prod|dump\.sql|terraform\.tfstate)`)
)

// probePatterns flag requests for files that only a scanner asks for, judged on the request PATH alone and
// regardless of the response status. The status-independence matters: single-page apps answer any path
// with 200 + their index page, so a scanner sweeping them never produces the 4xx/5xx the threshold rule
// counts (seen in practice: about half the scanners hitting a real deployment were invisible to the threshold rule).
//
// The set is deliberately narrow - VCS metadata, dotenv, cloud/tooling credential directories, credential
// dotfiles, AI-agent and CI configuration, credential-named files and SSH keys - things with no legitimate reason to be requested over
// HTTP. Deliberately NOT included: bare .php, phpinfo, wp-*, config.json, .zip/.bak/.sql: legitimate
// sites use those, and a false positive here means an operator locked out of their own site.
// /.well-known/ (ACME, webfinger, nodeinfo, security.txt) never matches any of these.
var probePatterns = []struct {
	label string
	re    *regexp.Regexp
}{
	{"vcs", regexp.MustCompile(`(?i)/\.(git|svn|hg)(/|$|\?)`)},
	{"dotenv", regexp.MustCompile(`(?i)/\.env(?:[^a-z]|$)`)},
	{"tool-or-cloud-dir", regexp.MustCompile(`(?i)/\.(aws|docker|kube|ssh|azure|gcloud|anthropic)(/|$|\?)|^/\.(config|vscode|idea)(/|$|\?)`)},
	{"credential-dotfile", regexp.MustCompile(`(?i)/\.(netrc|npmrc|pypirc|htpasswd|htaccess|bash_history|ds_store)(?:[^a-z0-9_]|$)`)},
	// AI-coding-agent configuration (settings, MCP server definitions and the credentials inside them), CI pipeline
	// definitions and three more credential dotfiles. Sweeps for these appeared in November 2026; no site serves
	// them on purpose. ANCHORED TO THE SITE ROOT (^/): a git forge (Gitea, Forgejo, GitLab, cgit...) shows a repository's
	// own .github/, .claude/ or .gitlab-ci.yml at /owner/repo/src/branch/main/.github/..., and a person reading code
	// there is not a scanner. Scanners ask at the root. (The older families above are not anchored.)
	{"agent-config", regexp.MustCompile(`(?i)^/\.(claude|cursor)(/|$|\?|\.json)`)},
	{"agent-config", regexp.MustCompile(`(?i)^/\.mcp\.json(?:\?|$)`)},
	{"ci-config", regexp.MustCompile(`(?i)^/\.(github|gitlab|circleci)(/|$|\?)`)},
	{"ci-config", regexp.MustCompile(`(?i)^/\.(gitlab-ci|travis)\.ya?ml(?:\?|$)`)},
	{"credential-dotfile", regexp.MustCompile(`(?i)^/\.(boto|s3cfg|amplifyrc)(?:[^a-z0-9_]|$)`)},
	{"credential-file", regexp.MustCompile(`(?i)/[^/?]*(credentials|client_secret|service[-_]?account|application_default_credentials)[^/?]*\.(json|xml|db|ya?ml)(?:\?|$)`)},
	{"ssh-key", regexp.MustCompile(`(?i)/id_(rsa|ed25519|ecdsa)(?:[^a-z0-9]|$)`)},

	// Added 30 Dec 2026 after replaying the September and October logs (about 46,500 external requests): file names that scanners ask
	// for at the site root and that were not recognised. Each was asked for by 10 to 30 different addresses. ANCHORED TO THE SITE ROOT
	// (or the framework's own config/ ssl/ keys folder) for the same reason as agent-config. Left out on purpose because real
	// applications serve them: config.json, config.js, env.js, settings.json, appsettings.json (Blazor serves it), /graphql, bare /credentials.
	{"vcs", regexp.MustCompile(`(?i)^/\.git(config|modules|-credentials)(?:\?|$)`)},
	{"credential-dotfile", regexp.MustCompile(`(?i)^/\.(bashrc|bash_profile|zshrc|profile|pgpass|terraform|terraform\.lock\.hcl)(?:[^a-z0-9_]|$)`)},
	{"agent-config", regexp.MustCompile(`(?i)^/(\.(codex|windsurf|aider|gemini)(/|$|\?)|claude_desktop_config\.json(?:\?|$))`)},
	{"credential-file", regexp.MustCompile(`(?i)^/(?:(?:config|ssl|certs?|keys?)/)?(?:secrets?\.(?:json|ya?ml|ini)|credentials\.(?:ini|js)|(?:server|privatekey|key)\.(?:key|pem)|(?:key|sa|gcp-key|gc-service|firebase-admin[a-z0-9_-]*)\.json|master\.key)(?:\?|$)`)},

	// Added after analysing seven months of real traffic (about 1,600 external addresses, 267 of them scanners):
	//
	// exploit-endpoints: paths of known remote-code-execution holes that no site serves on purpose (PHPUnit's eval-stdin,
	// Laravel Ignition, Yii debug, laravel-filemanager, a WordPress plugin CVE, and the "-notfound" canary paths some
	// scanners use to learn how a server answers a missing page) and Telerik UI's upload handler /Telerik.Web.UI.WebResource.axd
	// (CVE-2017-9248, CVE-2019-18935: remote code execution on ASP.NET sites, so a request for them on a site that does not run ASP.NET is a scan). Eleven scanners that never tripped the error threshold
	// (8 to 101 requests each) asked for these.
	{"exploit-endpoints", regexp.MustCompile(`(?i)/vendor/(phpunit|laravel-filemanager)(/|$|\?)|/_ignition/|/debug/default/|/wp-json/gravitysmtp/|/ps-[0-9a-f]{8,}-[0-9a-f]+-notfound|/Telerik\.Web\.UI\.WebResource\.axd`)},
	// php-diagnostics: phpinfo pages. A person never needs one from the public internet; an admin who does can untick the
	// family or list the path. /info.php and the short names /php.php, /i.php and /pi.php are matched at the root only (deeper they are more likely
	// ordinary pages). The short names are how one widely used scan list opens, so without them its first requests were served.
	{"php-diagnostics", regexp.MustCompile(`(?i)/(phpinfo|php[-_]?info|_phpinfo|pinfo)\.php(?:\?|$)|^/(info|php|i|pi)\.php(?:\?|$)|/_profiler/phpinfo|/phpinfo(?:[/?]|$)`)},
	// app-config: configuration files with passwords in them, and editor or backup copies of PHP files, which a server hands out as
	// text. At the site root and in the frameworks' own folders only, so a git forge showing a repository is not affected.
	{"app-config", regexp.MustCompile(`(?i)^/(app/)?config/((parameters|database|databases|secrets)\.ya?ml|settings\.inc\.php)(?:\?|$)|^/(parameters\.ya?ml|robomongo\.json|cpanel\.config|redis\.conf|dump\.rdb|\.my\.cnf|\.dev\.vars|sites/default/settings\.php|app/etc/(env\.php|local\.xml))(?:\?|$)|^/[^?]*\.php(\.(bak|old|save|swp|orig)|~)(?:\?|$)`)},
	{"app-config", regexp.MustCompile(`(?i)^/(?:config/)?(?:docker-compose(?:\.[a-z]+)?\.ya?ml|compose\.ya?ml|dockerfile|serverless\.ya?ml|terraform\.tfvars|rclone\.conf|aws\.(?:ya?ml|json|php)|stripe\.json)(?:\?|$)|^/vendor/composer/installed\.json(?:\?|$)`)},
	// panel-and-debug: hosting-panel proxy paths and framework or server debug endpoints, at the site root only.
	{"panel-and-debug", regexp.MustCompile(`(?i)/___proxy_subdomain_(whm|cpanel|webmail)|^/(server-status|_profiler|telescope/requests|trace\.axd|@vite/env|_debugbar/(?:open|assets)|_environment)(?:[/?]|$)|^/(?:wp-content/debug\.log|storage/logs/laravel\.log|webroot/index\.php/_environment)(?:\?|$)`)},
	// edge-and-server-exploits: the entry pages of exploits for appliances, application servers and routers that CISA lists as exploited
	// (F5, Cisco, Fortinet, Ivanti/Pulse, Citrix, ColdFusion, WebLogic, JBoss, Confluence, vCenter, SharePoint, OFBiz, Liferay, ThinkPHP) and for home routers, plus ASP.NET and Java
	// files a server must never hand out. Only the paths of the exploit itself, never a product's login page, which a real site may serve:
	// a scanner sends these to every site in the hope that one runs the product. Checked against nuclei's templates for CISA's exploited list
	// (December 2026); see docs/REFERENCE.md. Mostly anchored at the site root so a git forge showing a repository is not flagged.
	{"edge-and-server-exploits", regexp.MustCompile(`(?i)^/(?:jmx-console/HtmlAdaptor|web-console/(?:Invoker|ServerInfo\.jsp)|invoker/(?:JMX|EJB)InvokerServlet)` +
		`|^/(?:mgmt/(?:tm|shared/authn)|tmui)/|^/\+CSCO[ET]\+/|^/remote/(?:fgt_lang|logincheck|hostcheck_validate)|^/dana-(?:na|ws|cached)/|^/vpns/` +
		`|^/CFIDE/(?:adminapi|administrator|wizards)/|^/cf_scripts/scripts/ajax/|^/(?:wls-wsat|bea_wls_internal|_async)/` +
		`|^/(?:boaform|GponForm|goform)/|^/cgi-bin/(?:luci|ViewLog\.asp|mainfunction\.cgi|supportInstaller|config\.exp|file_transfer\.cgi)|^/(?:setup|apply_sec)\.cgi(?:\?|$)` +
		`|^/(?:web\.config|elmah\.axd|WEB-INF/)|^/ui/vropspluginui|^/analytics/ceip/|/_layouts/\d+/ToolPane\.aspx|^/webtools/control/|^/api/jsonws/invoke` +
		`|^/ecp/Current/exporttool/|/_/;/META-INF/|/pages/createpage-entervariables\.action|/template/aui/text-inline\.vm|think(?:\\|/)app/invokefunction`)},
}

// knownLegitimatePaths are exact request paths that look like probes to a pattern but are an application's own
// front-end files. Each entry is matched against the WHOLE raw path (query string ignored), never as a prefix or
// a substring, and never against the decoded form - so lookalikes (/x/types/credentials.json, a different
// extension, an encoded variant) are still flagged. Keep this list tiny: every entry is a path no scanner is
// expected to rely on, and each one needs a test and a note saying which application it belongs to.
var knownLegitimatePaths = map[string]string{
	// n8n's editor loads its list of credential TYPE definitions (static public data, not credentials) from here
	// on every page load, so anyone using n8n through the proxy would otherwise be banned for using it.
	"/types/credentials.json": "n8n",
}

// ProbeSettings is the operator's say over the sensitive-path probes: which categories are switched off and which
// request paths must never be flagged. The zero value (and nil) means every category on and nothing allowed, which is
// exactly how the plugin behaved before these settings existed.
type ProbeSettings struct {
	disabled map[string]bool // category label -> off
	allowExa map[string]bool // exact raw paths (query ignored)
	allowPre []string        // raw path prefixes (entries written with a trailing *)
	// Counts for the startup/summary line.
	NumDisabled, NumAllowed int
}

// Limits on what an operator can enter, so a typo cannot disable detection wholesale or bloat the config.
const (
	maxProbeAllowEntries = 100
	maxProbeAllowLen     = 200
)

// ProbeCategories returns the category labels in a stable order (the label shown in a ban reason, e.g.
// "sensitive-path probe (vcs)"). The settings page and the validation both use this list.
func ProbeCategories() []string {
	var out []string
	seen := map[string]bool{}
	for _, p := range probePatterns {
		if !seen[p.label] {
			seen[p.label] = true
			out = append(out, p.label)
		}
	}
	return append(out, AttackStringsCategory)
}

// AttackStringsCategory is the switch for the attack strings in a request: path traversal, /etc/passwd, /actuator/, SQL UNION SELECT, ${jndi:,
// SSRF targets and the like (exploitRe and injectionPatterns). It sits beside the path families so that an operator whose own application
// legitimately sends one of them can switch it off. The checks of request headers are not part of it: no browser sends those.
const AttackStringsCategory = "attack-strings"

// NormaliseProbeSettings validates and tidies what the operator entered: unknown categories are an error (a typo
// must not silently leave a category on), entries are trimmed and de-duplicated, an allow entry must be an absolute
// path, and a wildcard is allowed only as the final character and never so short that it covers a whole site.
func NormaliseProbeSettings(disabled, allow []string) (cleanDisabled, cleanAllow []string, err error) {
	known := map[string]bool{}
	for _, c := range ProbeCategories() {
		known[c] = true
	}
	seen := map[string]bool{}
	for _, c := range disabled {
		c = strings.TrimSpace(c)
		if c == "" || seen[c] {
			continue
		}
		if !known[c] {
			return nil, nil, fmt.Errorf("unknown probe category %q (known: %s)", c, strings.Join(ProbeCategories(), ", "))
		}
		seen[c] = true
		cleanDisabled = append(cleanDisabled, c)
	}
	seenA := map[string]bool{}
	for _, a := range allow {
		a = strings.TrimSpace(a)
		if a == "" || seenA[a] {
			continue
		}
		if len(a) > maxProbeAllowLen {
			return nil, nil, fmt.Errorf("never-ban path too long (max %d characters): %.40s...", maxProbeAllowLen, a)
		}
		if a[0] != '/' {
			return nil, nil, fmt.Errorf("never-ban path %q must start with /", a)
		}
		for _, r := range a {
			if r <= ' ' || r == 0x7f || r == '?' || r == '#' {
				return nil, nil, fmt.Errorf("never-ban path %q may not contain spaces, control characters, ? or # (give the path only, without a query)", a)
			}
		}
		if i := strings.IndexByte(a, '*'); i >= 0 {
			if i != len(a)-1 {
				return nil, nil, fmt.Errorf("never-ban path %q: * is only allowed as the last character (a prefix such as /myapp/*)", a)
			}
			if len(strings.TrimSuffix(a, "*")) < 2 {
				return nil, nil, fmt.Errorf("never-ban path %q is too broad: a prefix must name something below the site root, e.g. /myapp/*", a)
			}
		}
		seenA[a] = true
		cleanAllow = append(cleanAllow, a)
	}
	if len(cleanAllow) > maxProbeAllowEntries {
		return nil, nil, fmt.Errorf("too many never-ban paths (%d, max %d)", len(cleanAllow), maxProbeAllowEntries)
	}
	return cleanDisabled, cleanAllow, nil
}

// NewProbeSettings builds the lookup structure from already-validated lists (see NormaliseProbeSettings).
func NewProbeSettings(disabled, allow []string) *ProbeSettings {
	ps := &ProbeSettings{disabled: map[string]bool{}, allowExa: map[string]bool{}}
	for _, c := range disabled {
		ps.disabled[c] = true
	}
	ps.NumDisabled = len(ps.disabled)
	for _, a := range allow {
		if strings.HasSuffix(a, "*") {
			ps.allowPre = append(ps.allowPre, strings.TrimSuffix(a, "*"))
		} else {
			ps.allowExa[a] = true
		}
	}
	ps.NumAllowed = len(ps.allowExa) + len(ps.allowPre)
	return ps
}

// allowed reports whether the operator listed this bare (query-less, raw) path as never to be flagged.
func (ps *ProbeSettings) allowed(bare string) bool {
	if ps == nil {
		return false
	}
	if ps.allowExa[bare] {
		return true
	}
	for _, pre := range ps.allowPre {
		if strings.HasPrefix(bare, pre) {
			return true
		}
	}
	return false
}

func (ps *ProbeSettings) off(label string) bool { return ps != nil && ps.disabled[label] }

// matchProbePathWith reports which probe pattern (if any) the request path matches, under the operator's settings (nil: every
// category on, nothing allowed): a path on the never-ban list is never flagged
// (matched on the raw path, query ignored, never on the decoded form), and a switched-off category is skipped.
// Matching is otherwise on both the raw and the percent-decoded form so %2e%67it style evasion doesn't slip through.
func matchProbePathWith(path string, ps *ProbeSettings) (string, bool) {
	bare := path
	if i := strings.IndexByte(bare, '?'); i >= 0 {
		bare = bare[:i]
	}
	if _, ok := knownLegitimatePaths[bare]; ok {
		return "", false
	}
	if ps.allowed(bare) {
		return "", false
	}
	forms := []string{path}
	if dec, err := url.PathUnescape(path); err == nil && dec != path {
		forms = append(forms, dec)
	}
	for _, f := range forms {
		for _, p := range probePatterns {
			if ps.off(p.label) {
				continue
			}
			if p.re.MatchString(f) {
				return p.label, true
			}
		}
	}
	return "", false
}

// Candidate mirrors blocker.Candidate's shape without importing it, so this package has
// no dependency on the blocker package - main.go wires the two together.
type Candidate struct {
	IP     string
	Reason string
}

type Config struct {
	LogDir        string
	WindowSeconds int
	Threshold     int
	PollInterval  time.Duration
}

type Tailer struct {
	cfg     Config
	onEvent func(Candidate)

	probes atomic.Pointer[ProbeSettings] // operator's category switches and never-ban paths; swapped live by SetProbeSettings

	mu      sync.Mutex
	windows map[string][]time.Time // ip -> timestamps of recent noisy statuses, for the sliding window
	missing *missingTracker        // ip -> different pages found missing, see missing.go

	// Counters for the periodic heartbeat line - proof in the journal that the tailer is alive
	// and reading even when nothing suspicious has happened.
	linesRead  atomic.Int64
	candidates atomic.Int64
}

// SetProbeSettings replaces the operator's probe settings. It is safe to call while the tailer runs; the next log line
// is judged under the new settings, so a change on the settings page needs no restart.
func (t *Tailer) SetProbeSettings(ps *ProbeSettings) { t.probes.Store(ps) }

const heartbeatEvery = 30 * time.Minute

func New(cfg Config, onEvent func(Candidate)) *Tailer {
	if cfg.PollInterval == 0 {
		// Half a second: a sweep of 54 paths lasts about four seconds, so the old 2 s poll alone let most of it through before
		// the first request was even read. Reading the end of a file that has not grown costs next to nothing.
		cfg.PollInterval = 500 * time.Millisecond
	}
	return &Tailer{
		cfg:     cfg,
		onEvent: onEvent,
		windows: make(map[string][]time.Time),
		missing: newMissingTracker(time.Duration(cfg.WindowSeconds) * time.Second),
	}
}

// Run blocks, following the current month's log file and rolling over automatically at
// month boundaries. Intended to be run in its own goroutine.
func (t *Tailer) Run(stop <-chan struct{}) {
	var (
		file    *os.File
		reader  *bufio.Reader
		curPath string
	)
	defer func() {
		if file != nil {
			file.Close()
		}
	}()

	ticker := time.NewTicker(t.cfg.PollInterval)
	defer ticker.Stop()
	heartbeat := time.NewTicker(heartbeatEvery)
	defer heartbeat.Stop()
	var lastOpenErrPath string

	for {
		select {
		case <-stop:
			return
		case <-heartbeat.C:
			log.Printf("logtail: alive - following %s, %d lines read, %d candidates raised since start",
				curPath, t.linesRead.Load(), t.candidates.Load())
			continue
		case <-ticker.C:
		}

		expectedPath := t.currentLogPath()
		if expectedPath != curPath {
			// Month rolled over (or first run, or config changed underneath us).
			newFile, err := os.Open(expectedPath)
			if err != nil {
				// Not necessarily an error - the new month's file may not exist yet in
				// the first seconds of the month, or LogDir may be misconfigured. Say so once per
				// path (not every poll) so a wrong log dir is visible in the journal.
				if expectedPath != lastOpenErrPath {
					log.Printf("logtail: cannot open %s: %v (will keep retrying)", expectedPath, err)
					lastOpenErrPath = expectedPath
				}
				continue
			}
			if file != nil {
				file.Close()
			}
			file = newFile
			// Start from EOF: we only want new activity from the moment this plugin
			// started watching, not a re-detection sweep of the entire month's history
			// every time it restarts.
			if _, err := file.Seek(0, io.SeekEnd); err != nil {
				log.Printf("logtail: seek to end of %s: %v", expectedPath, err)
			}
			reader = bufio.NewReader(file)
			curPath = expectedPath
			lastOpenErrPath = ""
			log.Printf("logtail: following %s from end of file (candidate = exploit pattern, or %d 4xx/5xx within %ds)",
				curPath, t.cfg.Threshold, t.cfg.WindowSeconds)
		}

		if reader == nil {
			continue
		}

		for {
			line, err := reader.ReadString('\n')
			if len(line) > 0 {
				t.handleLine(line)
			}
			if err != nil {
				break // caught up to EOF, wait for next tick
			}
		}
	}
}

func (t *Tailer) currentLogPath() string {
	now := time.Now()
	// Matches the bash forensic report script's `date '+%Y-%-m'` - no zero-padded month.
	return filepath.Join(t.cfg.LogDir, fmt.Sprintf("zr_%d-%d.log", now.Year(), int(now.Month())))
}

// probeReason gives the ban reason for a sensitive path, under the operator's current settings.
func (t *Tailer) probeReason(uri string) (string, bool) {
	label, ok := matchProbePathWith(uri, t.probes.Load())
	if !ok {
		return "", false
	}
	if len(uri) > 60 {
		uri = uri[:60] + "..."
	}
	return fmt.Sprintf("sensitive-path probe (%s): %s", label, uri), true
}

// MatchURI judges a request URI by the same rules as a log line, before the request is served. The 4xx/5xx threshold has no part in
// it: that needs the answers.
func (t *Tailer) MatchURI(uri string) (string, bool) {
	if !t.probes.Load().off(AttackStringsCategory) {
		if exploitRe.MatchString(uri) {
			return "exploit-pattern-match in request line", true
		}
		if label, ok := matchInjection(uri); ok {
			return "exploit-pattern-match in request line (" + label + ")", true
		}
	}
	return t.probeReason(uri)
}

func (t *Tailer) handleLine(line string) {
	t.linesRead.Add(1)
	clientMatch := clientRe.FindStringSubmatch(line)
	if clientMatch == nil {
		return
	}
	ip := clientMatch[1]

	if exploitRe.MatchString(line) && !t.probes.Load().off(AttackStringsCategory) {
		t.candidates.Add(1)
		t.onEvent(Candidate{IP: ip, Reason: "exploit-pattern-match in request line"})
		return
	}

	if req := reqRe.FindStringSubmatch(line); req != nil {
		if reason, ok := t.MatchURI(req[2]); ok {
			t.candidates.Add(1)
			t.onEvent(Candidate{IP: ip, Reason: reason})
			return
		}
	}

	statusMatch := statusRe.FindStringSubmatch(line)
	if statusMatch == nil {
		return
	}
	status, err := strconv.Atoi(statusMatch[3])
	if err != nil || status < 400 {
		return // only 4xx/5xx count toward the noisy-client threshold
	}

	// Both rules look at every error, so that a request counted by one is counted by the other too; one report goes out.
	noisy := t.recordNoisyAndCheckThreshold(ip)
	if status == 404 && countsAsMissingPage(statusMatch[2]) && t.missing.add(ip, missingKey(originOf(line), statusMatch[2])) {
		t.candidates.Add(1)
		t.onEvent(Candidate{
			IP:     ip,
			Reason: fmt.Sprintf("%d different missing pages (404) within %ds", missingPageThreshold, t.cfg.WindowSeconds),
		})
		return
	}
	if noisy {
		t.candidates.Add(1)
		t.onEvent(Candidate{
			IP:     ip,
			Reason: fmt.Sprintf("more than %d 4xx/5xx responses within %ds", t.cfg.Threshold, t.cfg.WindowSeconds),
		})
	}
}

// recordNoisyAndCheckThreshold returns true the first time ip crosses the threshold
// within the current window; it won't fire again for the same ip until the window's
// entries age out and it re-crosses, since the blocker package's own dedup TTL is what
// actually prevents repeat Cloudflare calls - this just prevents pointless bookkeeping
// growth here.
func (t *Tailer) recordNoisyAndCheckThreshold(ip string) bool {
	now := time.Now()
	window := time.Duration(t.cfg.WindowSeconds) * time.Second

	t.mu.Lock()
	defer t.mu.Unlock()

	events := t.windows[ip]
	cutoff := now.Add(-window)
	kept := events[:0]
	for _, ts := range events {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	t.windows[ip] = kept

	crossed := len(kept) == t.cfg.Threshold // fire exactly once per crossing, not on every subsequent hit
	if len(kept) > t.cfg.Threshold*2 {
		// Safety valve: forget ancient history for an IP that's been noisy for a very
		// long time so this map entry can't grow unbounded.
		t.windows[ip] = kept[len(kept)-t.cfg.Threshold:]
	}
	return crossed
}

// originOf is the host name Zoraxy served the request for, or "" when the line has none.
func originOf(line string) string {
	if m := originRe.FindStringSubmatch(line); m != nil {
		return m[1]
	}
	return ""
}
