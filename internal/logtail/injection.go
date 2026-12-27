package logtail

import (
	"regexp"
	"strings"
)

// injectionPatterns recognise SSRF and injection probes in a request's path and query. They are matched against the percent-decoded
// request, so one spelling covers every encoding of it, and against the request only, never the host name or user agent in
// the log line. MatchHeaders uses some of them for headers.
//
// A match refuses and bans the visitor, so each pattern is something no ordinary request holds. Deliberately NOT included: private and
// loopback addresses, "localhost", ;  |  `  $(  and {{ : network tools, search boxes and pasted code send all of those legitimately.
// A request's body is not visible to a Zoraxy plugin, so a payload sent by POST is out of reach here.
var injectionPatterns = []struct {
	label string
	re    *regexp.Regexp
}{
	// SELECT must follow UNION directly (blanks, brackets or SQL comments between them) and be followed by something a query selects.
	// The words alone are ordinary English: "/student-union/selection", or a search for "trade union select committee".
	{"sql-union", regexp.MustCompile(`(?i)union` + sqlGap + `(?:(?:all|distinct)` + sqlGap + `)?select(?:` + sqlGap + `)?(?:null\b|[\d'"@*]|\w+\(|[^&]*(?:\bfrom\b|--|/\*))`)},
	{"traversal", regexp.MustCompile(`(?i)(?:\.\.[/\\]){2}|/etc/(?:passwd|shadow)\b|/proc/self/(?:environ|cmdline|fd)\b`)},
	{"ssrf-scheme", regexp.MustCompile(`(?i)\b(?:file|gopher|dict)://`)},
	// As the host of a URL or a whole parameter value, not as a word in a sentence.
	{"cloud-metadata", regexp.MustCompile(`(?i)(?://|=)(?:[^/@&=\s]*@)?metadata\.google\.internal\b`)},
	// Out-of-band test services (Interactsh, Burp Collaborator). The long random label is what a probe carries; a link to the
	// service's own site has none.
	{"callback-domain", regexp.MustCompile(`(?i)\b[a-z0-9]{16,}\.(?:oast\.(?:pro|live|site|online|fun|me)|interact\.sh|burpcollaborator\.net|oastify\.com)\b`)},
	// ${jndi:...} and its usual disguise, ${${lower:j}ndi:...}
	{"jndi", regexp.MustCompile(`(?i)\$\{jndi:|\$\{[^{}]{0,20}\$\{(?:lower|upper|env|sys|date|:)[^{}]*\}`)},
	// Shellshock: a bash function definition followed by a command, "() { :;}; /bin/id". Sent in a header (user agent, cookie names, referer) or in the query.
	{"shellshock", regexp.MustCompile(`\(\)\s*\{[^}]*\}\s*;`)},
	// PHP-CGI argument injection (CVE-2024-4577 and its predecessor CVE-2012-1823): a query that starts with a PHP command-line option.
	{"php-cgi-args", regexp.MustCompile(`(?i)[?&\s](?:-|\x{AD}|\x{FFFD})d\s*(?:allow_url_(?:include|fopen)|auto_(?:prepend|append)_file|open_basedir|disable_functions|cgi\.force_redirect)\b`)},
	// PHP stream wrappers as a value: php://filter and php://input read source code or run a posted script, phar:// and expect:// run code.
	{"php-wrapper", regexp.MustCompile(`(?i)(?:[=/]|^)(?:php|phar|expect)://`)},
	// Windows files that only a file-read probe names. A bare "win.ini" or "boot.ini" as a whole path segment or parameter value.
	{"windows-file", regexp.MustCompile(`(?i)[/\\=](?:(?:windows|winnt)[/\\]+)?win\.ini(?:$|[?&#/])|[/\\=]boot\.ini(?:$|[?&#/])`)},
	// A SQL delay call after a quote, bracket or SQL keyword (time-based blind injection). The word "sleep" alone is ordinary English.
	{"sql-delay", regexp.MustCompile(`(?i)(?:['")]|\b(?:and|or|select|union)\b)[^&]{0,40}\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\s+['"]\d`)},
	// Spring4Shell: a request parameter that walks to the class loader.
	{"spring-classloader", regexp.MustCompile(`(?i)\bclass\.module\.classloader|\bclass\[['"]?module['"]?\]\[['"]?classloader`)},
}

// sqlGap is what can stand between two SQL keywords.
const sqlGap = `(?:[\s\x00(]|/\*!\d*|/\*.*?\*/|\*/)+`

// headerPatterns are the injectionPatterns that no browser sends in a header. The others stay out: a Referer or a forwarded URL can hold
// any address a visitor came from.
var headerPatterns = map[string]bool{"cloud-metadata": true, "callback-domain": true, "jndi": true, "shellshock": true}

// privateHeaders carry a visitor's own credentials and are never looked at.
var privateHeaders = map[string]bool{"cookie": true, "authorization": true, "proxy-authorization": true}

// MatchHeaders judges a request's headers. The reason names the pattern only, never the header's content.
func MatchHeaders(headers map[string][]string) (string, bool) {
	for name, values := range headers {
		if strings.EqualFold(name, "X-Middleware-Subrequest") {
			// Next.js sets this itself between its own parts; a visitor who sends it is trying to skip the site's middleware (CVE-2025-29927).
			return headerReason("next-middleware"), true
		}
		if privateHeaders[strings.ToLower(name)] {
			continue
		}
		for _, v := range values {
			if strings.EqualFold(strings.TrimSpace(v), "metadata.google.internal") {
				return headerReason("cloud-metadata"), true
			}
			if label, ok := matchPatterns(v, headerPatterns); ok {
				return headerReason(label), true
			}
		}
	}
	return "", false
}

func headerReason(label string) string {
	return "exploit-pattern-match in request header (" + label + ")"
}

// matchInjection reports which injection pattern (if any) a request matches.
func matchInjection(uri string) (string, bool) { return matchPatterns(uri, nil) }

// matchPatterns tries the patterns (only those named in only, if given) on s decoded once and twice.
func matchPatterns(s string, only map[string]bool) (string, bool) {
	form := s
	for i := 0; i < 2; i++ {
		dec := lenientUnescape(form)
		if i > 0 && dec == form {
			break
		}
		form = dec
		for _, p := range injectionPatterns {
			if (only == nil || only[p.label]) && p.re.MatchString(form) {
				return p.label, true
			}
		}
	}
	return "", false
}

// lenientUnescape decodes %XX and + and leaves a broken escape as it is. The standard library refuses the whole string instead, and
// then one stray % would hide a probe.
func lenientUnescape(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		switch {
		case s[i] == '+':
			b.WriteByte(' ')
		case s[i] == '%' && i+2 < len(s) && unhex(s[i+1]) >= 0 && unhex(s[i+2]) >= 0:
			b.WriteByte(byte(unhex(s[i+1])<<4 | unhex(s[i+2])))
			i += 2
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func unhex(c byte) int {
	switch {
	case c >= '0' && c <= '9':
		return int(c - '0')
	case c >= 'a' && c <= 'f':
		return int(c-'a') + 10
	case c >= 'A' && c <= 'F':
		return int(c-'A') + 10
	}
	return -1
}
