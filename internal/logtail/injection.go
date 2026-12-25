package logtail

import (
	"regexp"
	"strings"
)

// injectionPatterns recognise SSRF and injection probes in a request's path and query. They are matched against the percent-decoded
// request, so one spelling covers every encoding of it, and against the request only, never the host name or user agent.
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
}

// sqlGap is what can stand between two SQL keywords.
const sqlGap = `(?:[\s\x00(]|/\*!\d*|/\*.*?\*/|\*/)+`

// matchInjection reports which injection pattern (if any) a request matches, decoded once and twice.
func matchInjection(uri string) (string, bool) {
	form := uri
	for i := 0; i < 2; i++ {
		dec := lenientUnescape(form)
		if i > 0 && dec == form {
			break
		}
		form = dec
		for _, p := range injectionPatterns {
			if p.re.MatchString(form) {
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
