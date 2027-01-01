package engine

import (
	"path"
	"strings"
)

// Apps disagree about what an address means. One treats "..;" as a folder name
// and another as "go up"; one decodes "%2f" and another leaves it alone. A rule
// that checks a single reading can be slipped past by writing the address so
// that the app reads it another way, so rules are checked against every
// reading an app might plausibly use.

// canonicalPath undoes the tricks used to slip past path rules: doubled
// slashes, dot segments, backslashes, parameters and upper case. It is the
// reading used to decide where a request is sent.
func canonicalPath(p string) string {
	return strings.ToLower(path.Clean("/" + cutParams(strings.ReplaceAll(p, `\`, "/"))))
}

// cutParams removes ";name=value" from every segment.
func cutParams(p string) string {
	if !strings.Contains(p, ";") {
		return p
	}
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i], _, _ = strings.Cut(s, ";")
	}
	return strings.Join(segs, "/")
}

// trimSegments removes the trailing dots and spaces that Windows, and some
// apps, ignore.
func trimSegments(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		if s != "." && s != ".." {
			segs[i] = strings.TrimRight(s, ". ")
		}
	}
	return strings.Join(segs, "/")
}

// maxDecodes is how many layers of percent-encoding are looked through. Real
// addresses have one, or two when a file name contains a percent sign.
const maxDecodes = 4

// unescape decodes one layer of percent-encoding, leaving anything malformed as
// it is.
func unescape(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if hi, lo := unhex(s[i+1]), unhex(s[i+2]); hi >= 0 && lo >= 0 {
				b.WriteByte(byte(hi<<4 | lo))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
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

// readings lists the ways an app might understand an address, given as it was
// sent, each in the form that rules are compared with. The second result is
// true when the address could only have been written to confuse: browsers
// resolve ".." before sending, and never send control characters.
func readings(escaped string) (out []string, hostile bool) {
	seen := map[string]bool{}
	add := func(p string) {
		if p = strings.ToLower(path.Clean("/" + p)); !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for level := 0; ; level++ {
		for i := 0; i < len(escaped); i++ {
			if escaped[i] < 0x20 || escaped[i] == 0x7f {
				hostile = true
			}
		}
		slashed := strings.ReplaceAll(escaped, `\`, "/")
		for _, p := range []string{escaped, slashed, cutParams(escaped), cutParams(slashed)} {
			add(p)
			add(trimSegments(p))
			for s := range strings.SplitSeq(p, "/") {
				hostile = hostile || s == ".."
			}
		}
		next := unescape(escaped)
		if next == escaped {
			return out, hostile
		}
		if level == maxDecodes {
			return out, true
		}
		escaped = next
	}
}

// under reports whether p is prefix or inside it, comparing whole segments.
func under(p, prefix string) bool {
	return prefix == "/" || p == prefix || strings.HasPrefix(p, prefix+"/")
}

// match finds the most specific rule for one reading of an address.
func (s *site) match(p string) *route {
	for i := range s.routes { // longest path first
		if under(p, s.routes[i].path) {
			return &s.routes[i]
		}
	}
	return nil
}

// Paths no app behind this proxy should ever be asked for. Requests for them
// come from scanners looking for leaked files or well-known holes.
var probePrefixes = []string{
	"/cgi-bin", "/boaform", "/hnap1", "/goform", "/setup.cgi", "/phpmyadmin", "/pma", "/myadmin", "/vendor/phpunit", "/_ignition",
	"/solr/admin", "/actuator/env", "/actuator/heapdump", "/autodiscover/autodiscover.xml", "/owa/auth", "/ecp", "/geoserver", "/server-status",
	"/telescope/requests", "/eval-stdin.php", "/shell.php", "/config.php.bak", "/id_rsa", "/dump.sql", "/backup.sql",
}

// probeFiles are hidden files and folders that hold secrets. Scanners look for
// them in the top folder and the one below it. Deeper ones are left alone,
// because that is where file and code hosting apps show people their own files.
var probeFiles = []string{".env", ".git", ".svn", ".hg", ".aws", ".ssh", ".docker", ".kube", ".vscode", ".idea", ".ds_store", ".htpasswd", ".htaccess", ".bash_history", ".npmrc"}

var wordpressPrefixes = []string{"/wp-login.php", "/wp-admin", "/wp-content", "/wp-includes", "/wp-config.php", "/xmlrpc.php"}

func isProbe(p, app string) bool {
	for _, x := range probePrefixes {
		if under(p, x) {
			return true
		}
	}
	segs := strings.SplitN(strings.TrimPrefix(p, "/"), "/", 3)
	for _, s := range segs[:min(2, len(segs))] {
		if !strings.HasPrefix(s, ".") {
			continue
		}
		for _, x := range probeFiles {
			if s == x || strings.HasPrefix(s, x+".") {
				return true
			}
		}
	}
	if app != "wordpress" {
		for _, x := range wordpressPrefixes {
			if under(p, x) {
				return true
			}
		}
	}
	return false
}
