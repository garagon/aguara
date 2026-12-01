package output

import (
	"path/filepath"
	"strings"
)

// PathScrubber rewrites absolute local paths in report text that leaves
// the machine (SARIF, Markdown), so a report names neither the directory
// layout nor the user. A path under one of Roots is written relative to
// it, the root itself as ".", and the home directory as "~". Roots are
// tried in order, so list the most specific first. A root only matches a
// whole path element: "/a/proj" does not rewrite "/a/project".
type PathScrubber struct {
	Roots []string
	Home  string
}

// Scrub returns s with the local paths rewritten.
func (p PathScrubber) Scrub(s string) string {
	for _, root := range p.Roots {
		s = replacePathPrefix(s, root, "", ".")
	}
	return replacePathPrefix(s, p.Home, "~"+string(filepath.Separator), "~")
}

// replacePathPrefix replaces each occurrence of the absolute path prefix
// in s: followed by a separator, prefix and separator become under;
// followed by anything that cannot continue a path element, prefix
// becomes alone.
func replacePathPrefix(s, prefix, under, alone string) string {
	sep := string(filepath.Separator)
	if prefix == "" || prefix == sep || !strings.Contains(s, prefix) {
		return s
	}
	prefix = strings.TrimSuffix(prefix, sep)
	var b strings.Builder
	for {
		i := strings.Index(s, prefix)
		if i < 0 {
			b.WriteString(s)
			return b.String()
		}
		b.WriteString(s[:i])
		rest := s[i+len(prefix):]
		switch {
		case strings.HasPrefix(rest, sep) || strings.HasPrefix(rest, "/"):
			b.WriteString(under)
			s = rest[1:]
		case rest == "" || !continuesPathElement(rest[0]):
			b.WriteString(alone)
			s = rest
		default:
			b.WriteString(prefix)
			s = rest
		}
	}
}

// continuesPathElement reports whether c can follow the last element of a
// path as part of the same element name.
func continuesPathElement(c byte) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '-' || c == '_' || c == '.' || c == '~' || c == '+' || c == '@' || c >= 0x80:
		return true
	}
	return false
}
