package discover

import (
	"crypto/sha256"
	"net"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
)

// Comparison-only keys. A zero key means that the component could not
// be identified, not that the other side introduced a new component.
type serverIdentity struct {
	command, entrypoint, origin, path [32]byte
	profile, image, source            [32]byte
	unresolved                        bool // A launcher alone cannot identify the target of a recorded call.
}

func identityChanges(from, to string, a, b serverIdentity) []string {
	if (from == "stdio") != (to == "stdio") {
		return []string{"transport"}
	}
	var changed []string
	// "remote" records a URL without a specific transport. An explicit
	// spelling of HTTP is not evidence of switching from SSE.
	if from != "remote" && to != "remote" && ((from == "sse") != (to == "sse") || (from == "ws") != (to == "ws")) {
		changed = append(changed, "transport")
	}
	diff := func(x, y [32]byte) bool {
		return x != [32]byte{} && y != [32]byte{} && x != y
	}
	if diff(a.command, b.command) {
		changed = append(changed, "command")
	} else if diff(a.entrypoint, b.entrypoint) {
		changed = append(changed, "entrypoint")
	}
	if diff(a.origin, b.origin) {
		changed = append(changed, "origin")
	}
	if diff(a.path, b.path) {
		changed = append(changed, "path")
	}
	if diff(a.profile, b.profile) {
		changed = append(changed, "profile")
	}
	if diff(a.image, b.image) {
		changed = append(changed, "image")
	}
	if diff(a.source, b.source) {
		changed = append(changed, "source")
	}
	return changed
}

func (e inventoryEndpoint) identity() serverIdentity {
	var id serverIdentity
	if e.remote != nil {
		id.endpoint(e.remote)
		return id
	}
	if !literalTarget(e.command) {
		return id
	}
	id.command = sha256.Sum256([]byte(e.command))
	if !validArguments(e.args) {
		id.unresolved = true
		return id
	}
	target, proxy, resolved := launchTarget(e.command, e.args)
	id.unresolved = !resolved
	if literalTarget(target) {
		id.entrypoint = sha256.Sum256([]byte(target))
	} else if target != "" {
		id.unresolved = true
	}
	if proxy != "" {
		if u := parseServerURL(proxy); u != nil {
			id.endpoint(u)
		}
		id.unresolved = id.unresolved || id.path == [32]byte{}
	}
	return id
}

func literalTarget(value string) bool {
	return value != "" && !strings.ContainsAny(value, "$%{}`\x00\r\n") && !secretShapes.MatchString(value)
}

var (
	npxPackage   = regexp.MustCompile(`^(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9][A-Za-z0-9_.-]*(?:@[A-Za-z0-9][A-Za-z0-9_.+-]*)?$`)
	uvTool       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*(?:@(?:latest|[0-9][A-Za-z0-9_.+-]*))?$`)
	pythonModule = regexp.MustCompile(`^[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*$`)
)

// Only consume positions with known launcher semantics. Do not search
// arbitrary arguments for package names, URLs or shell fragments.
func launchTarget(command string, args []any) (target, proxy string, resolved bool) {
	next := func() string {
		if len(args) == 0 {
			return ""
		}
		value, _ := args[0].(string)
		args = args[1:]
		return value
	}
	launcher := path.Base(strings.ReplaceAll(command, `\`, "/"))
	launcher = strings.TrimSuffix(launcher, ".exe")
	first := next()
	switch launcher {
	case "mcp-remote":
		return "", first, first != ""
	case "npx", "npx.cmd":
		if first == "-y" || first == "--yes" {
			first = next()
		}
		if first == "--" {
			first = next()
		}
		if npxPackage.MatchString(first) {
			if first == "mcp-remote" || strings.HasPrefix(first, "mcp-remote@") {
				url := next()
				return first, url, url != ""
			}
			return first, "", true
		}
	case "uvx":
		if uvTool.MatchString(first) {
			return first, "", true
		}
	case "node":
		if !strings.HasPrefix(first, "-") {
			switch path.Ext(first) {
			case ".js", ".mjs", ".cjs":
				return scriptTarget(first), "", true
			}
		}
	case "python", "python3":
		if first == "-u" {
			first = next()
		}
		if first == "-m" {
			if mod := next(); pythonModule.MatchString(mod) {
				return "-m " + mod, "", true
			}
		} else if !strings.HasPrefix(first, "-") && strings.HasSuffix(first, ".py") {
			return scriptTarget(first), "", true
		}
	default:
		return "", "", true // A direct executable is itself the declaration.
	}
	return "", "", false
}

// Script arguments, unlike executable names, are not looked up on PATH.
// Avoid cleaning "..": doing so could cross a symlink.
func scriptTarget(file string) string {
	for strings.HasPrefix(file, "./") && !strings.HasPrefix(file, ".//") {
		file = file[2:]
	}
	return file
}

func endpointOrigin(scheme, host, port string) [sha256.Size]byte {
	if addr, err := netip.ParseAddr(host); err == nil {
		host = addr.String()
	} else if literalTarget(host) {
		host = strings.ToLower(host)
	} else {
		return [sha256.Size]byte{}
	}
	if port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil {
			return [sha256.Size]byte{}
		}
		port = strconv.Itoa(int(n))
		if (scheme == "http" || scheme == "ws") && port == "80" || (scheme == "https" || scheme == "wss") && port == "443" {
			port = ""
		}
	}
	return sha256.Sum256([]byte(scheme + "://" + net.JoinHostPort(host, port)))
}

func (id *serverIdentity) endpoint(u *url.URL) {
	// Never compare userinfo, query parameters or fragments.
	origin := endpointOrigin(u.Scheme, u.Hostname(), u.Port())
	if origin == [sha256.Size]byte{} {
		return
	}
	id.origin = origin
	if strings.ContainsAny(u.Path, "$`{}") || secretShapes.MatchString(u.Path) {
		return
	}
	var normalized strings.Builder
	for segment := range strings.SplitSeq(strings.TrimPrefix(u.EscapedPath(), "/"), "/") {
		decoded, err := url.PathUnescape(segment)
		if err != nil {
			return
		}
		normalized.WriteByte('/')
		if len(decoded) >= 20 && credentialSegment(decoded) {
			normalized.WriteByte(0) // not a literal byte in an escaped path
			continue
		}
		writePathSegment(&normalized, segment, decoded)
	}
	id.path = sha256.Sum256([]byte(normalized.String()))
}

// RFC 3986 section 2: only unreserved characters are interchangeable
// with their escapes. Keep delimiters like %2F distinct from literal /.
func writePathSegment(out *strings.Builder, escaped, decoded string) {
	if escaped == decoded {
		out.WriteString(decoded)
		return
	}
	const hex = "0123456789ABCDEF"
	for i, j := 0, 0; i < len(decoded); i++ {
		b := decoded[i]
		if escaped[j] != '%' {
			out.WriteByte(b)
			j++
			continue
		}
		j += 3
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || strings.IndexByte("-._~", b) >= 0 {
			out.WriteByte(b)
			continue
		}
		out.WriteByte('%')
		out.WriteByte(hex[b>>4])
		out.WriteByte(hex[b&15])
	}
}
