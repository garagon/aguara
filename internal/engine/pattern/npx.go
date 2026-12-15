package pattern

import (
	"bytes"
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strings"

	"github.com/blang/semver"
	"github.com/garagon/aguara/internal/npx"
)

// Narrow only the built-in predicates. A custom rule sharing the ID may
// intentionally flag every use of npx.
const (
	npxCommandPattern  = `(?i)["']command["']\s*:\s*["']npx["']`
	npxAddPattern      = `(?i)claude\s+mcp\s+add\s+\S+\s+--\s+npx\s+`
	maxNPXConfigBytes  = 2 << 20
	maxNPXConfigDepth  = 64
	maxNPXConfigValues = 1 << 15
)

var registryPackageName = regexp.MustCompile(`^(?:@[a-zA-Z0-9][a-zA-Z0-9._-]*/)?[a-zA-Z0-9][a-zA-Z0-9._-]*$`)

func npxPinned(arg string) bool {
	// Restrict the exemption to a registry name and a complete release.
	// npm limits names to 214 characters and SemVer input to 256.
	i := strings.LastIndexByte(arg, '@')
	if i <= 0 || i > 214 || len(arg)-i-1 > 256 || !registryPackageName.MatchString(arg[:i]) {
		return false
	}
	v, err := semver.Parse(strings.TrimPrefix(arg[i+1:], "v"))
	const maxSafeInteger = 1<<53 - 1
	return err == nil && v.Major <= maxSafeInteger && v.Minor <= maxSafeInteger && v.Patch <= maxSafeInteger
}

func unpinnedNPXHits(ctx context.Context, pattern string, source []byte, content string, markdown bool, hits []matchHit) []matchHit {
	// A version created by normalization is not proof of a literal pin.
	if string(source) != content || ctx.Err() != nil {
		return hits
	}
	switch pattern {
	case npxCommandPattern:
		pins := npxJSONPins(ctx, source)
		if pins == nil && markdown && len(source) <= maxNPXConfigBytes {
			pins = npxFencedPins(ctx, source, content)
		}
		return slices.DeleteFunc(hits, func(h matchHit) bool { return pins[h.start] })
	case npxAddPattern:
		return slices.DeleteFunc(hits, func(h matchHit) bool {
			inline := markdown && h.start > 0 && content[h.start-1] == '`'
			return h.line == h.endLine && npxPinned(npxLiteral(content[h.end:], inline))
		})
	default:
		return hits
	}
}

// Accept complete literal words on this line only. Expansions, appended
// fragments and shell syntax cannot establish an exact version.
func npxLiteral(rest string, inline bool) string {
	return npx.Package(func() string {
		rest = strings.TrimLeft(rest, " \t")
		end := strings.IndexAny(rest, " \t\r\n")
		if end < 0 {
			end = len(rest)
		}
		word := rest[:end]
		rest = rest[end:]
		if inline {
			if before, after, ok := strings.Cut(word, "`"); ok && (after == "" || after == "." || after == ",") {
				word = before
				rest = ""
			}
		}
		if len(word) >= 2 && (word[0] == '\'' || word[0] == '"') && word[len(word)-1] == word[0] {
			return word[1 : len(word)-1]
		}
		return word
	})
}

// Each complete Markdown example is a separate JSON document. Never
// combine a command in one example with the arguments in another.
func npxFencedPins(ctx context.Context, src []byte, content string) map[int]bool {
	pins := make(map[int]bool)
	var ch byte
	var size, start, pos int
	var jsonBlock bool
	for line := range strings.Lines(content) {
		if ctx.Err() != nil {
			return nil
		}
		trimmed := strings.TrimLeft(line, " \t")
		if size == 0 {
			ch, size = openingFence(trimmed)
			if size != 0 {
				start = pos + len(line)
				lang := strings.TrimSpace(trimmed[size:])
				jsonBlock = lang == "" || strings.EqualFold(lang, "json")
			}
		} else if closesFence(trimmed, ch, size) {
			if jsonBlock && strings.Contains(content[start:pos], `"npx"`) {
				for offset := range npxJSONPins(ctx, src[start:pos]) {
					pins[start+offset] = true
				}
			}
			size = 0
		}
		pos += len(line)
	}
	return pins
}

// Bind keys by object and byte offset, not line: minified configs can put
// a pinned server and an unpinned one on the same line. Incomplete, deeply
// nested or ambiguous input keeps the original warning.
func npxJSONPins(ctx context.Context, src []byte) map[int]bool {
	if ctx.Err() != nil || len(src) > maxNPXConfigBytes || !json.Valid(src) {
		return nil
	}
	d := json.NewDecoder(bytes.NewReader(src))
	d.UseNumber()
	pins := make(map[int]bool)
	remaining := maxNPXConfigValues
	var walk func(int) bool
	walk = func(depth int) bool {
		if depth > maxNPXConfigDepth || remaining == 0 || ctx.Err() != nil {
			return false
		}
		remaining--
		tok, err := d.Token()
		if err != nil {
			return false
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return true
		}
		command := -1
		var argv []byte
		var ambiguous bool
		for d.More() {
			if delim == '[' {
				if !walk(depth + 1) {
					return false
				}
				continue
			}
			key, err := d.Token()
			if err != nil {
				return false
			}
			afterKey := int(d.InputOffset())
			if !walk(depth + 1) {
				return false
			}
			name, ok := key.(string)
			if !ok {
				return false
			}
			switch {
			case strings.EqualFold(name, "command"):
				raw := bytes.TrimLeft(src[afterKey:d.InputOffset()], ": \t\r\n")
				if command >= 0 || name != "command" || string(raw) != `"npx"` {
					ambiguous = true
				}
				command = afterKey - len(`"command"`)
			case strings.EqualFold(name, "args"):
				if argv != nil || name != "args" {
					ambiguous = true
				}
				argv = bytes.TrimLeft(src[afterKey:d.InputOffset()], ": \t\r\n")
			}
		}
		if command >= 0 && argv != nil && !ambiguous {
			if pkg, _ := npx.JSONPackage(ctx, argv); npxPinned(pkg) {
				pins[command] = true
			}
		}
		_, err = d.Token()
		return err == nil
	}
	if !walk(0) || ctx.Err() != nil {
		return nil
	}
	return pins
}
