package discover

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"slices"
	"strings"

	"github.com/garagon/aguara/internal/safefile"
)

const (
	maxProfileEntries = 256
	maxProfileFiles   = 32
	maxProfileFile    = 128 << 10
)

func profileDirs(user bool) []sourceSpec {
	copilot := ".github/agents"
	if user {
		copilot = ".copilot/agents"
	}
	return []sourceSpec{{"claude-subagent", ".claude/agents"}, {"copilot-profile", copilot}}
}

// A directory issue invalidates membership for the whole directory, not
// the other client's profiles. Never turn a truncated list into removals.
func profileComparisons(old, now *InventoryReport) []sourceSpec {
	var paths []sourceSpec
	for _, dir := range profileDirs(now.Scope == "user") {
		files := make(map[string]bool)
		for _, r := range []*InventoryReport{old, now} {
			for _, src := range r.Sources {
				if src.Client == dir.client {
					files[src.File] = true
				}
			}
		}
		if files[dir.file] {
			paths = append(paths, dir)
			continue
		}
		for _, file := range sortedKeys(files) {
			paths = append(paths, sourceSpec{dir.client, file})
		}
	}
	return paths
}

func (r *InventoryReport) readProfiles(ctx context.Context, root *os.Root, dir sourceSpec, comparing bool) {
	problem := func(code string) {
		r.add(InventorySource{Client: dir.client, File: dir.file, Scope: r.Scope, Servers: []Declaration{}, Issues: []string{code}})
	}
	info, err := root.Lstat(dir.file)
	if errors.Is(err, fs.ErrNotExist) && !unresolvedParent(root, dir.file) {
		return
	}
	if err != nil || !info.IsDir() {
		problem("unreadable")
		return
	}
	profiles, err := root.OpenRoot(dir.file)
	if err != nil {
		problem("unreadable")
		return
	}
	defer func() { _ = profiles.Close() }()
	f, err := profiles.Open(".")
	if err != nil {
		problem("unreadable")
		return
	}
	entries, err := f.ReadDir(maxProfileEntries + 1)
	_ = f.Close()
	if err != nil && !errors.Is(err, io.EOF) {
		problem("unreadable")
		return
	}
	if len(entries) > maxProfileEntries {
		problem("profile_limit")
		return
	}
	var files []string
	for _, e := range entries {
		if !strings.HasSuffix(e.Name(), ".md") || e.IsDir() {
			continue
		}
		if !safeLabel(e.Name()) {
			problem("label_withheld")
			return
		}
		files = append(files, e.Name())
	}
	if len(files) > maxProfileFiles {
		problem("profile_limit")
		return
	}
	slices.Sort(files)
	remaining := maxInventoryFile
	var parsed []InventorySource
	for _, name := range files {
		if ctx.Err() != nil {
			return
		}
		s := InventorySource{Client: dir.client, File: dir.file + "/" + name, Scope: r.Scope, Servers: []Declaration{}}
		data, err := safefile.ReadRegularIn(profiles, name, maxProfileFile)
		switch {
		case errors.Is(err, safefile.ErrTooLarge):
			s.issue("too_large")
		case err != nil:
			s.issue("unreadable")
		default:
			remaining -= len(data)
			if remaining < 0 {
				problem("profile_limit")
				return
			}
			s.parse(ctx, data, comparing)
		}
		if len(s.Servers)+len(s.Issues)+len(s.Selections) > 0 {
			parsed = append(parsed, s)
		}
	}
	for _, s := range parsed {
		r.add(s)
	}
}

// Ignore prose, fenced examples and later horizontal rules. YAML is
// parsed only between a leading delimiter and its matching closing line.
func splitFrontmatter(data []byte, limit int) (header, content []byte, started bool) {
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	first, body, ok := bytes.Cut(data, []byte("\n"))
	if !ok || strings.TrimRight(string(first), "\r\t ") != "---" {
		return nil, nil, false
	}
	offset := 0
	for line := range bytes.Lines(body) {
		if len(first)+1+offset+len(line) > limit {
			break
		}
		if strings.TrimRight(string(line), "\r\n\t ") == "---" {
			return body[:offset], body[offset+len(line):], true
		}
		offset += len(line)
	}
	return nil, nil, true
}

func (s *InventorySource) readProfile(ctx context.Context, data []byte) {
	header, _, started := splitFrontmatter(data, len(data))
	if !started {
		return
	}
	if header == nil {
		s.issue("invalid_frontmatter")
		return
	}
	fields := s.yamlSettings(ctx, header)
	if fields == nil {
		return
	}
	claude := s.Client == "claude-subagent"
	key := "mcp-servers"
	if claude {
		key = "mcpServers"
	} else if target, set := fields["target"]; set && target != "github-copilot" {
		if target != "vscode" {
			s.issue("invalid_target")
		}
		return
	}
	_, servers := fields[key]
	_, tools := fields["tools"]
	_, deny := fields["disallowedTools"]
	if !servers && !tools && (!claude || !deny) {
		return
	}
	desc, _ := fields["description"].(string)
	name, _ := fields["name"].(string)
	if strings.TrimSpace(desc) == "" || claude && strings.TrimSpace(name) == "" {
		s.issue("invalid_profile")
		return
	}
	if claude {
		if servers {
			s.claudeConnections(fields[key])
		}
		s.profileTools(fields, "disallowedTools")
	} else {
		s.readMap(fields, key)
	}
	s.profileTools(fields, "tools")
}

func (s *InventorySource) claudeConnections(raw any) {
	entries, ok := raw.([]any)
	if !ok {
		s.issue("invalid_section")
		return
	}
	if len(entries) == 0 {
		s.selectNames("mcpServers", []string{})
		return
	}
	seen := make(map[string]bool)
	inline := make(object)
	var refs []string
	for _, v := range entries {
		name, ref := v.(string)
		entry, _ := v.(object)
		if !ref && len(entry) == 1 {
			for key := range entry {
				name = key
			}
		}
		if !safeLabel(name) || seen[name] {
			s.issue("invalid_server")
			continue
		}
		seen[name] = true
		if ref {
			refs = append(refs, name)
		} else {
			inline[name] = entry[name]
		}
	}
	s.readMap(object{"mcpServers": inline}, "mcpServers")
	s.selectNames("mcpServers", refs)
}

func (s *InventorySource) profileTools(fields object, key string) {
	raw, ok := fields[key]
	if !ok {
		return
	}
	var tokens []string
	switch v := raw.(type) {
	case string:
		// Agent(worker, researcher) is one tool, not two selectors.
		start, depth := 0, 0
		for i, c := range v {
			switch c {
			case '(':
				depth++
			case ')':
				depth--
			case ',':
				if depth == 0 {
					tokens = append(tokens, v[start:i])
					start = i + 1
				}
			}
			if depth < 0 {
				break
			}
		}
		if depth != 0 {
			s.issue("invalid_filter")
			return
		}
		tokens = append(tokens, v[start:])
	case []any:
		for _, value := range v {
			word, ok := value.(string)
			if !ok {
				s.issue("invalid_filter")
				return
			}
			tokens = append(tokens, word)
		}
	default:
		s.issue("invalid_filter")
		return
	}
	// An explicit list with no MCP selectors still differs from omission.
	names := []string{}
	for _, word := range tokens {
		word = strings.TrimSpace(word)
		if word == "*" {
			names = append(names, word)
			continue
		}
		server, tool, pair := strings.Cut(word, "/")
		if s.Client == "claude-subagent" {
			value, mcp := strings.CutPrefix(word, "mcp__")
			if !mcp {
				continue
			}
			server, tool, pair = strings.Cut(value, "__")
		} else if !pair {
			continue
		}
		if !pair || !safeLabel(server) || tool != "*" && !safeLabel(tool) || plainHit(word) {
			s.issue("unsupported_selector")
			return
		}
		names = append(names, word)
	}
	if len(names) > 0 || key == "tools" || len(tokens) == 0 {
		s.selectNames(key, names)
	}
}
