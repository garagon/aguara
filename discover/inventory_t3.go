package discover

import (
	"crypto/sha256"
	"regexp"
	"strconv"
	"strings"
)

var t3ServerName = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,47}$`)

func validT3Name(name string) bool {
	return name != "t3-code" && name != "t3-code-direct" && t3ServerName.MatchString(name)
}

// T3 accepts pasted MCP snippets and saves them with a nested transport.
// Normalize just the endpoint. In particular, don't copy headers or OAuth.
func t3Transport(server object) (object, bool) {
	command, local := server["command"]
	addr, remote := server["url"]
	alias, hasAlias := server["serverUrl"]
	if raw, present := server["transport"]; present {
		f, ok := raw.(object)
		if !ok || local || remote || hasAlias {
			return nil, false
		}
		_, cmd := f["command"]
		_, url := f["url"]
		if _, extra := f["serverUrl"]; extra || cmd == url {
			return nil, false
		}
		if cmd {
			return f, f["type"] == "stdio" && validT3Variables(f, "env")
		}
		return f, f["type"] == "http" && validT3Variables(f, "headers")
	}
	if hasAlias {
		if remote {
			return nil, false
		}
		addr, remote = alias, true
	}
	if local == remote {
		return nil, false
	}
	if remote {
		return object{"type": "http", "url": addr}, validStringMap(server, "headers")
	}
	f := object{"type": "stdio", "command": command}
	if args, ok := server["args"]; ok {
		f["args"] = args
	}
	return f, validStringMap(server, "env")
}

// In saved settings T3 keeps secret references in a list, not an env map.
func validT3Variables(f object, key string) bool {
	raw, set := f[key]
	if !set {
		return true
	}
	items, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, item := range items {
		v, _ := item.(object)
		name, _ := v["name"].(string)
		if strings.TrimSpace(name) == "" {
			return false
		}
		if val, present := v["value"]; present {
			if _, ok := val.(string); !ok {
				return false
			}
		}
		for _, flag := range []string{"sensitive", "valueRedacted"} {
			if raw, set := v[flag]; set {
				if _, ok := raw.(bool); !ok {
					return false
				}
			}
		}
		if raw, set := v["storedAs"]; set {
			ref, _ := raw.(object)
			server, _ := ref["server"].(string)
			variable, _ := ref["variable"].(string)
			if strings.TrimSpace(server) == "" || strings.TrimSpace(variable) == "" {
				return false
			}
		}
	}
	return true
}

func (s *InventorySource) t3Projects(projects object, comparing bool) []InventorySource {
	var locals []InventorySource
	for _, key := range sortedKeys(projects) {
		p, ok := projects[key].(object)
		if !ok || strings.TrimSpace(key) == "" {
			s.issue("invalid_project")
			continue
		}
		if _, has := p["mcpServers"]; !has {
			continue
		}
		local := InventorySource{Client: s.Client, File: s.File,
			Scope: "project-" + strconv.Itoa(len(locals)+1), Servers: []Declaration{}}
		if comparing {
			local.projectKey = sha256.Sum256([]byte(key))
			local.identities = make(map[string]serverIdentity)
		}
		local.readMap(p, "mcpServers")
		locals = append(locals, local)
	}
	return locals
}

// Project IDs are private. Like Copilot locations, ordinals can shift
// between snapshots. Use only the current ordinal for a matched project.
func (d *ApprovalDiff) compareT3Projects(spec sourceSpec, before, after []InventorySource) {
	old := make(map[[32]byte]*InventorySource)
	for i := range before {
		a := &before[i]
		if a.projectKey != [32]byte{} {
			old[a.projectKey] = a
		}
	}
	unmatchedOld, unmatchedNow := 0, 0
	for _, b := range after {
		if b.projectKey == [32]byte{} {
			continue
		}
		a := old[b.projectKey]
		if a == nil {
			if len(b.Servers)+len(b.ServerOverrides) > 0 {
				unmatchedNow++
			}
			continue
		}
		delete(old, b.projectKey)
		d.compareServers(spec, *a, b)
		d.comparePolicy(spec, *a, b)
	}
	for _, a := range old {
		if len(a.Servers)+len(a.ServerOverrides) > 0 {
			unmatchedOld++
		}
	}
	if unmatchedOld+unmatchedNow > 0 {
		d.Policies = append(d.Policies, PolicyChange{spec.client, spec.file, "unmatched_mcp_projects",
			strconv.Itoa(unmatchedOld), strconv.Itoa(unmatchedNow)})
	}
}
