package discover

import (
	"crypto/sha256"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	copilotLegacyPermissions = ".copilot/permissions-config"
	copilotPermissions       = copilotLegacyPermissions + ".json"
)

func isCopilotPermissions(file string) bool {
	return file == copilotPermissions || file == copilotLegacyPermissions
}

// Paths are opaque location keys, not paths to visit. Accept snapshots
// from another OS, but never guess a match by basename or report ordinal.
var absoluteLocation = regexp.MustCompile(`^(?:/|[A-Za-z]:[/\\]|\\\\)`)

type savedLocation struct {
	key   [32]byte
	label string
	tools []string
}

func (s *InventorySource) copilotLocations(locations object) []InventorySource {
	var locals []InventorySource
	for i, key := range sortedKeys(locations) {
		location, ok := locations[key].(object)
		if !ok || !absoluteLocation.MatchString(key) || strings.ContainsRune(key, 0) {
			s.issue("invalid_location")
			continue
		}
		saved := savedLocation{key: sha256.Sum256([]byte(key)), label: "location-" + strconv.Itoa(i+1)}
		if raw, exists := location["tool_approvals"]; exists {
			saved.tools = s.copilotTools(raw)
		}
		s.savedLocations = append(s.savedLocations, saved)
		if len(saved.tools) > 0 {
			locals = append(locals, InventorySource{Client: s.Client, File: s.File, Scope: saved.label,
				Servers: []Declaration{}, MCPPermissions: map[string][]string{"allow": saved.tools}})
		}
	}
	return locals
}

func (s *InventorySource) copilotTools(raw any) []string {
	items, ok := raw.([]any)
	if !ok {
		s.issue("invalid_permissions")
		return nil
	}
	var selectors []string
	for _, item := range items {
		entry, _ := item.(object)
		kind, valid := entry["kind"].(string)
		if !valid || kind == "" {
			s.issue("invalid_permissions")
			continue
		}
		if kind != "mcp" {
			continue // in particular, sampling is not a saved tool grant
		}
		server, _ := entry["serverName"].(string)
		value, present := entry["toolName"]
		tool, _ := value.(string)
		// Only explicit null means every tool. "*" is not a wildcard here.
		if !safeLabel(server) || !present || (value != nil && !safeLabel(tool)) {
			s.issue("unsupported_selector")
			continue
		}
		if value == nil {
			tool = "*"
		}
		selectors = append(selectors, server+"/"+tool)
	}
	slices.Sort(selectors)
	return slices.Compact(selectors)
}

func (d *ApprovalDiff) compareCopilot(spec sourceSpec, before, after []savedLocation) {
	old := make(map[[32]byte][]string, len(before))
	for _, a := range before {
		old[a.key] = a.tools
	}
	unmatchedOld, unmatchedNow := 0, 0
	for _, b := range after {
		a, ok := old[b.key]
		if !ok {
			if len(b.tools) > 0 {
				unmatchedNow++
			}
			continue
		}
		delete(old, b.key)
		all := slices.Concat(a, b.tools)
		slices.Sort(all)
		for _, selector := range slices.Compact(all) {
			server, tool, _ := strings.Cut(selector, "/")
			wide := server + "/*"
			_, wasAll := slices.BinarySearch(a, wide)
			_, nowAll := slices.BinarySearch(b.tools, wide)
			if tool != "*" && (wasAll || nowAll) {
				continue // a server-wide change covers its individual tools
			}
			allowed := func(names []string) string {
				if _, found := slices.BinarySearch(names, selector); found {
					return "allow"
				}
				return ""
			}
			d.change(ApprovalChange{Client: spec.client, File: spec.file, Location: b.label,
				Selector: selector, Before: allowed(a), After: allowed(b.tools)})
		}
	}
	for _, tools := range old {
		if len(tools) > 0 {
			unmatchedOld++
		}
	}
	if unmatchedOld+unmatchedNow > 0 {
		d.Policies = append(d.Policies, PolicyChange{spec.client, spec.file, "saved_mcp_locations", strconv.Itoa(unmatchedOld), strconv.Itoa(unmatchedNow)})
	}
}
