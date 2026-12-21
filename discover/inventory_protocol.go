package discover

import (
	"crypto/sha256"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
)

// Offline interpretation, not protocol negotiation. See
// https://modelcontextprotocol.io/specification/2026-07-28/changelog
const currentMCP = "2026-07-28"

// PageCache reports the server's hint for a single list page. Aguara
// never caches these results or considers them fresh based on a hint.
type PageCache struct {
	CacheScope string  `json:"cache_scope"`
	TTLMillis  float64 `json:"ttl_ms"`
}

// CacheScopeChange compares the server's declared sharing scope for a list,
// not whether an intermediary stored or served a response.
type CacheScopeChange struct {
	Before string `json:"before"`
	After  string `json:"after"`
}

// DiscoveryChanges compares the server's declarations, not permissions or use.
type DiscoveryChanges struct {
	CapabilitiesAdded   []string `json:"capabilities_added,omitempty"`
	CapabilitiesRemoved []string `json:"capabilities_removed,omitempty"`
	ExtensionsAdded     []string `json:"extensions_added,omitempty"`
	ExtensionsRemoved   []string `json:"extensions_removed,omitempty"`
	// Instructions is added, removed or changed. Never includes the text.
	Instructions string `json:"instructions,omitempty"`
}

func (d *CatalogDiff) compareDiscovery(before, after *capture) {
	switch {
	case before.discoveryClient == nil && after.discoveryClient == nil:
		return
	case before.discoveryClient == nil || after.discoveryClient == nil:
		d.DiscoveryUncompared = "missing_discovery"
		return
	case *before.discoveryClient != *after.discoveryClient:
		d.DiscoveryUncompared = "different_client_capabilities"
		return
	}

	var change string
	old, now := before.discoveryInstructions, after.discoveryInstructions
	switch {
	case old == nil && now != nil:
		change = "added"
	case old != nil && now == nil:
		change = "removed"
	case old != nil && now != nil && *old != *now:
		change = "changed"
	}
	if change != "" || !slices.Equal(before.Capabilities, after.Capabilities) || !slices.Equal(before.Extensions, after.Extensions) {
		d.DiscoveryChanges = &DiscoveryChanges{
			Instructions:        change,
			CapabilitiesAdded:   advertisedOnlyIn(after.Capabilities, before.Capabilities),
			CapabilitiesRemoved: advertisedOnlyIn(before.Capabilities, after.Capabilities),
			ExtensionsAdded:     advertisedOnlyIn(after.Extensions, before.Extensions),
			ExtensionsRemoved:   advertisedOnlyIn(before.Extensions, after.Extensions),
		}
	}
}

// Both slices come from the same fixed, ordered vocabulary in readDiscovery.
func advertisedOnlyIn(names, other []string) []string {
	var out []string
	for _, name := range names {
		if !slices.Contains(other, name) {
			out = append(out, name)
		}
	}
	return out
}

// HeaderParameters counts declared parameter-to-header mappings. A
// sensitive-looking parameter name is a review hint, not evidence of a leak.
type HeaderParameters struct {
	Count          int `json:"count"`
	SensitiveNames int `json:"sensitive_names"`
}

func (p *HeaderParameters) record(sensitive bool) {
	p.Count++
	if sensitive {
		p.SensitiveNames++
	}
}

// HeaderMappingChange counts declared HTTP mappings by exact parameter path.
// Remapped means the same path now names a different header.
type HeaderMappingChange struct {
	Added    HeaderParameters `json:"added,omitzero"`
	Removed  HeaderParameters `json:"removed,omitzero"`
	Remapped HeaderParameters `json:"remapped,omitzero"`
}

type headerMapping struct {
	header    [sha256.Size]byte
	sensitive bool
}

type headerMappings map[[sha256.Size]byte]headerMapping

func (d *CatalogDiff) compareHeaders(name string, before, after headerMappings) {
	var change HeaderMappingChange
	for path, now := range after {
		if prev, ok := before[path]; !ok {
			change.Added.record(now.sensitive)
		} else if prev.header != now.header {
			change.Remapped.record(now.sensitive)
		}
	}
	for path, prev := range before {
		if _, ok := after[path]; !ok {
			change.Removed.record(prev.sensitive)
		}
	}
	if change != (HeaderMappingChange{}) {
		if d.HeaderMappingChanges == nil {
			d.HeaderMappingChanges = make(map[string]HeaderMappingChange)
		}
		d.HeaderMappingChanges[name] = change
	}
}

func (c *capture) readProtocol(params object, first, discovery bool) bool {
	meta, isObject := params["_meta"].(object)
	if _, exists := params["_meta"]; exists && !isObject {
		c.issue("invalid_request_meta")
		return false
	}
	version, present := meta["io.modelcontextprotocol/protocolVersion"]
	if !present {
		// Older captures have no per-request version. Don't guess a version
		// from an SDK, a response field, or the name of the client.
		if discovery || c.ProtocolVersion != "" {
			c.issue("protocol_mismatch")
			return false
		}
		return true
	}
	if version != currentMCP {
		c.issue("unsupported_protocol")
		return false
	}
	if !first && c.ProtocolVersion == "" {
		c.issue("protocol_mismatch")
		return false
	}
	client, ok := meta["io.modelcontextprotocol/clientCapabilities"].(object)
	if !ok {
		c.issue("invalid_request_meta")
		return false
	}
	if discovery {
		sum, valid := canonicalObjectDigest(client)
		if !valid {
			c.issue("invalid_request_meta")
			return false
		}
		c.discoveryClient = &sum
	}
	c.ProtocolVersion = currentMCP
	return true
}

// Compare the capabilities on the read itself, not on the earlier listing.
// Legacy requests may omit them; absence is distinct from an explicit {}.
func readClientDigest(params object) ([sha256.Size]byte, bool) {
	meta, _ := params["_meta"].(object)
	raw, present := meta["io.modelcontextprotocol/clientCapabilities"]
	if !present {
		return [sha256.Size]byte{}, true
	}
	client, _ := raw.(object)
	return canonicalObjectDigest(client)
}

func (c *capture) complete(result object) bool {
	kind, present := result["resultType"]
	switch {
	case kind == "input_required":
		c.issue("input_required")
	case kind == "complete", !present && c.ProtocolVersion == "":
		return true
	default:
		c.issue("invalid_result_type")
	}
	return false
}

func cachePolicy(result object) (PageCache, bool) {
	n, ok := result["ttlMs"].(json.Number)
	scope, _ := result["cacheScope"].(string)
	if !ok || (scope != "public" && scope != "private") {
		return PageCache{}, false
	}
	// Check integrality before conversion: rounding can hide a fraction.
	// Keep the existing float64 API within the exact JSON integer range.
	if _, exp, valid := decimalParts(n); !valid || exp < 0 {
		return PageCache{}, false
	}
	ttl, err := n.Float64()
	return PageCache{CacheScope: scope, TTLMillis: ttl}, err == nil && ttl >= 0 && ttl <= 1<<53-1
}

func (c *capture) readDiscovery(result object, compare bool) bool {
	if result["resultType"] == "input_required" {
		c.issue("input_required")
		return false
	}
	versions, _ := result["supportedVersions"].([]any)
	caps, _ := result["capabilities"].(object)
	_, cacheOK := cachePolicy(result)
	if result["resultType"] != "complete" || !cacheOK || !slices.Contains(versions, any(currentMCP)) || caps == nil {
		c.issue("invalid_discovery")
		return false
	}
	// Blank guidance carries no instructions. Preserve indentation in nonblank text.
	if text, ok := optionalText(result, "instructions"); !ok {
		c.issue("invalid_discovery")
	} else if compare && strings.TrimSpace(text) != "" {
		sum := sha256.Sum256([]byte(strings.ReplaceAll(text, "\r\n", "\n")))
		c.discoveryInstructions = &sum
	}
	// A fixed vocabulary keeps custom names and implementation details private.
	for _, key := range []string{"completions", "logging", "prompts", "resources", "tools"} {
		if _, ok := caps[key].(object); ok {
			c.Capabilities = append(c.Capabilities, key)
		} else if _, present := caps[key]; present {
			c.issue("invalid_discovery")
		}
	}
	if c.kind() != "skills" && !slices.Contains(c.Capabilities, c.kind()) {
		c.issue("capability_mismatch")
	}
	extensions, _ := caps["extensions"].(object)
	if _, present := caps["extensions"]; present && extensions == nil {
		c.issue("invalid_discovery")
	}
	for _, name := range []string{"skills", "tasks"} {
		key := "io.modelcontextprotocol/" + name
		if _, ok := extensions[key].(object); ok {
			c.Extensions = append(c.Extensions, name)
		} else if _, present := extensions[key]; present {
			c.issue("invalid_discovery")
		}
	}
	skills := slices.Contains(c.Extensions, "skills")
	if (c.kind() == "skills" && !skills) || (skills && !slices.Contains(c.Capabilities, "resources")) {
		c.issue("capability_mismatch")
	}
	return true
}

var headerToken = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")

// Only follow JSON Schema positions. A literal object in default, examples
// or const is data, not a schema. HTTP mappings are valid only along a
// properties-only path, never through composition, arrays or references.
func (fp *toolFingerprint) headerMappings(schema object) (HeaderParameters, bool) {
	seen := map[string]bool{}
	var summary HeaderParameters
	var walk func(object, string, [sha256.Size]byte, bool, bool) bool
	walk = func(node object, param string, path [sha256.Size]byte, reachable, root bool) bool {
		if value, present := node["x-mcp-header"]; present {
			label, _ := value.(string)
			primitive := node["type"]
			if root || !reachable || !headerToken.MatchString(label) ||
				(primitive != "integer" && primitive != "string" && primitive != "boolean") {
				return false
			}
			key := strings.ToLower(label)
			if seen[key] {
				return false
			}
			seen[key] = true
			if fp.headers == nil {
				fp.headers = make(headerMappings)
			}
			sensitive := sensitiveHeaderParam(param)
			summary.record(sensitive)
			fp.headers[path] = headerMapping{sha256.Sum256([]byte(key)), sensitive}
		}
		for key, value := range node {
			switch key {
			case "properties", "$defs", "patternProperties", "dependentSchemas", "definitions":
				subschemas, _ := value.(object)
				for name, sub := range subschemas {
					child, _ := sub.(object)
					// Skip ordinary leaves. Hash each shared prefix just once;
					// a fixed-size parent keeps literal dots and empty keys distinct.
					childPath := path
					staticallyReachable := reachable && key == "properties"
					if staticallyReachable && (child["x-mcp-header"] != nil || child["properties"] != nil) {
						childPath = sha256.Sum256(append(path[:], name...))
					}
					if !walk(child, name, childPath, staticallyReachable, false) {
						return false
					}
				}
			case "allOf", "anyOf", "oneOf", "prefixItems":
				list, _ := value.([]any)
				for _, sub := range list {
					child, _ := sub.(object)
					if !walk(child, "", path, false, false) {
						return false
					}
				}
			case "not", "items", "contains", "if", "then", "else", "additionalProperties", "propertyNames", "unevaluatedProperties", "unevaluatedItems", "contentSchema":
				child, _ := value.(object)
				if !walk(child, "", path, false, false) {
					return false
				}
			}
		}
		return true
	}
	ok := walk(schema, "", [sha256.Size]byte{}, true, true)
	return summary, ok
}

// Prefer precision over the broad secret-redaction patterns: e.g. a
// pagination token, keyboard layout or a sort key is not a credential.
func sensitiveHeaderParam(name string) bool {
	if len(name) > 128 {
		return false
	}
	switch strings.ToLower(strings.Join(nameWords(name), "")) {
	case "authorization", "password", "passwd", "accesstoken", "refreshtoken", "idtoken", "clientsecret", "apikey", "privatekey", "sessioncookie", "sessiontoken", "bearertoken", "authtoken":
		return true
	}
	return false
}
