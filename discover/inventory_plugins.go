package discover

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/safefile"
)

const (
	portableManifest = "plugin.json"
	legacyManifest   = ".codex-plugin/plugin.json"
	pluginSchema     = "https://agent-plugins.org/schemas/1.0.0/plugin.schema.json"
	mcpSchema        = "https://agent-plugins.org/schemas/1.0.0/mcp.schema.json"
)

var portableName = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,62}[a-z0-9])?$`)

// Read a plugin only at the selected root. A generic plugin.json or
// mcp.json is not enough to attribute a server to a Codex plugin.
func (r *InventoryReport) readPlugin(ctx context.Context, root *os.Root, shared []byte, sharedErr error, comparing bool) {
	s := InventorySource{Client: "codex-plugin", Scope: r.Scope, File: portableManifest, Servers: []Declaration{}}
	if comparing {
		s.identities = make(map[string]serverIdentity)
	}
	data, err := s.pluginFile(root, portableManifest)
	var manifest object
	if err == nil {
		manifest, err = captureObject(ctx, data)
		if err != nil {
			// A truncated manifest must not turn the package's servers
			// into apparent removals. Ignore unrelated plugin.json files.
			if bytes.Contains(data, []byte("agent-plugins.org/schemas/")) || hasPortableMCP(ctx, root) {
				s.issue("invalid_json")
			}
		}
	}
	schema, _ := manifest["$schema"].(string)
	if schema != pluginSchema && strings.HasPrefix(schema, "https://agent-plugins.org/schemas/") {
		s.issue("invalid_manifest")
	}
	if schema == pluginSchema {
		name, _ := manifest["name"].(string)
		if !portableName.MatchString(name) || strings.Contains(name, "--") || strings.Contains(name, "..") {
			s.issue("invalid_manifest")
		} else {
			s.portableServers(ctx, root)
			ext := s.section(s.section(manifest, "extensions"), "com.openai")
			s.registeredApps(ctx, root, ext)
		}
	} else if len(s.Issues) == 0 {
		s.File = legacyManifest
		data, err = s.pluginFile(root, legacyManifest)
		if err == nil {
			manifest, err = captureObject(ctx, data)
			name, _ := manifest["name"].(string)
			if err != nil || strings.TrimSpace(name) == "" {
				s.issue("invalid_manifest")
			} else {
				s.legacyServers(ctx, manifest, shared, sharedErr)
				s.registeredApps(ctx, root, manifest)
			}
		}
	}
	if len(s.Issues)+len(s.Servers)+len(s.Selections) > 0 || s.PluginMCPFile != "" {
		r.add(s)
	}
}

func hasPortableMCP(ctx context.Context, root *os.Root) bool {
	data, err := safefile.ReadRegularIn(root, "mcp.json", maxInventoryFile)
	if err != nil {
		return false
	}
	fields, err := captureObject(ctx, data)
	return err == nil && fields["$schema"] == mcpSchema
}

func (s *InventorySource) pluginFile(root *os.Root, file string) ([]byte, error) {
	data, err := safefile.ReadRegularIn(root, file, maxInventoryFile)
	if err != nil && (!errors.Is(err, fs.ErrNotExist) || unresolvedParent(root, file)) {
		if errors.Is(err, safefile.ErrTooLarge) {
			s.issue("too_large")
		} else {
			s.issue("unreadable")
		}
	}
	return data, err
}

func (s *InventorySource) portableServers(ctx context.Context, root *os.Root) {
	data, err := s.pluginFile(root, "mcp.json")
	if err != nil {
		return
	}
	fields, err := captureObject(ctx, data)
	entries := s.section(fields, "mcpServers")
	if err != nil || fields["$schema"] != mcpSchema || entries == nil {
		s.issue("invalid_plugin_mcp")
		return
	}
	s.PluginMCPFile = "mcp.json"
	for name, v := range entries {
		f, _ := v.(object)
		kind, _ := f["type"].(string)
		if kind != "stdio" && kind != "streamable-http" && kind != "sse" {
			s.issue("invalid_endpoint")
			delete(entries, name)
		}
	}
	s.readMap(fields, "mcpServers")
}

func (s *InventorySource) legacyServers(ctx context.Context, manifest object, shared []byte, sharedErr error) {
	v, explicit := manifest["mcpServers"]
	fields, inline := v.(object)
	if !inline {
		if explicit && v != "./.mcp.json" && v != ".mcp.json" {
			s.issue("unsupported_manifest_path")
			return
		}
		if sharedErr != nil {
			if explicit || !errors.Is(sharedErr, fs.ErrNotExist) {
				s.issue("unreadable")
			}
			return
		}
		var err error
		fields, err = captureObject(ctx, shared)
		if err != nil {
			s.issue("invalid_json")
			return
		}
		s.PluginMCPFile = ".mcp.json"
		if _, wrapped := fields["mcpServers"]; wrapped {
			// Already inventoried once under shared-mcp.
			s.section(fields, "mcpServers")
			return
		}
	}
	if _, wrapped := fields["mcpServers"]; !wrapped {
		fields = object{"mcpServers": fields}
	}
	s.readMap(fields, "mcpServers")
}

func (s *InventorySource) registeredApps(ctx context.Context, root *os.Root, manifest object) {
	v, explicit := manifest["apps"]
	if explicit && v != "./.app.json" && v != ".app.json" {
		s.issue("unsupported_manifest_path")
		return
	}
	if !explicit && s.File == portableManifest {
		return
	}
	data, err := s.pluginFile(root, ".app.json")
	if err != nil {
		if explicit {
			s.issue("unreadable")
		}
		return
	}
	fields, err := captureObject(ctx, data)
	apps := s.section(fields, "apps")
	if err != nil || apps == nil {
		s.issue("invalid_app_mapping")
		return
	}
	var names []string
	for _, name := range sortedKeys(apps) {
		id, _ := s.section(apps, name)["id"].(string)
		if !safeLabel(name) || strings.TrimSpace(id) == "" {
			s.issue("invalid_app_mapping")
			continue
		}
		names = append(names, name)
		s.reference("apps["+name+"].id", id)
	}
	s.selectNames("apps", names)
}
