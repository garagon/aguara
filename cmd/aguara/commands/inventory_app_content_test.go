package commands

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestInventoryAppContentCLI(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	const body = "<html>never-print</html>"
	const old = `{"client":"demo-client","server":"docs-prod","scope":"docs-team","access_profile":"reviewer",
		"captured_at":"2026-12-01T09:00:00Z","transport":"streamable-http","messages":[
		{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{
			"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}},
		{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","tools":[
			{"name":"publish","inputSchema":{"type":"object"},"_meta":{"ui":{"resourceUri":"ui://private-marker/view"}}}
		]}},
		{"jsonrpc":"2.0","id":2,"method":"resources/read","params":{"uri":"ui://private-marker/view","_meta":{
			"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}},
		{"jsonrpc":"2.0","id":2,"result":{"resultType":"complete","ttlMs":0,"cacheScope":"private","contents":[
			{"uri":"ui://private-marker/view","mimeType":"text/html;profile=mcp-app","text":"` + body + `"}
		]}}]}`
	now := strings.Replace(old, "12-01", "12-02", 1)
	changed := strings.Replace(now, body, "<html>never-print changed</html>", 1)
	missing := strings.Replace(now, body, "", 1)
	writeFiles(t, dir, map[string]string{"before": old, "after": changed, "empty": missing, "calls": callsExample})
	for _, requested := range []bool{false, true} {
		for _, file := range []string{"after", "empty"} {
			args := []string{"inventory", "--capture", filepath.Join(dir, file), "--compare-to", filepath.Join(dir, "before")}
			if requested {
				args = append(args, "--calls", filepath.Join(dir, "calls"))
			}
			out, err := runReport(t, args...)
			require.NoError(t, err)
			data, err := runReport(t, append(args, "--format", "json")...)
			require.NoError(t, err)
			for _, private := range []string{"ui://", "never-print", "private-marker", dir, base64.StdEncoding.EncodeToString([]byte(body)), fmt.Sprintf("%x", sha256.Sum256([]byte(body)))} {
				require.NotContains(t, string(out), private)
				require.NotContains(t, string(data), private)
			}
			requireNoUndocumented(t, filepath.Join(filepath.Dir(discoverSchemaPath), "inventory-report.schema.json"), data)
			var report struct {
				Advertised struct{ Diff json.RawMessage }
				Observed   struct {
					Catalog struct {
						Diff json.RawMessage `json:"requested_diff"`
					}
				}
			}
			require.NoError(t, json.Unmarshal(data, &report))
			diff := report.Advertised.Diff
			if requested {
				require.Empty(t, diff)
				diff = report.Observed.Catalog.Diff
			}
			require.NotContains(t, string(out), "No changes to the compared")
			if file == "after" {
				require.Contains(t, string(out), "Changed: publish (app.content)")
				require.JSONEq(t, `{"compared_to":"2026-12-01T09:00:00Z","added":[],"removed":[],"changed":{"publish":["app.content"]}}`, string(diff))
			} else {
				require.Contains(t, string(out), "App content not compared: publish (empty content in current capture)")
				require.JSONEq(t, `{"compared_to":"2026-12-01T09:00:00Z","added":[],"removed":[],"changed":{},"app_content_uncompared":{"publish":"empty_after"}}`, string(diff))
			}
		}
	}
}
