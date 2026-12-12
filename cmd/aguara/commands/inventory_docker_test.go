package commands

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const dockerBefore = `version: 1
id: private-marker
name: team
servers:
  - type: image
    image: registry.private-marker.test/tools:v1
    snapshot: {server: {name: docs}}
    tools: [read]
    config: {TOKEN: private-marker}
  - type: remote
    endpoint: https://private-marker.test/foo?key=private-marker
    snapshot: {server: {name: issues}}
secrets: {default: {provider: private-marker}}
`

const dockerAfter = `{"version":1,"id":"private-marker","name":"renamed","servers":[
{"type":"remote","endpoint":"https://private-marker.test/bar","snapshot":{"server":{"name":"issues"}},"tools":null},
{"type":"image","image":"registry.private-marker.test/tools:v2","snapshot":{"server":{"name":"docs"}},"tools":[]},
{"type":"registry","source":"https://private-marker.test/id","snapshot":{"server":{"name":"wiki"}},"tools":["read"]}
]}`

func TestInventoryExtendedDockerExport(t *testing.T) {
	dir := t.TempDir()
	writeFiles(t, dir, map[string]string{"private-marker.yaml": dockerBefore, "after.json": dockerAfter, ".mcp.json": "invalid"})
	before, after := filepath.Join(dir, "private-marker.yaml"), filepath.Join(dir, "after.json")
	args := []string{"inventory", "--docker-profile", after, "--compare-to", before}
	out, err := runReport(t, args...)
	require.NoError(t, err)
	require.Contains(t, string(out), "docs: image")
	require.Contains(t, string(out), "issues: path")
	require.Contains(t, string(out), "wiki: added")
	require.Contains(t, string(out), "[read] -> []")
	require.NotContains(t, string(out), "private-marker")
	raw, err := runReport(t, append(args, "--format", "json")...)
	require.NoError(t, err)
	requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), raw)
	require.NotContains(t, string(raw), "private-marker")
	require.Contains(t, string(raw), `"docker-profile"`)
	require.Contains(t, string(raw), `"docker_source"`)
	raw, err = runReport(t, "inventory", "--docker-profile", before)
	require.NoError(t, err)
	require.Contains(t, string(raw), "docs")
	require.NotContains(t, string(raw), "private-marker")
	for _, target := range []string{before, after} {
		old, err := os.ReadFile(target)
		require.NoError(t, err)
		requireUsageError(t, runCLI(t, append(args, "-o", target)...), "must not overwrite")
		now, err := os.ReadFile(target)
		require.NoError(t, err)
		require.Equal(t, old, now)
	}
	for _, extra := range [][]string{{dir}, {"--capture", after}, {"--user-snapshots"}} {
		requireUsageError(t, runCLI(t, append(args, extra...)...))
	}
}

func TestInventoryExtendedDockerInvalid(t *testing.T) {
	dir := t.TempDir()
	for _, bad := range []string{
		strings.Replace(dockerAfter, `"version":1`, `"version":2`, 1),
		strings.Replace(dockerAfter, `"version":1`, `"version":1,"version":1`, 1),
		strings.Replace(dockerAfter, `"id":"private-marker"`, `"id":"different"`, 1),
		strings.Replace(dockerAfter, `"name":"docs"`, `"name":"wiki"`, 1),
		strings.Replace(dockerAfter, `"tools":[]`, `"tools":[true]`, 1),
		strings.Replace(dockerAfter, `"snapshot":{"server":{"name":"docs"}},`, "", 1),
	} {
		writeFiles(t, dir, map[string]string{"old.json": dockerAfter, "bad.json": bad})
		raw, err := runReport(t, "inventory", "--docker-profile", filepath.Join(dir, "bad.json"), "--compare-to", filepath.Join(dir, "old.json"), "--format", "json")
		require.ErrorContains(t, err, "partial")
		requireNoUndocumented(t, absTestPath("../../../schema/inventory-report.schema.json"), raw)
		require.NotContains(t, string(raw), "private-marker")
		require.NotContains(t, string(raw), "approval_diff")
	}
}

func TestInventoryExtendedDockerRegistrySource(t *testing.T) {
	dir := t.TempDir()
	const version = `version: 1
name: private-marker
id: private-marker
servers:
  - type: registry
    source: https://example.invalid/old?key=private-marker
    tools: [read]
    snapshot: {server: {name: docs}}
`
	before, after := filepath.Join(dir, "old.yaml"), filepath.Join(dir, "new.yaml")
	for _, tc := range []struct{ target, expected string }{
		{"old?key=different", "No changes"},
		{"new?key=private-marker", "docs: source"},
	} {
		writeFiles(t, dir, map[string]string{"old.yaml": version, "new.yaml": strings.Replace(version, "old?key=private-marker", tc.target, 1)})
		out, err := runReport(t, "inventory", "--docker-profile", after, "--compare-to", before)
		require.NoError(t, err)
		require.Contains(t, string(out), tc.expected)
		require.NotContains(t, string(out), "private-marker")
		require.NotContains(t, string(out), "example.invalid")
	}
	// Docker permits exports before the snapshot with the server name exists.
	writeFiles(t, dir, map[string]string{"old.yaml": strings.Split(version, "    snapshot:")[0]})
	out, err := runReport(t, "inventory", "--docker-profile", before)
	require.ErrorContains(t, err, "partial")
	require.Contains(t, string(out), "[unresolved]")
	require.NotContains(t, string(out), "example.invalid")
	raw, err := runReport(t, "inventory", "--docker-profile", after, "--compare-to", before, "--format", "json")
	require.ErrorContains(t, err, "partial")
	require.Contains(t, string(raw), "baseline_issues")
	require.NotContains(t, string(raw), "approval_diff")
	require.NotContains(t, string(raw), "private-marker")
}
