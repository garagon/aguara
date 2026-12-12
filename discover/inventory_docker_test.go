package discover

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func gatewayDoc(cmd, tail string) string {
	return `{"mcpServers":{"gw":{"command":"` + cmd + `","args":["mcp","gateway","run"` + tail + `]}}}`
}

func TestInventoryExtendedGateway(t *testing.T) {
	for _, tc := range []struct{ cmd, tail, selection string }{
		{"docker", "", "configured"},
		{"docker.exe", `,"--profile","private-marker"`, "profile"},
		{"/usr/bin/docker", `,"--profile=private-marker"`, "profile"},
		{"docker", `,"--enable-all-servers","--verbose"`, "all"},
		{"docker", `,"--servers=docs,wiki","--tools","docs:*","--tools=wiki:read","--config","private-marker"`, "servers"},
		{"docker", `,"--config","--enable-all-servers"`, "configured"},
		{"echo", `,"--profile","private-marker"`, ""},
		{"notdocker", `,"--enable-all-servers"`, ""},
	} {
		dir := t.TempDir()
		inventoryFile(t, dir, ".mcp.json", gatewayDoc(tc.cmd, tc.tail))
		r, err := Inventory(t.Context(), dir)
		require.NoError(t, err)
		require.False(t, r.Partial, "%+v", r)
		require.Len(t, r.Sources, 1)
		require.Len(t, r.Sources[0].Servers, 1)
		raw := inventoryJSON(t, r)
		if tc.selection == "" {
			require.NotContains(t, raw, "docker_gateway")
		} else {
			require.Contains(t, raw, `"docker_gateway":"`+tc.selection+`"`)
		}
		if tc.selection == "servers" {
			require.Contains(t, raw, `"docker[gw].tools":["docs:*","wiki:read"]`)
			require.Contains(t, raw, `"docker[gw].servers":["docs","wiki"]`)
		}
	}
}

func TestInventoryExtendedGatewayDiff(t *testing.T) {
	d := compareSettings(t, ".mcp.json", gatewayDoc("docker", `,"--profile=private-marker-old"`), gatewayDoc("docker", `,"--profile","private-marker-new"`))
	requireIdentityFields(t, d, "profile")
	require.Empty(t, d.Changes)
	require.Empty(t, d.Servers)
	inventoryJSON(t, d)
	d = compareSettings(t, ".mcp.json", gatewayDoc("docker", `,"--servers","a,b"`), gatewayDoc("docker", `,"--servers","b","--servers=a"`))
	require.Empty(t, d.Policies)
	require.NotContains(t, inventoryJSON(t, d), "selections")
	d = compareSettings(t, ".mcp.json", gatewayDoc("docker", `,"--servers","a,b"`), gatewayDoc("docker", `,"--enable-all-servers"`))
	require.Contains(t, inventoryJSON(t, d), `"before":"servers","after":"all"`)
	require.Contains(t, inventoryJSON(t, d), `"setting":"docker[gw].servers"`)
	for _, bad := range []string{
		`,"--profile","dev","--servers","docs"`,
		`,"--profile"`,
		`,"--servers","https://private-marker"`,
		`,"--tools","secret/private-marker"`,
		`,"--unknown","--enable-all-servers"`,
		`,"--enable-all-servers","--servers=a"`,
		`,"--profile",null`,
		`,"--profile","$PROFILE"`,
	} {
		dir := t.TempDir()
		inventoryFile(t, dir, ".mcp.json", gatewayDoc("docker", bad))
		r, err := Inventory(t.Context(), dir)
		require.NoError(t, err)
		require.True(t, r.Partial, bad)
		require.NotContains(t, inventoryJSON(t, r), "docker_gateway")
	}
	d = compareSettings(t, "opencode.json",
		`{"mcp":{"gw":{"type":"local","command":["docker","mcp","gateway","run"]}}}`,
		`{"mcp":{"gw":{"type":"local","command":["docker","mcp","gateway","run","--profile","dev"]}}}`)
	require.Len(t, d.Policies, 1)
	require.Equal(t, "profile", d.Policies[0].After)
}

func TestInventoryExtendedGatewayDisabled(t *testing.T) {
	const before = `[mcp_servers.docs]
command = "docker"
args = ["mcp", "gateway", "run", "--servers=docs", "--tools=docs:read"]
enabled = false
`
	const after = `[mcp_servers.docs]
command = "docker"
args = ["mcp", "gateway", "run", "--servers=wiki", "--tools=wiki:write"]
enabled = false
`
	for _, pair := range [][2]string{{before, after}, {after, before}, {before, ""}, {"", after}} {
		d := compareSettings(t, codexSettings, pair[0], pair[1])
		require.Empty(t, d.Selections, "no active gateway in either snapshot")
		require.Empty(t, d.Changes)
		require.Empty(t, d.Policies)
		if pair[0] == "" || pair[1] == "" {
			require.Len(t, d.Servers, 1, "still report the declaration")
		}
	}
	active := strings.Replace(after, "false", "true", 1)
	for _, pair := range [][2]string{{before, active}, {active, before}} {
		d := compareSettings(t, codexSettings, pair[0], pair[1])
		require.Len(t, d.Servers, 1)
		require.Len(t, d.Selections, 2, "one side enabled, both selections changed")
		require.Empty(t, d.Changes)
	}
	withActive := func(v string) string {
		second := strings.Replace(v, "[mcp_servers.docs]", "[mcp_servers.other]", 1)
		return v + strings.Replace(second, "false", "true", 1)
	}
	d := compareSettings(t, codexSettings, withActive(before), withActive(after))
	require.Len(t, d.Selections, 2)
	require.Equal(t, "docker[other].servers", d.Selections[0].Setting)
	require.Equal(t, "docker[other].tools", d.Selections[1].Setting)
	require.Empty(t, d.Servers)
	require.Empty(t, d.Changes)
}

func TestInventoryExtendedGatewayProjectRenumbering(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	const prefix = `{"projectSettingsOverrides":{`
	const shifted = `"private-marker-a":{"mcpServers":{"x":{"enabled":true}}},`
	gw := `"private-marker-b":` + gatewayDoc("docker", `,"--servers=docs"`) + `}}`
	inventoryFile(t, a, t3File, prefix+gw)
	inventoryFile(t, b, t3File, prefix+shifted+gw)
	r, err := InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Empty(t, r.ApprovalDiff.Selections)
	inventoryFile(t, b, t3File, prefix+shifted+strings.Replace(gw, "docs", "wiki", 1))
	r, err = InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.ApprovalDiff.Selections, 1)
	require.Equal(t, "project-2.docker[gw].servers", r.ApprovalDiff.Selections[0].Setting)
	inventoryJSON(t, r)
}

func TestInventoryExtendedGatewayNotShell(t *testing.T) {
	for _, doc := range []string{
		strings.Replace(gatewayDoc("docker", ""), `"mcp"`, `"run","mcp"`, 1),
		strings.Replace(gatewayDoc("docker", ""), `"run"`, `"show"`, 1),
		gatewayDoc("sh", `,"-c","docker mcp gateway run"`),
	} {
		root := t.TempDir()
		inventoryFile(t, root, ".mcp.json", doc)
		r, err := Inventory(t.Context(), root)
		require.NoError(t, err)
		require.False(t, r.Partial)
		require.NotContains(t, inventoryJSON(t, r), "docker_gateway")
	}
}

func TestInventoryExtendedDockerUserFiles(t *testing.T) {
	const registry = ".docker/mcp/registry.yaml"
	const tools = ".docker/mcp/tools.yaml"
	a, b := t.TempDir(), t.TempDir()
	inventoryFile(t, a, registry, "registry:\n  docs: {ref: private-marker:v1}\n  wiki: {}\n")
	inventoryFile(t, b, registry, "registry:\n  docs: {ref: private-marker:v2}\n  new: {config: {secret: private-marker}}\n")
	inventoryFile(t, a, tools, "docs: [read]\nother: []\n")
	inventoryFile(t, b, tools, "docs: []\nother: []\n")
	inventoryFile(t, b, ".docker/mcp/config.yaml", "private-marker: [")
	r, err := InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	require.False(t, r.Partial)
	require.Len(t, r.Sources, 2)
	require.Empty(t, r.ApprovalDiff.Changes)
	require.Empty(t, r.ApprovalDiff.Servers)
	raw := inventoryJSON(t, r.ApprovalDiff)
	require.Contains(t, raw, `"setting":"registry","before":["docs","wiki"],"after":["docs","new"]`)
	require.Contains(t, raw, `"setting":"tools[docs]","before":["read"],"after":[]`)
	require.Contains(t, raw, `"setting":"registry[docs].ref"`)
	r, err = Inventory(t.Context(), b)
	require.NoError(t, err)
	require.Empty(t, r.Sources)
	inventoryFile(t, b, tools, "docs: null\n")
	r, err = InventoryUserApprovals(t.Context(), b, a)
	require.NoError(t, err)
	partialSettings(t, r, []string{registry}, []string{tools})
}

func TestInventoryExtendedDockerRegistryIDs(t *testing.T) {
	const first = "2c9f8a1d-e662-44b4-b83f-258550f46e83"
	const second = "4702068e-78be-4d55-ac02-3d068381dbe1"
	for _, tc := range []struct{ from, to, changed string }{
		{"/v0/servers/" + first, "/v0/servers/" + second, "source"},
		{"/v0/servers/" + first, "/v0/servers/" + first + "/versions/latest", ""},
		{"/v0/servers/" + first + "/versions/v1", "/v0/servers/" + first + "/versions/v2", "source"},
		{"/private/" + first + "/v0/servers/a", "/private/" + second + "/v0/servers/a", ""},
		{"/api/" + first, "/api/" + second, ""},
	} {
		dir := t.TempDir()
		for file, target := range map[string]string{"from.yaml": tc.from, "to.yaml": tc.to} {
			inventoryFile(t, dir, file, `version: 1
id: private-marker
name: private-marker
servers:
  - type: registry
    snapshot: {server: {name: docs}}
    source: https://registry.invalid`+target)
		}
		r, err := InventoryDockerProfile(t.Context(), dir+"/to.yaml", dir+"/from.yaml")
		require.NoError(t, err)
		require.False(t, r.Partial)
		requireIdentityFields(t, r.ApprovalDiff, tc.changed)
		raw := inventoryJSON(t, r)
		require.NotContains(t, raw, first)
		require.NotContains(t, raw, second)
	}
}
