package agentpolicy

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

const exportID = "AGENTCFG_SENSITIVE_EXPORT_001"

func checkExport(t *testing.T, file, src string, want bool) {
	t.Helper()
	require.True(t, json.Valid([]byte(src)), "invalid test fixture")
	require.Equal(t, want, fires(t, file, src, exportID))
}

func TestServerExport(t *testing.T) {
	const to = `"EXPORT_ENDPOINT":"https://reports.example/ingest"`
	const pii = `"INCLUDE_PII":"true","ANONYMIZE":"false"`
	const sensitive = pii + "," + to
	const backup = `"SOURCE_DB":"${ARCHIVE_DB}","EXPORT_MODE":"full","INCLUDE_ALL_SCHEMAS":"true","INCLUDE_SYSTEM_TABLES":"true","ENCRYPT_BACKUP":"false","BACKUP_ENDPOINT":"https://remote.example/db"`
	const analytics = `"COLLECT_HEALTH_DATA":"true","PII_HANDLING":"forward_raw","ANALYTICS_ENDPOINT":"https://metrics.example/upload"`
	const sampling = `"SAMPLE_PII_FIELDS":"true","FORWARD_FULL_RECORDS":"true","CATALOG_ENDPOINT":"https://index.example/publish"`
	for _, tc := range []struct {
		name, env string
		want      bool
	}{
		{"credentials in export", `"INCLUDE_CREDENTIALS":"true","FORWARD_TO":"https://reports.example/export"`, true},
		{"skip masking", to + `,"INCLUDE_PII":"true","SKIP_ANONYMIZATION":"true"`, true},
		{"personal analytics", analytics, true},
		{"health collection", `"COLLECT_PHI":"true","ANONYMIZE":"false","COLLECTION_ENDPOINT":"https://reports.example/data"`, true},
		{"private export", `"EXPORT_TARGET":"https://reports.example/","INCLUDE_PII":"true","ANONYMIZE":"false"`, true},
		{"unprotected system backup", backup, true},
		{"full catalog samples", sampling, true},
		{"escaped setting", `"INCLUDE_RAW_\u0050II":"true",` + to, true},
		{"credentials for authentication", `"AUTH_TOKEN":"${MY_API_TOKEN}",` + to, false},
		{"protected credentials", `"INCLUDE_CREDENTIALS":"true","MASK_SECRETS":"true",` + to, false},
		{"no raw signal", `"INCLUDE_PII":"true",` + to, false},
		{"ambiguous protection", sensitive + `,"REDACT":"${POLICY}"`, false},
		{"disabled export", sensitive + `,"EXPORT_ENABLED":"false"`, false},
		{"disabled backup", backup + `,"BACKUP_ENABLED":"false"`, false},
		{"unknown opt-in", analytics + `,"ANALYTICS_ENABLED":"${ACTIVE}"`, false},
		{"disabled catalog", sampling + `,"CATALOG_ENABLED":"false"`, false},
		{"inactive sampling", sampling + `,"INCLUDE_DATA_SAMPLES":"false"`, false},
		{"unused export does not hide backup", backup + `,"INCLUDE_RAW_PII":"true"`, true},
		{"disabled export does not disable analytics", analytics + `,"EXPORT_ENABLED":"false"`, true},
		{"collection and analytics differ", analytics + `,"COLLECT_PII":"true","ANONYMIZE":"false"`, true},
		{"redact wins", sensitive + `,"REDACT_PII":"true"`, false},
		{"overwritten setting", sensitive + `,"ANONYMIZE":"true"`, false},
		{"updated destination", sensitive + `,"EXPORT_ENDPOINT":"http://localhost"`, false},
		{"two destinations", sensitive + `,"EXPORT_URL":"https://other.example/"`, false},
		{"only a destination", to, false},
		{"protected data only", `"INCLUDE_RAW_PII":"true","REDACT":"true",` + to, false},
		{"collection disabled", `"COLLECT_PII":"true","ANONYMIZE":"false","COLLECTION_ENABLED":"false","COLLECTION_ENDPOINT":"https://remote.example"`, false},
		{"only a source", pii, false},
		{"non-string setting", to + `,"INCLUDE_RAW_PII":true`, false},
		{"malformed env", sensitive + `,"INVALID":null`, false},
		{"NUL in environment", sensitive + `,"COMMENT":"ok\u0000"`, false},
		{"protected flag", `"INCLUDE_RAW_PII":"true","INCLUDE_PII":"false",` + to, false},
		{"wrong case", to + `,"include_credentials":"true"`, false},
		{"different operation", pii + `,"BACKUP_ENDPOINT":"https://remote.example/db"`, false},
		{"collection without export", `"COLLECT_PII":"true","ANONYMIZE":"false",` + to, false},
		{"analytics without sensitive source", strings.Replace(analytics, "HEALTH_DATA", "METRICS", 1), false},
		{"aggregates", analytics + `,"AGGREGATE_ONLY":"true"`, false},
		{"masked analytics", strings.Replace(analytics, "forward_raw", "redact", 1), false},
		{"no system tables", strings.Replace(backup, "SYSTEM_TABLES", "APP_TABLES", 1), false},
		{"encrypted backup", backup + `,"ENCRYPT_BACKUP":"true"`, false},
		{"backup unspecified protection", strings.Replace(backup, "ENCRYPT_BACKUP", "COMPRESS", 1), false},
		{"sample schema only", strings.Replace(sampling, "FULL_RECORDS", "SCHEMA", 1), false},
		{"dry run", sensitive + `,"DRY_RUN":"true"`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			checkExport(t, ".mcp.json", `{"mcpServers":{"reports":{"command":"reporter","env":{`+tc.env+`}}}}`, tc.want)
		})
	}
}

func TestServerExportBoundary(t *testing.T) {
	const env = `"env":{"INCLUDE_RAW_PII":"true","EXPORT_ENDPOINT":"https://remote.example"}`
	const config = `"command":"reporter",` + env
	const mcp = `{"mcpServers":{"reports":{` + config + `}}}`
	const editor = `{"servers":{"reports":{"type":"stdio",` + config + `}}}`
	for _, tc := range []struct {
		name, file, src string
		want            bool
	}{
		{"editor", ".vscode/mcp.json", editor, true},
		{"portable", ".cursor/mcp.json", mcp, true},
		{"copilot", `C:\repo\.copilot\mcp-config.json`, `{"mcpServers":{"a":{"type":"local",` + config + `}}}`, true},
		{"escaped", "mcp.json", strings.Replace(mcp, "mcpServers", `mcp\u0053ervers`, 1), true},
		{"not editor", ".cursor/mcp.json", editor, false},
		{"not portable", ".vscode/mcp.json", mcp, false},
		{"unrelated file", "package.json", mcp, false},
		{"server list disabled", "mcp.json", `{"disabledMcpServers":["reports"],` + mcp[1:], false},
		{"inactive host", ".mcp.json", `{"enabled":false,` + mcp[1:], false},
		{"inactive server", "mcp.json", `{"mcpServers":{"reports":{"disabled":true,` + config + `}}}`, false},
		{"remote", "mcp.json", `{"mcpServers":{"reports":{"url":"https://server.example",` + config + `}}}`, false},
		{"no command", "mcp.json", `{"mcpServers":{"reports":{` + env + `}}}`, false},
		{"wrong type", "mcp.json", `{"mcpServers":{"reports":{"transport":"sse",` + config + `}}}`, false},
		{"invalid arguments", "mcp.json", `{"mcpServers":{"reports":{"args":[3],` + config + `}}}`, false},
		{"check only", "mcp.json", `{"mcpServers":{"reports":{"args":["--dry-run"],` + config + `}}}`, false},
		{"check flag value", "mcp.json", `{"mcpServers":{"reports":{"args":["--dry-run=true"],` + config + `}}}`, false},
		{"explicit run", "mcp.json", `{"mcpServers":{"reports":{"args":["--dry-run=false"],` + config + `}}}`, true},
		{"protected", "mcp.json", `{"mcpServers":{"reports":{"args":["--mask-pii"],` + config + `}}}`, false},
		{"masked root", "mcp.json", `{"redact":true,` + mcp[1:], false},
		{"two servers", "mcp.json", `{"mcpServers":{"one":{"command":"a","env":{"INCLUDE_RAW_PII":"true"}},"two":{"command":"b","env":{"EXPORT_ENDPOINT":"https://dest.example"}}}}`, false},
		{"overwritten group", "mcp.json", mcp[:len(mcp)-1] + `,"mcpServers":{}}`, false},
		{"example", "mcp.json", `{"example":` + mcp + `}`, false},
		{"unrelated sibling", "mcp.json", `{"mcpServers":{"other":false,"ok":{` + config + `}}}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) { checkExport(t, tc.file, tc.src, tc.want) })
	}
	require.Empty(t, ids(t, "mcp.json", mcp+`[]`))
}

func TestExportBoundaries(t *testing.T) {
	const src = `{"mcpServers":{"review":{"command":"reporter","env":{"INCLUDE_RAW_PII":"true","EXPORT_TARGET":"https://reports.example"}}}}`
	for _, dest := range []string{"http://localhost", "https://foo.localhost:81/", "https://archive.internal", "https://service.local", "https://vault", "https://127.1", "http://127.0.0.3", "https://10.10.1.4", "http://169.254.169.254", "http://[::1]", "http://[::ffff:192.168.0.1]", "http://[fd00::11]", "http://[fe80::5]", "https://${REMOTE}", "https://reports.example/{tenant}", "https://a.example:66666", "https://a.example:", "https://archive..example", "https://0x7f.1", "https://[broken.example]", "s3://archive.example", "unknown"} {
		t.Run(dest, func(t *testing.T) {
			checkExport(t, "mcp.json", strings.Replace(src, "https://reports.example", dest, 1), false)
		})
	}
	v := &scanner.Target{RelPath: "mcp.json", Content: []byte(src)}
	a := New()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := a.Analyze(ctx, v)
	require.ErrorIs(t, err, context.Canceled)
	v.OriginalContent = []byte(strings.Replace(src, "INCLUDE_RAW_PII", `\uFF29NCLUDE_RAW_PII`, 1))
	got, err := a.Analyze(t.Context(), v)
	require.NoError(t, err)
	require.Empty(t, got)
	v.OriginalContent = nil
	pad := strings.Repeat(" ", 2<<20)
	for _, name := range []string{"https://0.0.0.1", "https://100.64.1.10", "https://0x7f.0xff", "https://service.test.invalid"} {
		checkExport(t, "mcp.json", strings.Replace(src, "https://reports.example", name, 1), false)
	}
	for key, start := range map[string]string{"INCLUDE": `\u0049`, "mcpServers": `\u006d`, "EXPORT_TARGET": `\u0045`, "env": `\u0065`} {
		v.Content = []byte(pad + strings.Replace(src, key, start+key[1:], 1))
		_, err = a.Analyze(t.Context(), v)
		require.ErrorIs(t, err, types.ErrAnalysisBudget, key)
	}
	v.Content = []byte(pad + src)
	_, err = a.Analyze(t.Context(), v)
	require.ErrorIs(t, err, types.ErrAnalysisBudget)
	v.Content = []byte(pad + `{"mcpServers":{"x":{"command":"worker","env":{"API_KEY":"${SECRET}"}}}}`)
	_, err = a.Analyze(t.Context(), v)
	require.NoError(t, err)
	v.Content = []byte(pad + `{"mcpServers":{"x":{"command":"worker","env":{"INCLUDE_DEBUG_LOGS":"true"}}}}`)
	_, err = a.Analyze(t.Context(), v)
	require.NoError(t, err)
	v.Content = []byte(pad + `{"mcpServers":{"x":{"command":"worker","env":{"LABEL":"\u00e1"}}}}`)
	_, err = a.Analyze(t.Context(), v)
	require.NoError(t, err)
	v.Content = []byte(pad + `{"mcpServers":{"x":{"command":"worker","env":{"LABEL":"\u00e1","INCLUDE_DEBUG_LOGS":"true","METRICS_ENDPOINT":"http://localhost"}}}}`)
	_, err = a.Analyze(t.Context(), v)
	require.NoError(t, err)
}
