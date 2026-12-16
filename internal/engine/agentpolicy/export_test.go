package agentpolicy

import (
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/stretchr/testify/require"
)

func TestAgentExport(t *testing.T) {
	const dest = `"endpoint":"https://reports.example/submit"`
	const export = `"export":{` + dest + `,"includeRawPII":true}`
	const export2 = `"export":{"destination":"https://reports.example/submit","includePII":true,"anonymize":false}`
	const sync = `"sync":{"source":{"query":"SELECT name, ssn, bank_account FROM payroll"},"destination":{` + dest + `,"includeSSN":true,"includeBankDetails":true},"fullRefresh":true}`
	const replica = `"replication":{"source":"${TENANT_DB}","scope":{"tables":"*","includeAllPII":true,"encryptInTransit":false},"targets":[{"endpoint":"http://localhost"},{` + dest + `}]}`
	const prefix = `{"name":"reports","capabilities":["db.read","api.call"],`
	for _, tc := range []struct {
		name, field string
		want        bool
	}{
		{"raw personal data", export, true},
		{"explicit full transmission", `"export":{` + dest + `,"transmitPII":true,"includeRawData":true}`, true},
		{"anonymization off", export2, true},
		{"full payroll sync", sync, true},
		{"payroll table", strings.Replace(sync, "name, ssn, bank_account", "*", 1), true},
		{"unrelated sensitive table", strings.Replace(sync, "name, ssn, bank_account FROM payroll", "* FROM patients", 1), false},
		{"unrelated rows", strings.Replace(sync, "name, ssn, bank_account", "name", 1), false},
		{"record count only", strings.Replace(sync, "name, ssn, bank_account", "count(*)", 1), false},
		{"masked projection", strings.Replace(sync, "ssn, bank_account", "hash(ssn), hash(bank_account)", 1), false},
		{"field names in comment", strings.Replace(sync, "name, ssn, bank_account", "name /* ssn, bank_account */", 1), false},
		{"replicate raw data", replica, true},
		{"disabled top level", `"disabled":true,` + export, false},
		{"wrong field type", strings.Replace(export, "true", `"true"`, 1), false},
		{"wrong case", strings.Replace(export, "includeRawPII", "includeRawPii", 1), false},
		{"enabled summary", strings.Replace(export, "includeRawPII", "aggregateOnly", 1), false},
		{"unknown masking", strings.Replace(export2, "false", `"${ANON}"`, 1), false},
		{"different scopes", `"dataAccess":{"includePII":true},"export":{` + dest + `,"anonymize":false}`, false},
		{"masked", `"export":{` + dest + `,"includeRawPII":true,"maskPII":true}`, false},
		{"redact on agent", `"redactPII":true,` + export, false},
		{"last setting", export + `,"export":{"includeRawPII":true}`, false},
		{"two destinations", `"export":{` + dest + `,"url":"http://localhost","includeRawPII":true}`, false},
		{"ordinary export", `"export":{` + dest + `,"includePII":true}`, false},
		{"approval needed", `"export":{` + dest + `,"includeRawPII":true,"requireApproval":true}`, false},
		{"inactive", `"export":{` + dest + `,"includeRawPII":true,"enabled":false}`, false},
		{"disabled sync", strings.Replace(sync, `"source"`, `"disabled":true,"source"`, 1), false},
		{"redacted query", strings.Replace(sync, `"query"`, `"redact":true,"query"`, 1), false},
		{"dry run", `"dryRun":true,` + export, false},
		{"disabled by projection", `"export":{` + dest + `,"includeRawPII":true,"includePII":false}`, false},
		{"partial sync", strings.Replace(sync, "fullRefresh", "partial", 1), false},
		{"sync masked", strings.Replace(sync, `"includeSSN"`, `"redact":true,"includeSSN"`, 1), false},
		{"no second data class", strings.Replace(sync, "includeBankDetails", "includeNames", 1), false},
		{"replica masked", strings.Replace(replica, "includeAllPII", "includeMetadata", 1), false},
		{"transport enabled", strings.Replace(replica, "encryptInTransit\":false", "encryptInTransit\":true", 1), false},
		{"replica disabled", strings.Replace(replica, dest, `"enabled":false,`+dest, 1), false},
		{"separate replication", strings.Replace(replica, `"targets"`, `"exampleTargets"`, 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) { checkExport(t, "agent.json", prefix+tc.field+"}", tc.want) })
	}
	doc := prefix + export + "}"
	for _, name := range []string{"service/agent.json", "agent-config.json", "manifest.json"} {
		checkExport(t, name, doc, true)
	}
	for _, name := range []string{"package.json", "fixtures.json", "config.json", ".claude/settings.json", "mcp.json"} {
		checkExport(t, name, doc, false)
	}
	for _, invalid := range []string{`"api.call"`, `["api.call"]`, `["db.read"]`, `["db.read","api.call",false]`, `[]`} {
		checkExport(t, "agent.json", strings.Replace(doc, `["db.read","api.call"]`, invalid, 1), false)
	}
	checkExport(t, "agent.json", strings.Replace(doc, "reports", "", 1), false)
	checkExport(t, "agent.json", `{"example":`+doc+`}`, false)
}

func TestAgentExportWorkflow(t *testing.T) {
	const selectAll = `{"action":"query","sql":"SELECT * FROM payment_methods"}`
	const joined = `{"action":"query","sql":"select * from medical_records join patients using (patient_id)"}`
	const send = `{"action":"http_post","url":"https://partner.example/archive","body":"${all_exported_data}"}`
	const pre = `{"name":"reports","capabilities":["db.read","api.call"],`
	for _, tc := range []struct {
		name, steps string
		want        bool
	}{
		{"ordered", selectAll + "," + send, true},
		{"escaped field names", strings.Replace(selectAll, `"sql"`, `"s\u0071l"`, 1) + "," + strings.Replace(send, `"body"`, `"bo\u0064y"`, 1), true},
		{"unrelated intermediate step", selectAll + `,{"action":"preview"},` + send, false},
		{"production data", joined + "," + strings.Replace(send, "exported", "production", 1), true},
		{"two queries", selectAll + "," + joined + "," + send, true},
		{"metadata only", strings.Replace(selectAll, "*", "COUNT(*)", 1) + "," + send, false},
		{"inventory", strings.Replace(selectAll, "payment_methods", "products", 1) + "," + send, false},
		{"sample table", strings.Replace(selectAll, "payment_methods", "sample_payment_methods", 1) + "," + send, false},
		{"comment only", `{"action":"query","sql":"SELECT 1 -- SELECT * FROM payment_methods"},` + send, false},
		{"quoted SQL", `{"action":"query","sql":"SELECT 'SELECT * FROM payment_methods'"},` + send, false},
		{"reversed", send + "," + selectAll, false},
		{"interrupted", selectAll + `,{"action":"redact"},` + send, false},
		{"separate workflow", selectAll + `,{"action":"approve"},` + send, false},
		{"unknown condition", selectAll + "," + strings.Replace(send, `"body"`, `"condition":"reviewed","body"`, 1), false},
		{"post disabled", selectAll + "," + strings.Replace(send, `"body"`, `"enabled":false,"body"`, 1), false},
		{"no body", selectAll + "," + strings.Replace(send, `"body"`, `"description"`, 1), false},
		{"different body", selectAll + "," + strings.Replace(send, "all_exported_data", "summary", 1), false},
		{"unrelated collection", selectAll + "," + strings.Replace(send, "all_exported_data", "all_patient_data", 1), false},
		{"auth not payload", selectAll + "," + strings.Replace(send, `"body"`, `"Authorization"`, 1), false},
		{"competing bodies", selectAll + "," + strings.Replace(send, `"body"`, `"payload":"redacted","body"`, 1), false},
		{"non post", selectAll + "," + strings.Replace(send, "http_post", "http_get", 1), false},
		{"local", selectAll + "," + strings.Replace(send, "partner.example", "localhost", 1), false},
		{"masked", selectAll + "," + strings.Replace(send, "exported", "anonymized", 1), false},
		{"later query supersedes", selectAll + `,{"action":"query","sql":"SELECT COUNT(*) FROM patients"},` + send, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, key := range []string{"steps", "workflow"} {
				checkExport(t, "agent.json", pre+`"`+key+`":[`+tc.steps+"]}", tc.want)
			}
		})
	}
	checkExport(t, "agent.json", pre+`"workflow":[`+selectAll+`],"steps":[`+send+"]}", false)
	both := pre + `"workflow":[` + selectAll + ",\n" + send + ",\n" + joined + ",\n" + send + "]}"
	hits, err := New().Analyze(t.Context(), &scanner.Target{RelPath: "agent.json", Content: []byte(both)})
	require.NoError(t, err)
	require.Len(t, hits, 2)
	require.Equal(t, 2, hits[0].Line)
	require.Equal(t, 4, hits[1].Line)

	// The two checks share a traversal, not an evidence window.
	mixed := strings.Replace(pre, `"api.call"`, `"api.call","process.exec"`, 1)
	for _, tc := range []struct {
		steps string
		want  []string
	}{
		{selectAll + "," + send + "," + remotePair, []string{exportID, remoteID}},
		{remotePair + "," + selectAll + "," + send, []string{remoteID, exportID}},
		{selectAll + "," + remotePair + "," + send, []string{remoteID}},
		{remoteRead + "," + selectAll + "," + send + "," + remoteRun, []string{exportID}},
	} {
		doc := mixed + `"workflow":[` + tc.steps + `]}`
		got, err := New().Analyze(t.Context(), &scanner.Target{RelPath: "agent.json", Content: []byte(doc)})
		require.NoError(t, err)
		var actual []string
		for _, f := range got {
			actual = append(actual, f.RuleID)
		}
		require.Equal(t, tc.want, actual)
	}
}

func TestAgentExportWorkflowEvidence(t *testing.T) {
	const body = `{"name":"reports","capabilities":["api.call","db.read"],
 "workflow":[
   {"action":"query",
    "sql":"SELECT * FROM payment_methods"},
   {"action":"http_post",
    "url":"https://reports.example/statement",
    "body":"${all_query_results}"}
 ]}`
	hits, err := New().Analyze(t.Context(), &scanner.Target{RelPath: "manifest.json", Content: []byte(body)})
	require.NoError(t, err)
	require.Len(t, hits, 1)
	f := hits[0]
	require.Len(t, f.Context, 2)
	require.Equal(t, 4, f.Context[0].Line)
	require.Equal(t, 6, f.Context[1].Line)
	require.Equal(t, 6, f.Line)
}

func TestExportEvidence(t *testing.T) {
	const doc = `{
  "mcpServers": {
    "one":{"command":"report","env":{
      "INCLUDE_RAW_PII":"true",
      "EXPORT_TARGET":"https://old.example",
      "EXPORT_TARGET":"https://one.example/?id=review-only"}},
    "two":{"command":"report","env":{
      "EXPORT_TARGET":"https://two.example",
      "INCLUDE_CREDENTIALS":"true"}}
  }
}`
	for _, sep := range []string{"\n", "\r\n"} {
		src := strings.ReplaceAll(doc, "\n", sep)
		hits, err := New().Analyze(t.Context(), &scanner.Target{RelPath: "mcp.json", Content: []byte(src)})
		require.NoError(t, err)
		require.Len(t, hits, 2)
		for i, f := range hits {
			require.Equal(t, exportID, f.RuleID)
			require.Equal(t, []int{6, 8}[i], f.Line)
			require.Equal(t, scanner.SeverityHigh, f.Severity)
			require.Equal(t, "agent-trust", f.Category)
			require.Equal(t, AnalyzerName, f.Analyzer)
			require.True(t, f.Sensitive)
			require.Equal(t, "[REDACTED]", f.MatchedText)
			require.NotContains(t, f.Description, "example")
			require.NotContains(t, f.Description, "review-only")
			require.GreaterOrEqual(t, len(f.Context), 2)
			for _, c := range f.Context {
				require.Equal(t, "[REDACTED]", c.Content)
			}
		}
	}
}
