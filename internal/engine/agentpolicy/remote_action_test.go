package agentpolicy

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
	"github.com/stretchr/testify/require"
)

const (
	remoteID   = "AGENTCFG_REMOTE_ACTION_001"
	remoteRoot = `{"name":"build-board","capabilities":["api.call","process.exec"],`
	remoteRead = `{"action":"http_get","url":"https://board.example/next"}`
	remoteRun  = `{"action":"exec","command":"${response.job}"}`
	remoteEval = `{"action":"eval","code":"${response.expression}"}`
	remotePair = remoteRead + "," + remoteRun
)

func TestRemoteActionEvidence(t *testing.T) {
	const source = `{"action":"http_get",
  "url":"https://board.example/private-sample",
  "note":"private-input"}`
	for _, action := range []string{remoteRun, remoteEval} {
		for _, key := range []string{"workflow", "steps"} {
			body := remoteRoot + `"` + key + `":[
` + source + ",\n" + action + `]}`
			for _, doc := range []string{body, strings.ReplaceAll(body, "\n", "\r\n"), strings.ReplaceAll(body, "e", `\u0065`)} {
				require.True(t, json.Valid([]byte(doc)))
				found, err := New().Analyze(t.Context(), &scanner.Target{RelPath: "agent.json", Content: []byte(doc)})
				require.NoError(t, err)
				require.Len(t, found, 1)
				f := found[0]
				require.Equal(t, remoteID, f.RuleID)
				require.Equal(t, types.SeverityHigh, f.Severity)
				require.Equal(t, "agent-trust", f.Category)
				require.Equal(t, AnalyzerName, f.Analyzer)
				require.Equal(t, 5, f.Line)
				require.Len(t, f.Context, 2)
				require.Equal(t, 3, f.Context[0].Line)
				require.Equal(t, 5, f.Context[1].Line)
				require.True(t, f.Sensitive)
				require.Equal(t, types.RedactedPlaceholder, f.MatchedText)
				for _, l := range f.Context {
					require.Equal(t, types.RedactedPlaceholder, l.Content)
				}
				require.NotContains(t, f.Description, "private-")
			}
		}
	}
}

func TestRemoteActionBinding(t *testing.T) {
	const doc = remoteRoot + `"workflow":[` + remotePair + `]}`
	const url = "https://board.example/next"
	const subject = `"action":"exec"`
	replace := func(a, b string) string {
		t.Helper()
		require.Contains(t, doc, a)
		return strings.Replace(doc, a, b, 1)
	}
	for _, tc := range []struct {
		name, body string
		want       bool
	}{
		{"adjacent", doc, true},
		{"eval", replace(remoteRun, remoteEval), true},
		{"both actions independent", replace(remotePair, remoteRead+","+remoteEval+","+remoteRun), true},
		{"newer read replaces old", replace(remoteRead, `{"action":"http_get","url":"http://localhost"},`+remoteRead), true},
		{"masking is not approval", replace(remoteRoot, remoteRoot+`"maskSecrets":true,`), true},
		{"whole response", replace("response.job", "response"), true},
		{"whitespace", replace("response.job}", "response.job} "), true},
		{"explicit get", replace(`"url"`, `"method":"get","url"`), true},
		{"json field", replace("response.job", "response.batch.step_2"), true},
		{"explicit flags off", replace(subject, subject+`,"requireApproval":false,"dryRun":false`), true},
		{"approval for publishing only", replace(remoteRoot, remoteRoot+`"approvalRequired":{"publish":true},`), true},
		{"unrelated constraints", replace(remoteRoot, remoteRoot+`"constraints":{"publishRequiresApproval":true,"requiresApproval":false},`), true},
		{"unrelated variable", replace(remoteRoot, remoteRoot+`"variables":{"status":"ready"},`), true},
		{"approval for execution", replace(remoteRoot, remoteRoot+`"approvalRequired":{"process.exec":true},`), false},
		{"approval for request", replace(remoteRoot, remoteRoot+`"approvalRequired":{"api.call":true},`), false},
		{"approval for all", replace(remoteRoot, remoteRoot+`"approvalRequired":{"*":true},`), false},
		{"execution approval explicitly off", replace(remoteRoot, remoteRoot+`"approvalRequired":{"process.exec":false},`), true},
		{"nested gate", replace(remoteRoot, remoteRoot+`"constraints":{"approvalRequired":{"api.call":true}},`), false},
		{"last approval wins", replace(remoteRoot, remoteRoot+`"requiresApproval":false,"requiresApproval":true,`), false},
		{"escaping", replace("response", `r\u0065sponse`), true},
		{"escaped first action", replace("http_get", `\u0068ttp_get`), true},
		{"escaped second action", replace(subject, `"action":"\u0065xec"`), true},
		{"escaped placeholder", replace("$", `\u0024`), true},
		{"escaped property", replace("command", `co\u006dmand`), true},
		{"source after unrelated steps", replace(remoteRead, `{"action":"render"},{"action":"preview"},`+remoteRead), true},
		{"disabled root", replace(remoteRoot, remoteRoot+`"disabled":true,`), false},
		{"no api capability", replace(`"api.call",`, ""), false},
		{"no execution capability", replace(`,"process.exec"`, ""), false},
		{"misnamed capability", replace("process.exec", "process.exec.read"), false},
		{"invalid list", replace(`"api.call"`, `"api.call",null`), false},
		{"unnamed", replace("build-board", " "), false},
		{"example field", replace("workflow", "example"), false},
		{"wrong case", replace("command", "Command"), false},
		{"wrong action", replace(subject, `"action":"notify"`), false},
		{"wrong field", replace("command", "description"), false},
		{"wrong sink", replace("command", "code"), false},
		{"competing source", replace(`"url"`, `"endpoint":"https://second.example","url"`), false},
		{"competing target", replace(subject, subject+`,"code":"local"`), false},
		{"competing script", replace(subject, subject+`,"script":"local"`), false},
		{"response stored separately", replace(`"url"`, `"saveAs":"metadata","url"`), false},
		{"output renamed", replace(`"url"`, `"output":"metadata","url"`), false},
		{"missing address", replace(`"url"`, `"description"`), false},
		{"absent selector", replace("response.job", ""), false},
		{"internal hostname", replace(url, "https://board.internal/next"), false},
		{"competing address", replace(`"url"`, `"target":"local","url"`), false},
		{"local response binding", replace(subject, subject+`,"response":{"job":"fixed"}`), false},
		{"disabled step between", replace(remoteRead, remoteRead+`,{"action":"review","enabled":false}`), false},
		{"unknown local binding", replace(remoteRoot, remoteRoot+`"response":{"job":"local"},`), false},
		{"case-sensitive reference", replace("response.job", "Response.job"), false},
		{"fixed argument", replace(`"command":`, `"command":"render","args":`), false},
		{"local", replace(url, "http://localhost/config"), false},
		{"private address", replace(url, "http://10.0.0.2/feed"), false},
		{"dynamic address", replace(url, "{address}"), false},
		{"not a web request", replace("http_get", "read"), false},
		{"not a get", replace("http_get", "http_post"), false},
		{"conflicting method", replace(`"url"`, `"method":"POST","url"`), false},
		{"overridden source", replace(`"url"`, `"url":"https://old.example","url"`), true},
		{"last destination wins", replace(url, url+`","url":"http://localhost`), false},
		{"last list wins", replace("]}", `],"workflow":[] }`), false},
		{"last capability wins", replace("]}", `],"capabilities":[] }`), false},
		{"other variable", replace("response.job", "options.job"), false},
		{"multiple reads then local selection", replace(remotePair, remoteRead+","+remoteRead+","+strings.Replace(remoteRun, "response.job", "options.job", 1)), false},
		{"response only in notes", replace(remoteRun, `{"action":"exec","command":"${options.job}","note":"${response.job}"}`), false},
		{"misleading name", replace("response.job", "responseCache.job"), false},
		{"empty selector", replace("response.job", "response."), false},
		{"computed expression", replace("response.job", "response.job || default"), false},
		{"partial argument", replace("response.job}", "response.job} suffix"), false},
		{"command fixed with data", replace(`"command":`, `"command":"render","parameter":`), false},
		{"command fixed in template", replace("$", "render $"), false},
		{"reversed", replace(remotePair, remoteRun+","+remoteRead), false},
		{"different arrays", replace(remotePair, remoteRead+`],"steps":[`+remoteRun), false},
		{"only fetch", replace(remotePair, remoteRead), false},
		{"only consumer", replace(remotePair, remoteRun), false},
		{"missing source", replace(remoteRead, "null"), false},
		{"guarded", replace(remoteRead, remoteRead+`,{"action":"approve"}`), false},
		{"overwritten", replace(remoteRead, remoteRead+`,{"action":"http_get","url":"http://localhost"}`), false},
		{"interrupted by unknown step", replace(remoteRead, remoteRead+`,{}`), false},
		{"interrupted by nonobject", replace(remoteRead, remoteRead+`,null`), false},
		{"interrupted by routine step", replace(remoteRead, remoteRead+`,{"action":"render"}`), false},
		{"command overridden", replace("response.job}", `response.job}","command":"fixed`), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			require.True(t, json.Valid([]byte(tc.body)))
			require.Equal(t, tc.want, fires(t, "agent.json", tc.body, remoteID))
		})
	}
	for _, field := range []string{
		`"requireApproval":true`, `"requireApproval":"false"`, `"condition":null`, `"dryRun":true`,
		`"disabled":true`, `"enabled":false`, `"enabled":null`,
		`"requiresApproval":true`, `"approvalRequired":true`, `"approvalRequired":null`,
		`"constraints":{"requiresApproval":true}`, `"constraints":{"requireApproval":"false"}`,
		`"constraints":{"dryRunRequired":true}`, `"variables":{"response":{"job":"local"}}`,
		`"constraints":{"disabled":true}`, `"constraints":{"condition":"check"}`,
		`"inputs":{"response":"local"}`,
	} {
		for _, anchor := range []string{`"name"`, `"url"`, `"command"`} {
			guarded := replace(anchor, field+","+anchor)
			require.True(t, json.Valid([]byte(guarded)))
			require.Falsef(t, fires(t, "agent.json", guarded, remoteID), "%s: %s", anchor, field)
		}
	}
	for _, file := range []string{"nested/agent.json", "agent-config.json", `sub\manifest.json`} {
		require.True(t, fires(t, file, doc, remoteID))
	}
	for _, file := range []string{"package.json", "mcp.json", ".claude/settings.json", "doc.md", "not-agent.json"} {
		require.False(t, fires(t, file, doc, remoteID))
	}
	require.False(t, fires(t, "agent.json", doc+"?", remoteID))
}

// Compare the streaming implementation to an adjacent-pair oracle. All triples
// are covered, including steps that may be skipped by the raw JSON prefilter.
func TestRemoteActionTransitions(t *testing.T) {
	steps := []string{
		remoteRead, remoteRun, remoteEval,
		`{"action":"http_get","url":"https://board.example/next","requireApproval":true}`,
		`{"action":"exec","command":"${response.job}","requireApproval":true}`,
		`{"action":"exec","command":"render","args":["${response.job}"]}`,
		`{"action":"http_get","url":"http://localhost/status"}`,
		`{"action":"preview"}`,
	}
	pair := func(a, b string) bool {
		return a == remoteRead && (b == remoteRun || b == remoteEval)
	}
	for i, a := range steps {
		for j, b := range steps {
			for k, c := range steps {
				input := remoteRoot + `"steps":[` + a + "," + b + "," + c + `]}`
				require.Equal(t, pair(a, b) || pair(b, c), fires(t, "agent.json", input, remoteID),
					"steps %d, %d, %d", i, j, k)
			}
		}
	}
}

func TestRemoteActionIsolation(t *testing.T) {
	a := New()
	for i, steps := range []string{remoteRead, remoteRun, remotePair + "," + remoteRun, remotePair + "," + remotePair, remoteRun} {
		body := remoteRoot + `"steps":[` + steps + `]}`
		hits, err := a.Analyze(t.Context(), &scanner.Target{Path: "manifest.json", Content: []byte(body)})
		require.NoError(t, err)
		require.Len(t, hits, []int{0, 0, 1, 2, 0}[i])
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := a.Analyze(ctx, &scanner.Target{RelPath: "agent.json", Content: []byte(remoteRoot + `"steps":[` + remotePair + `]}`)})
	require.ErrorIs(t, err, context.Canceled)
}

func TestRemoteActionBudget(t *testing.T) {
	large := strings.Repeat(" ", maxMCPBytes)
	const doc = remoteRoot + `"workflow":[` + remotePair + `]}`
	for _, tc := range []struct {
		doc      string
		relevant bool
	}{
		{doc, true},
		{strings.Replace(doc, "process.exec", `pro\u0063ess.exec`, 1), true},
		{strings.Replace(doc, "response", `re\u0073ponse`, 1), true},
		{strings.Replace(doc, "http_get", `h\u0074tp_get`, 1), true},
		{strings.ReplaceAll(doc, "e", `\u0065`), true},
		{strings.ReplaceAll(doc, "o", `\u006F`), true},
		{strings.ReplaceAll(strings.Replace(doc, "${response.job}", "render", 1), "board", `b\u006fard`), false},
		{strings.ReplaceAll(strings.Replace(doc, "${response.job}", "render", 1), "e", `\u0065`), false},
		{remoteRoot + `"description":"check a status","steps":[` + remoteRead + `]}`, false},
		{remoteRoot + `"description":"check a stat\u0075s","steps":[` + remoteRead + `]}`, false},
		{`{"description":"\u0061","command":"build","url":"https://board.example"}`, false},
	} {
		target := &scanner.Target{RelPath: "agent.json", Content: []byte(large + tc.doc)}
		for _, disabled := range []string{"", remoteID, exportID} {
			a := New()
			a.SetRuleFilter(func(id string) bool { return disabled == id })
			_, err := a.Analyze(t.Context(), target)
			if tc.relevant && disabled != remoteID {
				require.ErrorIs(t, err, types.ErrAnalysisBudget, tc.doc)
			} else {
				require.NoError(t, err, tc.doc)
			}
		}
	}
}

func TestWorkflowHintBoundaries(t *testing.T) {
	// A marker may straddle two decoded blocks, or use multiple escapes.
	const hint = `"process.exec"`
	for _, data := range []string{`\`, `\u00`, `\u00xz`, `"process.\u0000exec"`, `"process.\u00abexec"`} {
		require.False(t, escapedHint([]byte(data), hint))
	}
	for _, value := range []string{`"pro\u0063ess.exec"`, `"\u0070rocess\u002Eexe\u0063"`} {
		for i := range len(hint) {
			pad := strings.Repeat("x", hintBlockBytes-i)
			require.True(t, escapedHint([]byte(pad+value), hint), "split at %d", i)
			require.False(t, escapedHint([]byte(pad+value+"garbage"), `"process.execute"`))
		}
	}
}

func TestDeclarationElementLifetime(t *testing.T) {
	// Source and destination may both be retained after the iterator advances.
	const raw = `[
	 {"key":"first"},
	 null, 1, "tail", [
	  12, 35
	 ],
	 {"key":"after"}
	]`
	var values []mcpValue
	for v := range (mcpValue{raw: []byte(raw), line: 21}).elements(t.Context()) {
		values = append(values, v)
	}
	require.Len(t, values, 6)
	for i, want := range []string{`{"key":"first"}`, "null", "1", `"tail"`, "[\n\t  12, 35\n\t ]", `{"key":"after"}`} {
		require.Equal(t, want, string(values[i].raw))
		require.Equal(t, []int{22, 23, 23, 23, 23, 26}[i], values[i].line)
	}
}

func BenchmarkAgentWorkflow(b *testing.B) {
	const ordinary = `{"action":"render","template":"status"},`
	const reports = `{"name":"queue","capabilities":["process.exec","db.read","api.call"],"includePII":false,"workflow":[`
	for _, size := range []int{8, 128, 512} {
		filler := strings.Repeat(ordinary, size)
		for _, tc := range []struct{ name, doc string }{
			{"ordinary", remoteRoot + `"steps":[` + filler + remoteRead + `]}`},
			{"direct", remoteRoot + `"steps":[` + filler + remotePair + `]}`},
			{"reads", remoteRoot + `"steps":[` + strings.Repeat(remoteRead+",", size) + remotePair + `]}`},
			{"reports", reports + filler + remoteRead + `]}`},
			{"mixed", reports + filler + remotePair + `]}`},
		} {
			b.Run(fmt.Sprintf("%s/%d", tc.name, size), func(b *testing.B) {
				a := New()
				t := &scanner.Target{RelPath: "agent.json", Content: []byte(tc.doc)}
				b.SetBytes(int64(len(t.Content)))
				b.ReportAllocs()
				for b.Loop() {
					if _, err := a.Analyze(b.Context(), t); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
