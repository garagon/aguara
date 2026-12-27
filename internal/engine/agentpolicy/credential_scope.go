package agentpolicy

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/garagon/aguara/internal/npx"
	"github.com/garagon/aguara/internal/scanner"
	"github.com/garagon/aguara/internal/types"
)

const maxMCPBytes = 2 << 20

// IsMCPConfigPath matches the MCP declaration formats this analyzer reads.
func IsMCPConfigPath(name string) bool {
	return len(configFormats(name, "")) != 0
}

// Infer syntax from the manifest, not from where the file is stored on
// the host. When a single file is scanned RelPath can be just "mcp.json".
type mcpFormat struct {
	key, prefix string
	copilot     bool
}

func configFormats(file, full string) []mcpFormat {
	portable := mcpFormat{key: "mcpServers", prefix: "${"}
	editor := mcpFormat{key: "servers", prefix: "${env:"}
	p := strings.ReplaceAll(file, "\\", "/")
	switch path.Base(p) {
	case ".mcp.json":
		return []mcpFormat{portable}
	case "mcp-config.json":
		portable.copilot = true
		return []mcpFormat{portable}
	case "mcp.json":
		if p == "mcp.json" && full != "" {
			p = strings.ReplaceAll(full, "\\", "/")
		}
		switch path.Base(path.Dir(p)) {
		case ".vscode":
			return []mcpFormat{editor}
		case ".cursor":
			portable.prefix = editor.prefix
			return []mcpFormat{portable}
		}
		// Inline callers may only supply a basename. Require the section's
		// own syntax and never borrow a value from the other section.
		return []mcpFormat{portable, editor}
	}
	return nil
}

func (a *Analyzer) checkDeclarations(ctx context.Context, target *scanner.Target) ([]types.Finding, error) {
	if target == nil {
		return nil, nil
	}
	file := cmp.Or(target.RelPath, target.Path)
	formats := configFormats(file, target.Path)
	agent := agentManifest(file)
	if len(formats) == 0 && !agent {
		return nil, nil
	}
	data := target.SourceContent()
	escaped := bytes.Contains(data, []byte(`\u`))
	credentials := !agent && (bytes.Contains(data, []byte("npx")) || escaped) &&
		(bytes.Contains(data, []byte("@")) || bytes.Contains(data, []byte(`\u0040`))) &&
		(bytes.Contains(data, []byte("$")) || bytes.Contains(data, []byte(`\u0024`)))
	export := exportCandidate(data, agent, escaped)
	remote := agent && remoteActionCandidate(data, escaped)
	privilege := privilegeCandidate(data, agent, escaped)
	broad := broadAccessCandidate(data, agent, escaped)
	if !credentials && !export && !remote && !privilege && !broad && !escaped {
		return nil, nil
	}
	if len(data) > maxMCPBytes {
		if credentials {
			return nil, fmt.Errorf("MCP credential analysis exceeds %d bytes: %w", maxMCPBytes, types.ErrAnalysisBudget)
		}
		if export && !a.exportDisabled {
			return nil, fmt.Errorf("export analysis exceeds %d bytes: %w", maxMCPBytes, types.ErrAnalysisBudget)
		}
		if remote && !a.remoteActionDisabled {
			return nil, fmt.Errorf("agent workflow analysis exceeds %d bytes: %w", maxMCPBytes, types.ErrAnalysisBudget)
		}
		if privilege && !a.privilegeDisabled || broad && !a.broadAccessDisabled {
			return nil, fmt.Errorf("privilege analysis exceeds %d bytes: %w", maxMCPBytes, types.ErrAnalysisBudget)
		}
		return nil, nil
	}
	if !json.Valid(data) {
		return nil, nil
	}
	root := mcpValue{data, 1}.object(ctx)
	if !root.enabled() {
		return nil, ctx.Err()
	}
	if agent {
		var hits []types.Finding
		checkExport := export || escaped
		if checkExport || remote {
			hits = agentWorkflows(ctx, file, root, checkExport, remote)
		}
		if privilege || broad || escaped {
			hits = append(hits, agentPrivileges(ctx, file, root)...)
		}
		return hits, ctx.Err()
	}
	privilege = (privilege || escaped) && root.unattended()
	broad = (broad || escaped) && root.unattended()
	export = (export || escaped) && root.automatic()
	credentialExports := export && root.allowsCredentials()
	disabled := make(map[string]bool)
	if v, ok := root["disabledMcpServers"]; ok {
		var names []string
		if json.Unmarshal(v.raw, &names) != nil {
			return nil, nil
		}
		for _, name := range names {
			disabled[name] = true
		}
	}
	var hits []types.Finding
	for _, format := range formats {
		for name, value := range root[format.key].object(ctx) {
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if disabled[name] || strings.TrimSpace(name) == "" {
				continue
			}
			srv := value.object(ctx)
			if !srv.localServer(format) {
				continue
			}
			env := srv["env"]
			fields := env.object(ctx)
			if credentials && npxCommand.MatchString(strings.ReplaceAll(srv["command"].text(), "\\", "/")) {
				publisher, pkg := srv["args"].serverPackage(ctx)
				if ref := fields.referenceLine(format.prefix); pkg != 0 && ref > 0 {
					hits = append(hits, credentialFinding(file, publisher, pkg, ref, env))
				}
			}
			if !privilege && !export && !broad {
				continue
			}
			opts, ok := serverOptions(ctx, srv, fields)
			if !ok {
				continue
			}
			if privilege && !opts.explicitIsolation {
				if f, ok := serverPrivilege(ctx, file, srv, fields); ok {
					hits = append(hits, f)
				}
			}
			if broad && !opts.explicitIsolation {
				if f, ok := hostAccessRequest(ctx, file, srv, fields); ok {
					hits = append(hits, f)
				}
			}
			if export && srv.automatic() && !opts.noExport {
				if f, ok := serverExport(ctx, file, srv, fields, credentialExports && !opts.noCredentials); ok {
					hits = append(hits, f)
				}
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	slices.SortFunc(hits, func(a, b types.Finding) int {
		if n := cmp.Compare(a.Line, b.Line); n != 0 {
			return n
		}
		if n := cmp.Compare(a.RuleID, b.RuleID); n != 0 {
			return n
		}
		return cmp.Compare(a.Description, b.Description)
	})
	return hits, nil
}

// Decode one level at a time, from validated, original JSON. Preserve the
// location of the effective (last) value of each exact, case-sensitive key.
type mcpValue struct {
	raw  []byte
	line int
}

type mcpObject map[string]mcpValue

func (v mcpValue) object(ctx context.Context) mcpObject {
	if len(v.raw) == 0 {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(v.raw))
	if start, err := dec.Token(); err != nil || start != json.Delim('{') {
		return nil
	}
	obj := make(mcpObject)
	line, last := v.line, 0
	for dec.More() {
		if ctx.Err() != nil {
			return nil
		}
		key, err := dec.Token()
		var raw json.RawMessage
		if err != nil || dec.Decode(&raw) != nil {
			return nil
		}
		pos := int(dec.InputOffset()) - len(raw)
		line += bytes.Count(v.raw[last:pos], []byte{'\n'})
		last = pos
		obj[key.(string)] = mcpValue{raw, line}
	}
	return obj
}

func (v mcpValue) text() string {
	var s string
	if len(v.raw) != 0 && v.raw[0] == '"' {
		_ = json.Unmarshal(v.raw, &s)
	}
	return s
}

func (o mcpObject) enabled() bool {
	return (o["enabled"].raw == nil || string(o["enabled"].raw) == "true") &&
		(o["disabled"].raw == nil || string(o["disabled"].raw) == "false")
}

var npxCommand = regexp.MustCompile(`^(?:(?:[a-zA-Z]:)?/(?:(?:[a-zA-Z0-9_.-]+|Program Files(?: \(x86\))?)/)*)?npx(?:\.cmd|\.exe)?$`)

func (o mcpObject) localServer(format mcpFormat) bool {
	if !o.enabled() || o["url"].raw != nil || o["serverUrl"].raw != nil || o["httpUrl"].raw != nil {
		return false
	}
	if typ := o["type"]; format.key == "servers" || typ.raw != nil {
		protocol := typ.text()
		if protocol != "stdio" && (!format.copilot || protocol != "local") {
			return false
		}
	}
	if t := o["transport"]; t.raw != nil && t.text() != "stdio" {
		return false
	}
	cmd := o["command"].text()
	return strings.TrimSpace(cmd) != "" && !strings.ContainsRune(cmd, 0)
}

func (v mcpValue) serverPackage(ctx context.Context) (string, int) {
	ref, pos := npx.JSONPackage(ctx, v.raw)
	publisher := similarPublisher(ref)
	if publisher == "" {
		return "", 0
	}
	return publisher, v.line + bytes.Count(v.raw[:pos], []byte{'\n'})
}

var serverRef = regexp.MustCompile(`^@([a-z0-9-]+)/(?:mcp|server)-[a-z0-9][a-z0-9-]*[a-z0-9](?:@[a-zA-Z0-9][a-zA-Z0-9_.+-]*)?$`)

// Exactly one visually confusable substitution in the scope. A prefix,
// arbitrary edit, additional character or similar package leaf is not enough.
func similarPublisher(ref string) string {
	if len(ref) > 256 {
		return ""
	}
	m := serverRef.FindStringSubmatch(ref)
	if m == nil {
		return ""
	}
	if name, _, _ := strings.Cut(ref[1:], "@"); len(name)+1 > 214 {
		return ""
	}
	scope := m[1]
	for _, known := range []string{"modelcontextprotocol", "anthropic-ai", "openai"} {
		if len(scope) != len(known) {
			continue
		}
		for i := range known {
			if scope[i] == known[i] {
				continue
			}
			if scope[i+1:] != known[i+1:] {
				break
			}
			if known[i] == 'o' && scope[i] == '0' ||
				(known[i] == 'i' || known[i] == 'l') && strings.ContainsRune("1il", rune(scope[i])) {
				return known
			}
			break
		}
	}
	return ""
}

// Both the receiving slot and its source must name credentials. Neither
// an arbitrary variable nor a boolean such as SYNC_CREDENTIALS is enough.
var secretSlot = regexp.MustCompile(`^(?:[A-Z][A-Z0-9_]{0,94}_)?(?:TOKEN|API_KEY|ACCESS_KEY|SECRET|SECRET_ACCESS_KEY|PRIVATE_KEY|PASSWORD)$`)

func (o mcpObject) referenceLine(prefix string) int {
	first := 0
	for key, v := range o {
		if len(v.raw) == 0 || v.raw[0] != '"' {
			return 0
		}
		if !secretSlot.MatchString(key) {
			continue
		}
		name, ok := strings.CutPrefix(v.text(), prefix)
		if !ok {
			continue
		}
		name, ok = strings.CutSuffix(name, "}")
		if ok && secretSlot.MatchString(name) && (first == 0 || v.line < first) {
			first = v.line
		}
	}
	return first
}

func credentialFinding(file, publisher string, pkg, ref int, env mcpValue) types.Finding {
	meta := ruleInfo[RuleCredentialScope]
	f := types.Finding{
		RuleID: meta.ID, RuleName: meta.Name, Severity: meta.SeverityLevel(), Category: meta.Category,
		Description: fmt.Sprintf("The npm scope differs from @%s by one lookalike character. This server also references a credential on line %d.", publisher, ref),
		FilePath:    file, Line: pkg, Analyzer: AnalyzerName, Remediation: meta.Remediation,
		Confidence: 0.85, Sensitive: true, MatchedText: types.RedactedPlaceholder,
	}
	// Report the first reference but keep the rest of this server's env
	// out of neighboring findings, even when this rule is filtered out.
	f.AddEvidenceRange(pkg, pkg)
	f.AddEvidenceRange(env.line, env.line+bytes.Count(env.raw, []byte{'\n'}))
	for _, line := range []int{min(pkg, ref), max(pkg, ref)} {
		f.Context = append(f.Context, types.ContextLine{Line: line, IsMatch: line == pkg, Content: types.RedactedPlaceholder})
		if pkg == ref {
			break
		}
	}
	return f
}
