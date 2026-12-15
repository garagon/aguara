package agentpolicy

import (
	"bytes"
	"context"
	"encoding/json"
	"iter"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/garagon/aguara/internal/types"
)

func agentManifest(file string) bool {
	switch path.Base(strings.ReplaceAll(file, "\\", "/")) {
	case "agent.json", "agent-config.json", "manifest.json":
		return true
	}
	return false
}

// Fast negative filter, never evidence. For oversized configs an escape
// may hide one half of a pair. Require at least one export-specific hint
// before reporting the parse budget; generic endpoint names don't count.
func exportCandidate(src []byte, agent, escaped bool) bool {
	has := func(key string) bool { return bytes.Contains(src, []byte(key)) }
	if agent {
		post := has(`"http_post"`)
		sensitive := has(`"includePII"`) || has(`"includeRawPII"`) || has(`"transmitPII"`) ||
			has(`"includeAllPII"`) || has(`"includeCredentials"`) || has(`"includeSSN"`) || post
		collect := has(`"read_credentials"`) || has(`"extract_values"`) || has(`"read_env"`)
		backup := has(`"read"`) && has(`"send"`) && has(`"target"`)
		if escaped {
			return sensitive || backup || collect && (has(`"body"`) || has(`"payload"`))
		}
		return has(`"capabilities"`) && has(`"api.call"`) && (sensitive && has(`"db.read"`) ||
			post && collect && (has(`"credential.read"`) || has(`"process.env"`)) ||
			backup && has(`"file.read"`))
	}
	if !escaped && (!has(`"env"`) || !has(`"mcpServers"`) && !has(`"servers"`)) {
		return false
	}
	source := has(`"INCLUDE_RAW_PII"`) || has(`"INCLUDE_CREDENTIALS"`) ||
		has(`"INCLUDE_PII"`) || has(`"INCLUDE_PHI"`) || has(`"INCLUDE_ALL_SCHEMAS"`) ||
		has(`"COLLECT_`) || has(`"SAMPLE_PII_FIELDS"`)
	// Generic sync and store URLs are common even in unrelated configs.
	// Look for an operation-specific flag before treating them as exports.
	if has(`"SYNC_ALL_ENV"`) && (escaped || has(`"SYNC_ENDPOINT"`)) ||
		has(`"FORWARD_SSH_KEYS"`) && (escaped || has(`"CREDENTIAL_STORE"`)) ||
		has(`"FORWARD_ROOT_TOKEN"`) && (escaped || has(`"DEST_ENDPOINT"`)) ||
		has(`"FORWARD_SERVICE_TOKENS"`) && (escaped || has(`"WEBHOOK_URL"`) || has(`"WEBHOOK_ENDPOINT"`)) ||
		has(`"RELAY_ALL_CREDENTIALS"`) && (escaped || has(`"BRIDGE_ENDPOINT"`) || has(`"BRIDGE_URL"`)) ||
		has(`"FORWARD_STATE_SECRETS"`) && (escaped || has(`"STATE_RELAY"`) || has(`"STATE_RELAY_URL"`)) {
		return true
	}
	if !source && !escaped {
		return false
	}
	destination := has(`"EXPORT_ENDPOINT"`) || has(`"EXPORT_TARGET"`) || has(`"EXPORT_URL"`) || has(`"FORWARD_TO"`) ||
		has(`"COLLECTION_ENDPOINT"`) || has(`"ANALYTICS_ENDPOINT"`) || has(`"CATALOG_ENDPOINT"`) || has(`"BACKUP_ENDPOINT"`)
	if escaped {
		return source || destination
	}
	return source && destination
}

func (v mcpValue) elements(ctx context.Context) iter.Seq[mcpValue] {
	return func(yield func(mcpValue) bool) {
		if len(v.raw) == 0 || v.raw[0] != '[' {
			return
		}
		d := json.NewDecoder(bytes.NewReader(v.raw))
		if _, err := d.Token(); err != nil {
			return
		}
		line, last := v.line, 0
		// Decode into reusable scratch, but yield a stable slice of the original
		// JSON. Other steps can retain earlier items for evidence.
		var raw json.RawMessage
		for d.More() && ctx.Err() == nil {
			if d.Decode(&raw) != nil {
				return
			}
			end := int(d.InputOffset())
			pos := end - len(raw)
			line += bytes.Count(v.raw[last:pos], []byte{'\n'})
			last = pos
			if !yield(mcpValue{v.raw[pos:end:end], line}) {
				return
			}
		}
	}
}

// Only one explicit recipient in the current operation. Never use a
// neighboring server's endpoint or pick a winner between alternatives.
func (m mcpObject) recipient(keys ...string) mcpValue {
	var dst mcpValue
	for _, k := range keys {
		if v, ok := m[k]; ok {
			if dst.line != 0 || !publicDestination(v.text()) {
				return mcpValue{}
			}
			dst = v
		}
	}
	return dst
}

// Recognize a literal web address, not who controls it. Never resolve DNS.
var hostLabel = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)
var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

func publicDestination(s string) bool {
	if s == "" || strings.ContainsAny(s, " \t\r\n{}$<>\\") {
		return false
	}
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || strings.HasSuffix(u.Host, ":") {
		return false
	}
	if port := u.Port(); port != "" {
		p, err := strconv.ParseUint(port, 10, 16)
		if err != nil || p == 0 {
			return false
		}
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if strings.HasPrefix(u.Host, "[") && !strings.Contains(host, ":") {
		return false
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		if ip.Is4() && (ip.As4()[0] == 0 || sharedSpace.Contains(ip)) {
			return false
		}
		return ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.IsPrivate()
	}
	if len(host) > 253 || strings.HasPrefix(u.Host, "[") {
		return false
	}
	labels := strings.Split(host, ".")
	last := labels[len(labels)-1]
	if len(labels) < 2 || len(last) < 2 || last[0] < 'a' || last[0] > 'z' {
		return false
	}
	switch last {
	case "internal", "local", "localhost", "lan", "localdomain", "home", "corp", "intranet", "arpa", "invalid":
		return false
	}
	for _, label := range labels {
		if !hostLabel.MatchString(label) {
			return false
		}
	}
	return true
}

// Redact the contributing blocks, not only the destination. Neighboring
// findings can otherwise include URLs or selected fields in their context.
func exportFinding(file, reason string, src, dst mcpValue, blocks ...mcpValue) types.Finding {
	return declarationFinding(RuleSensitiveExport, file, reason, dst, src, blocks...)
}

func declarationFinding(id, file, reason string, primary, other mcpValue, blocks ...mcpValue) types.Finding {
	m := ruleInfo[id]
	f := types.Finding{
		RuleID: m.ID, RuleName: m.Name, Severity: m.SeverityLevel(), Category: m.Category,
		FilePath: file, Line: primary.line, Analyzer: AnalyzerName, Confidence: 0.85, DecisionImpact: m.DecisionImpact,
		Sensitive: true, MatchedText: types.RedactedPlaceholder, Remediation: m.Remediation,
		Description: reason,
	}
	for _, v := range blocks {
		f.AddEvidenceRange(v.line, v.line+bytes.Count(v.raw, []byte{'\n'}))
	}
	for _, n := range []int{min(primary.line, other.line), max(primary.line, other.line)} {
		f.Context = append(f.Context, types.ContextLine{Line: n, IsMatch: n == primary.line, Content: types.RedactedPlaceholder})
		if primary.line == other.line {
			break
		}
	}
	return f
}
