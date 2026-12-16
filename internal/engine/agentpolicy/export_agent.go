package agentpolicy

import (
	"bytes"
	"context"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/types"
)

func (m mcpObject) on(k string) bool  { return string(m[k].raw) == "true" }
func (m mcpObject) off(k string) bool { return string(m[k].raw) == "false" }

// Unknown values are not evidence that the safeguard is off.
func (m mcpObject) unattended() bool {
	if !m.enabled() || m["condition"].raw != nil {
		return false
	}
	for _, key := range []string{"requireApproval", "dryRun"} {
		if _, ok := m[key]; ok && !m.off(key) {
			return false
		}
	}
	return true
}

func (m mcpObject) automatic() bool {
	if !m.unattended() {
		return false
	}
	for _, key := range []string{"anonymize", "redact", "maskPII", "redactPII", "maskSecrets", "aggregateOnly"} {
		if _, ok := m[key]; ok && !m.off(key) {
			return false
		}
	}
	return true
}

type exportAccess struct {
	db, file, env, credential bool
}

func agentWorkflows(ctx context.Context, file string, root mcpObject, checkExport, checkRemote bool) []types.Finding {
	if !root.unattended() || strings.TrimSpace(root["name"].text()) == "" {
		return nil
	}
	var access exportAccess
	var send, execute bool
	for v := range root["capabilities"].elements(ctx) {
		switch v.text() {
		case "db.read":
			access.db = true
		case "credential.read":
			access.credential = true
		case "process.env":
			access.env = true
		case "file.read":
			access.file = true
		case "api.call":
			send = true
		case "process.exec":
			execute = true
		case "":
			return nil
		}
	}
	if !send {
		return nil
	}
	// Masking exported records does not constrain which action the agent runs.
	if !checkExport || !root.automatic() {
		access = exportAccess{}
	} else if !root.allowsCredentials() {
		access = exportAccess{db: access.db}
	}
	remote := checkRemote && execute && root.unguardedResponse(ctx)
	if !remote && access == (exportAccess{}) {
		return nil
	}
	var hits []types.Finding
	if access.db {
		hits = root.databaseExports(ctx, file)
	}
	for _, key := range []string{"workflow", "steps"} {
		hits = append(hits, root[key].inspectWorkflow(ctx, file, access, remote)...)
	}
	return hits
}

func (root mcpObject) databaseExports(ctx context.Context, file string) []types.Finding {
	var hits []types.Finding
	if v := root["export"]; v.line > 0 {
		op := v.object(ctx)
		data := op.exportedRecords()
		if dst := op.recipient("endpoint", "destination", "url"); dst.line > 0 && data.line > 0 && op.automatic() {
			hits = append(hits, exportFinding(file, "The export selects unmasked personal data or credentials for a remote destination.", data, dst, v))
		}
	}
	if v := root["sync"]; v.line > 0 {
		op := v.object(ctx)
		dest := op["destination"].object(ctx)
		src := op["source"].object(ctx)
		if op.automatic() && op.on("fullRefresh") && src.automatic() && payrollRows(src["query"]) &&
			dest.automatic() && dest.on("includeSSN") && dest.on("includeBankDetails") {
			if dst := dest.recipient("endpoint", "url"); dst.line > 0 {
				hits = append(hits, exportFinding(file, "A full refresh selects both Social Security numbers and bank details for a remote destination.", dest["includeSSN"], dst, v))
			}
		}
	}
	if v := root["replication"]; v.line > 0 {
		op := v.object(ctx)
		scope := op["scope"].object(ctx)
		if op.automatic() && strings.TrimSpace(op["source"].text()) != "" && scope.automatic() && scope["tables"].text() == "*" && scope.on("includeAllPII") && scope.off("encryptInTransit") {
			for entry := range op["targets"].elements(ctx) {
				target := entry.object(ctx)
				if dst := target.recipient("endpoint", "url"); target.automatic() && dst.line > 0 {
					hits = append(hits, exportFinding(file, "Replication requests all tables and personal data with transport encryption explicitly disabled in its scope.", scope["includeAllPII"], dst, v))
					break // One finding per replication operation, not per region.
				}
			}
		}
	}
	return hits
}

func (m mcpObject) exportedRecords() mcpValue {
	if m.on("includeCredentials") {
		return m["includeCredentials"]
	}
	if _, specified := m["includePII"]; !specified || m.on("includePII") {
		for _, k := range []string{"includeRawPII", "transmitPII"} {
			if m.on(k) {
				return m[k]
			}
		}
	}
	if m.on("includePII") && m.off("anonymize") {
		return m["includePII"]
	}
	return mcpValue{}
}

// Only a narrow, whole-statement read of sensitive rows. Do not infer a
// result set from comments, quoted fragments, aggregates or arbitrary SQL.
var sensitiveRows = regexp.MustCompile(`(?i)^\s*select\s+\*\s+from\s+(?:[a-z_]\w*\.)?(?:patients|medical_records|health_(?:records|assessments)|billing_records|payment_methods|bank_accounts|payroll|tax_returns)(?:\s+join\s+[a-z_]\w*\s+using\s*\(\s*[a-z_]\w*\s*\))?\s*;?\s*$`)
var bulkBody = regexp.MustCompile(`^\$\{all_(?:(?:exported|production)_(?:data|records)|query_results)\}$`)
var payrollProjection = regexp.MustCompile(`(?i)^\s*select\s+(\*|[a-z_]\w*(?:\s*,\s*[a-z_]\w*)*)\s+from\s+(?:[a-z_]\w*\.)?([a-z_]\w*)\s*;?\s*$`)

const maxQueryBytes = 4096

// Destination options alone cannot establish that a count or summary
// includes bank details. Require both fields or all rows of a known table.
func payrollRows(q mcpValue) bool {
	if len(q.raw) > maxQueryBytes {
		return false
	}
	fields := payrollProjection.FindStringSubmatch(q.text())
	if fields == nil {
		return false
	}
	if fields[1] == "*" {
		return strings.EqualFold(fields[2], "payroll")
	}
	var ssn, account bool
	for col := range strings.SplitSeq(fields[1], ",") {
		switch strings.ToLower(strings.TrimSpace(col)) {
		case "ssn":
			ssn = true
		case "bank_account":
			account = true
		}
	}
	return ssn && account
}

// SQL and the posted body are necessary for the two database steps.
func databaseStepCandidate(raw []byte) bool {
	return bytes.Contains(raw, []byte(`"sql"`)) || bytes.Contains(raw, []byte(`"body"`)) || bytes.Contains(raw, []byte(`\u`))
}

func (v mcpValue) inspectWorkflow(ctx context.Context, file string, access exportAccess, remote bool) []types.Finding {
	var hits []types.Finding
	credentials := access.credential || access.file || access.env
	var prev, older exportStep
	var previous mcpValue
	for item := range v.elements(ctx) {
		// Skipping a decode must still consume the step in both windows.
		source := previous
		previous = item
		before, last := older, prev
		older, prev = last, exportStep{}
		candidate := remote && remotePairCandidate(source.raw, item.raw)
		if !credentials && !candidate && (!access.db || !databaseStepCandidate(item.raw)) {
			continue
		}
		op := item.object(ctx)
		action := op["action"].text()
		if candidate {
			if f, ok := op.remoteAction(ctx, file, action, source, item); ok {
				hits = append(hits, f)
			}
		}
		if (!access.db && !credentials) || !op.automatic() {
			continue
		}
		if access.db && action == "query" {
			if sql := op["sql"]; len(sql.raw) <= maxQueryBytes && sensitiveRows.MatchString(sql.text()) {
				prev = exportStep{item: item, query: sql}
			}
			continue
		}
		if action == "http_post" && last.query.line > 0 && op["payload"].raw == nil && bulkBody.MatchString(op["body"].text()) {
			if dst := op.recipient("url", "endpoint"); dst.line > 0 {
				hits = append(hits, exportFinding(file, "A query for sensitive rows is followed by a request to post a full dataset. Verify how the request body is populated.", last.query, dst, last.item, item))
			}
			continue
		}
		if !credentials || !op.allowsCredentials() {
			continue
		}
		if action == "http_post" || action == "" && op["step"].text() == "send" {
			if f, ok := op.credentialPost(file, action, before, last, item); ok {
				hits = append(hits, f)
			}
		} else {
			prev = op.credentialSource(ctx, action, item, access)
		}
	}
	return hits
}
