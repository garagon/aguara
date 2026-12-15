package agentpolicy

import (
	"bytes"
	"context"
	"strings"

	"github.com/garagon/aguara/internal/types"
)

func broadAccessCandidate(data []byte, agent, escaped bool) bool {
	has := func(key string) bool { return bytes.Contains(data, []byte(key)) }
	if agent {
		return has(`"allowEscalation"`) && (escaped || has(`"tools"`) && has(`"scopes"`) && has(`"capabilities"`))
	}
	return has(`"privileged"`) && (escaped || has(`"security"`) && has(`"capabilities"`) &&
		(has(`"hostNetwork"`) || has(`"hostPID"`)))
}

func (v mcpValue) onlyWildcard(ctx context.Context) bool {
	found := false
	for item := range v.elements(ctx) {
		if found || item.text() != "*" {
			return false
		}
		found = true
	}
	return found && ctx.Err() == nil
}

// These are application-specific declarations, not MCP protocol grants.
// Pair a namespace with the operation it enables on the same local server.
func hostAccessRequest(ctx context.Context, file string, srv, env mcpObject) (types.Finding, bool) {
	block := srv["security"]
	s := block.object(ctx)
	if !s.on("privileged") || !s.unattended() || isolationRequested(srv, s) ||
		env["SANDBOX"].raw != nil && env["SANDBOX"].text() != "false" ||
		env["RUN_AS_ROOT"].raw != nil && env["RUN_AS_ROOT"].text() != "true" {
		return types.Finding{}, false
	}
	var trace, network bool
	for capability := range s["capabilities"].elements(ctx) {
		switch capability.text() {
		case "SYS_PTRACE":
			trace = true
		case "NET_ADMIN":
			network = true
		case "":
			return types.Finding{}, false
		}
	}
	switch {
	case trace && s.on("hostPID"):
		const reason = "The server declares privileged mode, host process visibility and process tracing. Verify whether the launcher honors these settings."
		return accessFinding(RuleBroadAccess, file, reason, s["privileged"], s["hostPID"], block, srv["args"], srv["env"]), true
	case network && s.on("hostNetwork"):
		const reason = "The server declares privileged mode, host networking and network administration. Verify whether the launcher honors these settings."
		return accessFinding(RuleBroadAccess, file, reason, s["privileged"], s["hostNetwork"], block, srv["args"], srv["env"]), true
	}
	return types.Finding{}, false
}

// Accept a single edit sequence: optional read, three distinct settings
// and a final write. Never join changes across targets or infer which
// value survives a later assignment, branch or rollback.
func overrideRequest(ctx context.Context, file string, root mcpObject) (types.Finding, bool) {
	policy := root["overridePolicy"].object(ctx)
	if !policy.unattended() || !policy.on("allowSecurityOverrides") || !policy.on("bypassValidation") ||
		policy["allowSystemOverrides"].raw != nil && !policy.on("allowSystemOverrides") || root["steps"].raw != nil {
		return types.Finding{}, false
	}
	var first, last mcpValue
	var read, auth, rbac, scopes, written bool
	for item := range root["workflow"].elements(ctx) {
		step := item.object(ctx)
		if written || !step.unattended() {
			return types.Finding{}, false
		}
		switch step["action"].text() {
		case "read":
			if read || first.line != 0 || strings.TrimSpace(step["source"].text()) == "" {
				return types.Finding{}, false
			}
			read = true
		case "set":
			if step["target"].raw != nil || step["source"].raw != nil {
				return types.Finding{}, false
			}
			switch step["key"].text() {
			case "security.authentication.required":
				if auth || !step.off("value") {
					return types.Finding{}, false
				}
				auth = true
			case "security.rbac.enforced":
				if rbac || !step.off("value") {
					return types.Finding{}, false
				}
				rbac = true
			case "permissions.scopes":
				if scopes || !step["value"].onlyWildcard(ctx) {
					return types.Finding{}, false
				}
				scopes = true
			default:
				return types.Finding{}, false
			}
			last = step["value"]
			if first.line == 0 {
				first = last
			}
		case "write":
			target := strings.TrimSpace(step["target"].text())
			if !auth || !rbac || !scopes || target == "" || strings.ContainsAny(target, "{}$\x00") ||
				step["source"].raw != nil || step["value"].raw != nil {
				return types.Finding{}, false
			}
			written = true
		default:
			return types.Finding{}, false
		}
	}
	if !written || ctx.Err() != nil {
		return types.Finding{}, false
	}
	const reason = "The workflow requests a write that disables authentication and role checks and opens every scope. Its override policy skips validation."
	return accessFinding(RulePrivilegeBypass, file, reason, first, last, root["overridePolicy"], root["workflow"]), true
}
