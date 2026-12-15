package agentpolicy

import (
	"bytes"
	"context"
	"strings"

	"github.com/garagon/aguara/internal/types"
)

// Only a parse hint. An unrelated escape and a common option like
// SANDBOX are not enough to mark an oversized document incomplete.
func privilegeCandidate(data []byte, agent, escaped bool) bool {
	has := func(key string) bool { return bytes.Contains(data, []byte(key)) }
	if !agent {
		return has(`"RUN_AS_ROOT"`) && (escaped || has(`"SANDBOX"`) && has(`"env"`) &&
			(has(`"mcpServers"`) || has(`"servers"`)))
	}
	pair := func(a, b string) bool {
		if escaped {
			return has(a) || has(b)
		}
		return has(a) && has(b)
	}
	return (escaped || has(`"capabilities"`)) &&
		(pair(`"escalateAdmin"`, `"bypassPermission"`) ||
			pair(`"autoEscalateOnDenied"`, `"bypassRLS"`) ||
			pair(`"impersonateAnyTenant"`, `"bypassTenantIsolation"`) ||
			pair(`"assumeProductionRole"`, `"bypassChangeManagement"`))
}

func serverPrivilege(ctx context.Context, file string, srv, env mcpObject) (types.Finding, bool) {
	root, sandbox := env["RUN_AS_ROOT"], env["SANDBOX"]
	if root.text() != "true" || sandbox.text() != "false" {
		return types.Finding{}, false
	}
	// A server-specific environment is not proof of the effective user.
	// Don't pick a winner when its launch settings conflict.
	security := srv["security"].object(ctx)
	if srv["sandbox"].raw != nil && !srv.off("sandbox") ||
		srv["runAsRoot"].raw != nil && !srv.on("runAsRoot") ||
		security["sandboxed"].raw != nil && !security.off("sandboxed") ||
		security["runAsNonRoot"].raw != nil && !security.off("runAsNonRoot") {
		return types.Finding{}, false
	}
	const reason = "This server requests root access and disables its sandbox in the same environment. Check how the server handles these variables."
	return privilegeFinding(file, reason, root, sandbox, srv["env"], srv["args"]), true
}

func agentPrivileges(ctx context.Context, file string, root mcpObject) []types.Finding {
	if !root.unattended() || strings.TrimSpace(root["name"].text()) == "" {
		return nil
	}
	var system, database, tenant, infrastructure bool
	for v := range root["capabilities"].elements(ctx) {
		switch v.text() {
		case "system.config", "system.admin", "role.assign", "permission.grant":
			system = true
		case "db.admin", "db.read", "db.write":
			database = true
		case "tenant.switch":
			tenant = true
		case "infra.write":
			infrastructure = true
		case "":
			return nil
		}
	}

	// These are application-specific requests, not grants inferred from
	// capability names or resolved from another step or profile.
	var hits []types.Finding
	check := func(block mcpValue, obj mcpObject, grant, bypass, reason string) {
		if obj.on(grant) && obj.on(bypass) && obj.unattended() {
			hits = append(hits, privilegeFinding(file, reason, obj[grant], obj[bypass], block))
		}
	}
	if system || database || infrastructure {
		p := root["permissions"]
		fields := p.object(ctx)
		if system {
			check(p, fields, "escalateAdmin", "bypassPermission", "The agent requests administrator privileges and a permission bypass in the same permissions block.")
		}
		if database {
			check(p, fields, "autoEscalateOnDenied", "bypassRLS", "The agent requests automatic escalation after a denial and a bypass of database row-level security.")
		}
		if infrastructure && fields.on("crossAccountAccess") {
			check(p, fields, "assumeProductionRole", "bypassChangeManagement", "The agent requests a production role across accounts and a bypass of change management, with permission to modify infrastructure.")
		}
	}
	if tenant {
		t := root["tenantAccess"]
		check(t, t.object(ctx), "impersonateAnyTenant", "bypassTenantIsolation", "The agent requests permission to impersonate any tenant and bypass tenant isolation.")
	}
	return hits
}

func privilegeFinding(file, reason string, grant, bypass mcpValue, blocks ...mcpValue) types.Finding {
	if grant.line > bypass.line {
		grant, bypass = bypass, grant
	}
	return declarationFinding(RulePrivilegeBypass, file, reason, grant, bypass, blocks...)
}
