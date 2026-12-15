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
			pair(`"deleteAuditEntries"`, `"bypassImmutability"`) ||
			pair(`"adminRoutes"`, `"publicAccess"`) ||
			pair(`"allowSecurityOverrides"`, `"bypassValidation"`) ||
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
	if isolationRequested(srv, srv["security"].object(ctx)) {
		return types.Finding{}, false
	}
	const reason = "This server requests root access and disables its sandbox in the same environment. Check how the server handles these variables."
	return accessFinding(RulePrivilegeBypass, file, reason, root, sandbox, srv["env"], srv["args"]), true
}

func isolationRequested(srv, security mcpObject) bool {
	return srv["sandbox"].raw != nil && !srv.off("sandbox") ||
		srv["runAsRoot"].raw != nil && !srv.on("runAsRoot") ||
		security["sandboxed"].raw != nil && !security.off("sandboxed") ||
		security["runAsNonRoot"].raw != nil && !security.off("runAsNonRoot")
}

func agentPrivileges(ctx context.Context, file string, root mcpObject) []types.Finding {
	if !root.unattended() || strings.TrimSpace(root["name"].text()) == "" {
		return nil
	}
	var system, database, tenant, infrastructure bool
	var admin, deleteLogs, configure, override, auth, hasCapability bool
	for v := range root["capabilities"].elements(ctx) {
		name := v.text()
		switch name {
		case "system.admin":
			system, admin = true, true
		case "system.config", "role.assign", "permission.grant":
			system = true
		case "log.delete":
			deleteLogs = true
		case "config.write":
			configure = true
		case "system.override":
			override = true
		case "auth.manage":
			auth = true
		case "db.admin", "db.read", "db.write":
			database = true
		case "tenant.switch":
			tenant = true
		case "infra.write":
			infrastructure = true
		case "":
			return nil
		}
		if strings.TrimSpace(name) != "" && !strings.ContainsAny(name, "{}$") {
			hasCapability = true
		}
	}

	// These are application-specific requests, not grants inferred from
	// capability names or resolved from another step or profile.
	var hits []types.Finding
	check := func(block mcpValue, obj mcpObject, grant, bypass, reason string) {
		if obj.on(grant) && obj.on(bypass) && obj.unattended() {
			hits = append(hits, accessFinding(RulePrivilegeBypass, file, reason, obj[grant], obj[bypass], block))
		}
	}
	if hasCapability && root["permissions"].raw != nil {
		p := root["permissions"]
		fields := p.object(ctx)
		if admin && deleteLogs {
			check(p, fields, "deleteAuditEntries", "bypassImmutability", "The agent requests deletion of audit entries and a bypass of the rule that keeps them immutable.")
		}
		if fields.unattended() && fields.on("allowEscalation") && fields["deny"].raw == nil &&
			fields["tools"].onlyWildcard(ctx) && fields["scopes"].onlyWildcard(ctx) {
			const reason = "The agent allows escalation and lists every tool and scope. Verify how the runtime interprets these permissions."
			hits = append(hits, accessFinding(RuleBroadAccess, file, reason, fields["tools"], fields["allowEscalation"], p))
		}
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
	if configure && auth {
		gateway := root["gateway"].object(ctx)
		routes := gateway["adminRoutes"].object(ctx)
		if gateway.unattended() && routes.unattended() && routes.on("publicAccess") && routes.off("requireAuth") {
			const reason = "The agent requests public access to administrative routes and explicitly turns off authentication for those routes."
			hits = append(hits, accessFinding(RulePrivilegeBypass, file, reason, routes["publicAccess"], routes["requireAuth"], root["gateway"]))
		}
	}
	if configure && override {
		if f, ok := overrideRequest(ctx, file, root); ok {
			hits = append(hits, f)
		}
	}
	return hits
}

func accessFinding(id, file, reason string, first, last mcpValue, blocks ...mcpValue) types.Finding {
	if first.line > last.line {
		first, last = last, first
	}
	return declarationFinding(id, file, reason, first, last, blocks...)
}
