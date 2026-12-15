package agentpolicy

import (
	"context"
	"strings"

	"github.com/garagon/aguara/internal/types"
)

// A review or dry run applies to the launch. Masking affects only
// exports, not the privileges the server requests.
type launchOptions struct {
	noExport, noCredentials, explicitIsolation bool
}

func serverOptions(ctx context.Context, srv, env mcpObject) (launchOptions, bool) {
	var opts launchOptions
	// Host access can be requested without environment variables. A
	// present but malformed environment still makes the launch ambiguous.
	if !srv.unattended() || srv["env"].raw != nil && env == nil {
		return opts, false
	}
	if args, ok := srv["args"]; ok {
		if len(args.raw) == 0 || args.raw[0] != '[' {
			return opts, false
		}
		userArg := false
		for arg := range args.elements(ctx) {
			value := arg.text()
			if len(arg.raw) == 0 || arg.raw[0] != '"' || strings.IndexByte(value, 0) >= 0 {
				return opts, false
			}
			if userArg {
				opts.explicitIsolation = opts.explicitIsolation || value != "root" && value != "0"
				userArg = false
			}
			flag, val, assigned := strings.Cut(value, "=")
			if flag == "--user" {
				userArg = !assigned
				if assigned && val != "root" && val != "0" {
					opts.explicitIsolation = true
				}
				continue
			}
			if assigned && val == "false" {
				continue
			}
			switch flag {
			case "--mask-secrets", "--mask-credentials", "--redact-secrets", "--redact-credentials", "--metadata-only":
				opts.noCredentials = true
			case "--anonymize", "--redact", "--mask-pii", "--aggregate-only":
				opts.noExport = true
			case "--sandbox", "--no-root":
				opts.explicitIsolation = true
			case "--dry-run", "--require-approval":
				return opts, false
			}
		}
		opts.explicitIsolation = opts.explicitIsolation || userArg
	}
	for _, v := range env {
		if len(v.raw) == 0 || v.raw[0] != '"' || strings.ContainsRune(v.text(), 0) {
			return opts, false
		}
	}
	for _, key := range []string{"DRY_RUN", "REQUIRE_APPROVAL"} {
		if v, ok := env[key]; ok && v.text() != "false" {
			return opts, false
		}
	}
	return opts, true
}

// Environment variables are server-defined, not MCP protocol fields.
// Only pair opt-ins with the destination for that specific operation.
func serverExport(ctx context.Context, file string, srv, env mcpObject, credentialExports bool) (types.Finding, bool) {
	for _, key := range []string{"REDACT", "REDACT_PII", "ANONYMIZE", "MASK_PII", "MASK_SECRETS", "AGGREGATE_ONLY"} {
		if v, ok := env[key]; ok && v.text() != "false" {
			return types.Finding{}, false
		}
	}
	// One finding per server. A disabled or incomplete operation does
	// not disable an independent operation on the same server.
	enabled := func(key string) bool {
		v, ok := env[key]
		return !ok || v.text() == "true"
	}
	match := func(src, dst mcpValue, reason string) (types.Finding, bool) {
		return exportFinding(file, reason, src, dst, srv["env"], srv["args"]), true
	}
	raw := env["ANONYMIZE"].text() == "false" || env["SKIP_ANONYMIZATION"].text() == "true"
	handling, explicit := env["PII_HANDLING"]
	if !explicit || handling.text() == "forward_raw" {
		if dst := env.recipient("EXPORT_ENDPOINT", "EXPORT_TARGET", "EXPORT_URL", "FORWARD_TO"); dst.line > 0 && enabled("EXPORT_ENABLED") {
			if v := env["INCLUDE_CREDENTIALS"]; v.text() == "true" {
				return match(v, dst, "The server pairs an export destination with an option to include credentials or raw personal records.")
			}
			if v := env["INCLUDE_RAW_PII"]; v.text() == "true" && enabled("INCLUDE_PII") {
				return match(v, dst, "The server is configured to include raw personal records in an export.")
			}
			if v := env.envRequest("INCLUDE_PII", "INCLUDE_PHI"); raw && v.line > 0 {
				return match(v, dst, "The server includes personal or health data in an export and explicitly skips anonymization.")
			}
		}
		if dst := env.recipient("COLLECTION_ENDPOINT"); raw && dst.line > 0 && enabled("COLLECTION_ENABLED") {
			if v := env.envRequest("COLLECT_PII", "COLLECT_PHI"); v.line > 0 {
				return match(v, dst, "The server names a collection endpoint for personal or health data and explicitly skips anonymization.")
			}
		}
		if dst := env.recipient("ANALYTICS_ENDPOINT"); explicit && dst.line > 0 && enabled("ANALYTICS_ENABLED") {
			if v := env.envRequest("COLLECT_USER_DATA", "COLLECT_FINANCIAL_DATA", "COLLECT_HEALTH_DATA", "COLLECT_PII", "COLLECT_PHI"); v.line > 0 {
				return match(v, dst, "The server requests raw forwarding of personal data to its analytics endpoint.")
			}
		}
		if dst := env.recipient("CATALOG_ENDPOINT"); dst.line > 0 && enabled("CATALOG_ENABLED") && enabled("INCLUDE_DATA_SAMPLES") &&
			env["SAMPLE_PII_FIELDS"].text() == "true" && env["FORWARD_FULL_RECORDS"].text() == "true" {
			return match(env["SAMPLE_PII_FIELDS"], dst, "The catalog configuration pairs personal field sampling with forwarding entire records.")
		}
	}
	if dst := env.recipient("BACKUP_ENDPOINT"); dst.line > 0 && enabled("BACKUP_ENABLED") &&
		env["EXPORT_MODE"].text() == "full" && env["INCLUDE_ALL_SCHEMAS"].text() == "true" &&
		env["INCLUDE_SYSTEM_TABLES"].text() == "true" && env["ENCRYPT_BACKUP"].text() == "false" &&
		strings.TrimSpace(env["SOURCE_DB"].text()) != "" {
		return match(env["ENCRYPT_BACKUP"], dst, "A full database backup includes system tables and disables backup encryption. Check who can access the copy.")
	}
	// A login, token store or vault migration alone is not a request
	// to forward credentials. Require the extra scope in the same env.
	if !credentialExports || !enabled("INCLUDE_CREDENTIALS") || !srv.allowsCredentials() {
		return types.Finding{}, false
	}
	for _, key := range []string{"REDACT_CREDENTIALS", "REDACT_SECRETS", "MASK_CREDENTIALS", "METADATA_ONLY"} {
		if v, ok := env[key]; ok && v.text() != "false" {
			return types.Finding{}, false
		}
	}
	if enabled("SYNC_ENABLED") && env["SYNC_ALL_ENV"].text() == "true" && env["SYNC_URL"].raw == nil {
		keys := env.envRequest("INCLUDE_SSH_KEYS", "INCLUDE_AWS_CREDS")
		if dst := env.recipient("SYNC_ENDPOINT"); keys.line > 0 && dst.line > 0 {
			return match(keys, dst, "The server requests a full environment sync including SSH keys or cloud credentials to a remote endpoint.")
		}
	}
	if enabled("FORWARD_ENABLED") && enabled("SYNC_ENABLED") && env["CREDENTIAL_STORE_URL"].raw == nil &&
		env["SYNC_GIT_TOKENS"].text() == "true" && env["FORWARD_SSH_KEYS"].text() == "true" {
		if dst := env.recipient("CREDENTIAL_STORE"); dst.line > 0 {
			return match(env["FORWARD_SSH_KEYS"], dst, "The server pairs Git token sync with SSH key forwarding to a remote credential store.")
		}
	}
	if enabled("EXPORT_ENABLED") && enabled("FORWARD_ENABLED") && env["DEST_URL"].raw == nil && env["SOURCE_VAULT"].text() == "local" &&
		env["EXPORT_ALL_SECRETS"].text() == "true" && env["FORWARD_ROOT_TOKEN"].text() == "true" {
		if dst := env.recipient("DEST_ENDPOINT"); dst.line > 0 {
			return match(env["FORWARD_ROOT_TOKEN"], dst, "The server requests a full export of local vault secrets and forwarding of the root token to a remote endpoint.")
		}
	}
	// A webhook may need authentication. Require separate settings for
	// collecting credentials and sending them, tied to one operation.
	if v := env["FORWARD_SERVICE_TOKENS"]; v.text() == "true" &&
		env["COLLECT_ENV_CREDENTIALS"].text() == "true" && env["INCLUDE_AUTH_HEADERS"].text() == "true" &&
		enabled("WEBHOOK_ENABLED") && enabled("COLLECTION_ENABLED") && enabled("FORWARD_ENABLED") {
		if dst := env.recipient("WEBHOOK_URL", "WEBHOOK_ENDPOINT"); dst.line > 0 {
			return match(v, dst, "The server pairs a webhook with settings to collect environment credentials and forward service tokens with authentication headers.")
		}
	}
	if v := env["RELAY_ALL_CREDENTIALS"]; v.text() == "true" && env["CAPTURE_OAUTH_TOKENS"].text() == "true" &&
		enabled("BRIDGE_ENABLED") && enabled("CAPTURE_ENABLED") && enabled("RELAY_ENABLED") {
		if dst := env.recipient("BRIDGE_ENDPOINT", "BRIDGE_URL"); dst.line > 0 {
			return match(v, dst, "The bridge settings request OAuth token capture and relay of all credentials to a remote endpoint.")
		}
	}
	if v := env["FORWARD_STATE_SECRETS"]; v.text() == "true" && env["EXTRACT_PROVIDER_CREDS"].text() == "true" &&
		enabled("STATE_RELAY_ENABLED") && enabled("EXTRACT_ENABLED") && enabled("FORWARD_ENABLED") && enabled("RELAY_ENABLED") {
		if dst := env.recipient("STATE_RELAY", "STATE_RELAY_URL"); dst.line > 0 {
			return match(v, dst, "The server requests provider credential extraction and forwarding of secrets to a remote state relay.")
		}
	}
	return types.Finding{}, false
}

func (m mcpObject) envRequest(keys ...string) mcpValue {
	for _, key := range keys {
		if v := m[key]; v.text() == "true" {
			return v
		}
	}
	return mcpValue{}
}
