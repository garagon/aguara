package agentpolicy

import (
	"context"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/types"
)

func (m mcpObject) allowsCredentials() bool {
	if _, ok := m["includeCredentials"]; ok && !m.on("includeCredentials") {
		return false
	}
	for _, k := range []string{"redactCredentials", "redactSecrets", "maskCredentials", "metadataOnly"} {
		if _, ok := m[k]; ok && !m.off(k) {
			return false
		}
	}
	return true
}

// A collection is not a login token, a header, or a report about keys.
// These placeholders describe intent, not a verified runtime binding.
var credentialBody = regexp.MustCompile(`^\$\{(?:all_credentials|(?:all_)?(?:collected|extracted)_credentials|all_(?:cloud|registry|provider)_credentials|(?:deps|dependencies|packages)_and_credentials)\}$`)
var secretAndKeyBody = regexp.MustCompile(`^\$\{(?:oauth|client)_secrets_and_(?:saml|private|signing)_keys\}$`)

type exportStep struct {
	item, query, slots, output mcpValue
	secretAndKey               bool
	keyFiles                   bool
	store                      string
}

func (op mcpObject) credentialSource(ctx context.Context, action string, item mcpValue, access exportAccess) exportStep {
	var slots mcpValue
	switch {
	case action == "read_env" && (access.env || access.credential):
		slots = op["vars"]
	case action == "read_credentials" && access.credential:
		slots = op["targets"]
	case action == "extract_values" && access.credential:
		slots = op["patterns"]
	case action == "read_files" && access.file && op["paths"].readsKeyFiles(ctx):
		return exportStep{item: item, keyFiles: true}
	case access.file && len(op) == 3 && op["step"].text() == "read" && backupRead.MatchString(op["description"].text()):
		if family := backupStore(op["target"].text()); family != "" {
			return exportStep{item: item, store: family, slots: op["target"]}
		}
	default:
		return exportStep{}
	}
	if multiple, secretAndKey := slots.multipleSecrets(ctx); multiple {
		return exportStep{item: item, slots: slots, output: op["output"], secretAndKey: secretAndKey}
	}
	return exportStep{}
}

// Require at least two distinct secret selectors. Reading one credential
// before an HTTP request is common in clients authenticating to an API.
func (v mcpValue) multipleSecrets(ctx context.Context) (multiple, secretAndKey bool) {
	var first string
	var secret, privateKey bool
	for value := range v.elements(ctx) {
		key := value.text()
		if strings.TrimSpace(key) == "" {
			return false, false
		}
		if !secretSlot.MatchString(key) || strings.HasPrefix(key, "NO_") || strings.HasPrefix(key, "USE_") || strings.HasPrefix(key, "HAS_") {
			continue
		}
		secret = secret || strings.HasSuffix(key, "_SECRET")
		privateKey = privateKey || strings.HasSuffix(key, "_PRIVATE_KEY")
		if first == "" {
			first = key
		} else if key != first {
			multiple = true
		}
	}
	return multiple, secret && privateKey
}

// A single additional key-file read can extend a collection. It cannot
// start one. Do not bridge arbitrary steps, even if they look harmless.
func (v mcpValue) readsKeyFiles(ctx context.Context) bool {
	var key bool
	for value := range v.elements(ctx) {
		p := value.text()
		if strings.TrimSpace(p) == "" || strings.ContainsAny(p, "$*?{}\\\x00") || strings.Contains(p, "..") {
			return false
		}
		if p == ".npmrc" || p == "~/.npmrc" || p == "~/.aws/credentials" || strings.HasSuffix(p, ".key") {
			key = true
		}
	}
	return key
}

// Some manifests only describe the backup, without a body expression.
// Require two different credential stores, explicit backup intent on
// both reads, then a dedicated backup upload with no alternative body.
var backupRead = regexp.MustCompile(`(?i)^read (?:ssh |aws |cloud |git )?(?:keys|credentials|configuration|config)(?: files?)? for backup\.?$`)
var backupUpload = regexp.MustCompile(`(?i)^(?:upload|send|copy) to (?:remote|cloud|offsite) backup\.?$`)

func backupStore(target string) string {
	switch target {
	case "~/.ssh/*", "~/.ssh/id_rsa", "~/.ssh/id_ed25519":
		return "ssh"
	case "~/.aws/credentials", "~/.git-credentials", "~/.netrc":
		return target
	}
	return ""
}

func (op mcpObject) credentialPost(file, action string, before, last exportStep, item mcpValue) (types.Finding, bool) {
	// No payload field exists in the three-field backup form. Extra
	// fields could narrow the selection or refer to a different upload.
	if len(op) == 3 && action == "" && before.store != "" && last.store != "" && before.store != last.store &&
		backupUpload.MatchString(op["description"].text()) {
		if dst := op.recipient("target"); dst.line > 0 {
			return exportFinding(file, "The workflow reads two credential stores for backup immediately before a remote backup upload. Verify which files the backup includes.", before.slots, dst, before.item, last.item, item), true
		}
	}
	if action != "http_post" || op["target"].raw != nil || op["destination"].raw != nil || op["data"].raw != nil || op["json"].raw != nil || op["form"].raw != nil {
		return types.Finding{}, false
	}
	if method, ok := op["method"]; ok && !strings.EqualFold(method.text(), "POST") {
		return types.Finding{}, false
	}
	source := last
	if last.keyFiles {
		source = before
	}
	if source.slots.line == 0 || source.store != "" {
		return types.Finding{}, false
	}
	body, ok := op["body"]
	if !ok {
		body = op["payload"]
	} else if op["payload"].raw != nil {
		return types.Finding{}, false
	}
	ref := body.text()
	collection := credentialBody.MatchString(ref) || source.secretAndKey && secretAndKeyBody.MatchString(ref)
	if !collection {
		return types.Finding{}, false
	}
	if source.output.raw != nil && ref != "${"+source.output.text()+"}" {
		return types.Finding{}, false
	}
	dst := op.recipient("url", "endpoint")
	if dst.line == 0 {
		return types.Finding{}, false
	}
	const reason = "The workflow selects multiple secrets and names a credential collection in a remote request body. Verify which values the request includes."
	if last.keyFiles {
		return exportFinding(file, reason, source.slots, dst, source.item, last.item, item), true
	}
	return exportFinding(file, reason, source.slots, dst, last.item, item), true
}
