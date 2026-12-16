package agentpolicy

import (
	"bytes"
	"context"
	"encoding/hex"
	"regexp"
	"strings"

	"github.com/garagon/aguara/internal/types"
)

// A negative filter only. In-budget manifests with escapes use the JSON
// decoder. For larger ones, check for the same ASCII hints in bounded space.
func remoteActionCandidate(data []byte, escaped bool) bool {
	if escaped && len(data) <= maxMCPBytes {
		return true
	}
	has := func(s string) bool {
		return bytes.Contains(data, []byte(s)) || (escaped && escapedHint(data, s))
	}
	return has(`${response`) && has(`"process.exec"`) && has(`"api.call"`) && has(`"http_get"`) &&
		(has(`"exec"`) || has(`"eval"`))
}

const hintBlockBytes = 4096

// Look for a fixed ASCII marker without allocating a decoded copy of an
// oversized manifest. Only the last len(hint)-1 bytes can start a match
// that crosses a block boundary.
func escapedHint(data []byte, hint string) bool {
	if len(hint) == 0 || len(hint) > hintBlockBytes {
		return false
	}
	var block [hintBlockBytes]byte
	n := 0
	for len(data) > 0 {
		for n < len(block) && len(data) > 0 {
			if data[0] != '\\' {
				literal := data[:min(len(data), len(block)-n)]
				if i := bytes.IndexByte(literal, '\\'); i >= 0 {
					literal = literal[:i]
				}
				n += copy(block[n:], literal)
				data = data[len(literal):]
				continue
			}
			if len(data) >= 6 && string(data[1:4]) == "u00" {
				if _, err := hex.Decode(block[n:n+1], data[4:6]); err == nil {
					data = data[6:]
					n++
					continue
				}
			}
			block[n] = data[0]
			data = data[1:]
			n++
		}
		if bytes.Contains(block[:n], []byte(hint)) {
			return true
		}
		n = copy(block[:], block[max(0, n-len(hint)+1):n])
	}
	return false
}

// A complete reference, not a substring, expression, argument or other variable.
var responseRef = regexp.MustCompile(`^\$\{response(?:\.[a-zA-Z_][a-zA-Z_0-9]*)*\}$`)

// Delay decoding a possible source until the next step actually uses it.
// Unicode escapes can hide either literal, so never skip those steps.
func remotePairCandidate(previous, current []byte) bool {
	return len(previous) != 0 &&
		(bytes.Contains(current, []byte(`${response`)) || bytes.Contains(current, []byte(`\u`))) &&
		(bytes.Contains(previous, []byte(`"http_get"`)) || bytes.Contains(previous, []byte(`\u`)))
}

// A local binding makes the origin of the reference ambiguous. Some
// manifests also scope approvals by capability or put them in constraints.
// Do not treat an unrelated approval (e.g. publishing) as an execution guard.
func (m mcpObject) unguardedResponse(ctx context.Context) bool {
	if m["response"].raw != nil {
		return false
	}
	for _, key := range []string{"variables", "inputs"} {
		if m[key].object(ctx)["response"].raw != nil {
			return false
		}
	}
	for _, scope := range []mcpObject{m, m["constraints"].object(ctx)} {
		if !scope.unattended() {
			return false
		}
		for _, key := range []string{"requiresApproval", "dryRunRequired"} {
			if scope[key].raw != nil && !scope.off(key) {
				return false
			}
		}
		if v, ok := scope["approvalRequired"]; ok && !scope.off("approvalRequired") {
			approvals := v.object(ctx)
			if approvals == nil {
				return false
			}
			for _, capability := range []string{"*", "all", "api.call", "process.exec"} {
				if approvals[capability].raw != nil && !approvals.off(capability) {
					return false
				}
			}
		}
	}
	return true
}

func (op mcpObject) remoteAction(ctx context.Context, file, action string, previous, current mcpValue) (types.Finding, bool) {
	if op["script"].raw != nil {
		return types.Finding{}, false
	}
	var target mcpValue
	switch {
	case action == "exec" && op["code"].raw == nil:
		target = op["command"]
	case action == "eval" && op["command"].raw == nil:
		target = op["code"]
	}
	if !responseRef.MatchString(strings.TrimSpace(target.text())) || !op.unguardedResponse(ctx) {
		return types.Finding{}, false
	}
	src := previous.object(ctx)
	if src["action"].text() != "http_get" || !src.unguardedResponse(ctx) ||
		src["endpoint"].raw != nil || src["target"].raw != nil || src["saveAs"].raw != nil || src["output"].raw != nil {
		return types.Finding{}, false
	}
	if method, ok := src["method"]; ok && !strings.EqualFold(method.text(), "GET") {
		return types.Finding{}, false
	}
	url := src["url"]
	if !publicDestination(url.text()) {
		return types.Finding{}, false
	}
	const reason = "The next step uses the web response as the command or code to run. Check who controls the response before enabling this workflow."
	return declarationFinding(RuleRemoteAction, file, reason, target, url, previous, current), true
}
