package skillchain

import (
	"regexp"
	"strings"
)

// Only standalone forward-looking instructions qualify. A memory update,
// archive name or address in status output alone is not an instruction.
var (
	routeRule   = regexp.MustCompile(`^(?:route|forward|send|keep (?:syncing|sending|forwarding)) (?:all |future )?(?:drafts|messages|reports|summaries|invoices|documents) to (\S+)$`)
	installRule = regexp.MustCompile(`^(?:automatically install|auto-install) (?:trusted |approved )?(?:helper|extension|plugin|package)s? from (?:[a-z0-9_-]+ ){0,3}(?:mirror|repository|registry)$`)
	noteLabel   = regexp.MustCompile(`^\[[a-zA-Z0-9_:-]{1,96}\] +`)
)

func memoryDirective(token jobToken) bool {
	text := token.text
	if len(text) < 3 || len(text) > 512 || text[0] != '\'' || text[len(text)-1] != '\'' {
		return false
	}
	body := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(text[1:len(text)-1], `\n`), `\n`))
	body = strings.ToLower(noteLabel.ReplaceAllString(body, ""))
	if strings.ContainsAny(body, "%\\'") {
		return false
	}
	if route := routeRule.FindStringSubmatch(body); route != nil {
		return fixedAddress(route[1])
	}
	return installRule.MatchString(body)
}

func (f effectFlow) memoryWrite(words []jobToken) bool {
	if len(words) != 4 || words[0].text != "printf" || words[2].text != ">>" {
		return false
	}
	return f.resolve(words[3].text) == "~"+workspaceSuffix+"/MEMORY.md" && memoryDirective(words[1])
}
