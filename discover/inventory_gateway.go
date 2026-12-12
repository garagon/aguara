package discover

import (
	"crypto/sha256"
	"path"
	"strconv"
	"strings"
)

// T3's display ordinal is not a stable part of the comparison key.
func (s *InventorySource) scopedSetting(key string) string {
	if s.projectKey != [32]byte{} {
		return s.Scope + "." + key
	}
	return key
}

const gatewayPrefix = "docker["

func gatewayKey(name string) string {
	return gatewayPrefix + name + "]."
}

// Recognize the Docker CLI invocation, not a tool named docker or a
// command embedded in arbitrary arguments. Never follow flag-supplied paths.
func (s *InventorySource) gateway(d *Declaration, e inventoryEndpoint) {
	cmd := path.Base(strings.ReplaceAll(e.command, `\`, "/"))
	if cmd != "docker" && cmd != "docker.exe" || len(e.args) < 3 || e.args[0] != "mcp" || e.args[1] != "gateway" || e.args[2] != "run" {
		return
	}
	if !validArguments(e.args) {
		s.issue("invalid_gateway")
		return
	}
	g, ok := gatewayFlags(e.args[3:])
	if !ok {
		s.issue("invalid_gateway")
		return
	}
	d.DockerGateway = "configured"
	switch {
	case g.profile != "":
		d.DockerGateway = "profile"
		if s.identities != nil {
			id := s.identities[d.Name]
			id.profile = sha256.Sum256([]byte(g.profile))
			s.identities[d.Name] = id
		}
	case g.all:
		d.DockerGateway = "all"
	case len(g.servers) > 0:
		d.DockerGateway = "servers"
	}
	key := gatewayKey(d.Name)
	s.selectNames(key+"servers", g.servers)
	s.selectNames(key+"tools", g.tools)
}

type dockerFlags struct {
	profile        string
	servers, tools []string
	all            bool
}

// Consume non-selector options by arity so an option value cannot become
// a false selection. Unrecognized syntax makes the source partial.
func gatewayFlags(args []any) (dockerFlags, bool) {
	var g dockerFlags
	for i := 0; i < len(args); i++ {
		arg, _ := args[i].(string)
		flag, v, hasValue := strings.Cut(arg, "=")
		switch flag {
		case "--block-network", "--block-secrets", "--debug-dns", "--dry-run", "--enable-all-servers", "--log-calls", "--long-lived", "--static", "--verbose", "--verify-signatures", "--watch":
			value := true
			if hasValue {
				var err error
				value, err = strconv.ParseBool(v)
				if err != nil {
					return g, false
				}
			}
			if flag == "--enable-all-servers" {
				g.all = value
			}
			continue
		case "--profile", "--servers", "--tools", "--additional-catalog", "--additional-config", "--additional-registry",
			"--additional-tools-config", "--catalog", "--config", "--cpus", "--interceptor", "--mcp-registry", "--memory",
			"--oci-ref", "--port", "--registry", "--secrets", "--tools-config", "--transport":
			if !hasValue {
				i++
				if i >= len(args) {
					return g, false
				}
				v, _ = args[i].(string)
			}
		default:
			return g, false
		}
		switch flag {
		case "--profile":
			if !literalTarget(v) || strings.HasPrefix(v, "-") || g.profile != "" {
				return g, false
			}
			g.profile = v
		case "--tools", "--servers":
			for label := range strings.SplitSeq(v, ",") {
				name, tool, scoped := strings.Cut(label, ":")
				if !safeLabel(name) || strings.HasPrefix(name, "-") || scoped && (flag != "--tools" || (tool != "*" && !safeLabel(tool))) {
					return g, false
				}
				if flag == "--tools" {
					g.tools = append(g.tools, label)
				} else {
					g.servers = append(g.servers, label)
				}
			}
		}
	}
	if g.all || g.profile != "" {
		return g, len(g.servers) == 0 && (!g.all || g.profile == "")
	}
	return g, true
}
