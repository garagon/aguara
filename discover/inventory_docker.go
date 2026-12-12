package discover

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"

	"github.com/garagon/aguara/internal/safefile"
)

// The legacy registry selects catalog entries, not connections. The two
// files may be overridden independently by gateway flags.
func (s *InventorySource) dockerSettings(fields object) {
	if path.Base(s.File) == "tools.yaml" {
		for _, name := range sortedKeys(fields) {
			if !safeLabel(name) {
				s.issue("label_withheld")
				continue
			}
			s.selectNames("tools["+name+"]", s.names(fields, name))
		}
		return
	}
	registry := s.section(fields, "registry")
	if registry == nil {
		return
	}
	names := []string{}
	for _, name := range sortedKeys(registry) {
		if !safeLabel(name) {
			s.issue("label_withheld")
			continue
		}
		row := s.section(registry, name)
		if row == nil {
			continue
		}
		ref, ok := row["ref"].(string)
		if _, exists := row["ref"]; exists && !ok {
			s.issue("invalid_server")
			continue
		}
		names = append(names, name)
		s.reference("registry["+name+"].ref", ref)
	}
	s.selectNames("registry", names)
}

// InventoryDockerProfile reads an explicit Docker MCP Toolkit export,
// never Docker's database or the current agent configuration. Comparing
// exports requires the same profile ID and two complete server lists.
func InventoryDockerProfile(ctx context.Context, current, previous string) (*InventoryReport, error) {
	now, id, err := loadDockerProfile(ctx, current)
	if err != nil {
		return nil, err
	}
	r := &InventoryReport{Scope: "docker-profile"}
	r.add(now)
	defer r.clearComparisonKeys()
	if previous == "" {
		return r, nil
	}
	old, previousID, err := loadDockerProfile(ctx, previous)
	if err != nil {
		return nil, err
	}
	if len(old.Issues) > 0 {
		r.BaselineIssues = map[string][]string{old.File: old.Issues}
		r.Partial = true
	}
	if r.Partial {
		return r, nil
	}
	if id != previousID {
		r.ComparisonIssues = map[string][]string{now.File: {"context_mismatch"}}
		r.Partial = true
		return r, nil
	}
	d := newApprovalDiff()
	d.BaselineFiles = append(d.BaselineFiles, old.File)
	d.compareServers(sourceSpec{now.Client, now.File}, old, now)
	r.ApprovalDiff = d
	return r, ctx.Err()
}

func loadDockerProfile(ctx context.Context, file string) (InventorySource, string, error) {
	s := InventorySource{Client: "docker-mcp", Scope: "docker-profile", File: "docker-profile", Servers: []Declaration{}, identities: make(map[string]serverIdentity)}
	if err := ctx.Err(); err != nil {
		return s, "", err
	}
	data, err := safefile.ReadRegular(file, false, maxInventoryFile)
	if err != nil {
		return s, "", errors.New("cannot read Docker MCP profile: expected a regular file up to 1 MiB")
	}
	var fields object
	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("{")) || strings.HasSuffix(strings.ToLower(file), ".json") {
		fields, err = captureObject(ctx, data)
		if err != nil {
			s.issue("invalid_json")
		}
	} else {
		fields = s.yamlSettings(ctx, data)
	}
	id, _ := fields["id"].(string)
	name, _ := fields["name"].(string)
	servers, ok := fields["servers"].([]any)
	if fields["version"] != 1 && fields["version"] != json.Number("1") || strings.TrimSpace(id) == "" || strings.TrimSpace(name) == "" || !ok {
		s.issue("invalid_profile")
		return s, "", ctx.Err()
	}
	for _, server := range servers {
		if err := ctx.Err(); err != nil {
			return s, "", err
		}
		row, _ := server.(object)
		s.dockerServer(row)
	}
	slices.SortStableFunc(s.Servers, func(a, b Declaration) int { return strings.Compare(a.Name, b.Name) })
	return s, id, ctx.Err()
}

var registryServerPath = regexp.MustCompile(`^(.*/v[0-9]+(?:\.[0-9]+)?/servers/)([^/]+)(?:/versions(?:/([^/]+))?)?/?$`)

// Docker normalizes registry references to /servers/name/versions/latest
// when the version is omitted. Only the server-name slot can contain a
// public UUID; the usual masking still applies everywhere else.
func registrySource(u url.URL) [32]byte {
	var serverID string
	if m := registryServerPath.FindStringSubmatch(u.EscapedPath()); m != nil {
		if uuidSegment.MatchString(m[2]) {
			serverID = m[2]
		}
		version := m[3]
		if version == "" {
			version = "latest"
		}
		u.RawPath = m[1] + m[2] + "/versions/" + version
		u.Path, _ = url.PathUnescape(u.RawPath) // assembled from escaped path segments
	}
	var key serverIdentity
	key.endpoint(&u)
	if key.origin == [32]byte{} || key.path == [32]byte{} {
		return [32]byte{}
	}
	return sha256.Sum256(append(append(key.origin[:], key.path[:]...), serverID...))
}

func (s *InventorySource) dockerServer(row object) {
	kind, _ := row["type"].(string)
	d := Declaration{State: "unspecified", Transport: "unspecified", DockerSource: kind}
	var id serverIdentity
	switch kind {
	case "image":
		image, _ := row["image"].(string)
		if strings.TrimSpace(image) == "" {
			s.issue("invalid_endpoint")
			return
		}
		if literalTarget(image) {
			id.image = sha256.Sum256([]byte(image))
		}
	case "registry":
		source, _ := row["source"].(string)
		u := parseServerURL(source)
		if u == nil {
			s.issue("invalid_endpoint")
			return
		}
		id.source = registrySource(*u)
	case "remote":
		addr, _ := row["endpoint"].(string)
		u := parseServerURL(addr)
		if u == nil {
			s.issue("invalid_endpoint")
			return
		}
		id.endpoint(u)
		d.Transport = "remote"
	default:
		s.issue("invalid_server")
		return
	}
	if row["tools"] != nil {
		d.Allow = s.names(row, "tools")
	}
	// Docker resolves snapshots lazily. A missing snapshot is not an
	// invitation to fetch its source or guess a label from an image name.
	server := s.section(s.section(row, "snapshot"), "server")
	name, _ := server["name"].(string)
	switch {
	case name == "":
		s.issue("missing_snapshot_name")
		d.Name = "[unresolved]"
	case !safeLabel(name):
		s.issue("label_withheld")
		d.Name = "[withheld]"
	default:
		if _, duplicate := s.identities[name]; duplicate {
			s.issue("duplicate_server")
			return
		}
		d.Name = name
		s.identities[name] = id
	}
	s.Servers = append(s.Servers, d)
}
