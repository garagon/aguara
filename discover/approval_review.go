package discover

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
)

// Approval review limits apply to the original bytes, before parsing.
const (
	MaxMCPSettingsBytes = maxInventoryFile
	MaxMCPCaptureBytes  = 2 << 20
	MaxMCPReviewBytes   = 4 << 20
	MaxMCPBindingBytes  = 4 << 10
)

// MCPApprovalInput contains two revisions of one settings file, the
// corresponding tools/list captures and one minimized call export. The
// settings file is a format identifier, never a path opened by the review.
type MCPApprovalInput struct {
	SettingsScope    string `json:"settings_scope"`
	SettingsFile     string `json:"settings_file"`
	Server           string `json:"server"`
	PreviousSettings []byte `json:"-"`
	Settings         []byte `json:"-"`
	PreviousCatalog  []byte `json:"-"`
	Catalog          []byte `json:"-"`
	Calls            []byte `json:"-"`
}

// MCPApprovalReview keeps the two independent observations available even
// when the evidence does not support linking them. Only Status "compared"
// means an empty Links array is the result of a completed comparison.
type MCPApprovalReview struct {
	Status      string                `json:"status"`
	Reason      string                `json:"reason,omitempty"`
	Declaration *ServerIdentityChange `json:"declaration,omitempty"`
	Observed    *ObservedCalls        `json:"observed"`
	Links       []MCPApprovalLink     `json:"links"`
}

// MCPApprovalLink names a requested tool explicitly approved in both
// revisions. It reports changed fields, not execution or effective access.
type MCPApprovalLink struct {
	Tool          string   `json:"tool"`
	Requests      int      `json:"requests"`
	ServerChanges []string `json:"server_changes,omitempty"`
	ToolChanges   []string `json:"tool_changes,omitempty"`
}

func (in MCPApprovalInput) valid() bool {
	remaining := MaxMCPReviewBytes
	for i, data := range [][]byte{in.PreviousSettings, in.Settings, in.PreviousCatalog, in.Catalog, in.Calls} {
		if len(data) == 0 || len(data) > remaining || len(data) > MaxMCPCaptureBytes || i < 2 && len(data) > MaxMCPSettingsBytes {
			return false
		}
		remaining -= len(data)
	}
	return safeLabel(in.Server)
}

// ReviewMCPApprovals compares one supplied MCP server without opening files
// or contacting clients. Pass nil for binding unless the caller independently
// verified which settings revisions, listings and request window belong
// together. The v1 binding checks context and byte equality, not authenticity.
// The caller must not mutate any input until this function returns.
func ReviewMCPApprovals(ctx context.Context, in MCPApprovalInput, binding []byte) (*MCPApprovalReview, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !in.valid() || len(binding) > MaxMCPBindingBytes {
		return nil, errors.New("invalid MCP approval review input or byte limit exceeded")
	}
	w, err := parseCallWindow(ctx, in.Calls)
	if err != nil {
		return nil, err
	}
	var listing listingContext
	reads := captureReadOptions{compare: true, listing: &listing}
	old, err := parseCapture(ctx, in.PreviousCatalog, reads)
	if err != nil {
		return nil, err
	}
	now, err := parseCapture(ctx, in.Catalog, reads)
	if err != nil {
		return nil, err
	}
	if listing.different {
		w.issue("different_client_capabilities")
	}
	w.compare(now, old)
	declaration, gap := in.compareSettings(ctx, w.Transport)
	out := &MCPApprovalReview{
		Status: "withheld", Declaration: declaration, Observed: &w.ObservedCalls,
		Links: []MCPApprovalLink{},
	}
	switch {
	case len(binding) == 0:
		out.Reason = "missing_binding"
	case gap != "":
		out.Reason = gap
	case declaration.Client != w.Client || declaration.Server != w.Server:
		out.Reason = "context_mismatch"
	case len(w.Issues) > 0:
		out.Reason = w.Issues[0]
	case w.ProtocolVersion == "":
		out.Reason = "protocol_required"
	default:
		out.Reason = in.checkBinding(ctx, binding, &w.ObservedCalls)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if out.Reason != "" {
		return out, nil
	}

	out.Status = "compared"
	// Calls are already grouped and sorted by exact tool name. An addition
	// or removal is still visible in the independent catalog comparison.
	for _, tool := range w.Tools {
		if _, approved := slices.BinarySearch(declaration.RetainedApprovals, tool.Name); !approved {
			continue
		}
		_, before := old.tools[tool.Name]
		_, after := now.tools[tool.Name]
		changes := w.Catalog.RequestedDiff.Changed[tool.Name]
		if before && after && (len(declaration.Changed) > 0 || len(changes) > 0) {
			out.Links = append(out.Links, MCPApprovalLink{
				Tool: tool.Name, Requests: tool.Requests, ServerChanges: declaration.Changed, ToolChanges: changes,
			})
		}
	}
	return out, nil
}

// A listing can depend on the client features sent on each page. Do not
// attribute changes across different capability sets to the tool itself.
type listingContext struct {
	client    *[sha256.Size]byte
	different bool
}

func (l *listingContext) observe(params object) {
	digest, ok := readClientDigest(params)
	if !ok || l.client != nil && *l.client != digest {
		l.different = true
	} else if l.client == nil {
		l.client = &digest
	}
}

// An exported file can come from a different OS than the reviewer (in
// particular js/wasm). Match exact identifiers without resolving paths.
func (in MCPApprovalInput) settingsClient() string {
	if in.SettingsScope != "project" && in.SettingsScope != "user" {
		return ""
	}
	for _, platform := range []string{"linux", "darwin", "windows"} {
		for _, spec := range inventoryPathsForOS(in.SettingsScope == "project", platform) {
			if spec.file == in.SettingsFile {
				return spec.client
			}
		}
	}
	return ""
}

func (in MCPApprovalInput) compareSettings(ctx context.Context, transport string) (*ServerIdentityChange, string) {
	client := in.settingsClient()
	read := func(data []byte) (Declaration, serverIdentity, string) {
		src := InventorySource{Client: client, File: in.SettingsFile, Scope: in.SettingsScope, identities: make(map[string]serverIdentity)}
		if !src.readApprovalSettings(ctx, data) {
			return Declaration{}, serverIdentity{}, "unsupported_settings"
		}
		if len(src.Issues) != 0 {
			return Declaration{}, serverIdentity{}, "partial_settings"
		}
		for _, d := range src.Servers {
			if d.Name == in.Server {
				return d, src.identities[d.Name], ""
			}
		}
		return Declaration{}, serverIdentity{}, "missing_server"
	}
	a, old, gap := read(in.PreviousSettings)
	if gap != "" {
		return nil, gap
	}
	b, now, gap := read(in.Settings)
	if gap != "" {
		return nil, gap
	}
	decl := &ServerIdentityChange{
		Client: client, File: in.SettingsFile, Server: in.Server, Location: in.SettingsScope,
		Changed:           []string{},
		RetainedApprovals: retainedApprovals(client, a, b),
	}
	if a.comparesTools() || b.comparesTools() {
		decl.Changed = append(decl.Changed, identityChanges(a.Transport, b.Transport, old, now)...)
	}
	if gap := old.endpointGap(a, transport); gap != "" {
		return decl, gap
	}
	return decl, now.endpointGap(b, transport)
}

func (id serverIdentity) endpointGap(d Declaration, transport string) string {
	switch d.Transport {
	case "stdio":
		if transport != "stdio" {
			return "transport_mismatch"
		}
		if id.unresolved || id.command == [sha256.Size]byte{} || d.DockerGateway != "" {
			return "unconfirmed_endpoint"
		}
	case "http", "remote", "streamable-http":
		if transport != "streamable-http" {
			return "transport_mismatch"
		}
		if id.origin == [sha256.Size]byte{} || id.path == [sha256.Size]byte{} {
			return "unconfirmed_endpoint"
		}
	default:
		return "transport_mismatch"
	}
	return ""
}

func (in MCPApprovalInput) checkBinding(ctx context.Context, data []byte, w *ObservedCalls) string {
	root, err := captureObject(ctx, data)
	if err != nil || root["version"] != json.Number("1") {
		return "invalid_binding"
	}
	labels := map[string]string{
		"client": w.Client, "server": w.Server, "scope": w.Scope, "access_profile": w.AccessProfile,
		"protocol_version": w.ProtocolVersion, "transport": w.Transport,
		"settings_scope": in.SettingsScope, "settings_file": in.SettingsFile,
	}
	files := map[string][]byte{
		"previous_settings_sha256": in.PreviousSettings, "settings_sha256": in.Settings,
		"previous_catalog_sha256": in.PreviousCatalog, "catalog_sha256": in.Catalog, "calls_sha256": in.Calls,
	}
	if len(root) != 1+len(labels)+len(files) {
		return "invalid_binding"
	}
	for key, want := range labels {
		if root[key] != want {
			return "context_mismatch"
		}
	}
	for key, content := range files {
		sum := sha256.Sum256(content)
		if root[key] != hex.EncodeToString(sum[:]) {
			return "revision_mismatch"
		}
	}
	return ""
}
