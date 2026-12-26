package discover

import (
	"context"
	"maps"
	"slices"
	"strings"
)

// InstructionCatalog describes one family of instructions from one source.
// Pages counts list pages, not lookups. A lookup alone never establishes
// that the returned prompt or skill appeared in a listing.
type InstructionCatalog struct {
	Client          string          `json:"client"`
	Scope           string          `json:"scope"`
	Server          string          `json:"server"`
	AccessProfile   string          `json:"access_profile"`
	CapturedAt      string          `json:"captured_at"`
	Transport       string          `json:"transport,omitempty"`
	ProtocolVersion string          `json:"protocol_version,omitempty"`
	Capabilities    []string        `json:"capabilities,omitempty"`
	Extensions      []string        `json:"extensions,omitempty"`
	Kind            string          `json:"kind"`
	Pages           int             `json:"pages"`
	PageCache       []PageCache     `json:"page_cache,omitempty"`
	Prompts         []ListedPrompt  `json:"prompts,omitempty"`
	ReceivedPrompts []string        `json:"received_prompts,omitempty"`
	Skills          []CapturedSkill `json:"skills,omitempty"`
	Issues          []string        `json:"issues,omitempty"`
	Diff            *CatalogDiff    `json:"diff,omitempty"`
}

// ListedPrompt omits template text, parameter names and supplied arguments.
type ListedPrompt struct {
	Name      string `json:"name"`
	Arguments int    `json:"arguments"`
	Required  int    `json:"required"`
}

// CapturedSkill counts distinct verified files. EntryStatus concerns only
// the root SKILL.md, never approval, activation or safety.
type CapturedSkill struct {
	Name          string           `json:"name"`
	Listed        bool             `json:"listed"`
	Dynamic       bool             `json:"dynamic"`
	DeclaredFiles int              `json:"declared_files,omitempty"`
	VerifiedFiles int              `json:"verified_files"`
	EntryStatus   string           `json:"entry_status"`
	Scan          *SkillScan       `json:"scan,omitempty"`
	Bundle        *SkillBundleScan `json:"bundle,omitempty"`
}

type promptArgument struct {
	description string
	required    bool
}

type promptEntry struct {
	ListedPrompt
	description string
	args        map[string]promptArgument
	messages    *promptRead
}

type instructionReader struct {
	kind     string
	prompts  map[string]promptEntry
	received map[string]bool
	skills   map[string]*skillEntry // keyed by the exact URI, never by display name
	names    map[string]bool
	files    map[string][]*skillEntry
	reads    captureReadOptions
}

func newInstructionReader(kind string) *instructionReader {
	r := &instructionReader{kind: kind}
	if kind == "prompts" {
		r.prompts = make(map[string]promptEntry)
		r.received = make(map[string]bool)
	} else {
		r.skills = make(map[string]*skillEntry)
		r.names = make(map[string]bool)
		r.files = make(map[string][]*skillEntry)
	}
	return r
}

func (c *capture) instructionReport() *InstructionCatalog {
	r := c.instructions
	out := &InstructionCatalog{Client: c.Client, Scope: c.Scope, Server: c.Server, AccessProfile: c.AccessProfile,
		CapturedAt: c.CapturedAt, Transport: c.Transport, ProtocolVersion: c.ProtocolVersion, Kind: r.kind,
		Capabilities: c.Capabilities, Extensions: c.Extensions,
		Pages: c.Pages, PageCache: c.PageCache, Issues: c.Issues, Diff: c.Diff, ReceivedPrompts: sortedKeys(r.received)}
	for _, name := range sortedKeys(r.prompts) {
		out.Prompts = append(out.Prompts, r.prompts[name].ListedPrompt)
	}
	for _, key := range sortedKeys(r.skills) {
		out.Skills = append(out.Skills, r.skills[key].report())
	}
	slices.SortStableFunc(out.Skills, func(a, b CapturedSkill) int { return strings.Compare(a.Name, b.Name) })
	return out
}

func optionalText(m object, key string) (string, bool) {
	v, exists := m[key]
	text, ok := v.(string)
	return text, !exists || ok
}

func (r *instructionReader) add(item object) string {
	if r.kind == "skills" {
		return r.addSkill(item, true)
	}
	name, _ := item["name"].(string)
	desc, ok := optionalText(item, "description")
	if !safeLabel(name) || !ok {
		return "invalid_prompt"
	}
	if _, duplicate := r.prompts[name]; duplicate {
		return "duplicate_prompt"
	}
	args, ok := item["arguments"].([]any)
	if _, set := item["arguments"]; set && !ok {
		return "invalid_prompt"
	}
	p := promptEntry{ListedPrompt: ListedPrompt{Name: name, Arguments: len(args)}, description: desc, args: make(map[string]promptArgument, len(args))}
	for _, raw := range args {
		arg, _ := raw.(object)
		key, _ := arg["name"].(string)
		desc, text := optionalText(arg, "description")
		required, isBool := arg["required"].(bool)
		_, set := arg["required"]
		_, duplicate := p.args[key]
		if strings.TrimSpace(key) == "" || duplicate || !text || set && !isBool {
			return "invalid_prompt"
		}
		if required {
			p.Required++
		}
		p.args[key] = promptArgument{desc, required}
	}
	r.prompts[name] = p
	return ""
}

func (r *instructionReader) receive(ctx context.Context, method string, params, result object) string {
	switch method {
	case "skills/get":
		item, _ := result["skill"].(object)
		uri, _ := params["uri"].(string)
		if uri == "" || uri != item["uri"] {
			return "resource_mismatch"
		}
		return r.addSkill(item, false)
	case "resources/read":
		return r.readResource(ctx, params, result)
	}
	name, _ := params["name"].(string)
	if !safeLabel(name) {
		return "invalid_prompt"
	}
	for _, key := range []string{"arguments", "inputResponses"} {
		v, set := params[key]
		if args, ok := v.(object); set && (!ok || len(args) > 0) {
			return "unexpected_arguments"
		}
	}
	msgs, ok := result["messages"].([]any)
	if !ok || len(msgs) == 0 {
		return "invalid_prompt_result"
	}
	// Direct lookups record receipt but never manufacture a listed prompt.
	p, listed := r.prompts[name]
	var shape []PromptMessageShape
	if listed && r.reads.compare {
		shape = make([]PromptMessageShape, 0, len(msgs))
	}
	for _, raw := range msgs {
		msg, _ := raw.(object)
		content, _ := msg["content"].(object)
		role, _ := msg["role"].(string)
		if role != "user" && role != "assistant" || !promptContent(content) {
			return "invalid_prompt_result"
		}
		if shape != nil {
			kind, _ := content["type"].(string)
			shape = append(shape, PromptMessageShape{Role: role, ContentType: kind})
		}
	}
	if shape != nil {
		if !p.recordMessages(params, shape) {
			return "invalid_request_meta"
		}
		r.prompts[name] = p
	}
	r.received[name] = true
	return ""
}

// A minimized capture can replace text and media data with empty strings.
// Check the shape, never interpret or fetch message content.
func promptContent(m object) bool {
	switch m["type"] {
	case "text":
		_, ok := m["text"].(string)
		return ok
	case "image", "audio":
		_, ok := m["data"].(string)
		mime, _ := m["mimeType"].(string)
		return ok && mime != ""
	case "resource_link":
		name, _ := m["name"].(string)
		uri, _ := m["uri"].(string)
		return name != "" && uri != ""
	case "resource":
		res, _ := m["resource"].(object)
		uri, _ := res["uri"].(string)
		_, _, valid := resourceValue(res)
		return uri != "" && valid
	}
	return false
}

func (d *CatalogDiff) promptChanges(name string, now, prev promptEntry) []string {
	var fields []string
	if now.description != prev.description {
		fields = append(fields, "description")
	}
	if !maps.Equal(now.args, prev.args) {
		fields = append(fields, "arguments")
	}
	if d.promptMessagesChanged(name, prev.messages, now.messages) {
		fields = append(fields, "messages.structure")
	}
	return fields
}
