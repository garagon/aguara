package discover

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

type fileStamp struct {
	size   int64
	digest [sha256.Size]byte
}

type skillReadOptions struct {
	roots   map[string][]byte // Only an explicit scan retains the documents.
	compare bool
}

type skillBody struct {
	document fileStamp
	client   [sha256.Size]byte
	content  [sha256.Size]byte
}

type skillEntry struct {
	CapturedSkill
	uri         string
	frontmatter [sha256.Size]byte
	manifest    map[string]fileStamp
	checked     map[string]bool // nil if contradictory entries invalidate the manifest
	body        *skillBody      // only for listed roots in a comparison
}

func skillDeclarationChanges(now, prev *skillEntry) []string {
	var fields []string
	if now.uri != prev.uri {
		fields = append(fields, "uri")
	}
	if now.frontmatter != prev.frontmatter {
		fields = append(fields, "frontmatter")
	}
	if now.Dynamic != prev.Dynamic || !maps.Equal(now.manifest, prev.manifest) {
		fields = append(fields, "manifest")
	}
	return fields
}

func (d *CatalogDiff) skillChanges(name string, now, prev *skillEntry) []string {
	fields := skillDeclarationChanges(now, prev)
	var gap string
	switch {
	case now.uri != prev.uri, now.body == nil && prev.body == nil:
		return fields
	case prev.body == nil:
		gap = "missing_before"
	case now.body == nil:
		gap = "missing_after"
	case now.body.client != prev.body.client:
		gap = "different_client_capabilities"
	default:
		if now.body.content != prev.body.content {
			fields = append(fields, "instructions")
		}
		return fields
	}
	if d.SkillBodiesUncompared == nil {
		d.SkillBodiesUncompared = make(map[string]string)
	}
	d.SkillBodiesUncompared[name] = gap
	return fields
}

// Use the wire URI as an opaque key within one capture. Do not resolve,
// clean, fetch or materialize it. Support files must stay under the root.
func validSkillURI(uri string) bool {
	u, err := url.Parse(uri)
	if err != nil || !u.IsAbs() || u.Opaque != "" || u.User != nil || strings.ContainsAny(uri, " ?#\\") ||
		!strings.HasPrefix(u.Path, "/") || u.Scheme == "skill" && u.Host == "" {
		return false
	}
	for part := range strings.SplitSeq(u.EscapedPath()[1:], "/") {
		s, err := url.PathUnescape(part)
		if err != nil || s == "" || s == "." || s == ".." || strings.ContainsAny(s, "/\\\x00") {
			return false
		}
	}
	return true
}

func (s *skillEntry) readManifest(raw any) string {
	if raw == "dynamic" {
		s.Dynamic = true
		return ""
	}
	files, ok := raw.([]any)
	if !ok {
		return "invalid_manifest"
	}
	if len(files) > 512 {
		return "manifest_limit"
	}
	dir := strings.TrimSuffix(s.uri, "SKILL.md")
	s.manifest = make(map[string]fileStamp, len(files))
	var remaining int64 = 16 << 20
	for _, v := range files {
		file, _ := v.(object)
		uri, _ := file["uri"].(string)
		size, ok := callInteger(file["size"])
		digest, _ := file["digest"].(string)
		digits, prefix := strings.CutPrefix(digest, "sha256:")
		if !strings.HasPrefix(uri, dir) || !validSkillURI(uri) || !ok || size < 0 || !prefix || len(digits) != 2*sha256.Size || digits != strings.ToLower(digits) {
			return "invalid_manifest"
		}
		if size > remaining {
			return "manifest_limit"
		}
		remaining -= size
		if _, dup := s.manifest[uri]; dup {
			return "ambiguous_resource"
		}
		stamp := fileStamp{size: size}
		if _, err := hex.Decode(stamp.digest[:], []byte(digits)); err != nil {
			return "invalid_manifest"
		}
		s.manifest[uri] = stamp
	}
	if _, found := s.manifest[s.uri]; !found {
		return "incomplete_manifest"
	}
	s.DeclaredFiles = len(files)
	return ""
}

// Agent Skills directory names, restricted to the report's ASCII labels.
var skillName = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

func (r *instructionReader) addSkill(item object, listed bool) string {
	uri, _ := item["uri"].(string)
	fields, _ := item["frontmatter"].(object)
	name, _ := fields["name"].(string)
	desc, _ := fields["description"].(string)
	if len(name) > 64 || !skillName.MatchString(name) || !safeLabel(name) || strings.TrimSpace(desc) == "" ||
		!strings.HasSuffix(uri, "/"+name+"/SKILL.md") || !validSkillURI(uri) {
		return "invalid_skill"
	}
	digest, ok := canonicalObjectDigest(fields)
	if !ok {
		return "invalid_skill"
	}
	s := &skillEntry{CapturedSkill: CapturedSkill{Name: name, Listed: listed},
		uri: uri, frontmatter: digest, checked: make(map[string]bool)}
	if issue := s.readManifest(item["resources"]); issue != "" {
		return issue
	}
	if prior := r.skills[uri]; prior != nil {
		if listed {
			prior.checked = nil
			return "duplicate_skill"
		}
		if len(skillDeclarationChanges(s, prior)) != 0 {
			prior.checked = nil
			return "entry_changed"
		}
		return ""
	}
	r.skills[uri] = s
	if s.Dynamic {
		r.files[uri] = append(r.files[uri], s)
	}
	for file := range s.manifest {
		r.files[file] = append(r.files[file], s)
	}
	if r.names[name] {
		return "ambiguous_name"
	}
	r.names[name] = true
	return ""
}

// Called only after rejecting ambiguous names. A direct lookup adds
// evidence, not a new member of the server's advertised listing.
func (r *instructionReader) listedSkills() map[string]*skillEntry {
	listed := make(map[string]*skillEntry)
	for _, s := range r.skills {
		if s.Listed {
			listed[s.Name] = s
		}
	}
	return listed
}

func resourceValue(m object) (value string, binary, valid bool) {
	text, hasText := m["text"]
	blob, hasBlob := m["blob"]
	if hasText == hasBlob {
		return "", false, false
	}
	if hasBlob {
		value, valid = blob.(string)
	} else {
		value, valid = text.(string)
	}
	return value, hasBlob, valid
}

func (r *instructionReader) readResource(ctx context.Context, params, result object) string {
	uri, _ := params["uri"].(string)
	item, data, issue := capturedResource(uri, result)
	entries := r.files[uri]
	if len(entries) == 0 {
		if issue != "" {
			return issue
		}
		return "unbound_resource"
	}
	if text, ok := item["text"].(string); ok {
		data = []byte(text)
	}
	stamp := fileStamp{size: int64(len(data)), digest: sha256.Sum256(data)}
	// A nested SKILL.md can appear in two manifests. Check both claims
	// independently; only its own entry can attest to the frontmatter.
	first := issue
	for _, entry := range entries {
		if entry.checked == nil {
			continue
		}
		code := issue
		var body []byte
		if code == "" {
			body, code = entry.verify(ctx, uri, stamp, data)
		}
		// Integrity is independent of scan coverage. A failed read stays
		// failed even if a later copy matches.
		prior, seen := entry.checked[uri]
		entry.checked[uri] = code == "" && (!seen || prior)

		// Dynamic reads can match the header but disagree on the body.
		// Don't choose a document to scan or compare based on arrival order.
		if code == "" && uri == entry.uri {
			code = r.reads.record(entry, params, stamp, data, body)
		}
		if first == "" {
			first = code
		}
	}
	return first
}

func (o skillReadOptions) record(s *skillEntry, params object, stamp fileStamp, data, body []byte) string {
	if o.roots != nil {
		if prior, found := o.roots[s.uri]; !found {
			o.roots[s.uri] = data
		} else if !bytes.Equal(prior, data) {
			return "conflicting_skill_reads"
		}
	}
	if !o.compare || !s.Listed {
		return ""
	}
	// The read request, not the optional discovery exchange, determines
	// which client capabilities accompanied this particular document.
	meta, _ := params["_meta"].(object)
	client, _ := meta["io.modelcontextprotocol/clientCapabilities"].(object)
	sum, ok := canonicalObjectDigest(client)
	if !ok {
		return "invalid_request_meta"
	}
	// Require one unambiguous document per capture. Only normalize line
	// endings when comparing the verified bodies across captures.
	if s.body != nil {
		if s.body.document != stamp || s.body.client != sum {
			return "conflicting_skill_reads"
		}
		return ""
	}
	if bytes.Contains(body, []byte("\r\n")) {
		body = bytes.ReplaceAll(body, []byte("\r\n"), []byte("\n"))
	}
	s.body = &skillBody{document: stamp, client: sum, content: sha256.Sum256(body)}
	return ""
}

func (s *skillEntry) report() CapturedSkill {
	out := s.CapturedSkill
	ok, read := s.checked[s.uri]
	switch {
	case s.checked == nil:
		out.EntryStatus = "unverified"
	case !read:
		out.EntryStatus = "not_read"
	case !ok:
		out.EntryStatus = "unverified"
	case s.Dynamic:
		out.EntryStatus = "frontmatter_only"
	default:
		out.EntryStatus = "verified"
	}
	if !s.Dynamic {
		for _, verified := range s.checked {
			if verified {
				out.VerifiedFiles++
			}
		}
	}
	return out
}

func (s *skillEntry) verify(ctx context.Context, uri string, stamp fileStamp, data []byte) ([]byte, string) {
	if !s.Dynamic {
		expected := s.manifest[uri]
		if expected.size != stamp.size {
			return nil, "size_mismatch"
		}
		if expected.digest != stamp.digest {
			return nil, "digest_mismatch"
		}
	}
	if uri != s.uri {
		return nil, ""
	}
	header, body, _ := splitFrontmatter(data, 64<<10)
	if header == nil || !utf8.Valid(data) {
		return nil, "invalid_frontmatter"
	}
	var source InventorySource
	digest, ok := canonicalObjectDigest(source.yamlObject(ctx, header, true))
	if !ok {
		return nil, "invalid_frontmatter"
	}
	if digest != s.frontmatter {
		return nil, "frontmatter_mismatch"
	}
	return body, ""
}
