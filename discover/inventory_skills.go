package discover

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type fileStamp struct {
	size   int64
	digest [sha256.Size]byte
}

type skillEntry struct {
	CapturedSkill
	uri         string
	frontmatter [sha256.Size]byte
	manifest    map[string]fileStamp
	checked     map[string]bool // nil if contradictory entries invalidate the manifest
}

func skillChanges(_ string, now, prev *skillEntry) []string {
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
	digest, ok := headerDigest(fields)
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
		if len(skillChanges(name, s, prior)) != 0 {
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

func capturedFile(uri string, result object) ([]byte, string) {
	contents, _ := result["contents"].([]any)
	if len(contents) != 1 {
		return nil, "invalid_resource"
	}
	item, _ := contents[0].(object)
	if uri == "" || item["uri"] != uri {
		return nil, "resource_mismatch"
	}
	value, blob, ok := resourceValue(item)
	if !ok {
		return nil, "invalid_resource"
	}
	if !blob {
		return []byte(value), ""
	}
	data, err := base64.StdEncoding.Strict().DecodeString(value)
	if err != nil {
		return nil, "invalid_resource"
	}
	return data, ""
}

func (r *instructionReader) readResource(ctx context.Context, params, result object) string {
	uri, _ := params["uri"].(string)
	data, issue := capturedFile(uri, result)
	entries := r.files[uri]
	if len(entries) == 0 {
		if issue != "" {
			return issue
		}
		return "unbound_resource"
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
		if code == "" {
			code = entry.verify(ctx, uri, stamp, data)
		}
		if first == "" {
			first = code
		}
		// A failed read stays failed even if a later copy matches.
		prior, seen := entry.checked[uri]
		entry.checked[uri] = code == "" && (!seen || prior)
	}
	return first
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

func (s *skillEntry) verify(ctx context.Context, uri string, stamp fileStamp, data []byte) string {
	if !s.Dynamic {
		expected := s.manifest[uri]
		if expected.size != stamp.size {
			return "size_mismatch"
		}
		if expected.digest != stamp.digest {
			return "digest_mismatch"
		}
	}
	if uri != s.uri {
		return ""
	}
	header, _ := frontmatterHeader(data, 64<<10)
	if header == nil || !utf8.Valid(data) {
		return "invalid_frontmatter"
	}
	var source InventorySource
	digest, ok := headerDigest(source.yamlObject(ctx, header, true))
	if !ok {
		return "invalid_frontmatter"
	}
	if digest != s.frontmatter {
		return "frontmatter_mismatch"
	}
	return ""
}

func headerDigest(fields object) ([sha256.Size]byte, bool) {
	if fields == nil {
		return [sha256.Size]byte{}, false
	}
	normalizeHeader(fields)
	data, err := json.Marshal(fields)
	return sha256.Sum256(data), err == nil
}

// Both parsers give us private, depth-bounded trees. Compare numeric
// values, not spellings, without rounding or expanding powers of ten.
func normalizeHeader(v any) any {
	switch x := v.(type) {
	case object:
		for k, child := range x {
			x[k] = normalizeHeader(child)
		}
	case []any:
		for i, child := range x {
			x[i] = normalizeHeader(child)
		}
	case json.Number:
		n := x.String()
		var exp int64
		if i := strings.IndexAny(n, "eE"); i >= 0 {
			var err error
			exp, err = strconv.ParseInt(n[i+1:], 10, 32)
			if err != nil {
				return json.Number("invalid")
			}
			n = n[:i]
		}
		n, negative := strings.CutPrefix(n, "-")
		whole, fraction, _ := strings.Cut(n, ".")
		digits := strings.TrimLeft(whole+fraction, "0")
		if digits == "" {
			return json.Number("0")
		}
		coeff := strings.TrimRight(digits, "0")
		exp += int64(len(digits) - len(coeff) - len(fraction))
		if negative {
			coeff = "-" + coeff
		}
		return json.Number(coeff + "e" + strconv.FormatInt(exp, 10))
	}
	return v
}
