package pattern

import (
	"context"
	"strconv"
	"strings"

	"github.com/garagon/aguara/internal/rules"
)

// The four SC-EX-001 patterns describe file names, not operations. Inspect
// Python call sites once per input, only when a path could match. Never
// let a write, a path constructor or a different argument stand in for a read.
func credentialReads(ctx context.Context, text string, patterns []rules.CompiledPattern, mask uint64, blob *decodedSpan) [][]matchHit {
	c := credentialScan{patterns: patterns, mask: mask, blob: blob, hits: make([][]matchHit, len(patterns))}
	c.scan(ctx, text, 0, 1, nil)
	// A quoted blob can contain a complete script. In the spliced view the
	// enclosing quotes belong to the outer script, not to the decoded program.
	if blob != nil && (blob.start > 0 || blob.end < len(text)) {
		c.scan(ctx, text[blob.start:blob.end], blob.start, 1+strings.Count(text[:blob.start], "\n"), nil)
	}
	return c.hits
}

type credentialScan struct {
	patterns []rules.CompiledPattern
	mask     uint64
	blob     *decodedSpan
	hits     [][]matchHit
}

// Track only explicit bindings. An unrelated assignment masks a path,
// imported reader or builtin in this scope, not in sibling functions.
type pyReadScope struct {
	parent              *pyReadScope
	indent              int
	names               map[string]pyBinding
	loop                *pyReadLoop
	changed             map[*pyReadSequence]*pyReadSequence
	class, method, init bool
}

type pyBinding struct {
	path                        credentialPath
	sequence                    *pyReadSequence
	module, opener              string
	constructor, enumerator     bool
	configFactory, configReader bool
	mode                        pyMode
	pending                     *pendingRead
	builder                     string
}

func (s *pyReadScope) lookup(name string) pyBinding {
	for depth := 0; s != nil && depth < 24; depth++ {
		if v, ok := s.names[name]; ok {
			if v.path.expired() {
				v.path = credentialPath{}
			}
			return v
		}
		s = s.parent
	}
	return defaultBinding(name)
}

func defaultBinding(name string) pyBinding {
	switch name {
	case "open":
		return pyBinding{opener: "builtins"}
	case "enumerate":
		return pyBinding{enumerator: true}
	case "Path", "PosixPath", "WindowsPath":
		return pyBinding{constructor: true}
	case "pathlib", "io", "builtins", "codecs", "gzip", "bz2", "lzma", "aiofiles", "os", "configparser":
		return pyBinding{module: name}
	}
	return pyBinding{}
}

func (s *pyReadScope) bind(name string, value pyBinding) {
	if value == (pyBinding{}) && s.parent.lookup(name) == (pyBinding{}) {
		delete(s.names, name)
		return
	}
	if s.names == nil {
		s.names = make(map[string]pyBinding)
	}
	s.names[name] = value
}

func (s *pyReadScope) imports(t []pyToken) {
	from := ""
	i := 1
	if t[0].text == "from" {
		if len(t) >= 6 && t[1].text == "os" && t[2].text == "." && t[3].text == "path" && t[4].text == "import" {
			from = "os.path"
			i = 5
		} else if len(t) >= 4 && t[2].text == "import" {
			from = t[1].text
			i = 3
		} else {
			return
		}
	}
	for ; i < len(t); i++ {
		if !pyNameByte(t[i].text[0]) {
			continue
		}
		name := t[i].text
		var v pyBinding
		switch {
		case from == "":
			v.module = defaultBinding(name).module
		case from == "pathlib":
			v.constructor = defaultBinding(name).constructor
		case from == "configparser":
			v.configFactory = configFactory(name)
		case from == "builtins" && name == "enumerate":
			v.enumerator = true
		case from == "os.path" && pyPathBuilder(name):
			v.builder = name
		case name == "open":
			v.opener = defaultBinding(from).module
		}
		if i+2 < len(t) && t[i+1].text == "as" {
			i += 2
			name = t[i].text
		}
		s.bind(name, v)
	}
}

// Only keep the signature and source span, not arbitrary arguments or data.
type credentialPath struct {
	kinds      uint64
	marker     string
	start, end int
	loop       *pyReadLoop
	object     bool // a pathlib receiver, not just a filename
	below      int  // path components between a credential directory and the leaf
	dotenvBase bool // .env[.suffix], not a name like public.env
}

func (p credentialPath) expired() bool {
	return p.loop != nil && p.loop.done
}

// Keep the filename and its type together. A public Path and a sensitive
// string are enough for open(), but neither is a sensitive .read_text()
// receiver. Prefer a sensitive Path when both forms occur.
func (p credentialPath) alternative(q credentialPath) credentialPath {
	if p.kinds != 0 && (q.kinds == 0 || p.object) {
		return p
	}
	if q.kinds != 0 || q.object {
		return q
	}
	return p
}

func (p *credentialPath) add(q credentialPath) {
	p.kinds |= q.kinds
	if q.marker != "" {
		p.marker, p.start, p.end = q.marker, q.start, q.end
		p.below, p.dotenvBase = q.below, q.dotenvBase
		p.loop = q.loop
	}
}

// Parent and name changes discard the old filename. Keep a directory
// marker only while the resulting path is still inside that directory.
func (p credentialPath) parent(n int) credentialPath {
	if p.below < n {
		return credentialPath{object: p.object}
	}
	p.below -= n
	return p
}

func (p *credentialPath) join(q credentialPath) {
	if p.kinds != 0 {
		p.below++
	}
	p.add(q)
}

func (s *pyReadScope) atIndent(indent int) *pyReadScope {
	for s.parent != nil && indent <= s.indent {
		s = s.parent
	}
	for s.loop != nil && indent <= s.loop.indent {
		s.loop.done = true
		s.loop = s.loop.parent
	}
	return s
}

func (c *credentialScan) statement(t []pyToken, s *pyReadScope, indent int) *pyReadScope {
	// Delimiter indexes are relative to the original token slice.
	head := 0
	if t[0].text == "async" && len(t) > 1 {
		head++
	}
	switch t[head].text {
	case "def", "class":
		if len(t) <= head+1 {
			return s
		}
		s.bind(t[head+1].text, pyBinding{})
		s = &pyReadScope{parent: s, indent: indent, class: t[head].text == "class"}
		if args := head + 2; len(t) > args && t[args].text == "(" && t[head].text == "def" {
			s.method = s.parent.class && args+1 < t[args].pair && t[args+1].text == "self"
			s.init = s.method && t[head+1].text == "__init__"
			for a := args + 1; a < t[args].pair; a = pyNextArg(t, a, t[args].pair) + 1 {
				s.bind(t[a].text, pyBinding{})
			}
		}
	case "for":
		c.loopHeader(t, s, head, indent)
		return s
	case "del":
		if len(t) > head+1 {
			if len(t) > head+2 && t[head+2].text == "[" && t[head+2].pair > head+2 {
				c.mutateList(s, t[head+1].text, "index", t[head+3:t[head+2].pair], nil)
			} else {
				s.bind(t[head+1].text, pyBinding{})
			}
		}
	case "from", "import":
		s.imports(t)
		return s
	}
	pending := c.reads(t, s)
	if len(t) < 3 || !pyNameByte(t[0].text[0]) {
		return s
	}
	if len(t) == 4 && t[1].text == "*" && t[2].text == "=" && t[3].text == "0" {
		s.setList(s.lookup(t[0].text).sequence, nil)
		s.bind(t[0].text, pyBinding{})
		return s
	}
	if t[1].text == "[" && t[1].pair > 1 {
		eq := t[1].pair + 1
		if eq+1 < len(t) && t[eq].text == "=" && t[eq+1].text != "=" {
			p := c.path(t, s, eq+1, len(t), 0)
			c.mutateList(s, t[0].text, "index", t[2:eq-1], &p)
		}
	}
	// Only __init__ can publish a path to other methods of its own class.
	// A later method's reassignment shadows that field in this method only.
	if s.method && len(t) >= 5 && t[0].text == "self" && t[1].text == "." && t[3].text == "=" && t[4].text != "=" {
		dst := s
		if s.init {
			dst = s.parent
		}
		dst.bind("."+t[2].text, pyBinding{path: c.path(t, s, 4, len(t), 0)})
		return s
	}
	eq := 1
	if t[1].text == "," {
		// Unpacking a new value masks the previous names. Do not guess
		// which element of a function's return value is a filename.
		for eq+1 < len(t) && t[eq].text == "," && pyNameByte(t[eq+1].text[0]) {
			eq += 2
		}
		if eq+1 < len(t) && t[eq].text == "=" && t[eq+1].text != "=" {
			for i := 0; i < eq; i += 2 {
				s.bind(t[i].text, pyBinding{})
			}
		}
		return s
	}
	if t[1].text == ":" && len(t) > 3 { // annotated local, e.g. cfg: Path = ...
		eq = 3
		for eq < len(t) && t[eq].text != "=" {
			eq++
		}
	}
	if eq+1 < len(t) && t[eq].text == "=" && t[eq+1].text != "=" {
		// Resolve the right-hand side once, before rebinding any alias.
		last := 0
		for eq+3 < len(t) && pyNameByte(t[eq+1].text[0]) && t[eq+2].text == "=" && t[eq+3].text != "=" {
			last, eq = eq+1, eq+2
		}
		v := pyBinding{
			path: c.path(t, s, eq+1, len(t), 0), mode: s.mode(t, eq+1, len(t)), pending: pending,
			sequence:     c.sequence(t, s, eq+1, len(t)),
			configReader: s.isConfigReader(t, eq+1, len(t)),
		}
		for i := 0; i <= last; i += 2 {
			s.bind(t[i].text, v)
			if t[i].text == "self" {
				s.method = false
			}
		}
	}
	return s
}

func configFactory(name string) bool {
	return name == "ConfigParser" || name == "RawConfigParser"
}

// ConfigParser.read takes filenames, unlike file.read, whose argument is
// a byte count. A similarly named method on an arbitrary object is not a sink.
func (s *pyReadScope) isConfigReader(t []pyToken, i, end int) bool {
	if i+1 == end {
		return s.lookup(t[i].text).configReader
	}
	if i+2 >= end {
		return false
	}
	if t[i+1].text == "(" && t[i+1].pair == end-1 {
		return s.lookup(t[i].text).configFactory
	}
	return i+4 < end && t[i+1].text == "." && configFactory(t[i+2].text) &&
		t[i+3].text == "(" && t[i+3].pair == end-1 && s.lookup(t[i].text).module == "configparser"
}

func (c *credentialScan) configFiles(t []pyToken, s *pyReadScope, i, end int) credentialPath {
	for first := true; i < end; first = false {
		next := pyNextArg(t, i, end)
		if i+1 < next && t[i+1].text == "=" {
			if t[i].text != "filenames" {
				i = next + 1
				continue
			}
			i += 2
		} else if !first {
			break
		}
		if files := s.listState(c.sequence(t, s, i, next)); files != nil {
			return files.item
		}
		return c.path(t, s, i, next, 0)
	}
	return credentialPath{}
}

// A method from pathlib must not turn gui.Path into a reader.
func (s *pyReadScope) qualified(t []pyToken, i, start int) pyBinding {
	if i == start {
		return s.lookup(t[i].text)
	}
	if i == start+2 && t[i-1].text == "." && s.lookup(t[start].text).module == "pathlib" {
		return pyBinding{constructor: defaultBinding(t[i].text).constructor}
	}
	return pyBinding{}
}

func pyPathBuilder(name string) bool {
	switch name {
	case "expanduser", "expandvars", "abspath", "normpath", "realpath", "join", "joinpath", "str", "fspath", "PurePath", "PurePosixPath", "PureWindowsPath":
		return true
	}
	return false
}

// A deferred read is limited to a direct assignment or with ... as name.
// Invalidated on rebinding. Do not infer arbitrary handle or parameter flow.
func (c *credentialScan) reads(t []pyToken, s *pyReadScope) *pendingRead {
	var pending *pendingRead
	alias := -1
	for i := 0; i < len(t); i++ {
		token := t[i]
		// Evaluate the context expression before rebinding its alias, even
		// when the same name is used on both sides of "as".
		if token.text == "as" && i+1 < len(t) && pyNameByte(t[i+1].text[0]) {
			var bound pyBinding
			if i == alias {
				bound.pending = pending
				pending = nil
			}
			s.bind(t[i+1].text, bound)
		}
		paren := i + 1
		if i > 0 && t[i-1].text == "(" && t[i-1].pair == i+1 && (i == 1 || !pyNameByte(t[i-2].text[0])) {
			paren++
		}
		if paren >= len(t) || t[paren].text != "(" || t[paren].pair < 0 || i > 0 && t[i-1].text == "def" {
			continue
		}
		end := t[paren].pair
		if i >= 2 && t[i-1].text == "." && (i == 2 || t[i-3].text != ".") {
			switch token.text {
			case "clear", "pop", "remove", "sort", "reverse", "append", "extend", "insert":
				c.mutateList(s, t[i-2].text, token.text, t[paren+1:end], nil)
			}
		}
		if pyReadMethod(token.text) && i >= 2 && t[i-1].text == "." {
			if f := s.lookup(t[i-2].text).pending; f != nil && (i < 3 || t[i-3].text != ".") {
				c.emit(f.call, f.path)
			} else if token.text == "read" && s.isConfigReader(t, pyReceiverStart(t, i-1), i-1) {
				if p := c.configFiles(t, s, paren+1, end); p.kinds != 0 {
					c.emit(token, p)
				}
			}
			continue
		}
		p, mode := c.readCall(t, s, i, paren, end)
		if p.kinds == 0 || mode == writeMode {
			continue
		}
		if mode == readMode || end+3 < len(t) && t[end+1].text == "." && pyReadMethod(t[end+2].text) && t[end+3].text == "(" {
			c.emit(token, p)
		} else if end+2 < len(t) && t[end+1].text == "as" {
			alias, pending = end+1, &pendingRead{token, p}
		} else if end == len(t)-1 && len(t) > 2 && t[1].text == "=" {
			pending = &pendingRead{token, p}
		}
	}
	return pending
}

func (c *credentialScan) readCall(t []pyToken, s *pyReadScope, i, paren, end int) (credentialPath, pyMode) {
	name := t[i].text
	if i == 0 || t[i-1].text != "." {
		if module := s.lookup(name).opener; module != "" {
			return c.openPath(t, s, paren+1, end, credentialPath{}, module)
		}
		return credentialPath{}, unknownMode
	}
	if i < 2 || name != "open" && name != "read_text" && name != "read_bytes" {
		return credentialPath{}, unknownMode
	}
	start := pyReceiverStart(t, i-1)
	b := s.qualified(t, i-2, start)
	if name == "open" && b.module != "" && b.module != "pathlib" && b.module != "configparser" {
		return c.openPath(t, s, paren+1, end, credentialPath{}, b.module)
	}
	if b.constructor { // unbound Path.read_text(p) or Path.open(p, mode)
		p := c.path(t, s, paren+1, pyNextArg(t, paren+1, end), 0)
		if !p.object {
			return credentialPath{}, unknownMode
		}
		if name == "open" {
			return c.openPath(t, s, paren+1, end, credentialPath{}, "builtins")
		}
		return p, readMode
	}
	p := c.path(t, s, start, i-1, 0)
	if !p.object {
		return credentialPath{}, unknownMode
	}
	if name == "open" {
		return c.openPath(t, s, paren+1, end, p, "")
	}
	return p, readMode
}

func (c *credentialScan) emit(token pyToken, p credentialPath) {
	if p.expired() {
		return
	}
	hit := matchHit{start: token.start, end: token.start + len(token.text), line: token.line, endLine: token.line, text: token.text + " " + p.marker}
	if c.blob != nil && !c.blob.touches(hit) {
		hit.start, hit.end = p.start, p.end
	}
	for n := range c.patterns {
		if p.kinds&(1<<n) != 0 {
			c.hits[n] = append(c.hits[n], hit)
		}
	}
}

type pyMode uint8

const (
	unknownMode pyMode = iota
	readMode
	writeMode
)

// Resolve literal modes and their simple assignments. A variable name is
// never itself a mode (e.g. "raw" or "write_flags").
func (s *pyReadScope) mode(t []pyToken, i, end int) pyMode {
	for i < end && t[i].text == "(" && t[i].pair == end-1 {
		i++
		end--
	}
	if i+1 == end && !pyQuoted(t[i].text) {
		return s.lookup(t[i].text).mode
	}
	var mode string
	for ; i < end; i++ {
		if t[i].text == "+" {
			continue
		}
		if !pyQuoted(t[i].text) || len(t[i].text) > 10 || len(mode) > 4 {
			return unknownMode
		}
		mode += strings.Trim(t[i].text, "'\"")
	}
	if len(mode) > 4 || strings.Trim(mode, "rwaxbt+U") != "" {
		return unknownMode
	}
	switch {
	case strings.ContainsAny(mode, "wx"): // truncate or create, never read existing contents
		return writeMode
	case strings.ContainsAny(mode, "rU") || strings.Contains(mode, "a") && strings.Contains(mode, "+"):
		return readMode
	case strings.Contains(mode, "a"):
		return writeMode
	}
	return unknownMode
}

func pyReadMethod(name string) bool {
	switch name {
	case "read", "read1", "readline", "readlines", "readinto", "readinto1", "readall", "peek":
		return true
	}
	return false
}

// Keep an opener with an unknown mode only if a subsequent explicit
// read can be tied to that very handle. Use the opening line as evidence.
type pendingRead struct {
	call pyToken
	path credentialPath
}

// Only the file operand can supply a filename. For path.open the receiver
// is the path and the first positional argument is the mode.
func (c *credentialScan) openPath(t []pyToken, s *pyReadScope, i, end int, p credentialPath, module string) (credentialPath, pyMode) {
	method := p.object
	mode := readMode
	if module == "os" {
		mode = unknownMode
	}
	for pos := 0; i < end; pos++ {
		next := pyNextArg(t, i, end)
		key := ""
		if i+1 < next && t[i+1].text == "=" {
			key = t[i].text
			i += 2
		}
		switch {
		case !method && (key == "" && pos == 0 || key == "file" || key == "path" && module == "os" || key == "filename" && module != ""):
			p = c.path(t, s, i, next, 0)
		case module == "os":
			if key == "flags" || key == "" && pos == 1 {
				for _, f := range t[i:next] {
					switch f.text {
					case "O_RDONLY", "O_RDWR", "0":
						mode = readMode
					case "O_WRONLY", "O_TRUNC":
						return credentialPath{}, writeMode
					}
				}
			}
		case key == "mode" || key == "" && (method && pos == 0 || !method && pos == 1):
			mode = s.mode(t, i, next)
		}
		i = next + 1
	}
	return p, mode
}

// Return the start of just the receiver, jumping over paired parentheses
// instead of searching the rest of the line for a name that looks sensitive.
func pyReceiverStart(t []pyToken, end int) int {
	i := end - 1
	for hops := 0; i > 0 && hops < 32; hops++ {
		if t[i].text == ")" && t[i].pair >= 0 {
			i = t[i].pair
			if i == 0 || !pyNameByte(t[i-1].text[0]) {
				break
			}
			switch t[i-1].text {
			case "return", "if", "with", "and", "or", "not", "yield", "await":
				return i
			}
			i--
		}
		if i < 2 || t[i-1].text != "." {
			break
		}
		i -= 2
	}
	return i
}

// Match only literal path pieces. In f-strings expressions are scanned as
// code separately. A bare bound path in {name} can itself supply a path.
func (c *credentialScan) literal(tok pyToken, s *pyReadScope, formatted bool) credentialPath {
	var p credentialPath
	text := tok.text
	if formatted && strings.Contains(text, "{") {
		var masked []byte
		pyStringEnd(text, 0, func(a, b int) {
			if masked == nil {
				masked = []byte(text)
			}
			for j := a; j < b; j++ {
				masked[j] = ' '
			}
			p.add(s.lookup(strings.TrimSpace(text[a:b])).path)
		})
		if masked != nil {
			text = string(masked)
		}
	}
	for n, pat := range c.patterns {
		if c.mask&(1<<n) == 0 || pat.Regex == nil {
			continue
		}
		loc := pat.Regex.FindStringIndex(text)
		if loc == nil || loc[0] == loc[1] {
			continue
		}
		const delimiters = `/\"'`
		marker := strings.Trim(text[loc[0]:loc[1]], delimiters)
		if marker == "" {
			continue
		}
		part := credentialPath{kinds: 1 << n, marker: marker, start: tok.start + loc[0], end: tok.start + loc[1]}
		part.dotenvBase = strings.EqualFold(marker, ".env") && loc[0] > 0 && strings.ContainsRune(delimiters, rune(text[loc[0]-1]))
		if sep := text[loc[1]-1]; sep == '/' || sep == '\\' {
			if tail := strings.Trim(text[loc[1]:], delimiters); tail != "" {
				part.below = 1 + strings.Count(tail, "/") + strings.Count(tail, `\`)
			}
		}
		p.add(part)
	}
	return p
}

// Recognize only explicit path expressions. Calls such as exists() and
// stat(), properties such as .name, and arbitrary application helpers
// don't propagate paths. Bound nesting for malformed or generated source.
func (c *credentialScan) path(t []pyToken, s *pyReadScope, i, end, depth int) credentialPath {
	if depth > 24 || i >= end {
		return credentialPath{}
	}
	// In a conditional expression only the alternatives supply the
	// filename. A test for membership or existence is not a file read.
	for j := i; j < end; j++ {
		if t[j].pair > j {
			j = t[j].pair
			continue
		}
		if t[j].text != "if" {
			continue
		}
		for k := j + 1; k < end; k++ {
			if t[k].pair > k {
				k = t[k].pair
				continue
			}
			if t[k].text != "else" {
				continue
			}
			q := c.path(t, s, i, j, depth+1)
			alt := c.path(t, s, k+1, end, depth+1)
			return q.alternative(alt)
		}
		return credentialPath{}
	}
	var p credentialPath
	for i < end {
		tok := t[i]
		switch {
		case tok.text == "(" && tok.pair > i:
			p = c.path(t, s, i+1, tok.pair, depth+1)
			i = tok.pair
		case tok.text == ".":
			// Qualified module name or a path method.
		case tok.text == "%": // Only the format string is evidence.
			return p
		case tok.text == "/" || tok.text == "+":
			rhs := c.path(t, s, i+1, end, depth+1)
			if tok.text == "/" && pyAbsolute(t, i+1, end) {
				p = credentialPath{object: p.object}
			}
			if tok.text == "/" {
				p.join(rhs)
			} else {
				p.add(rhs)
			}
			p.object = p.object || rhs.object
			return p
		case pyQuoted(tok.text):
			p.add(c.literal(tok, s, pyFormatPrefix(t[:i], tok.start)))
		case i+1 < end && t[i+1].text == "(" && t[i+1].pair > i:
			last := t[i+1].pair
			fn := tok.text
			start := i
			if i >= 2 && t[i-1].text == "." {
				start = i - 2
			}
			binding := s.qualified(t, i, start)
			constructor := binding.constructor
			if binding.builder != "" {
				fn = binding.builder
			}
			switch {
			case fn == "getenv" && start < i && s.lookup(t[start].text).module == "os":
				// The optional fallback, never the environment variable name.
				p = c.path(t, s, pyNextArg(t, i+2, last)+1, last, depth+1)
			case constructor || pyPathBuilder(fn):
				if tok.text == "join" && i >= 2 && t[i-1].text == "." && t[i-2].text != "path" {
					return credentialPath{}
				}
				if constructor {
					p.object = true
				}
				for a := i + 2; a < last; {
					b := pyNextArg(t, a, last)
					if pyAbsolute(t, a, b) {
						p = credentialPath{object: p.object}
					}
					p.join(c.path(t, s, a, b, depth+1))
					a = b + 1
				}
			case p.object && (fn == "with_name" || fn == "with_suffix"):
				if fn != "with_suffix" || !p.dotenvBase {
					p = p.parent(1)
				}
				p.join(c.path(t, s, i+2, pyNextArg(t, i+2, last), depth+1))
			case fn == "home" || fn == "cwd":
				p.object = i >= 2 && s.lookup(t[i-2].text).constructor
			case fn == "resolve" || fn == "absolute" || fn == "format": // The arguments aren't path components.
			default:
				p = credentialPath{}
			}
			i = last
		case s.method && tok.text == "self" && i+2 < end && t[i+1].text == ".":
			field := "." + t[i+2].text
			b, ok := s.names[field]
			if !ok {
				b = s.parent.names[field]
			}
			p = b.path
			i += 2
		case pyNameByte(tok.text[0]):
			if i > 0 && t[i-1].text == "." {
				switch {
				case p.object && tok.text == "parent":
					p = p.parent(1)
				case p.object && tok.text == "parents" && i+3 < end && t[i+1].text == "[" && t[i+1].pair == i+3:
					n, err := strconv.Atoi(t[i+2].text)
					if err != nil || n < 0 || n >= p.below {
						p = credentialPath{object: true}
					} else {
						p = p.parent(n + 1)
					}
					i += 3
				default:
					p = credentialPath{}
				}
			} else {
				p = s.lookup(tok.text).path
			}
		default:
			return credentialPath{}
		}
		i++
	}
	return p
}

func pyAbsolute(t []pyToken, i, end int) bool {
	return i < end && len(t[i].text) > 1 && (t[i].text[0] == '"' || t[i].text[0] == '\'') && t[i].text[1] == '/'
}
