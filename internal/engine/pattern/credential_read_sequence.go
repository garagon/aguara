package pattern

import (
	"strconv"
	"strings"
)

// A loop does not create a Python namespace. Only the inference that
// any one of its elements may be read expires on leaving the body.
type pyReadLoop struct {
	parent *pyReadLoop
	indent int
	done   bool
}

// List aliases share mutations. Rebinding a tuple never changes its aliases.
type pyReadSequence struct {
	item    credentialPath
	mutable bool
	size    int
	slots   []pyReadSlot
}

type pyReadSlot struct {
	index int
	path  credentialPath
}

// A sequence is not itself a filename. Follow only explicit list/tuple
// elements and direct aliases; do not infer what a transform might yield.
func (c *credentialScan) sequence(t []pyToken, s *pyReadScope, i, end int) *pyReadSequence {
	if i >= end {
		return nil
	}
	if i+1 == end {
		seq := s.lookup(t[i].text).sequence
		return seq
	}
	var seq pyReadSequence
	if pyNextArg(t, i, end) < end { // Bare tuple: for name in a, b:
		if !c.sequenceItems(t, s, i, end, &seq) {
			return nil
		}
	} else {
		// Concatenation is known only if every operand is a literal
		// of the same kind. Parentheses alone do not make a tuple.
		kind := t[i].text
		if kind != "[" && kind != "(" {
			return nil
		}
		seq.mutable = kind == "["
		for {
			last := t[i].pair
			if t[i].text != kind || last <= i || last >= end ||
				kind == "(" && last != i+1 && pyNextArg(t, i+1, last) >= last ||
				!c.sequenceItems(t, s, i+1, last, &seq) {
				return nil
			}
			if last+1 == end {
				break
			}
			if last+2 >= end || t[last+1].text != "+" {
				return nil
			}
			i = last + 2
		}
	}
	if seq.item.kinds == 0 {
		return nil
	}
	return &seq
}

func (c *credentialScan) sequenceItems(t []pyToken, s *pyReadScope, i, end int, seq *pyReadSequence) bool {
	for i < end {
		b := pyNextArg(t, i, end)
		if b <= i || b > end {
			return false
		}
		for j := i; j < b; j++ {
			if t[j].text == "for" || t[j].text == "*" {
				return false
			}
			if t[j].pair > j {
				j = t[j].pair
			}
		}
		p := c.path(t, s, i, b, 0)
		// Positional edits are tracked only for small literal lists.
		// Longer lists still retain their read witness until mutated.
		const maxTrackedPositions = 16
		seq.remember(seq.size, p)
		if seq.size >= 0 {
			seq.size++
			if seq.size > maxTrackedPositions {
				seq.size, seq.slots = -1, nil
			}
		}
		i = b + 1
	}
	return true
}

func (c *credentialScan) loopHeader(t []pyToken, s *pyReadScope, head, indent int) {
	// The iterable is evaluated before Python binds the target.
	c.reads(t, s)
	end := len(t) - 1
	if head+1 >= end || t[end].text != ":" {
		return
	}
	in := head + 1
	for in < end && t[in].text != "in" {
		if t[in].pair > in {
			in = t[in].pair
		}
		in++
	}
	if in+1 >= end {
		return
	}

	a, b := head+1, in
	for a < b && t[a].text == "(" && t[a].pair == b-1 {
		a++
		b--
	}
	var seq *pyReadSequence
	value := -1
	if head == 0 {
		i := in + 1
		switch {
		case b == a+1:
			value, seq = a, c.sequence(t, s, i, end)
		case b == a+3 && t[a+1].text == "," && i+2 < end && s.lookup(t[i].text).enumerator &&
			t[i+1].text == "(" && t[i+1].pair == end-1:
			// enumerate yields (index, value), not two possible paths.
			value, seq = a+2, c.sequence(t, s, i+2, pyNextArg(t, i+2, end-1))
		}
	}

	// Even an unknown iterable masks earlier bindings for unpacked names.
	// Assigning obj.field or obj[key] does not rebind obj, field or key.
	seq = s.listState(seq)
	for j := a; j < b; j++ {
		if t[j].text == "[" && j > a && t[j].pair > j && pyNameByte(t[j-1].text[0]) {
			j = t[j].pair
			continue
		}
		if !pyNameByte(t[j].text[0]) || j > a && t[j-1].text == "." ||
			j+1 < b && (t[j+1].text == "." || t[j+1].text == "[") {
			continue
		}
		var v pyBinding
		if j == value && seq != nil && seq.item.kinds != 0 && !seq.item.expired() {
			s.loop = &pyReadLoop{parent: s.loop, indent: indent}
			v.path = seq.item
			v.path.loop = s.loop
		}
		s.bind(t[j].text, v)
	}
}

// Mutations affect every alias, but a mutation in one function must not
// modify the module-level list observed by another function.
func (s *pyReadScope) listState(seq *pyReadSequence) *pyReadSequence {
	if seq == nil || !seq.mutable {
		return seq
	}
	for depth := 0; s != nil && depth < 24; depth++ {
		if current, ok := s.changed[seq]; ok {
			return current
		}
		s = s.parent
	}
	return seq
}

func (s *pyReadScope) setList(seq, state *pyReadSequence) {
	if seq == nil || !seq.mutable {
		return
	}
	if s.changed == nil {
		s.changed = make(map[*pyReadSequence]*pyReadSequence)
	}
	s.changed[seq] = state
}

func (c *credentialScan) mutateList(s *pyReadScope, name, op string, args []pyToken, replacement *credentialPath) {
	seq := s.lookup(name).sequence
	prev := s.listState(seq)
	if prev == nil || !prev.mutable {
		return
	}
	var next *pyReadSequence
	switch op {
	case "pop", "index":
		if index, ok := pyListIndex(args, prev.size, op == "pop"); ok {
			next = prev.replace(index, replacement)
		}
	case "remove":
		// Removing a different plain name cannot remove the credential.
		// Its old position, however, is no longer known.
		if len(args) != 1 || !pyQuoted(args[0].text) || strings.Contains(args[0].text, "\\") ||
			c.literal(args[0], s, false).kinds != 0 {
			break
		}
		fallthrough
	case "sort", "reverse", "append", "extend", "insert":
		next = &pyReadSequence{mutable: true, item: prev.item, size: -1}
	}
	s.setList(seq, next)
}

// Do not guess whether an unknown index removed the sensitive element.
func pyListIndex(args []pyToken, size int, pop bool) (int, bool) {
	if size <= 0 {
		return 0, false
	}
	if pop && len(args) == 0 {
		return size - 1, true
	}
	negative := len(args) == 2 && args[0].text == "-"
	if !negative && len(args) != 1 {
		return 0, false
	}
	i, err := strconv.Atoi(args[len(args)-1].text)
	if err != nil {
		return 0, false
	}
	if negative && i != 0 {
		i = size - i
	}
	return i, i >= 0 && i < size
}

// Keep just the positions of sensitive items, not the other list values.
func (seq *pyReadSequence) replace(i int, replacement *credentialPath) *pyReadSequence {
	next := &pyReadSequence{mutable: true, size: seq.size}
	for _, slot := range seq.slots {
		if slot.index == i || slot.path.expired() {
			continue
		}
		if replacement == nil && slot.index > i {
			slot.index--
		}
		next.remember(slot.index, slot.path)
	}
	if replacement == nil {
		next.size--
	} else {
		next.remember(i, *replacement)
	}
	return next
}

func (seq *pyReadSequence) remember(i int, p credentialPath) {
	if p.kinds == 0 || p.expired() {
		return
	}
	seq.item = seq.item.alternative(p)
	if seq.mutable && seq.size >= 0 {
		seq.slots = append(seq.slots, pyReadSlot{i, p})
	}
}
