// Package npx identifies the package operand in literal npx invocations.
// It does not execute commands or resolve dependencies.
package npx

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
)

// Package reads [-y|--yes] [--] package. An unknown option may take a
// value, so never search later arguments for something that looks pinned.
func Package(next func() string) string {
	arg := next()
	if arg == "-y" || arg == "--yes" {
		arg = next()
	}
	if arg == "--" {
		arg = next()
	}
	if strings.HasPrefix(arg, "-") {
		return ""
	}
	return arg
}

// JSONPackage returns the package operand and its opening quote offset in
// an already validated JSON array. Require a string argv, even after the
// package name, without retaining the server's remaining arguments.
func JSONPackage(ctx context.Context, raw []byte) (string, int) {
	if len(raw) == 0 || raw[0] != '[' {
		return "", 0
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	if _, err := d.Token(); err != nil {
		return "", 0
	}
	start := 0
	read := func() (string, bool) {
		if ctx.Err() != nil || !d.More() {
			return "", false
		}
		start = int(d.InputOffset())
		tok, err := d.Token()
		arg, ok := tok.(string)
		return arg, err == nil && ok && strings.IndexByte(arg, 0) < 0
	}
	pkg := Package(func() string {
		arg, ok := read()
		if !ok {
			return ""
		}
		return arg
	})
	if pkg == "" {
		return "", 0
	}
	offset := start + bytes.IndexByte(raw[start:], '"')
	for d.More() {
		if _, ok := read(); !ok {
			return "", 0
		}
	}
	return pkg, offset
}
