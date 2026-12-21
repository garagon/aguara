package discover

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"strings"
	"unicode/utf8"
)

var errCaptureJSON = errors.New("expected a single capture object with unique keys and bounded nesting and size")

// A duplicate key can silently replace an identity, cursor, or whole tool
// list in encoding/json's map decoder. Reject ambiguous input at every depth
// and bound allocations even for a file made up of tiny nested objects.
func captureObject(ctx context.Context, data []byte) (object, error) {
	if !utf8.Valid(data) {
		return nil, errCaptureJSON
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	remaining := 100000
	var read func(int) (any, error)
	read = func(depth int) (any, error) {
		if depth > 64 || remaining == 0 {
			return nil, errCaptureJSON
		}
		remaining--
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		token, err := d.Token()
		if err != nil {
			return nil, errCaptureJSON
		}
		switch token {
		case json.Delim('{'):
			obj := make(object)
			for d.More() {
				key, err := d.Token()
				name, ok := key.(string)
				if err != nil || !ok {
					return nil, errCaptureJSON
				}
				if _, exists := obj[name]; exists {
					return nil, errCaptureJSON
				}
				value, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				obj[name] = value
			}
			if end, err := d.Token(); err != nil || end != json.Delim('}') {
				return nil, errCaptureJSON
			}
			return obj, nil
		case json.Delim('['):
			a := []any{}
			for d.More() {
				value, err := read(depth + 1)
				if err != nil {
					return nil, err
				}
				a = append(a, value)
			}
			if end, err := d.Token(); err != nil || end != json.Delim(']') {
				return nil, errCaptureJSON
			}
			return a, nil
		default:
			return token, nil
		}
	}
	value, err := read(1)
	if err != nil {
		return nil, err
	}
	root, ok := value.(object)
	if _, err := d.Token(); !ok || err != io.EOF {
		return nil, errCaptureJSON
	}
	return root, nil
}

// decimalParts splits a decoded JSON number into a signed coefficient with
// no trailing zeros and a power of ten, without rounding or expanding it.
func decimalParts(x json.Number) (string, int64, bool) {
	n := x.String()
	var exp int64
	if i := strings.IndexAny(n, "eE"); i >= 0 {
		var err error
		exp, err = strconv.ParseInt(n[i+1:], 10, 32)
		if err != nil {
			return "", 0, false
		}
		n = n[:i]
	}
	n, negative := strings.CutPrefix(n, "-")
	whole, fraction, _ := strings.Cut(n, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if digits == "" {
		return "0", 0, true
	}
	coeff := strings.TrimRight(digits, "0")
	exp += int64(len(digits) - len(coeff) - len(fraction))
	if negative {
		coeff = "-" + coeff
	}
	return coeff, exp, true
}

// canonicalObjectDigest consumes the decoded object. Only the digest is
// retained for the duration of the comparison.
func canonicalObjectDigest(fields object) ([sha256.Size]byte, bool) {
	if fields == nil {
		return [sha256.Size]byte{}, false
	}
	normalizeCaptureNumbers(fields)
	data, err := json.Marshal(fields)
	return sha256.Sum256(data), err == nil
}

// Both parsers give us private, depth-bounded trees. Compare numeric
// values, not spellings, without rounding or expanding powers of ten.
func normalizeCaptureNumbers(v any) any {
	switch x := v.(type) {
	case object:
		for k, child := range x {
			x[k] = normalizeCaptureNumbers(child)
		}
	case []any:
		for i, child := range x {
			x[i] = normalizeCaptureNumbers(child)
		}
	case json.Number:
		coeff, exp, ok := decimalParts(x)
		if !ok {
			return json.Number("invalid")
		}
		if coeff == "0" {
			return json.Number("0")
		}
		return json.Number(coeff + "e" + strconv.FormatInt(exp, 10))
	}
	return v
}
