package discover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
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
