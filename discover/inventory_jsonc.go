package discover

import "bytes"

// inventoryJSONC operates on a private read buffer. Replace comments
// with whitespace instead of joining adjacent tokens. Only remove commas
// outside strings when the next token actually closes a nonempty container.
func inventoryJSONC(b []byte, allowTrailingCommas bool) []byte {
	var prev byte
	comma := -1
	for i := 0; i < len(b); i++ {
		switch b[i] {
		case ' ', '\t', '\n', '\r':
			continue
		case '/':
			if i+1 == len(b) {
				return nil
			}
			var end int
			switch b[i+1] {
			case '/':
				end = i + 2
				for end < len(b) && b[end] != '\n' && b[end] != '\r' {
					end++
				}
			case '*':
				n := bytes.Index(b[i+2:], []byte("*/"))
				if n < 0 {
					return nil
				}
				end = i + 4 + n
			default:
				return nil
			}
			for j := i; j < end; j++ {
				b[j] = ' '
			}
			i = end - 1
			continue
		case '"':
			i++
			for i < len(b) && b[i] != '"' {
				if b[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(b) {
				return nil
			}
		case '}', ']':
			if allowTrailingCommas && comma >= 0 {
				b[comma] = ' '
			}
		}
		comma = -1
		if b[i] == ',' && prev != '[' && prev != '{' && prev != ',' {
			comma = i
		}
		prev = b[i]
	}
	return b
}
