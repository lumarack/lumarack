package api

import (
	"net/http"
	"unicode/utf8"
)

// writeSecretJSON answers {"secret": "<secret>"} built straight from the
// secret's bytes into a buffer that is cleared once written, so neither a
// string copy nor the JSON encoder's buffer keeps the secret until garbage
// collection (T10, T2.3b follow-up). The response writer's own buffers are
// out of reach.
func writeSecretJSON(w http.ResponseWriter, secret []byte) {
	// The worst case (every byte as \u00XX), so append never reallocates
	// and leaves an uncleared copy behind.
	buf := make([]byte, 0, secretJSONCap(len(secret)))
	buf = append(buf, `{"secret":"`...)
	buf = appendJSONString(buf, secret)
	buf = append(buf, "\"}\n"...)
	defer clear(buf[:cap(buf)])
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf)
}

// secretJSONCap is the most bytes the reveal body of an n-byte secret can
// take: 6 per byte, plus the 14 bytes around it.
func secretJSONCap(n int) int { return 6*n + 16 }

const hexDigits = "0123456789abcdef"

// appendJSONString appends b as the contents of a JSON string, escaped as
// encoding/json does with HTML escaping: quotes, backslashes, control
// characters, <, > and &, U+2028 and U+2029, and invalid UTF-8 as U+FFFD.
// It never converts b to a string.
func appendJSONString(dst, b []byte) []byte {
	for i := 0; i < len(b); {
		c := b[i]
		if c < utf8.RuneSelf {
			switch {
			case c == '"' || c == '\\':
				dst = append(dst, '\\', c)
			case c == '\n':
				dst = append(dst, '\\', 'n')
			case c == '\r':
				dst = append(dst, '\\', 'r')
			case c == '\t':
				dst = append(dst, '\\', 't')
			case c < 0x20 || c == '<' || c == '>' || c == '&':
				dst = append(dst, '\\', 'u', '0', '0', hexDigits[c>>4], hexDigits[c&0xf])
			default:
				dst = append(dst, c)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRune(b[i:])
		switch {
		case r == utf8.RuneError && size == 1:
			dst = append(dst, '\\', 'u', 'f', 'f', 'f', 'd')
		case r == 0x2028 || r == 0x2029:
			dst = append(dst, '\\', 'u', '2', '0', '2', hexDigits[r&0xf])
		default:
			dst = append(dst, b[i:i+size]...)
		}
		i += size
	}
	return dst
}
