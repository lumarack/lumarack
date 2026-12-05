package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"unicode/utf8"
)

// bs is a backslash.
const bs = "\\"

// The reveal body decodes to the secret for every byte value and escapes
// as encoding/json does where it matters for HTML and JavaScript.
func TestAppendJSONString(t *testing.T) {
	t.Parallel()
	exact := map[string]string{
		"plain":            `plain`,
		`a"b\c`:            `a\"b\\c`,
		"line\nbreak\r\t":  `line\nbreak\r\t`,
		"-----BEGIN KEY\n": `-----BEGIN KEY\n`,
		// Escapes spelled with bs so no tool rewrites them.
		"<script>&":                    bs + "u003cscript" + bs + "u003e" + bs + "u0026",
		"\x00\x1f":                     bs + "u0000" + bs + "u001f",
		"\xe2\x80\xa8\xe2\x80\xa9":     bs + "u2028" + bs + "u2029",
		"\xff":                         bs + "ufffd",
		"p\xc3\xa4ss \xf0\x9f\x94\x91": "p\xc3\xa4ss \xf0\x9f\x94\x91",
	}
	for in, want := range exact {
		if got := string(appendJSONString(nil, []byte(in))); got != want {
			t.Errorf("%q: got %s, want %s", in, got, want)
		}
	}
	var all []byte
	for c := range 256 {
		all = append(all, byte(c))
	}
	inputs := [][]byte{all, []byte("ok é世\U0001F511 \x80\xc3"), bytes.Repeat([]byte{'"', '\\'}, 100)}
	for _, in := range inputs {
		quoted := append(append([]byte{'"'}, appendJSONString(nil, in)...), '"')
		var got, want string
		if err := json.Unmarshal(quoted, &got); err != nil {
			t.Fatalf("%q: %v", quoted, err)
		}
		std, _ := json.Marshal(string(in))
		_ = json.Unmarshal(std, &want)
		if got != want {
			t.Errorf("%q: decodes to %q, encoding/json gives %q", in, got, want)
		}
		if !utf8.Valid(quoted) {
			t.Errorf("%q: invalid UTF-8 output", in)
		}
	}
}

// The worst-case secrets fit the buffer reveal allocates, so append never
// copies the secret into a buffer that is not cleared.
func TestSecretJSONCap(t *testing.T) {
	t.Parallel()
	for _, worst := range [][]byte{bytes.Repeat([]byte{'<'}, 1000), bytes.Repeat([]byte{0x01}, 1000),
		bytes.Repeat([]byte{0xff}, 1000), bytes.Repeat([]byte{0xe2, 0x80, 0xa8}, 333)} {
		buf := make([]byte, 0, secretJSONCap(len(worst)))
		start := &buf[:1][0]
		buf = append(buf, `{"secret":"`...)
		buf = appendJSONString(buf, worst)
		buf = append(buf, "\"}\n"...)
		if &buf[0] != start {
			t.Errorf("%x...: buffer reallocated (%d of %d)", worst[:3], len(buf), cap(buf))
		}
	}
}

func TestWriteSecretJSON(t *testing.T) {
	t.Parallel()
	rec := httptest.NewRecorder()
	writeSecretJSON(rec, []byte("s3cr\"t<"))
	var body struct{ Secret string }
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/json" ||
		json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.Secret != "s3cr\"t<" {
		t.Fatalf("%d %v %s", rec.Code, rec.Header(), rec.Body)
	}
}
