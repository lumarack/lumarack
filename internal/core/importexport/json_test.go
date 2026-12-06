package importexport

import (
	"bytes"
	"errors"
	"reflect"
	"strings"
	"testing"
)

func TestJSONRoundTrip(t *testing.T) {
	t.Parallel()
	want := sampleDoc()
	want.Hosts[5].Settings.SSHUser = "admin"
	want.Hosts[0].Settings.DefaultTags = &[]string{"tier:1"}
	var buf bytes.Buffer
	if err := WriteJSON(&buf, want); err != nil {
		t.Fatal(err)
	}
	got, err := ReadJSON(bytes.NewReader(buf.Bytes()), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if got.ErrorCount != 0 {
		t.Fatalf("errors: %+v", got.Errors)
	}
	got = stripLines(got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("round trip differs:\n got %+v\nwant %+v", got, want)
	}
	// An empty default_tags list is kept as "set to none".
	if got.Folders[1].Settings.DefaultTags == nil || len(*got.Folders[1].Settings.DefaultTags) != 0 {
		t.Fatal("empty default_tags lost")
	}
	var again bytes.Buffer
	if err := WriteJSON(&again, got); err != nil {
		t.Fatal(err)
	}
	if again.String() != buf.String() {
		t.Fatal("second export differs from the first")
	}
}

func TestJSONLines(t *testing.T) {
	t.Parallel()
	data := `{"format": "lumarack-inventory", "version": 1,
  "folders": [
    {"path": ["a"]}
  ],
  "hosts": [
    {"name": "ok"},
    {"name": "bad",
     "endpoints": [{"kind": "ssh", "address": "127.0.0.1"}]}
  ]}`
	d, err := ReadJSON(strings.NewReader(data), DefaultLimits)
	if err != nil {
		t.Fatal(err)
	}
	if d.Folders[0].Line != 3 || d.Hosts[0].Line != 6 || d.Hosts[1].Line != 7 {
		t.Fatalf("lines: folder %d hosts %d %d", d.Folders[0].Line, d.Hosts[0].Line, d.Hosts[1].Line)
	}
	if len(d.Errors) != 1 || d.Errors[0].Line != 7 || d.Errors[0].Code != CodeInvalidAddress {
		t.Fatalf("errors: %+v", d.Errors)
	}
}

func TestJSONHostile(t *testing.T) {
	t.Parallel()
	const head = `{"format":"lumarack-inventory","version":1,"folders":[],"hosts":[`
	deep := head + `{"name":"h","settings":{"default_tags":[` + strings.Repeat("[", 4) + strings.Repeat("]", 4) + `]}}]}`
	tokens := head + `{"name":"h","tags":[` + strings.Repeat(`"a",`, DefaultLimits.MaxTokens) + `"a"]}]}`
	fileErrs := []struct {
		name, data string
		want       error
	}{
		{"depth 9", deep, ErrTooLarge},
		{"tokens", tokens, ErrTooLarge},
		{"size", head + strings.Repeat(" ", int(DefaultLimits.MaxBytes)) + "]}", ErrTooLarge},
		{"unknown field", head + `{"name":"h","id":"x"}]}`, ErrMalformed},
		{"credential profile", head + `{"name":"h","settings":{"ssh_credential_profile":"p"}}]}`, ErrMalformed},
		{"bmc profile on folder", `{"format":"lumarack-inventory","version":1,"folders":[{"path":["a"],"settings":{"bmc_credential_profile":"p"}}],"hosts":[]}`, ErrMalformed},
		{"version 2", `{"format":"lumarack-inventory","version":2,"folders":[],"hosts":[]}`, ErrFormat},
		{"version 1.0", `{"format":"lumarack-inventory","version":1.0,"folders":[],"hosts":[]}`, ErrMalformed},
		{"other format", `{"format":"other","version":1,"folders":[],"hosts":[]}`, ErrFormat},
		{"duplicate key", head + `{"name":"a","name":"b"}]}`, ErrMalformed},
		{"duplicate key by case", head + `{"name":"a","Name":"b"}]}`, ErrMalformed},
		{"duplicate top key", `{"format":"lumarack-inventory","version":1,"hosts":[],"hosts":[]}`, ErrMalformed},
		{"huge number", head + `{"name":"h","endpoints":[{"kind":"ssh","address":"10.0.0.1","port":1e400}]}]}`, ErrMalformed},
		{"string port", head + `{"name":"h","endpoints":[{"kind":"ssh","address":"10.0.0.1","port":"22"}]}]}`, ErrMalformed},
		{"invalid utf-8", head + "{\"name\":\"h\xff\"}]}", ErrMalformed},
		{"trailing data", `{"format":"lumarack-inventory","version":1,"folders":[],"hosts":[]} {}`, ErrMalformed},
		{"truncated", head, ErrMalformed},
		{"array root", `[]`, ErrMalformed},
		{"empty", ``, ErrMalformed},
		{"unicode-folded duplicate", `{"format":"lumarack-inventory","version":1,"folders":[],"hosts":[],"ho` + string(rune(0x17f)) + `ts":[]}`, ErrMalformed},
	}
	for _, c := range fileErrs {
		if _, err := ReadJSON(strings.NewReader(c.data), DefaultLimits); !errors.Is(err, c.want) {
			t.Errorf("%s: err %v, want %v", c.name, err, c.want)
		}
	}

	issues := []struct {
		name, host, code string
	}{
		{"negative port", `{"name":"h","endpoints":[{"kind":"ssh","address":"10.0.0.1","port":-1}]}`, CodeInvalidPort},
		{"bidi name", `{"name":"a\u202eb"}`, CodeInvalidName},
		{"deep folder", `{"name":"h","folder":[` + strings.Repeat(`"f",`, 32) + `"f"]}`, CodeInvalidFolder},
		{"17 endpoints", `{"name":"h","endpoints":[` + strings.Repeat(`{"kind":"ssh","address":"10.0.0.1"},`, 16) + `{"kind":"ssh","address":"10.0.0.1"}]}`, CodeTooManyEndpoints},
		{"bad default tag", `{"name":"h","settings":{"default_tags":["x"]}}`, CodeInvalidTags},
		{"font too small", `{"name":"h","settings":{"terminal_font_size":7}}`, CodeInvalidFontSize},
		{"font too large", `{"name":"h","settings":{"terminal_font_size":33}}`, CodeInvalidFontSize},
		{"duplicate tag", `{"name":"h","tags":["a:b","a:b"]}`, CodeInvalidTags},
		{"zone", `{"name":"h","endpoints":[{"kind":"ssh","address":"fe80::1%eth0"}]}`, CodeInvalidAddress},
		{"embedded loopback", `{"name":"h","endpoints":[{"kind":"ssh","address":"::ffff:127.0.0.1"}]}`, CodeInvalidAddress},
		{"duplicate host", `{"name":"web"},{"name":"WEB"}`, CodeDuplicateHost},
	}
	for _, c := range issues {
		d, err := ReadJSON(strings.NewReader(head+c.host+"]}"), DefaultLimits)
		if err != nil {
			t.Errorf("%s: %v", c.name, err)
			continue
		}
		if !hasCode(d.Errors, c.code) {
			t.Errorf("%s: errors %+v, want %s", c.name, d.Errors, c.code)
		}
	}

	small := DefaultLimits
	small.MaxHosts, small.MaxFolders = 2, 1
	if _, err := ReadJSON(strings.NewReader(head+`{},{},{}]}`), small); !errors.Is(err, ErrTooLarge) {
		t.Errorf("hosts over the cap: %v", err)
	}
	if _, err := ReadJSON(strings.NewReader(`{"format":"lumarack-inventory","version":1,"folders":[{},{}],"hosts":[]}`), small); !errors.Is(err, ErrTooLarge) {
		t.Errorf("folders over the cap: %v", err)
	}

	d, err := ReadJSON(strings.NewReader(`{"format":"lumarack-inventory","version":1,"hosts":[],
		"folders":[{"path":["a"]},{"path":["A"]},{"path":[]}]}`), DefaultLimits)
	if err != nil || !hasCode(d.Errors, CodeDuplicateFolder) || !hasCode(d.Errors, CodeInvalidFolder) {
		t.Errorf("folders: %+v %v", d.Errors, err)
	}
}
