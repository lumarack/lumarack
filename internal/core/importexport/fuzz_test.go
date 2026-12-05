package importexport

import (
	"bytes"
	"reflect"
	"strings"
	"testing"
)

// fuzzLimits are small, so the fuzzer reaches every bound quickly.
var fuzzLimits = Limits{MaxBytes: 64 << 10, MaxRows: 64, MaxCell: 512, MaxDepth: 8, MaxTokens: 2000,
	MaxLine: 512, MaxHostBlocks: 32, MaxPatterns: 8, MaxHosts: 64, MaxFolders: 64}

func checkBounds(t *testing.T, d Doc) {
	t.Helper()
	if len(d.Errors) > MaxIssues || len(d.Warnings) > MaxIssues || d.ErrorCount < len(d.Errors) ||
		d.WarningCount < len(d.Warnings) {
		t.Fatalf("issue bounds: %d/%d %d/%d", len(d.Errors), d.ErrorCount, len(d.Warnings), d.WarningCount)
	}
	if len(d.Hosts) > fuzzLimits.MaxHosts || len(d.Folders) > fuzzLimits.MaxFolders {
		t.Fatalf("record bounds: %d hosts, %d folders", len(d.Hosts), len(d.Folders))
	}
}

func FuzzReadCSV(f *testing.F) {
	var buf bytes.Buffer
	_ = WriteCSV(&buf, sampleDoc())
	f.Add(buf.Bytes())
	f.Add([]byte(csvHead + ",h,,,,,,,ssh,10.0.0.1,22,\n"))
	f.Add([]byte(csvHead + "\"a\nb\",'=x,,,,,,,,,,\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := ReadCSV(bytes.NewReader(data), fuzzLimits)
		if err != nil {
			return
		}
		checkBounds(t, d)
		if d.ErrorCount != 0 {
			return
		}
		// A clean file round-trips; encoding/csv reads a CRLF inside a
		// quoted cell as LF, so notes are compared that way.
		var out bytes.Buffer
		if err := WriteCSV(&out, d); err != nil {
			t.Fatal(err)
		}
		again, err := ReadCSV(&out, DefaultLimits)
		if err != nil || again.ErrorCount != 0 {
			t.Fatalf("re-read: %v %+v", err, again.Errors)
		}
		want := stripLines(d).Hosts
		for i := range want {
			want[i].Notes = strings.ReplaceAll(want[i].Notes, "\r\n", "\n")
		}
		if !reflect.DeepEqual(stripLines(again).Hosts, want) {
			t.Fatalf("round trip differs:\n got %#v\nwant %#v", again.Hosts, want)
		}
	})
}

func FuzzReadJSON(f *testing.F) {
	var buf bytes.Buffer
	_ = WriteJSON(&buf, sampleDoc())
	f.Add(buf.Bytes())
	f.Add([]byte(`{"format":"lumarack-inventory","version":1,"folders":[],"hosts":[{"name":"a","name":"b"}]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := ReadJSON(bytes.NewReader(data), fuzzLimits)
		if err != nil {
			return
		}
		checkBounds(t, d)
		if d.ErrorCount != 0 {
			return
		}
		var out bytes.Buffer
		if err := WriteJSON(&out, d); err != nil {
			t.Fatal(err)
		}
		again, err := ReadJSON(&out, DefaultLimits)
		if err != nil || again.ErrorCount != 0 {
			t.Fatalf("re-read: %v %+v", err, again.Errors)
		}
		if !reflect.DeepEqual(stripLines(again).Hosts, stripLines(d).Hosts) ||
			!reflect.DeepEqual(stripLines(again).Folders, stripLines(d).Folders) {
			t.Fatal("round trip differs")
		}
	})
}

func FuzzReadSSHConfig(f *testing.F) {
	f.Add([]byte(sampleSSHConfig))
	f.Add([]byte("Host a\n ProxyJump u@[::1]:22,b\nHost b !a *\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		d, err := ReadSSHConfig(bytes.NewReader(data), fuzzLimits)
		if err != nil {
			return
		}
		checkBounds(t, d)
		for _, h := range d.Hosts {
			if len(h.Jump) > maxJumpHops || len(h.IdentityFiles) > maxIdentityFiles || len(h.Endpoints) != 1 {
				t.Fatalf("host bounds: %+v", h)
			}
			for _, ref := range h.IdentityFiles {
				if len(ref) > maxRefLen {
					t.Fatalf("reference too long: %d", len(ref))
				}
			}
		}
	})
}
