package importexport

import (
	"bytes"
	"testing"
)

// VNC and RDP targets survive both formats: a CSV file carries the path in
// its driver column.
func TestRemoteRoundTrip(t *testing.T) {
	t.Parallel()
	eps := []Endpoint{{Kind: "vnc", Address: "127.0.0.1", Port: 5901, Via: "ssh"}, {Kind: "rdp", Address: "desk.example", Port: 3389}}
	doc := Doc{Hosts: []Host{{Name: "h", Endpoints: eps}}}
	for name, rt := range map[string]func() (Doc, error){
		"csv": func() (Doc, error) {
			var b bytes.Buffer
			if err := WriteCSV(&b, doc); err != nil {
				return Doc{}, err
			}
			return ReadCSV(&b, DefaultLimits)
		},
		"json": func() (Doc, error) {
			var b bytes.Buffer
			if err := WriteJSON(&b, doc); err != nil {
				return Doc{}, err
			}
			return ReadJSON(&b, DefaultLimits)
		},
	} {
		got, err := rt()
		if err != nil || got.ErrorCount != 0 || len(got.Hosts) != 1 || len(got.Hosts[0].Endpoints) != 2 ||
			got.Hosts[0].Endpoints[0] != eps[0] || got.Hosts[0].Endpoints[1] != eps[1] {
			t.Errorf("%s: %+v %+v %v", name, got.Hosts, got.Errors, err)
		}
	}
	// A loopback address needs the SSH path, and only RDP takes a user.
	for _, bad := range []Endpoint{{Kind: "vnc", Address: "127.0.0.1"}, {Kind: "vnc", Address: "h", Username: "u"},
		{Kind: "ssh", Address: "h", Via: "ssh"}, {Kind: "rdp", Address: "h", Username: "a\nb"}} {
		var d Doc
		checkEndpoint(&bad, &d, 1)
		if d.ErrorCount == 0 {
			t.Errorf("%+v accepted", bad)
		}
	}
}
