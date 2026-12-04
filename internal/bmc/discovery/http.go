package discovery

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"slices"
	"strings"

	core "github.com/lumarack/lumarack/internal/core/discovery"
)

// Bounds on HTTP answers (T5.3 Decision 3).
const (
	maxHeaderBytes = 16 << 10
	maxHeaderLines = 64
	maxBodyBytes   = 64 << 10
	// maxAnswer is what a probe reads from the wire: headers and body,
	// plus room for chunk framing.
	maxAnswer = maxHeaderBytes + maxBodyBytes + 8<<10
	maxDepth  = 16
	maxTokens = 10_000
	maxOEM    = 16
)

// Probe paths. Nothing else is ever requested.
const (
	pathRedfish = "/redfish/v1/"
	pathRoot    = "/"
)

// requestBytes is the whole of one HTTP probe (T5.3 Decision 1): a GET of
// one of the two fixed paths with fixed headers and the scanned address
// as Host. It takes no other input, so it cannot carry a credential,
// cookie or session (T31).
func requestBytes(path string, ip netip.Addr) []byte {
	if path != pathRedfish {
		path = pathRoot
	}
	accept := "*/*"
	if path == pathRedfish {
		accept = "application/json"
	}
	host := ip.String()
	if ip.Is6() {
		host = "[" + host + "]"
	}
	return []byte("GET " + path + " HTTP/1.1\r\nHost: " + host + "\r\nAccept: " + accept +
		"\r\nUser-Agent: Lumarack-discovery\r\nConnection: close\r\n\r\n")
}

var errHTTP = errors.New("not an HTTP answer")

// answer is one parsed HTTP answer. Its headers other than Server and
// Content-Type, Set-Cookie included, are never read.
type answer struct {
	status      int
	server      string
	contentType string
	body        []byte
}

// parseHTTP parses raw, at most maxAnswer bytes read from a device, as an
// HTTP/1.x answer: headers at most maxHeaderBytes and maxHeaderLines,
// body at most maxBodyBytes. A body cut short is kept as far as it goes.
func parseHTTP(raw []byte) (answer, error) {
	end := bytes.Index(raw, []byte("\r\n\r\n"))
	if end < 0 || end > maxHeaderBytes || bytes.Count(raw[:end], []byte("\n")) >= maxHeaderLines ||
		!bytes.HasPrefix(raw, []byte("HTTP/1.")) {
		return answer{}, errHTTP
	}
	resp, err := http.ReadResponse(bufio.NewReaderSize(bytes.NewReader(raw), maxHeaderBytes+64), nil)
	if err != nil {
		return answer{}, errHTTP
	}
	defer func() { _ = resp.Body.Close() }()
	a := answer{status: resp.StatusCode, server: core.Clean(resp.Header.Get("Server")),
		contentType: resp.Header.Get("Content-Type")}
	a.body, _ = io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	return a, nil
}

// httpAnswer is the evidence kept of a.
func httpAnswer(a answer) *core.HTTPAnswer {
	return &core.HTTPAnswer{Status: a.status, Server: a.server, Title: title(a.body)}
}

// title finds the HTML <title> by a bounded byte search, never by an HTML
// parser, and returns it cleaned.
func title(body []byte) string {
	// ASCII-only lowering keeps every index of lower valid in body.
	lower := make([]byte, len(body))
	for i, c := range body {
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		lower[i] = c
	}
	i := bytes.Index(lower, []byte("<title"))
	if i < 0 {
		return ""
	}
	j := bytes.IndexByte(lower[i:], '>')
	if j < 0 {
		return ""
	}
	start := i + j + 1
	rest := lower[start:min(len(lower), start+1024)]
	k := bytes.Index(rest, []byte("</title"))
	if k < 0 {
		return ""
	}
	return core.Clean(strings.Join(strings.Fields(string(body[start:start+k])), " "))
}

// redfishRoot reads a service root from a: a 200 JSON answer that passes
// the pre-scan and names a RedfishVersion. Only Vendor, Product,
// RedfishVersion and the Oem keys are read.
func redfishRoot(a answer) *core.RedfishRoot {
	mt, _, err := mime.ParseMediaType(a.contentType)
	if a.status != http.StatusOK || err != nil || mt != "application/json" || prescan(a.body) != nil {
		return nil
	}
	var v struct {
		Vendor         string
		Product        string
		RedfishVersion string
		Oem            map[string]json.RawMessage
	}
	if json.Unmarshal(a.body, &v) != nil || v.RedfishVersion == "" {
		return nil
	}
	root := &core.RedfishRoot{Vendor: core.Clean(v.Vendor), Product: core.Clean(v.Product),
		RedfishVersion: core.Clean(v.RedfishVersion)}
	for k := range v.Oem {
		root.OEM = append(root.OEM, core.Clean(k))
	}
	slices.Sort(root.OEM)
	root.OEM = root.OEM[:min(len(root.OEM), maxOEM)]
	return root
}

// prescan checks that raw is one JSON object, nested at most maxDepth
// deep, with at most maxTokens tokens, before anything decodes it (as
// T5.1a's reader does, with a smaller token bound).
func prescan(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	depth, tokens := 0, 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return errHTTP
		}
		if tokens++; tokens > maxTokens {
			return errHTTP
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{', '[':
				if tokens == 1 && d != '{' {
					return errHTTP
				}
				if depth++; depth > maxDepth {
					return errHTTP
				}
			default:
				depth--
			}
		} else if tokens == 1 {
			return errHTTP
		}
		if depth == 0 && dec.More() {
			return errHTTP
		}
	}
	if tokens == 0 || depth != 0 {
		return errHTTP
	}
	return nil
}
