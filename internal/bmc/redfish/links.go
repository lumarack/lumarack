package redfish

import "strings"

// Bounds on links (T30, T5.1 item 3).
const (
	maxLinkBytes = 256
	rootPath     = "/redfish/v1"
)

// confine returns ref, without a trailing slash, when it is a Redfish path
// under parent: a path only (no scheme, host, user info, query or
// fragment), at most 256 bytes, of path characters only (no percent
// escapes, backslashes or spaces), no empty segment or one starting with
// a dot (".", "..", "..;"), and
// starting with parent plus a slash. depth, if above zero, is the exact
// number of segments it may add to parent (1 for a collection member).
// The caller builds the URL from the endpoint's own address and this
// path only, so a link can never leave the BMC (no SSRF).
func confine(parent, ref string, depth int) (string, bool) {
	if len(ref) == 0 || len(ref) > maxLinkBytes || ref[0] != '/' {
		return "", false
	}
	for i := 0; i < len(ref); i++ {
		if !pathByte(ref[i]) {
			return "", false
		}
	}
	ref = strings.TrimSuffix(ref, "/")
	parent = strings.TrimSuffix(parent, "/")
	if !strings.HasPrefix(ref, rootPath+"/") || !strings.HasPrefix(ref, parent+"/") {
		return "", false
	}
	for _, seg := range strings.Split(ref[1:], "/") {
		// A segment starting with '.' covers ".", ".." and "..;", which
		// some servers treat as "..".
		if seg == "" || seg[0] == '.' {
			return "", false
		}
	}
	if depth > 0 && strings.Count(ref[len(parent)+1:], "/") != depth-1 {
		return "", false
	}
	return ref, true
}

// pathByte reports whether c may appear in a followed path: unreserved
// characters, sub-delimiters, ':', '@' and '/'. '%', '?', '#', '\' and
// anything outside printable ASCII are refused.
func pathByte(c byte) bool {
	switch {
	case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9':
		return true
	}
	return strings.IndexByte("-._~!$&'()*+,;=:@/", c) >= 0
}

// lastSegment returns the last segment of a confined path.
func lastSegment(p string) string { return p[strings.LastIndexByte(p, '/')+1:] }
