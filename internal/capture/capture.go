// Package capture turns a browser's recording of a BMC panel (a HAR file)
// into a description that can be shared: which requests are made in which
// order, how their parts are named, and where a session's secret values turn
// up again (R0.13, T174, T175).
//
// It does not look for secrets to remove. It writes a new document that
// holds only what is known to be harmless, and says of everything else what
// kind of value stood there. It works on bytes only: no network, no files.
package capture

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"
)

// Bounds on the input (T175).
const (
	// MaxFile bounds the recording.
	MaxFile     = 64 << 20
	maxEntries  = 5000
	maxBody     = 4 << 20
	maxDepth    = 24
	maxValues   = 64  // values that are followed through the recording
	maxShape    = 400 // names and values described per body
	maxLinks    = 60  // file names listed per page
	maxFrames   = 3   // WebSocket messages described per direction
	maxNameSize = 64
	maxParts    = 200     // headers and cookies of a request
	maxMessages = 20000   // WebSocket messages, of a connection and of the file
	maxLine     = 1 << 16 // a header's value, or an address without its data
	maxURL      = 8 << 20 // an address: pages carry pictures in some
	maxWalk     = 20000   // values looked at in a body
	maxSecrets  = 512     // values the last look searches for
	maxOut      = 4 << 20 // the result; the rest is left out
	// minValue is the shortest value that is followed: shorter ones would
	// be found by chance.
	minValue = 6
)

var (
	// ErrTooLarge means that the file is over a bound.
	ErrTooLarge = errors.New("the recording is too large")
	// ErrNotHAR means that the file is not a browser's recording.
	ErrNotHAR = errors.New("this is not a HAR file")
)

type pair struct{ Name, Value string }

type message struct {
	Type   string
	Opcode int
	Data   string
}

// pairs and messages stop at their bounds while they are read.
type (
	pairs    []pair
	messages []message
)

func (l *pairs) UnmarshalJSON(b []byte) (err error) {
	*l, err = some[pair](b, maxParts)
	return err
}

func (l *messages) UnmarshalJSON(b []byte) (err error) {
	*l, err = some[message](b, maxMessages)
	return err
}

// some reads a list of at most limit parts.
func some[T any](b []byte, limit int) ([]T, error) {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return nil, err // null, or no list
	}
	var out []T
	for d.More() {
		if len(out) == limit {
			return nil, ErrTooLarge
		}
		var v T
		if err := d.Decode(&v); err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}

type entry struct {
	Request struct {
		Method   string
		URL      string
		Headers  pairs
		Cookies  pairs
		PostData *struct {
			MimeType, Text string
			Params         pairs
		}
	}
	Response struct {
		Status  int
		Headers pairs
		Cookies pairs
		Content struct{ MimeType, Text, Encoding string }
	}
	Messages messages `json:"_webSocketMessages"`
}

// Report says what was left out.
type Report struct {
	Requests int
	// Removed counts what was replaced, by kind.
	Removed map[string]int
	// Hosts is how many addresses the panel was seen under.
	Hosts int
	// Caught counts values that the last look at the finished text found
	// and removed. More than 0 is a reason to look closely.
	Caught int
}

// Kinds of removed values.
const (
	kindCookie = "cookies"
	kindHeader = "header values"
	kindField  = "form and data values"
	kindQuery  = "address parameters"
	kindPath   = "parts of paths"
	kindFrame  = "WebSocket messages"
	kindPage   = "pages and scripts"
)

// Scrub returns the description of a recording and what was left out.
func Scrub(in []byte) ([]byte, Report, error) {
	s := &scrubber{report: Report{Removed: map[string]int{}}, labels: map[string]string{}, hosts: map[string]bool{}}
	if len(in) > MaxFile {
		return nil, s.report, ErrTooLarge
	}
	entries, err := read(in)
	if err != nil {
		return nil, s.report, err
	}
	for i := range entries {
		s.collect(&entries[i])
	}
	s.report.Requests, s.report.Hosts = len(entries), len(s.hosts)
	s.printf("Lumarack capture, format 1\n%d requests, %d addresses\n", len(entries), len(s.hosts))
	s.printf("Values are replaced by their kind. V1, V2, … mark the same value wherever it appears.\n")
	for i := range entries {
		s.entry(i+1, &entries[i])
	}
	if s.out.Len() >= maxOut {
		s.out.WriteString("\nThe rest is left out: too long.\n")
	}
	return s.lastLook(s.out.Bytes()), s.report, nil
}

type scrubber struct {
	out    bytes.Buffer
	report Report
	// labels name the followed values; values holds them in order.
	labels map[string]string
	values []string
	forms  [][]form
	hosts  map[string]bool
	// secret are values that may not be in the result, whatever they are.
	secret []string
}

func (s *scrubber) printf(format string, a ...any) {
	if left := maxOut - s.out.Len(); left > 0 {
		line := fmt.Sprintf(format, a...)
		s.out.WriteString(line[:min(len(line), left)])
	}
}

// read decodes the requests one by one, so that a file of very many small
// ones is refused before it fills the memory.
func read(in []byte) ([]entry, error) {
	var file struct {
		Log *struct{ Entries json.RawMessage }
	}
	// The decoder's errors may quote the file.
	if err := json.Unmarshal(bytes.TrimPrefix(in, []byte("\ufeff")), &file); err != nil || file.Log == nil {
		return nil, ErrNotHAR
	}
	d := json.NewDecoder(bytes.NewReader(file.Log.Entries))
	if t, err := d.Token(); err != nil || t != json.Delim('[') {
		return nil, ErrNotHAR
	}
	var out []entry
	frames := 0
	for d.More() {
		if len(out) == maxEntries {
			return nil, ErrTooLarge
		}
		var e entry
		if err := d.Decode(&e); errors.Is(err, ErrTooLarge) {
			return nil, ErrTooLarge
		} else if err != nil {
			return nil, ErrNotHAR
		}
		if frames += len(e.Messages); frames > maxMessages || len(e.Request.URL) > maxURL {
			return nil, ErrTooLarge
		}
		for _, l := range []pairs{e.Request.Headers, e.Request.Cookies, e.Response.Headers, e.Response.Cookies} {
			for _, p := range l {
				if len(p.Name)+len(p.Value) > maxLine {
					return nil, ErrTooLarge
				}
			}
		}
		out = append(out, e)
	}
	if len(out) == 0 {
		return nil, ErrNotHAR
	}
	return out, nil
}

func (s *scrubber) removed(kind string) { s.report.Removed[kind]++ }

// follow remembers v, to say where it appears again.
func (s *scrubber) follow(v string) {
	v = strings.Trim(strings.TrimSpace(v), `"`)
	if len(v) < minValue || len(v) > 4096 || harmless(v) {
		return
	}
	if len(s.secret) < maxSecrets && !slices.Contains(s.secret, v) {
		s.secret = append(s.secret, v)
	}
	if s.labels[v] == "" && len(s.values) < maxValues {
		s.values = append(s.values, v)
		s.forms = append(s.forms, forms(v))
		s.labels[v] = fmt.Sprintf("V%d", len(s.values))
	}
}

// sensitive are parts of names whose values are followed.
var sensitive = regexp.MustCompile(`(?i)pass|pwd|user|login|token|csrf|xsrf|key|session|^sid$|auth|secret|cookie|ticket|vcsid|^st[12]$|serial|uuid|servicetag|^mac|host_?name|server_?name|fqdn|^ip$`)

// password are the names of values of which not even the length is said.
var password = regexp.MustCompile(`(?i)pass|pwd`)

func (s *scrubber) collect(e *entry) {
	if u, err := url.Parse(e.Request.URL); err == nil && u.Host != "" {
		s.hosts[strings.ToLower(u.Hostname())] = true
		if h := u.Hostname(); len(h) >= 4 && !slices.Contains(s.secret, h) && len(s.secret) < maxSecrets {
			s.secret = append(s.secret, h)
		}
		for _, p := range splitQuery(u.RawQuery) {
			if sensitive.MatchString(p.Name) {
				s.follow(p.Value)
			}
		}
	}
	for _, c := range append(slices.Clone(e.Request.Cookies), e.Response.Cookies...) {
		s.follow(c.Value)
	}
	for _, h := range append(slices.Clone(e.Request.Headers), e.Response.Headers...) {
		switch n := strings.ToLower(strings.TrimPrefix(h.Name, ":")); {
		case n == "cookie", n == "set-cookie":
			for i, part := range strings.Split(h.Value, ";") {
				if _, v, ok := strings.Cut(part, "="); ok && (n == "cookie" || i == 0) {
					s.follow(v)
				}
			}
		case sensitive.MatchString(n) && !shownHeaders[n]:
			s.follow(h.Value)
		}
	}
	if p := e.Request.PostData; p != nil {
		for _, f := range p.Params {
			if sensitive.MatchString(f.Name) {
				s.follow(f.Value)
			}
		}
		s.collectBody(p.Text, p.MimeType)
	}
	s.collectBody(content(e), e.Response.Content.MimeType)
}

// collectBody follows the values under telling names.
func (s *scrubber) collectBody(text, contentType string) {
	if len(text) > maxBody {
		return
	}
	data := strings.HasPrefix(strings.TrimSpace(text), "{")
	walk(text, contentType, func(name, value string, _ bool) bool {
		// A login form may call the user just that.
		if sensitive.MatchString(name) || !data && strings.EqualFold(name, "name") {
			s.follow(value)
		}
		return true
	})
}

func content(e *entry) string {
	c := e.Response.Content
	if strings.EqualFold(c.Encoding, "base64") && len(c.Text) <= 2*maxBody {
		if b, err := base64.StdEncoding.DecodeString(c.Text); err == nil {
			return string(b)
		}
		return ""
	}
	return c.Text
}

// shownHeaders are headers whose values say how a panel works and nothing
// about whose it is.
var shownHeaders = map[string]bool{"content-type": true, "content-encoding": true, "accept-encoding": true, "upgrade": true,
	"x-requested-with": true, "x-frame-options": true, "sec-fetch-mode": true, "sec-fetch-dest": true}

// protocols are the usual names of WebSocket protocols.
var protocols = map[string]bool{"binary": true, "base64": true, "chat": true, "kvm": true, "rfb": true, "vnc": true}

// quietHeaders are not worth a line.
var quietHeaders = map[string]bool{"user-agent": true, "accept-language": true, "date": true, "connection": true, "server": true,
	"accept": true, "content-length": true, "cache-control": true, "pragma": true, "expires": true, "last-modified": true, "etag": true,
	"sec-ch-ua": true, "sec-ch-ua-mobile": true, "sec-ch-ua-platform": true, "sec-fetch-site": true, "sec-fetch-user": true,
	"sec-websocket-key": true, "sec-websocket-accept": true, "sec-websocket-version": true, "sec-websocket-extensions": true,
	"upgrade-insecure-requests": true, "keep-alive": true, "vary": true, "dnt": true, "priority": true, "transfer-encoding": true}

func (s *scrubber) entry(n int, e *entry) {
	method := strings.ToUpper(e.Request.Method)
	if !slices.Contains([]string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}, method) {
		method = "OTHER"
	}
	s.printf("\n%d. %s %s -> %d\n", n, method, s.address(e.Request.URL), e.Response.Status)
	s.headers("  sends", e.Request.Headers)
	s.cookies("  sends cookies", e.Request.Cookies)
	if p := e.Request.PostData; p != nil {
		if p.Text == "" && len(p.Params) > 0 {
			q := url.Values{}
			for _, f := range p.Params {
				q.Add(f.Name, f.Value)
			}
			s.body("  sends body", q.Encode(), "application/x-www-form-urlencoded")
		} else {
			s.body("  sends body", p.Text, p.MimeType)
		}
	}
	s.headers("  gets", e.Response.Headers)
	s.cookies("  gets cookies", e.Response.Cookies)
	s.body("  gets body", content(e), e.Response.Content.MimeType)
	s.frames(e)
}

func (s *scrubber) headers(label string, hs []pair) {
	for _, h := range hs {
		n := strings.ToLower(h.Name)
		switch {
		case quietHeaders[n] || strings.HasPrefix(n, ":") || n == "cookie":
		case n == "host" || n == "origin":
		case n == "set-cookie":
			// The attributes matter, the value does not.
			name, rest, _ := strings.Cut(h.Value, "=")
			_, attrs, _ := strings.Cut(rest, ";")
			var kept []string
			for _, a := range strings.Split(attrs, ";") {
				k, v, _ := strings.Cut(strings.TrimSpace(a), "=")
				switch k = strings.ToLower(k); k {
				case "secure", "httponly":
					kept = append(kept, k)
				case "samesite":
					if v = strings.ToLower(v); v == "strict" || v == "lax" || v == "none" {
						kept = append(kept, k+"="+v)
					}
				case "path":
					kept = append(kept, k+"="+s.path(v))
				}
			}
			s.removed(kindCookie)
			s.printf("%s header set-cookie: %s = %s; %s\n", label, s.name(name), s.describe(cutAt(rest, ";")), strings.Join(kept, "; "))
		case n == "location" || n == "referer":
			s.printf("%s header %s: %s\n", label, n, s.address(h.Value))
		case n == "sec-websocket-protocol":
			// Some panels put their token here.
			var ps []string
			for _, p := range strings.Split(h.Value, ",") {
				if p = strings.ToLower(strings.TrimSpace(p)); !protocols[p] {
					s.removed(kindHeader)
					p = s.describe(p)
				}
				ps = append(ps, p)
			}
			s.printf("%s header %s: %s\n", label, n, strings.Join(ps, ", "))
		case shownHeaders[n] && shownValue.MatchString(h.Value):
			s.printf("%s header %s: %s\n", label, n, h.Value)
		default:
			s.removed(kindHeader)
			s.printf("%s header %s: %s\n", label, s.name(n), s.hidden(n, h.Value))
		}
	}
}

func cutAt(v, sep string) string { v, _, _ = strings.Cut(v, sep); return v }

// shownValue is what a shown header may hold: words, as in
// "text/html; charset=utf-8".
var shownValue = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9 ,;=/+.*_-]{0,120}$`)

func (s *scrubber) cookies(label string, cs []pair) {
	for _, c := range cs {
		s.removed(kindCookie)
		s.printf("%s: %s = %s\n", label, s.name(c.Name), s.describe(c.Value))
	}
}

// address is a URL without its host.
func (s *scrubber) address(raw string) string {
	raw = raw[:min(len(raw), maxLine)]
	u, err := url.Parse(raw)
	if err != nil {
		s.removed(kindPath)
		return "<unreadable address>"
	}
	out := s.path(u.Path)
	if u.Host != "" && !s.hosts[strings.ToLower(u.Hostname())] {
		out = "<another host>" + out
	}
	if u.Scheme == "ws" || u.Scheme == "wss" {
		out = u.Scheme + ":" + out
	}
	if p := u.Port(); p == "443" || p == "80" || p == "5900" {
		out += " (port " + p + ")"
	} else if p != "" {
		out += " (another port)"
	}
	for i, p := range splitQuery(u.RawQuery) {
		if i == 30 {
			out += " …"
			break
		}
		if i == 0 {
			out += " ?"
		}
		out += " " + s.name(p.Name) + "=" + s.value(p.Name, p.Value, kindQuery)
	}
	return out
}

func splitQuery(raw string) []pair {
	var out []pair
	var rest []string // of the last value
	secret := false   // whether the last value is one
	flush := func() {
		if len(rest) > 0 {
			out[len(out)-1].Value += "," + strings.Join(rest, ",")
			rest = nil
		}
	}
	raw = raw[:min(len(raw), maxLine)]
	for _, kv := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' || r == ',' }) {
		k, v, ok := strings.Cut(kv, "=")
		if !ok && secret {
			// The rest of a value with such a sign in it.
			rest = append(rest, kv)
			continue
		}
		flush()
		if d, err := url.QueryUnescape(k); err == nil {
			k = d
		}
		if d, err := url.QueryUnescape(v); err == nil {
			v = d
		}
		out, secret = append(out, pair{k, v}), sensitive.MatchString(k)
	}
	flush()
	return out
}

// path keeps the segments that look like a program's own names.
func (s *scrubber) path(p string) string {
	segs := strings.Split(p, "/")
	if len(segs) > 24 {
		segs = append(segs[:24], "…")
	}
	for i, seg := range segs {
		if seg != "" && seg != "…" && !plainName(seg) {
			s.removed(kindPath)
			segs[i] = s.describe(seg)
		}
	}
	return strings.Join(segs, "/")
}

var (
	nameForm  = regexp.MustCompile(`^[A-Za-z_$@#.-][A-Za-z0-9_$@#.:-]*$`)
	manyDigit = regexp.MustCompile(`[0-9]{5}|[0-9].*[0-9].*[0-9].*[0-9].*[0-9]`)
	hexRun    = regexp.MustCompile(`(?i)[0-9a-f]{8}`)
	year      = regexp.MustCompile(`^(19|20)[0-9]{2}$`)
	version   = regexp.MustCompile(`^[0-9]{1,3}$`)
)

// plainName reports whether v can be a name from the panel's program: a
// serial number, an address or a key has more digits.
func plainName(v string) bool {
	if year.MatchString(v) || version.MatchString(v) {
		return true
	}
	return len(v) <= maxNameSize && !strings.Contains(v, "::") && nameForm.MatchString(v) && !manyDigit.MatchString(v) && !mixed(v) &&
		(!hexRun.MatchString(v) || !strings.ContainsAny(v, "0123456789"))
}

// mixed reports whether v looks drawn by chance: a longer run of letters
// and digits that changes between capitals, small letters and digits again
// and again, as no name of a program does.
func mixed(v string) bool {
	for _, part := range strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune("_-.:$@#", r) }) {
		changes, digits, last := 0, 0, 0
		for _, r := range part {
			k := 1
			switch {
			case r >= '0' && r <= '9':
				k = 3
				digits++
			case r >= 'A' && r <= 'Z':
				k = 2
			}
			// A capital that starts a word is one change, not two.
			if last != 0 && k != last && (last != 2 || k != 1) {
				changes++
			}
			last = k
		}
		if len(part) >= 12 && (digits > 0 && changes >= 4 || changes*3 >= len(part)) {
			return true
		}
	}
	return false
}

// name shows a header's, field's or parameter's name.
func (s *scrubber) name(v string) string {
	if plainName(v) && s.labels[v] == "" {
		return v
	}
	s.removed(kindField)
	return s.describe(v)
}

// wordFields are fields whose value is a word of the panel's program.
var wordFields = map[string]bool{"url_name": true, "method": true, "get": true, "set": true, "op": true, "check": true, "authresult": true,
	"message": true, "status": true, "blockingtime": true, "managertype": true, "vendor": true}

var (
	word     = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z_]{0,40}|[0-9]{1,4}|iLO [0-9])$`)
	harmWord = regexp.MustCompile(`^(?i:true|false|null|none|undefined|unknown|default|enabled|disabled|success|failed)$`)
)

func harmless(v string) bool { return harmWord.MatchString(v) }

// value shows the values of a few fields, small numbers and yes or no, and
// describes any other.
func (s *scrubber) value(name, v, kind string) string {
	if s.labels[v] == "" {
		if v == "" {
			return `""`
		}
		if harmless(v) || version.MatchString(v) && !sensitive.MatchString(name) || wordFields[strings.ToLower(name)] && word.MatchString(v) {
			return v
		}
	}
	s.removed(kind)
	return s.hidden(name, v)
}

// hidden describes the value of the field name.
func (s *scrubber) hidden(name, v string) string {
	if password.MatchString(name) && v != "" {
		if seen := s.appears(v); seen != "" {
			return "<password, " + seen + ">"
		}
		return "<password>"
	}
	return s.describe(v)
}

var (
	digits  = regexp.MustCompile(`^[0-9]+$`)
	hexOnly = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
	base64s = regexp.MustCompile(`^[0-9A-Za-z+/_-]+={0,2}$`)
)

// describe says what kind of value v is.
func (s *scrubber) describe(v string) string {
	t := strings.TrimSpace(v)
	quoted := len(t) >= 2 && t[0] == '"' && t[len(t)-1] == '"'
	t = strings.Trim(t, `"`)
	kind := "text"
	switch {
	case t == "":
		return `""`
	case digits.MatchString(t):
		kind = "digits"
	case hexOnly.MatchString(t):
		kind = "hex"
	case base64s.MatchString(t):
		kind = "letters and digits"
	}
	out := fmt.Sprintf("<%s, %d", kind, len(t))
	if quoted {
		out += ", in quotes"
	}
	if seen := s.appears(v); seen != "" {
		out += ", " + seen
	}
	return out + ">"
}

// appears names the followed values that text holds, as they are or
// encoded.
func (s *scrubber) appears(text string) string {
	var out []string
	for i, v := range s.values {
		for _, f := range s.forms[i] {
			if strings.Contains(text, f.text) {
				l := s.labels[v]
				switch {
				case f.how != "":
					l += " " + f.how
				case text != f.text:
					l = "holds " + l
				}
				out = append(out, l)
				break
			}
		}
	}
	return strings.Join(out, ", ")
}

// form is one way a value may be written.
type form struct{ how, text string }

func forms(v string) []form {
	out := []form{{"", v}}
	add := func(how, f string) {
		if f != v {
			out = append(out, form{how, f})
		}
	}
	add("in base64", strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(v)), "="))
	add("escaped", url.QueryEscape(v))
	if b, err := json.Marshal(v); err == nil {
		add("as JSON", strings.Trim(string(b), `"`))
	}
	return out
}

func mediaType(ct string) string { return strings.ToLower(strings.TrimSpace(cutAt(ct, ";"))) }

// walk calls f for every value of a form, JSON or XML body with its name,
// until f returns false. ok is false for other or broken bodies.
func walk(text, contentType string, visit func(name, value string, str bool) bool) (kind string, ok bool) {
	t, seen := strings.TrimSpace(text), 0
	f := func(name, value string, str bool) error {
		if len(name) > maxNameSize {
			name = "<long name>"
		}
		if seen++; seen > maxWalk || !visit(name, value, str) {
			return errStop
		}
		return nil
	}
	switch mt := mediaType(contentType); {
	case t == "":
		return "", false
	case t[0] == '{' || t[0] == '[':
		d := json.NewDecoder(strings.NewReader(t))
		d.UseNumber()
		err := walkJSON(d, "", 0, f)
		return "JSON", err == nil || errors.Is(err, errStop)
	case mt == "application/x-www-form-urlencoded" || !strings.ContainsAny(t, "<>{}\n ") && formLike(t):
		for _, p := range splitForm(t) {
			if f(p.Name, p.Value, true) != nil {
				break
			}
		}
		return "form", true
	case strings.HasPrefix(t, "<?xml") || strings.HasSuffix(mt, "/xml"):
		err := walkXML(t, f)
		return "XML", err == nil || errors.Is(err, errStop)
	}
	return "", false
}

// formLike reports whether t can only be a form: parts with a plain name
// and a value. A lone token that ends in "=" is none.
func formLike(t string) bool {
	for _, kv := range strings.Split(t, "&") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok || !plainName(k) || strings.Trim(v, "=") == "" && v != "" {
			return false
		}
	}
	return strings.Contains(t, "&") || !strings.HasSuffix(t, "=")
}

func splitForm(t string) []pair {
	var out []pair
	var rest []string // of the last value
	flush := func() {
		if len(rest) > 0 {
			out[len(out)-1].Value += "&" + strings.Join(rest, "&")
			rest = nil
		}
	}
	for _, kv := range strings.Split(t, "&") {
		k, v, ok := strings.Cut(kv, "=")
		if !ok && len(out) > 0 {
			rest = append(rest, kv)
			continue
		}
		flush()
		if len(out) > maxWalk {
			return out
		}
		if d, err := url.QueryUnescape(v); err == nil {
			v = d
		}
		out = append(out, pair{k, v})
	}
	flush()
	return out
}

// errStop ends a walk that has seen enough.
var errStop = errors.New("stop")

type visitor func(name, value string, str bool) error

func walkJSON(d *json.Decoder, name string, depth int, f visitor) error {
	if depth > maxDepth {
		return ErrTooLarge
	}
	t, err := d.Token()
	if err != nil {
		return err
	}
	switch v := t.(type) {
	case json.Delim:
		for d.More() {
			at := name
			if v == '{' {
				k, err := d.Token()
				if err != nil {
					return err
				}
				if at, _ = k.(string); len(at) > maxNameSize {
					at = at[:maxNameSize+1]
				}
			}
			if err := walkJSON(d, at, depth+1, f); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	case string:
		return f(name, v, true)
	}
	return f(name, fmt.Sprint(t), false)
}

func walkXML(t string, f visitor) error {
	d := xml.NewDecoder(strings.NewReader(t))
	d.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
	var at []string
	for {
		tok, err := d.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		switch v := tok.(type) {
		case xml.StartElement:
			if len(at) > maxDepth {
				return ErrTooLarge
			}
			name := v.Name.Local[:min(len(v.Name.Local), maxNameSize+1)]
			at = append(at, name)
			for _, a := range v.Attr {
				if err := f(name+"."+a.Name.Local[:min(len(a.Name.Local), maxNameSize+1)], a.Value, true); err != nil {
					return err
				}
			}
		case xml.EndElement:
			if len(at) > 0 {
				at = at[:len(at)-1]
			}
		case xml.CharData:
			if s := strings.TrimSpace(string(v)); s != "" && len(at) > 0 {
				if err := f(at[len(at)-1], s, true); err != nil {
					return err
				}
			}
		}
	}
}

// links finds file names in pages and scripts.
var links = regexp.MustCompile(`["'(=]((?:wss?:/)?/?[A-Za-z_][A-Za-z0-9_./-]{2,100}\.(?:html?|cgi|js|json|xml|php|asp|jnlp)|/(?:wss?|json|data|sysmgmt|restgui|cgi|redfish|kvm|console)/[A-Za-z0-9_./-]{0,100})["'?)#&]`)

func (s *scrubber) body(label, text, contentType string) {
	if text == "" {
		return
	}
	mt := mediaType(contentType)
	if !shownValue.MatchString(mt) {
		mt = "unknown type"
	}
	s.printf("%s (%s, %d bytes)", label, mt, len(text))
	if len(text) > maxBody {
		s.removed(kindPage)
		s.printf(": too long, left out\n")
		return
	}
	var lines []string
	seen := map[string]bool{}
	kind, ok := walk(text, contentType, func(name, value string, str bool) bool {
		if len(lines) == maxShape {
			return false
		}
		v := s.value(name, value, kindField)
		if str {
			v = "text " + v
		}
		if line := s.name(name) + ": " + v; !seen[line] {
			seen[line] = true
			lines = append(lines, line)
		}
		return true
	})
	if ok {
		s.printf(" %s:\n", kind)
		for _, l := range lines {
			s.printf("      %s\n", l)
		}
		return
	}
	s.removed(kindPage)
	if found := s.appears(text); found != "" {
		s.printf(": left out; %s\n", found)
	} else {
		s.printf(": left out\n")
	}
	if !utf8.ValidString(text) {
		return
	}
	for _, m := range links.FindAllStringSubmatch(text, 20*maxLinks) {
		if l := s.address(m[1]); !seen[l] {
			seen[l] = true
			s.printf("      names %s\n", l)
			if len(seen) == maxLinks {
				break
			}
		}
	}
}

func (s *scrubber) frames(e *entry) {
	count := map[string]int{}
	for _, m := range e.Messages {
		dir := "gets"
		if m.Type == "send" {
			dir = "sends"
		}
		count[dir]++
		s.removed(kindFrame)
		data, kind := m.Data, "text"
		if m.Opcode == 2 {
			kind = "binary"
			if b, err := base64.StdEncoding.DecodeString(m.Data); err == nil {
				data = string(b)
			}
		}
		found := s.appears(data)
		if count[dir] > maxFrames && (found == "" || count[dir] > maxParts) {
			continue
		}
		if found != "" {
			found = "; " + found
		}
		s.printf("  %s message %d: %s, %d bytes%s\n", dir, count[dir], kind, len(data), found)
	}
	if len(e.Messages) > 0 {
		s.printf("  messages in all: %d sent, %d received\n", count["sends"], count["gets"])
	}
}

// addressLike finds what no part of the result should hold.
var addressLike = regexp.MustCompile(`(?i)\b[0-9]{1,3}(?:\.[0-9]{1,3}){3}\b|\b[0-9a-f]{2}(?:[:-][0-9a-f]{2}){5}\b|\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b|\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{0,4}\b|(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?::(?:[0-9a-f]{1,4}(?::[0-9a-f]{1,4}){0,6})?`)

// lastLook removes any followed value or address the result still holds.
func (s *scrubber) lastLook(out []byte) []byte {
	const gone = "<removed>"
	text := string(out)
	slices.SortFunc(s.secret, func(a, b string) int { return len(b) - len(a) })
	for _, v := range s.secret {
		for _, f := range forms(v) {
			if n := strings.Count(text, f.text); n > 0 {
				s.report.Caught += n
				text = strings.ReplaceAll(text, f.text, gone)
			}
		}
	}
	text = addressLike.ReplaceAllStringFunc(text, func(string) string { s.report.Caught++; return gone })
	return []byte(text)
}
