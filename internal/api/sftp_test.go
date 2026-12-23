package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/pkg/sftp"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

// filesHarness is the terminal harness with files under /home/root.
type filesHarness struct {
	terminalHarness
	seed *sftp.Client
	http string
}

func newFilesHarness(t *testing.T, more func(*Config)) filesHarness {
	t.Helper()
	th := newTerminalHarnessWith(t, more)
	a, b := net.Pipe()
	srv := sftp.NewRequestServer(a, th.shell.files)
	go func() { _ = srv.Serve() }()
	seed, err := sftp.NewClientPipe(b, b)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = seed.Close(); _ = srv.Close() })
	for _, d := range []string{"/home", "/home/root"} {
		if err := seed.Mkdir(d); err != nil {
			t.Fatal(err)
		}
	}
	return filesHarness{terminalHarness: th, seed: seed, http: "http" + strings.TrimPrefix(th.url, "ws")}
}

func (fh filesHarness) put(t *testing.T, p, content string) {
	t.Helper()
	f, err := fh.seed.Create(p)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.WriteString(f, content); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

func (fh filesHarness) get(t *testing.T, p string) string {
	t.Helper()
	f, err := fh.seed.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func (fh filesHarness) base(ws string) string {
	return "/api/workspaces/" + ws + "/hosts/" + fh.host.ID + "/endpoints/" + fh.ep.ID + "/sftp"
}

// sftpResult is a response, read and closed.
type sftpResult struct {
	status int
	header http.Header
	body   []byte
}

// code is the error code of a JSON error response.
func (r sftpResult) code() string {
	var e struct{ Code string }
	_ = json.Unmarshal(r.body, &e)
	return e.Code
}

// send makes a browser request on the app's page: cookie, Origin, CSRF
// token and Sec-Fetch-Site, which edit can change.
func (fh filesHarness) send(t *testing.T, method, path, ctype string, body io.Reader, cookie string,
	edit func(*http.Request)) sftpResult {
	t.Helper()
	r, err := http.NewRequestWithContext(t.Context(), method, fh.http+path, body)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Origin", "http://"+testHost)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	if ctype != "" {
		r.Header.Set("Content-Type", ctype)
	}
	if cookie != "" {
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie}) // #nosec G124 -- request side
		if method != http.MethodGet {
			r.Header.Set(CSRFHeader, csrfToken(cookie))
		}
	}
	if edit != nil {
		edit(r)
	}
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return sftpResult{status: resp.StatusCode, header: resp.Header, body: b}
}

func (fh filesHarness) list(t *testing.T, cookie, p string) (int, sftpListing) {
	t.Helper()
	b, _ := json.Marshal(map[string]string{"path": p})
	res := fh.send(t, "POST", fh.base(fh.a.ID)+"/list", "application/json", bytes.NewReader(b), cookie, nil)
	var l sftpListing
	_ = json.Unmarshal(res.body, &l)
	return res.status, l
}

func (fh filesHarness) upload(t *testing.T, cookie, dir, name string, body io.Reader, edit func(*http.Request)) sftpResult {
	t.Helper()
	q := url.Values{"dir": {dir}, "name": {name}}
	return fh.send(t, "PUT", fh.base(fh.a.ID)+"/file?"+q.Encode(), "application/octet-stream", body, cookie, edit)
}

func (fh filesHarness) download(t *testing.T, cookie, p string, edit func(*http.Request)) sftpResult {
	t.Helper()
	return fh.send(t, "GET", fh.base(fh.a.ID)+"/file?"+url.Values{"path": {p}}.Encode(), "", nil, cookie, edit)
}

// TestSFTPAcceptance: an operator lists home, uploads and downloads over
// one SSH connection; the download is an attachment that cannot render,
// and no file content reaches an event or the log.
func TestSFTPAcceptance(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	status, l := fh.list(t, fh.ops, "")
	if status != http.StatusOK || l.Path != "/home/root" || l.Home != "/home/root" || len(l.Entries) != 0 {
		t.Fatalf("list %d %+v", status, l)
	}
	const marker = "<script>MARKER-a91c</script>"
	resp := fh.upload(t, fh.ops, "/home/root", "page.html", strings.NewReader(marker), nil)
	if resp.status != http.StatusCreated {
		t.Fatalf("upload %d", resp.status)
	}
	if status, l = fh.list(t, fh.ops, "/home/root"); len(l.Entries) != 1 || l.Entries[0].Name != "page.html" ||
		l.Entries[0].Size != int64(len(marker)) {
		t.Fatalf("list after upload %d %+v", status, l)
	}
	resp = fh.download(t, fh.ops, "/home/root/page.html", nil)
	if resp.status != http.StatusOK || string(resp.body) != marker {
		t.Fatalf("download %d %q", resp.status, resp.body)
	}
	want := map[string]string{
		"Content-Type":           "application/octet-stream",
		"Content-Disposition":    `attachment; filename="page.html"; filename*=UTF-8''page.html`,
		"X-Content-Type-Options": "nosniff",
		"Cache-Control":          "no-store",
		"Content-Length":         strconv.Itoa(len(marker)),
	}
	for k, v := range want {
		if got := resp.header.Get(k); got != v {
			t.Errorf("%s: %q, want %q", k, got, v)
		}
	}
	if conns, _ := fh.shell.state(); conns != 1 {
		t.Errorf("%d SSH connections, want 1", conns)
	}
	evs := fh.events(t, sshx.ActionConnect, sshx.ActionFiles, sshx.ActionList, sshx.ActionUpload, sshx.ActionDownload)
	order := []string{sshx.ActionConnect, sshx.ActionFiles, sshx.ActionList, sshx.ActionUpload, sshx.ActionList, sshx.ActionDownload}
	if len(evs) != len(order) {
		t.Fatalf("events %+v", evs)
	}
	conn := decodeInto[map[string]any](t, []byte(evs[0].details))["connection"]
	for i, e := range evs {
		if e.action != order[i] || e.result != "success" ||
			decodeInto[map[string]any](t, []byte(e.details))["connection"] != conn {
			t.Errorf("event %d: %+v", i, e)
		}
		if strings.Contains(e.details, "MARKER") {
			t.Errorf("content in %s", e.action)
		}
	}
	if strings.Contains(fh.logs.String(), "MARKER") || strings.Contains(fh.logs.String(), "right-pw") {
		t.Error("content or password in the log")
	}
}

// A file name that is not safe in a header downloads under a safe ASCII
// name and its exact name percent-encoded.
func TestSFTPDownloadFilename(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	fh.put(t, `/home/root/x "y";z ü.html`, "<b>hi</b>")
	resp := fh.download(t, fh.ops, `/home/root/x "y";z ü.html`, nil)
	want := `attachment; filename="x__y__z__.html"; filename*=UTF-8''x%20%22y%22%3Bz%20%C3%BC.html`
	if got := resp.header.Get("Content-Disposition"); resp.status != http.StatusOK || got != want {
		t.Fatalf("%d %q", resp.status, got)
	}
	for name, want := range map[string]string{"...": "download", "日本": "download", ".bashrc": "bashrc"} {
		if got := attachment(name); !strings.HasPrefix(got, `attachment; filename="`+want+`"`) {
			t.Errorf("%q: %s", name, got)
		}
	}
}

// Downloads need Sec-Fetch-Site: same-origin; refusals touch neither the
// session nor the device.
func TestSFTPDownloadSameOrigin(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	fh.put(t, "/home/root/a", "a")
	for name, edit := range map[string]func(*http.Request){
		"missing":    func(r *http.Request) { r.Header.Del("Sec-Fetch-Site") },
		"same-site":  func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "same-site") },
		"cross-site": func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "cross-site") },
		"none":       func(r *http.Request) { r.Header.Set("Sec-Fetch-Site", "none") },
	} {
		if resp := fh.download(t, fh.ops, "/home/root/a", edit); resp.status != http.StatusForbidden {
			t.Errorf("%s: %d", name, resp.status)
		}
	}
	if resp := fh.send(t, "HEAD", fh.base(fh.a.ID)+"/file?path=/home/root/a", "", nil, fh.ops, nil); resp.status != http.StatusMethodNotAllowed {
		t.Errorf("HEAD: %d", resp.status)
	}
	if conns, _ := fh.shell.state(); conns != 0 {
		t.Fatalf("%d connections", conns)
	}
	fh.auth.mu.Lock()
	seen := len(fh.auth.seen)
	fh.auth.mu.Unlock()
	if seen != 0 {
		t.Errorf("session touched %d times", seen)
	}
}

// Upload refusals before the device: CSRF, Origin, content type, length,
// size and names. An existing name is refused by the device check.
func TestSFTPUploadRefusals(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	tests := []struct {
		name, dir, file string
		edit            func(*http.Request)
		want            int
	}{
		{"no CSRF", "/home/root", "a", func(r *http.Request) { r.Header.Del(CSRFHeader) }, http.StatusForbidden},
		{"foreign origin", "/home/root", "a", func(r *http.Request) { r.Header.Set("Origin", "http://evil.example") }, http.StatusForbidden},
		{"BMC subdomain", "/home/root", "a", func(r *http.Request) { r.Header.Set("Origin", "http://bmc-1."+testHost) }, http.StatusForbidden},
		{"JSON", "/home/root", "a", func(r *http.Request) { r.Header.Set("Content-Type", "application/json") }, http.StatusUnsupportedMediaType},
		{"chunked", "/home/root", "a", func(r *http.Request) { r.ContentLength = -1; r.Body = io.NopCloser(strings.NewReader("x")) }, http.StatusLengthRequired},
		{"dotdot", "/home/root", "..", nil, http.StatusBadRequest},
		{"slash", "/home/root", "a/b", nil, http.StatusBadRequest},
		{"relative dir", "home", "a", nil, http.StatusBadRequest},
		{"control", "/home/root", "a\x1b", nil, http.StatusBadRequest},
		{"viewer", "/home/root", "a", func(r *http.Request) {
			r.Header.Del("Cookie")
			r.AddCookie(&http.Cookie{Name: SessionCookie, Value: fh.viewer}) // #nosec G124 -- request side
			r.Header.Set(CSRFHeader, csrfToken(fh.viewer))
		}, http.StatusForbidden},
	}
	for _, tc := range tests {
		if resp := fh.upload(t, fh.ops, tc.dir, tc.file, strings.NewReader("x"), tc.edit); resp.status != tc.want {
			t.Errorf("%s: %d, want %d", tc.name, resp.status, tc.want)
		}
	}
	if conns, _ := fh.shell.state(); conns != 0 {
		t.Fatalf("%d connections before any valid request", conns)
	}
	// Over 2 GiB is refused from the declared length alone.
	r := httptest.NewRequestWithContext(t.Context(), "PUT", fh.base(fh.a.ID)+"/file?dir=/home/root&name=big", strings.NewReader("x"))
	r.ContentLength = maxStreamUpload + 1
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("Origin", "http://"+testHost)
	rec := httptest.NewRecorder()
	fh.h.ServeHTTP(rec, r)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("too large: %d", rec.Code)
	}
	fh.put(t, "/home/root/a", "old")
	if resp := fh.upload(t, fh.ops, "/home/root", "a", strings.NewReader("new"), nil); resp.status != http.StatusConflict ||
		resp.code() != "exists" {
		t.Errorf("exists: %d", resp.status)
	}
	// A body that lost its data does not replace the file.
	lost := url.Values{"dir": {"/home/root"}, "name": {"a"}, "overwrite": {"true"}, "size": {"3"}}
	if resp := fh.send(t, "PUT", fh.base(fh.a.ID)+"/file?"+lost.Encode(), "application/octet-stream",
		strings.NewReader(""), fh.ops, nil); resp.status != http.StatusBadRequest {
		t.Errorf("lost body: %d", resp.status)
	}
	// Nor does one that ends early or runs on after its length.
	for name, c := range map[string]struct {
		body string
		size int64
	}{"short": {"ne", 3}, "long": {"newer", 3}, "not empty": {"x", 0}} {
		body := c.body
		lost.Set("size", strconv.FormatInt(c.size, 10))
		// Served directly: a client refuses to send a length that lies.
		r := httptest.NewRequestWithContext(t.Context(), "PUT", fh.base(fh.a.ID)+"/file?"+lost.Encode(), strings.NewReader(body))
		r.ContentLength = c.size
		r.Header.Set("Content-Type", "application/octet-stream")
		r.Header.Set("Origin", "http://"+testHost)
		r.Header.Set(CSRFHeader, csrfToken(fh.ops))
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: fh.ops}) // #nosec G124 -- request side
		rec := httptest.NewRecorder()
		fh.h.ServeHTTP(rec, r)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s body: %d %s", name, rec.Code, rec.Body)
		}
		if got := fh.get(t, "/home/root/a"); got != "old" {
			t.Errorf("%s body left %q", name, got)
		}
	}
	q := url.Values{"dir": {"/home/root"}, "name": {"a"}, "overwrite": {"true"}}
	if resp := fh.send(t, "PUT", fh.base(fh.a.ID)+"/file?"+q.Encode(), "application/octet-stream",
		strings.NewReader("new"), fh.ops, nil); resp.status != http.StatusCreated {
		t.Errorf("overwrite: %d", resp.status)
	}
}

// Listing refusals: viewers, non-members, another workspace's endpoint,
// a reset password and bad paths.
func TestSFTPListAccess(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	if s, _ := fh.list(t, fh.viewer, ""); s != http.StatusForbidden {
		t.Errorf("viewer: %d", s)
	}
	b := strings.NewReader(`{"path":""}`)
	if resp := fh.send(t, "POST", fh.base(fh.a.ID)+"/list", "application/json", b, fh.otherTeam, nil); resp.status != http.StatusNotFound {
		t.Errorf("non-member: %d", resp.status)
	}
	b = strings.NewReader(`{"path":""}`)
	if resp := fh.send(t, "POST", fh.base(fh.b.ID)+"/list", "application/json", b, fh.otherTeam, nil); resp.status != http.StatusNotFound {
		t.Errorf("other workspace's endpoint: %d", resp.status)
	}
	b = strings.NewReader(`{"path":""}`)
	if resp := fh.send(t, "POST", fh.base(fh.a.ID)+"/list", "application/json", b, fh.auth.restrictedSession(), nil); resp.status != http.StatusForbidden {
		t.Errorf("reset password: %d", resp.status)
	}
	for _, p := range []string{"/home/../etc", "etc", "/etc/", "/a\x00"} {
		if s, _ := fh.list(t, fh.ops, p); s != http.StatusBadRequest {
			t.Errorf("%q: %d", p, s)
		}
	}
	fh.vault.Seal()
	if s, _ := fh.list(t, fh.ops, ""); s != http.StatusServiceUnavailable {
		t.Errorf("sealed: %d", s)
	}
}

// slowBody sends its first chunk, then blocks until released.
type slowBody struct {
	first   []byte
	release chan struct{}
}

func (b *slowBody) Read(p []byte) (int, error) {
	if len(b.first) > 0 {
		n := copy(p, b.first)
		b.first = b.first[n:]
		return n, nil
	}
	<-b.release
	return 0, io.ErrUnexpectedEOF
}

// startUpload starts an upload of 1 MiB that stops after 64 KiB, and
// returns its result channel once the device has the file.
func (fh filesHarness) startUpload(t *testing.T, cookie, name string) (<-chan int, chan struct{}) {
	t.Helper()
	body := &slowBody{first: make([]byte, 64<<10), release: make(chan struct{})}
	done := make(chan int, 1)
	r, err := http.NewRequestWithContext(t.Context(), "PUT",
		fh.http+fh.base(fh.a.ID)+"/file?"+url.Values{"dir": {"/home/root"}, "name": {name}}.Encode(), body)
	if err != nil {
		t.Fatal(err)
	}
	r.ContentLength = 1 << 20
	r.Header.Set("Content-Type", "application/octet-stream")
	r.Header.Set("Origin", "http://"+testHost)
	r.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie}) // #nosec G124 -- request side
	r.Header.Set(CSRFHeader, csrfToken(cookie))
	go func() {
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			done <- 0
			return
		}
		_ = resp.Body.Close()
		done <- resp.StatusCode
	}()
	waitUntil(t, "upload started", func() bool { _, err := fh.seed.Lstat("/home/root/" + name); return err == nil })
	return done, body.release
}

// A running transfer is aborted, and its connection closed, when the
// session ends or the user loses connect.
func TestSFTPEnds(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name, reason string
		end          func(*testing.T, filesHarness)
	}{
		{"logout", "session_ended", func(t *testing.T, fh filesHarness) {
			if rec := fh.do(t, req{method: "POST", path: "/api/logout", cookie: fh.ops}); rec.Code != http.StatusNoContent {
				t.Fatalf("logout: %d", rec.Code)
			}
		}},
		{"membership removed", "access_revoked", func(t *testing.T, fh filesHarness) {
			if err := fh.rbac.RemoveMembership(t.Context(), "u-root", "u-ops", fh.a.ID); err != nil {
				t.Fatal(err)
			}
		}},
		{"vault sealed", "sealed", func(_ *testing.T, fh filesHarness) { fh.vault.Seal() }},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			fh := newFilesHarness(t, nil)
			done, release := fh.startUpload(t, fh.ops, "big")
			defer close(release)
			tc.end(t, fh)
			waitUntil(t, "end event", func() bool {
				evs := fh.events(t, sshx.ActionFiles)
				return len(evs) == 2 && strings.Contains(evs[1].details, `"reason":"`+tc.reason+`"`)
			})
			select {
			case <-done:
			case <-time.After(waitBudget(t)):
				t.Fatal("upload still running")
			}
			evs := fh.events(t, sshx.ActionUpload)
			if len(evs) != 1 || evs[0].result != "failure" || !strings.Contains(evs[0].details, `"error":"`+tc.reason+`"`) ||
				!strings.Contains(evs[0].details, `"removed":false`) {
				t.Fatalf("upload events %+v", evs)
			}
			waitUntil(t, "chain closed", func() bool { _, open := fh.shell.state(); return open == 0 })
		})
	}
}

// An upload that stalls ends as timed out; an idle connection closes.
func TestSFTPStallAndIdle(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, func(cfg *Config) { cfg.transferStall, cfg.filesIdle = 2*time.Second, time.Second })
	// As in TestSFTPHostileDevice: a stall that holds on a busy machine, and
	// the connection opened first, so it does not have to cover the SSH
	// handshake. The idle limit keeps it open until the upload starts.
	if s, _ := fh.list(t, fh.ops, ""); s != http.StatusOK {
		t.Fatalf("list: %d", s)
	}
	done, release := fh.startUpload(t, fh.ops, "slow")
	defer close(release)
	select {
	case <-done:
	case <-time.After(waitBudget(t)):
		t.Fatal("stalled upload still running")
	}
	waitUntil(t, "upload event", func() bool { return len(fh.events(t, sshx.ActionUpload)) == 1 })
	if ev := fh.events(t, sshx.ActionUpload)[0]; !strings.Contains(ev.details, `"error":"timeout"`) {
		t.Fatalf("upload event %s", ev.details)
	}
	waitUntil(t, "idle close", func() bool {
		evs := fh.events(t, sshx.ActionFiles)
		return len(evs) == 2 && strings.Contains(evs[1].details, `"reason":"idle"`)
	})
	// The next request opens a new connection.
	if s, _ := fh.list(t, fh.ops, ""); s != http.StatusOK {
		t.Fatalf("list after idle: %d", s)
	}
	if conns, _ := fh.shell.state(); conns != 2 {
		t.Errorf("%d connections, want 2", conns)
	}
}

// A stalled upload whose read deadline fires before the stall timer still
// ends as timeout, not client_closed: the expired deadline also ends the
// request's context. A client that leaves before the deadline still ends
// it as client_closed.
func TestSFTPDeadlineIsStall(t *testing.T) {
	t.Parallel()
	if cause := stalledReadCause(t, 100*time.Millisecond, 0); !errors.Is(cause, sshx.Abort("timeout")) {
		t.Errorf("deadline: cause %v, want timeout", cause)
	}
	if cause := stalledReadCause(t, time.Minute, 100*time.Millisecond); !errors.Is(cause, sshx.Abort("client_closed")) {
		t.Errorf("client left: cause %v, want client_closed", cause)
	}
}

// stalledReadCause uploads one byte and then nothing to a transfer with
// the given stall limit, whose stall timer never fires, and returns the
// transfer's cause once its body read fails. With leave, the client
// cancels its request after that long.
func stalledReadCause(t *testing.T, stall, leave time.Duration) error {
	t.Helper()
	h := &sftpHandlers{stall: stall}
	causes := make(chan error, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tr := h.newTransfer(w, r)
		defer tr.finish()
		// Only the read deadline or the client can end the read: progress
		// re-arms the stall timer, so replace it with one that does nothing.
		tr.watch.Stop()
		tr.watch = time.AfterFunc(time.Hour, func() {})
		if _, err := io.ReadAll(tr.reader(r.Body)); err == nil {
			causes <- errors.New("read ended without an error")
			return
		}
		<-tr.ctx.Done()
		causes <- context.Cause(tr.ctx)
	}))
	defer srv.Close()
	pr, pw := io.Pipe()
	defer func() { _ = pw.Close() }()
	go func() {
		_, _ = pw.Write([]byte("x"))
	}()
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	if leave > 0 {
		time.AfterFunc(leave, cancel)
	}
	req, err := http.NewRequestWithContext(ctx, "PUT", srv.URL, pr)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if resp, err := srv.Client().Do(req); err == nil {
			_ = resp.Body.Close()
		}
	}()
	select {
	case cause := <-causes:
		return cause
	case <-time.After(waitBudget(t)):
		t.Fatal("stalled read still running")
		return nil
	}
}

// A user holds at most maxTransfersPerUser transfers and maxFilesPerUser
// connections.
func TestSFTPLimits(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	var releases []chan struct{}
	defer func() {
		for _, r := range releases {
			close(r)
		}
	}()
	for i := range maxTransfersPerUser {
		_, r := fh.startUpload(t, fh.ops, "f"+strconv.Itoa(i))
		releases = append(releases, r)
	}
	resp := fh.upload(t, fh.ops, "/home/root", "one-more", strings.NewReader("x"), nil)
	if resp.status != http.StatusTooManyRequests || resp.header.Get("Retry-After") == "" {
		t.Fatalf("over the transfer cap: %d", resp.status)
	}
	if s, _ := fh.list(t, fh.ops, ""); s != http.StatusOK {
		t.Errorf("listing beside transfers: %d", s)
	}

	reg := newFilesRegistry()
	now := time.Now()
	for i := range maxFilesPerUser {
		if _, created, err := reg.get(filesKey{user: "u", ep: strconv.Itoa(i)}, now); err != nil || !created {
			t.Fatalf("get %d: %v", i, err)
		}
	}
	if _, _, err := reg.get(filesKey{user: "u", ep: "x"}, now); !errors.Is(err, errFilesLimit) {
		t.Errorf("over the connection cap: %v", err)
	}
	if lf, created, err := reg.get(filesKey{user: "u", ep: "0"}, now); err != nil || created || lf == nil {
		t.Errorf("existing connection: %v %v", created, err)
	}
	reg.closeAll()
	if _, _, err := reg.get(filesKey{user: "v"}, now); !errors.Is(err, errFilesLimit) {
		t.Errorf("during shutdown: %v", err)
	}
}

// A connection whose open was refused answers with the constant message
// and records nothing from the device.
func TestSFTPRefusedOpen(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	if err := fh.ssh.ResetHostKey(context.WithoutCancel(t.Context()), "u-root", fh.a.ID, fh.host.ID, fh.ep.ID); err != nil {
		t.Fatal(err)
	}
	b := strings.NewReader(`{"path":""}`)
	resp := fh.send(t, "POST", fh.base(fh.a.ID)+"/list", "application/json", b, fh.ops, nil)
	if resp.status != http.StatusConflict || resp.code() != "host_key_unconfirmed" {
		t.Fatalf("%d", resp.status)
	}
}

// A hostile device's huge size and an OPEN that never answers end the
// download with a constant error, and release the user's transfer slots.
func TestSFTPHostileDevice(t *testing.T) {
	t.Parallel()
	// The stall also bounds every download the device does answer, so it has
	// to hold under -race on a busy machine; only the hanging one waits for
	// all of it.
	fh := newFilesHarness(t, func(cfg *Config) { cfg.transferStall = 2 * time.Second })
	if err := fh.seed.Mkdir("/hostile"); err != nil {
		t.Fatal(err)
	}
	fh.put(t, "/hostile/huge", "x")
	fh.put(t, "/hostile/hang", "x")
	// The stall timer also bounds opening the connection: open it first, so
	// the downloads below measure only the device's answers.
	if s, _ := fh.list(t, fh.ops, ""); s != http.StatusOK {
		t.Fatalf("list: %d", s)
	}
	for i := range maxTransfersPerUser + 1 {
		if resp := fh.download(t, fh.ops, "/hostile/huge", nil); resp.status != http.StatusBadGateway ||
			resp.code() != "remote_failure" {
			t.Fatalf("huge %d: %d %s", i, resp.status, resp.body)
		}
	}
	start := time.Now()
	if resp := fh.download(t, fh.ops, "/hostile/hang", nil); resp.status != http.StatusGatewayTimeout {
		t.Fatalf("hang: %d %s", resp.status, resp.body)
	}
	// Far below the default stall, so the configured one ended it.
	if d := time.Since(start); d > 15*time.Second {
		t.Errorf("hang took %v", d)
	}
	evs := fh.events(t, sshx.ActionDownload)
	if len(evs) != maxTransfersPerUser+2 || !strings.Contains(evs[0].details, `"error":"remote_failure"`) ||
		!strings.Contains(evs[len(evs)-1].details, `"error":"timeout"`) {
		t.Fatalf("download events %+v", evs)
	}
}

// The stream routes refuse viewers, non-members and a reset password like
// every route.
func TestSFTPStreamAccess(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	fh.put(t, "/home/root/a", "a")
	for name, tc := range map[string]struct {
		cookie string
		want   int
	}{
		"viewer":         {fh.viewer, http.StatusForbidden},
		"non-member":     {fh.otherTeam, http.StatusNotFound},
		"reset password": {fh.auth.restrictedSession(), http.StatusForbidden},
		"no session":     {"", http.StatusUnauthorized},
	} {
		if resp := fh.download(t, tc.cookie, "/home/root/a", nil); resp.status != tc.want {
			t.Errorf("download, %s: %d", name, resp.status)
		}
		if resp := fh.upload(t, tc.cookie, "/home/root", "b", strings.NewReader("b"), nil); resp.status != tc.want {
			t.Errorf("upload, %s: %d", name, resp.status)
		}
	}
	// Workspace A's endpoint through workspace B's path, by B's member (T12).
	other := fh.base(fh.b.ID) + "/file?"
	if resp := fh.send(t, "GET", other+url.Values{"path": {"/home/root/a"}}.Encode(), "", nil, fh.otherTeam, nil); resp.status != http.StatusNotFound {
		t.Errorf("download, other workspace's endpoint: %d", resp.status)
	}
	if resp := fh.send(t, "PUT", other+url.Values{"dir": {"/home/root"}, "name": {"b"}}.Encode(), "application/octet-stream",
		strings.NewReader("b"), fh.otherTeam, nil); resp.status != http.StatusNotFound {
		t.Errorf("upload, other workspace's endpoint: %d", resp.status)
	}
	if conns, _ := fh.shell.state(); conns != 0 {
		t.Fatalf("%d connections", conns)
	}
}

// A download that fails after its header still aborts the connection on
// the web server, so the browser sees a broken transfer and not a short
// file (net/http recovers http.ErrAbortHandler; desktop mode has its own
// recover, TestDesktopRecover).
func TestSFTPDownloadAbortsMidway(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	if err := fh.seed.Mkdir("/hostile"); err != nil {
		t.Fatal(err)
	}
	fh.put(t, "/hostile/short", strings.Repeat("x", 100<<10))
	r, err := http.NewRequestWithContext(t.Context(), http.MethodGet,
		fh.http+fh.base(fh.a.ID)+"/file?"+url.Values{"path": {"/hostile/short"}}.Encode(), nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Header.Set("Origin", "http://"+testHost)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.AddCookie(&http.Cookie{Name: SessionCookie, Value: fh.ops}) // #nosec G124 -- request side
	// The header may not have left the server's buffer before the abort:
	// then the request itself fails.
	resp, err := http.DefaultClient.Do(r)
	if err != nil {
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if b, err := io.ReadAll(resp.Body); err == nil {
		t.Fatalf("read a failed download as complete: %d, %d bytes", resp.StatusCode, len(b))
	}
}
