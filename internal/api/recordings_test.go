package api

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/recording"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

func (th terminalHarness) setRecording(t *testing.T, mode string) {
	t.Helper()
	rec := th.do(t, req{method: "PUT", path: "/api/workspaces/" + th.a.ID + "/recording-policy", cookie: th.root,
		body: `{"mode":"` + mode + `","retentionDays":30}`})
	if rec.Code != http.StatusOK {
		t.Fatalf("set policy: %d %s", rec.Code, rec.Body)
	}
}

func (th terminalHarness) castPath(id string) string {
	return "/api/workspaces/" + th.a.ID + "/recordings/" + id + "/cast"
}

// TestTerminalRecorded: with the policy at all, the browser is told the
// terminal is recorded before any output; the recording holds what the
// host printed and not the input it did not echo; the file on disk holds
// neither; the user and an admin can play and download it, a viewer gets
// 404, and every read is audited (T8.D3).
func TestTerminalRecorded(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.setRecording(t, "all")
	c, _, err := th.dial(t, th.opts(th.ops))
	if err != nil {
		t.Fatal(err)
	}
	if typ, b := read(t, c); typ != websocket.MessageText || string(b) != `{"type":"connected","recording":true}` {
		t.Fatalf("first message %v %s", typ, b)
	}
	const marker = "MARKER-7c1d"
	typeIn(t, c, marker+"\n")
	if _, b := read(t, c); string(b) != "echo: "+marker+"\r\n" {
		t.Fatalf("echo %q", b)
	}
	send(t, c, websocket.MessageText, `{"type":"resize","cols":132,"rows":40}`)
	typeIn(t, c, "exit\n") // not echoed by the shell
	if code, reason := closed(t, c); code != websocket.StatusNormalClosure || reason != "remote_exit" {
		t.Fatalf("close %d %q", code, reason)
	}
	waitUntil(t, "recording end", func() bool { return len(th.events(t, recording.ActionRecording)) == 2 })

	list := th.do(t, req{method: "GET", path: "/api/workspaces/" + th.a.ID + "/recordings", cookie: th.ops})
	recs := decodeInto[[]recordingJSON](t, list.Body.Bytes())
	if list.Code != http.StatusOK || len(recs) != 1 || recs[0].Status != "complete" || recs[0].HostName != "db-01" ||
		recs[0].UserID != "u-ops" {
		t.Fatalf("list %d %s", list.Code, list.Body)
	}
	id := recs[0].ID
	// The connection links the recording to its session.
	sess := th.events(t, sshx.ActionSession)
	if !strings.Contains(sess[0].details, `"connection":"`+recs[0].Connection+`"`) {
		t.Errorf("session %s, recording connection %s", sess[0].details, recs[0].Connection)
	}

	raw, err := os.ReadFile(filepath.Join(th.recDir, id+".lrrec")) // #nosec G304 -- the test's temp dir
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), marker) {
		t.Error("the recording is readable on disk")
	}
	for _, cookie := range []string{th.ops, th.root} {
		r := th.do(t, req{method: "GET", path: th.castPath(id), cookie: cookie, header: sameOrigin()})
		body := r.Body.String()
		if r.Code != http.StatusOK || !strings.Contains(body, "echo: "+marker) || !strings.Contains(body, `"r", "132x40"`) ||
			strings.Contains(body, "exit") || !strings.HasPrefix(body, `{"version":2,"width":80,"height":24`) {
			t.Fatalf("cast %d %q", r.Code, body)
		}
		h := r.Header()
		if h.Get("Content-Type") != "application/x-asciicast" || h.Get("X-Content-Type-Options") != "nosniff" ||
			h.Get("Cache-Control") != "no-store" || h.Get("Content-Security-Policy") != "default-src 'none'; sandbox" ||
			h.Get("Content-Disposition") != "" {
			t.Errorf("headers %v", h)
		}
	}
	txt := th.do(t, req{method: "GET", path: th.castPath(id) + "?download=text", cookie: th.ops, header: sameOrigin()})
	if txt.Code != http.StatusOK || !strings.HasPrefix(txt.Header().Get("Content-Type"), "text/plain") ||
		!strings.Contains(txt.Header().Get("Content-Disposition"), ".txt") || strings.ContainsAny(txt.Body.String(), "\x1b[{") {
		t.Fatalf("as text: %d %v %q", txt.Code, txt.Header(), txt.Body)
	}
	if rec := th.do(t, req{method: "GET", path: th.castPath(id) + "?download=html", cookie: th.ops, header: sameOrigin()}); rec.Code != http.StatusBadRequest {
		t.Fatalf("another form: %d", rec.Code)
	}
	if rec := th.do(t, req{method: "GET", path: "/api/recordings/folder", cookie: th.ops}); rec.Code != http.StatusForbidden {
		t.Fatalf("the folder for a member: %d %s", rec.Code, rec.Body)
	}
	dl := th.do(t, req{method: "GET", path: th.castPath(id) + "?download=1", cookie: th.ops, header: sameOrigin()})
	if dl.Code != http.StatusOK || !strings.HasPrefix(dl.Header().Get("Content-Disposition"), "attachment;") {
		t.Errorf("download %d %v", dl.Code, dl.Header())
	}
	for name, r := range map[string]req{
		"viewer":        {method: "GET", path: th.castPath(id), cookie: th.viewer, header: sameOrigin()},
		"other team":    {method: "GET", path: "/api/workspaces/" + th.b.ID + "/recordings/" + id + "/cast", cookie: th.otherTeam, header: sameOrigin()},
		"cross-site":    {method: "GET", path: th.castPath(id), cookie: th.ops, header: http.Header{"Sec-Fetch-Site": {"same-site"}}},
		"bad download":  {method: "GET", path: th.castPath(id) + "?download=yes", cookie: th.ops, header: sameOrigin()},
		"no such thing": {method: "GET", path: th.castPath("0193b3c4-0000-7000-8000-000000000000"), cookie: th.ops, header: sameOrigin()},
	} {
		if rec := th.do(t, r); rec.Code == http.StatusOK || strings.Contains(rec.Body.String(), marker) {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	if rec := th.do(t, req{method: "GET", path: th.castPath(id), cookie: th.viewer, header: sameOrigin()}); rec.Code != http.StatusNotFound {
		t.Errorf("viewer: %d, want 404", rec.Code)
	}
	reads := th.events(t, recording.ActionRead)
	var ok, failed int
	for _, e := range reads {
		if e.result == "success" {
			ok++
		} else {
			failed++
		}
	}
	if ok != 4 || failed < 2 {
		t.Errorf("read events: %d ok, %d failed: %+v", ok, failed, reads)
	}
	for _, e := range th.events(t, recording.ActionRecording, recording.ActionRead, sshx.ActionSession) {
		if strings.Contains(e.details, marker) {
			t.Error("terminal content reached an event")
		}
	}
}

// TestRecordingPolicyRoutes: members read the policy; only a workspace
// admin sets it, with CSRF; bad values are refused.
func TestRecordingPolicyRoutes(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	path := "/api/workspaces/" + th.a.ID + "/recording-policy"
	get := th.do(t, req{method: "GET", path: path, cookie: th.viewer})
	if get.Code != http.StatusOK || strings.TrimSpace(get.Body.String()) != `{"mode":"off","retentionDays":90}` {
		t.Fatalf("default: %d %s", get.Code, get.Body)
	}
	for name, c := range map[string]struct {
		r    req
		want int
	}{
		"operator":  {req{method: "PUT", path: path, cookie: th.ops, body: `{"mode":"all","retentionDays":5}`}, http.StatusForbidden},
		"no csrf":   {req{method: "PUT", path: path, cookie: th.root, csrf: "-", body: `{"mode":"all","retentionDays":5}`}, http.StatusForbidden},
		"bad mode":  {req{method: "PUT", path: path, cookie: th.root, body: `{"mode":"some","retentionDays":5}`}, http.StatusBadRequest},
		"bad days":  {req{method: "PUT", path: path, cookie: th.root, body: `{"mode":"all","retentionDays":0}`}, http.StatusBadRequest},
		"extra key": {req{method: "PUT", path: path, cookie: th.root, body: `{"mode":"all","retentionDays":5,"x":1}`}, http.StatusBadRequest},
		"admin":     {req{method: "PUT", path: path, cookie: th.root, body: `{"mode":"prod","retentionDays":5}`}, http.StatusOK},
	} {
		if rec := th.do(t, c.r); rec.Code != c.want {
			t.Errorf("%s: %d %s, want %d", name, rec.Code, rec.Body, c.want)
		}
	}
	if get := th.do(t, req{method: "GET", path: path, cookie: th.ops}); !strings.Contains(get.Body.String(), `"mode":"prod"`) {
		t.Errorf("after set: %s", get.Body)
	}
	var ok, failed int
	for _, e := range th.events(t, recording.ActionPolicy) {
		if e.result == "success" {
			ok++
		} else {
			failed++
		}
	}
	if ok != 1 || failed != 2 { // the two invalid values reach the service
		t.Errorf("policy events: %d ok, %d failed", ok, failed)
	}
}

// TestTerminalRecordingProd: prod records only prod hosts.
func TestTerminalRecordingProd(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.setRecording(t, "prod")
	th.open(t, th.ops) // not prod: no recording flag
	prod := "prod"
	if err := th.inv.SetHostSettings(t.Context(), "u-root", th.a.ID, th.host.ID, org.Settings{Environment: &prod,
		SSHCredentialProfile: th.profileOf(t)}); err != nil {
		t.Fatal(err)
	}
	c, _, err := th.dial(t, th.opts(th.ops))
	if err != nil {
		t.Fatal(err)
	}
	if _, b := read(t, c); string(b) != `{"type":"connected","recording":true}` {
		t.Fatalf("prod host: %s", b)
	}
}

// profileOf returns the host's SSH credential profile setting.
func (th terminalHarness) profileOf(t *testing.T) *string {
	t.Helper()
	own, _, err := th.inv.HostSettings(t.Context(), th.a.ID, th.host.ID)
	if err != nil {
		t.Fatal(err)
	}
	return own.SSHCredentialProfile
}

// TestTerminalRecordingUnavailable: a terminal that must be recorded and
// cannot is refused before any SSH connection (fail closed).
func TestTerminalRecordingUnavailable(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	th.setRecording(t, "all")
	th.free.Store(0)
	c, _, err := th.dial(t, th.opts(th.ops))
	if err != nil {
		t.Fatal(err)
	}
	if e := refused(t, c); e.Code != "recording_unavailable" {
		t.Fatalf("refusal %+v", e)
	}
	if n := len(th.events(t, sshx.ActionConnect)); n != 0 {
		t.Errorf("%d ssh.connect events, want none", n)
	}
	if conns, _ := th.shell.state(); conns != 0 {
		t.Errorf("the device was contacted")
	}
}

// TestTerminalRecordingLimit: output past the recording's size limit ends
// the terminal with recording_failed and never reaches the browser (T8.D3
// Decision 5).
func TestTerminalRecordingLimit(t *testing.T) {
	t.Parallel()
	th := newTerminalHarnessRec(t, nil, func(c *recording.Config) { c.MaxBytes = 400 })
	th.setRecording(t, "all")
	c, _, err := th.dial(t, th.opts(th.ops))
	if err != nil {
		t.Fatal(err)
	}
	if _, b := read(t, c); string(b) != `{"type":"connected","recording":true}` {
		t.Fatalf("first message %s", b)
	}
	typeIn(t, c, "first\n")
	if _, b := read(t, c); string(b) != "echo: first\r\n" {
		t.Fatalf("echo %q", b)
	}
	const late = "LATE-MARKER-" + "0123456789012345678901234567890123456789012345678901234567890123456789"
	typeIn(t, c, late+late+late+late+"\n")
	ctx, cancel := context.WithTimeout(t.Context(), waitBudget(t))
	defer cancel()
	for {
		_, b, err := c.Read(ctx)
		if err != nil {
			var ce websocket.CloseError
			if !errors.As(err, &ce) || ce.Reason != "recording_failed" {
				t.Fatalf("close %v", err)
			}
			break
		}
		if strings.Contains(string(b), "LATE-MARKER") {
			t.Fatal("output past the limit reached the browser")
		}
	}
	waitUntil(t, "recording end", func() bool { return len(th.events(t, recording.ActionRecording)) == 2 })
	end := th.events(t, recording.ActionRecording)[1]
	if !strings.Contains(end.details, `"failure":"limit"`) || !strings.Contains(end.details, `"reason":"recording_failed"`) {
		t.Errorf("end %s", end.details)
	}
	sess := th.events(t, sshx.ActionSession)
	if len(sess) != 2 || !strings.Contains(sess[1].details, `"reason":"recording_failed"`) {
		t.Errorf("session events %+v", sess)
	}
}
