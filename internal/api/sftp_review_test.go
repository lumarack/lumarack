package api

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/sshx"
)

// Each user opens at most filesOpensPerUser SFTP connections a minute,
// refused ones included; the next answers 429 with Retry-After (T3.3a
// follow-up). Refused opens keep every request opening a new connection.
func TestSFTPOpenRate(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	if err := fh.ssh.ResetHostKey(context.WithoutCancel(t.Context()), "u-root", fh.a.ID, fh.host.ID, fh.ep.ID); err != nil {
		t.Fatal(err)
	}
	list := func() sftpResult {
		return fh.send(t, "POST", fh.base(fh.a.ID)+"/list", "application/json", strings.NewReader(`{"path":""}`), fh.ops, nil)
	}
	for i := range filesOpensPerUser {
		if resp := list(); resp.status != http.StatusConflict || resp.code() != "host_key_unconfirmed" {
			t.Fatalf("open %d: %d %s", i, resp.status, resp.body)
		}
	}
	resp := list()
	if resp.status != http.StatusTooManyRequests || resp.code() != "rate" || resp.header.Get("Retry-After") == "" {
		t.Fatalf("over the open rate: %d %v %s", resp.status, resp.header, resp.body)
	}
	// The allowance is per user: a new session of the same user is refused
	// too, so logging in again does not reset it.
	fh.auth.mu.Lock()
	again, _ := fh.auth.newSession("ops", false)
	fh.auth.mu.Unlock()
	if resp := fh.send(t, "POST", fh.base(fh.a.ID)+"/list", "application/json", strings.NewReader(`{"path":""}`),
		again, nil); resp.status != http.StatusTooManyRequests || resp.code() != "rate" {
		t.Fatalf("same user, new session: %d %s", resp.status, resp.body)
	}
	// Only the admitted opens reached the device and the audit log.
	if n := len(fh.events(t, sshx.ActionConnect)); n != filesOpensPerUser {
		t.Errorf("%d connect events, want %d", n, filesOpensPerUser)
	}
	// Another user has an allowance of their own.
	if resp := fh.send(t, "POST", fh.base(fh.a.ID)+"/list", "application/json", strings.NewReader(`{"path":""}`),
		fh.root, nil); resp.status != http.StatusConflict {
		t.Fatalf("other user: %d %s", resp.status, resp.body)
	}
}

// A logout cancels a running download, which is audited as session_ended
// (T3.3a follow-up; uploads are covered by TestSFTPEnds).
func TestSFTPLogoutCancelsDownload(t *testing.T) {
	t.Parallel()
	// No session rechecks while the test runs: only the logout path,
	// through the files registry, can end the download in time.
	fh := newFilesHarness(t, func(cfg *Config) { cfg.filesCheckInterval = time.Hour })
	if err := fh.seed.Mkdir("/hostile"); err != nil {
		t.Fatal(err)
	}
	fh.put(t, "/hostile/hang", "x")
	if s, _ := fh.list(t, fh.ops, ""); s != http.StatusOK {
		t.Fatalf("list: %d", s)
	}
	done := make(chan sftpResult, 1)
	go func() { done <- fh.download(t, fh.ops, "/hostile/hang", nil) }()
	select {
	case <-fh.shell.hangs:
	case <-time.After(10 * time.Second):
		t.Fatal("download did not reach the device")
	}
	if rec := fh.do(t, req{method: "POST", path: "/api/logout", cookie: fh.ops}); rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", rec.Code)
	}
	select {
	case resp := <-done:
		if resp.status == http.StatusOK {
			t.Fatalf("download finished after logout: %s", resp.body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("download still running after logout")
	}
	waitUntil(t, "download event", func() bool {
		evs := fh.events(t, sshx.ActionDownload)
		return len(evs) == 1 && evs[0].result == "failure" && strings.Contains(evs[0].details, `"error":"session_ended"`)
	})
}
