package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"testing"
	"time"
)

func (fh filesHarness) call(t *testing.T, cookie, method, path string, body any) sftpResult {
	t.Helper()
	var b []byte
	if body != nil {
		b, _ = json.Marshal(body)
	}
	return fh.send(t, method, path, "application/json", bytes.NewReader(b), cookie, nil)
}

// finished waits until no transfer of cookie's login is queued or running.
func (fh filesHarness) finished(t *testing.T, cookie string) []jobJSON {
	t.Helper()
	for range 500 {
		res := fh.call(t, cookie, "GET", "/api/workspaces/"+fh.a.ID+"/transfers", nil)
		var out struct{ Transfers []jobJSON }
		if res.status != http.StatusOK || json.Unmarshal(res.body, &out) != nil {
			t.Fatalf("list: %d %s", res.status, res.body)
		}
		busy := false
		for _, j := range out.Transfers {
			busy = busy || j.State == "queued" || j.State == "running"
		}
		if !busy {
			return out.Transfers
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("transfers did not finish")
	return nil
}

func TestFileView(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	base := fh.base(fh.a.ID)
	do := func(method, path string, body any, want int) sftpResult {
		t.Helper()
		res := fh.call(t, fh.ops, method, base+path, body)
		if res.status != want {
			t.Fatalf("%s %s: %d %s", method, path, res.status, res.body)
		}
		return res
	}
	do("POST", "/mkdir", map[string]any{"path": "/home/root", "name": "src"}, http.StatusNoContent)
	do("POST", "/mkdir", map[string]any{"path": "/home/root", "name": "dst"}, http.StatusNoContent)
	do("POST", "/mkdir", map[string]any{"path": "/home/root", "name": "../x"}, http.StatusBadRequest)
	fh.put(t, "/home/root/src/a", "alpha")
	fh.put(t, "/home/root/dst/a", "old")
	do("POST", "/rename", map[string]any{"path": "/home/root/src", "name": "a", "to": "b"}, http.StatusNoContent)
	do("POST", "/chmod", map[string]any{"path": "/home/root/src", "name": "b", "mode": 0o600}, http.StatusNoContent)
	do("POST", "/chmod", map[string]any{"path": "/home/root/src", "name": "b", "mode": 0o10000}, http.StatusBadRequest)

	var text textJSON
	res := do("POST", "/text", map[string]any{"path": "/home/root/src", "name": "b"}, http.StatusOK)
	if json.Unmarshal(res.body, &text) != nil || text.Content != "alpha" {
		t.Fatalf("%s", res.body)
	}
	save := map[string]any{"path": "/home/root/src", "name": "b", "content": "beta", "hash": text.Hash}
	do("PUT", "/text", save, http.StatusOK)
	if res := do("PUT", "/text", save, http.StatusConflict); res.code() != "changed" {
		t.Errorf("stale save: %s", res.body)
	}

	// Copy within the host, keeping both, then replacing.
	copyJob := map[string]any{"dir": "/home/root/src", "names": []string{"b"}, "conflict": "overwrite",
		"peer": map[string]any{"host": fh.host.ID, "endpoint": fh.ep.ID, "dir": "/home/root/dst"}}
	fh.put(t, "/home/root/dst/b", "older content")
	do("POST", "/transfers", copyJob, http.StatusAccepted)
	jobs := fh.finished(t, fh.ops)
	if len(jobs) != 1 || jobs[0].State != "done" || jobs[0].FilesDone != 1 || jobs[0].BytesDone != 4 {
		t.Fatalf("%+v", jobs)
	}
	res = do("POST", "/text", map[string]any{"path": "/home/root/dst", "name": "b"}, http.StatusOK)
	if json.Unmarshal(res.body, &text) != nil || text.Content != "beta" {
		t.Fatalf("after copy: %s", res.body)
	}
	// The same file as source and destination stays whole.
	copyJob["peer"].(map[string]any)["dir"] = "/home/root/src"
	do("POST", "/transfers", copyJob, http.StatusAccepted)
	if jobs = fh.finished(t, fh.ops); jobs[1].State != "done" {
		t.Fatalf("%+v", jobs[1])
	}
	res = do("POST", "/text", map[string]any{"path": "/home/root/src", "name": "b"}, http.StatusOK)
	if json.Unmarshal(res.body, &text) != nil || text.Content != "beta" {
		t.Fatalf("after copy onto itself: %s", res.body)
	}

	// Refusals.
	for name, body := range map[string]map[string]any{
		"no names":          {"dir": "/home/root", "conflict": "skip", "peer": copyJob["peer"]},
		"bad conflict":      {"dir": "/home/root", "names": []string{"a"}, "conflict": "x", "peer": copyJob["peer"]},
		"two peers":         {"dir": "/home/root", "names": []string{"a"}, "conflict": "skip", "peer": map[string]any{"host": fh.host.ID, "folder": "f"}},
		"relative peer":     {"dir": "/home/root", "names": []string{"a"}, "conflict": "skip", "peer": map[string]any{"host": fh.host.ID, "endpoint": fh.ep.ID, "dir": "x"}},
		"local on a server": {"dir": "/home/root", "names": []string{"a"}, "conflict": "skip", "peer": map[string]any{"folder": "f"}},
		"unknown host":      {"dir": "/home/root", "names": []string{"a"}, "conflict": "skip", "peer": map[string]any{"host": "nope", "endpoint": "nope", "dir": "/"}},
	} {
		if res := fh.call(t, fh.ops, "POST", base+"/transfers", body); res.status < 400 || res.status >= 500 {
			t.Errorf("%s: %d %s", name, res.status, res.body)
		}
	}

	// Jobs are the login's own.
	other := fh.finished(t, fh.root)
	if len(other) != 0 {
		t.Errorf("another user sees %+v", other)
	}
	one := "/api/workspaces/" + fh.a.ID + "/transfers/" + jobs[0].ID
	if res := fh.call(t, fh.root, "DELETE", one, nil); res.status != http.StatusNotFound {
		t.Errorf("another user cancelled: %d", res.status)
	}
	if res := fh.call(t, fh.ops, "DELETE", "/api/workspaces/"+fh.a.ID+"/transfers", nil); res.status != http.StatusNoContent {
		t.Fatal(res.status)
	}
	if left := fh.finished(t, fh.ops); len(left) != 0 {
		t.Errorf("after clear: %+v", left)
	}

	do("POST", "/delete", map[string]any{"path": "/home/root", "name": "dst"}, http.StatusConflict)
	do("POST", "/delete", map[string]any{"path": "/home/root", "name": "dst", "recursive": true}, http.StatusNoContent)
}

// A folder-scoped member copies only between hosts they may connect to. A
// host outside the grant answers as one that does not exist, and nothing is
// copied (T129).
func TestTransferPeerOutsideTheGrant(t *testing.T) {
	t.Parallel()
	fh := newFilesHarness(t, nil)
	a := fh.a.ID
	for _, q := range []string{
		`INSERT INTO users (id, username) VALUES ('u-scoped', 'scoped')`,
		`INSERT INTO folders (id, workspace_id, name) VALUES ('f-a', '` + a + `', 'FA'), ('f-b', '` + a + `', 'FB')`,
		`UPDATE hosts SET folder_id = 'f-a' WHERE id = '` + fh.host.ID + `'`,
		`INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES ('h-b', '` + a + `', 'f-b', 'hidden')`,
		`INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e-b', 'h-b', 'ssh', '192.0.2.1', 22)`,
	} {
		if _, err := fh.db.ExecContext(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	fh.setScoped(t, a, true)
	scoped, _ := fh.auth.newSession("scoped", false)
	fh.put(t, "/home/root/a", "alpha")
	send := func(host, ep string, receive bool) sftpResult {
		return fh.call(t, scoped, "POST", fh.base(a)+"/transfers", map[string]any{"dir": "/home/root", "names": []string{"a"},
			"conflict": "skip", "receive": receive, "peer": map[string]any{"host": host, "endpoint": ep, "dir": "/home/root/x"}})
	}
	for _, receive := range []bool{false, true} {
		hidden, missing := send("h-b", "e-b", receive), send("h-none", "e-none", receive)
		if hidden.status < 400 || hidden.status >= 500 || hidden.status != missing.status || string(hidden.body) != string(missing.body) {
			t.Errorf("receive %v: hidden %d %s, missing %d %s", receive, hidden.status, hidden.body, missing.status, missing.body)
		}
	}
	if jobs := fh.finished(t, scoped); len(jobs) != 0 {
		t.Errorf("jobs: %+v", jobs)
	}
	// The grant itself works: a copy within their own host starts.
	if res := send(fh.host.ID, fh.ep.ID, false); res.status != http.StatusAccepted {
		t.Errorf("own host: %d %s", res.status, res.body)
	}
	fh.finished(t, scoped)
}
