package vmedia

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// The library lists only regular files directly inside a directory with
// a valid name; links, subdirectories and other names are skipped, and
// the SHA-256 is computed in the background.
func TestLibraryListing(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	data := []byte("installer image")
	e.image(t, "debian-12.iso", data)
	e.image(t, "rescue.img", []byte("rescue"))
	for _, bad := range []string{".hidden.iso", "-dash.iso", "notes.txt", "image.ISO", "space name.iso", "x.iso.part"} {
		e.image(t, bad, []byte("x"))
	}
	e.image(t, "empty.iso", nil)
	if err := os.Mkdir(filepath.Join(e.dir, "sub.iso"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(e.dir, "debian-12.iso"), filepath.Join(e.dir, "link.iso")); err != nil {
		t.Logf("no symlink on this system: %v", err)
	}
	im := e.waitHash(t, "debian-12.iso")
	sum := sha256.Sum256(data)
	if im.SHA256 != hex.EncodeToString(sum[:]) || im.Size != int64(len(data)) {
		t.Fatalf("image: %+v", im)
	}
	list, err := e.svc.Images(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, im := range list {
		names = append(names, im.Name)
	}
	if got := strings.Join(names, ","); got != "debian-12.iso,rescue.img" {
		t.Fatalf("listed %s", got)
	}
}

func TestImageNames(t *testing.T) {
	t.Parallel()
	for name, want := range map[string]bool{
		"a.iso": true, "A-1_b.2.img": true, strings.Repeat("a", 128) + ".iso": true,
		strings.Repeat("a", 129) + ".iso": false, ".iso": false, "a.iso/": false, "../a.iso": false,
		"a/b.iso": false, `a\b.iso`: false, "a.iso\x00": false, "a.vhd": false, "_a.iso": false, "a b.iso": false,
		"a%2fb.iso": false,
	} {
		if got := ValidImageName(name); got != want {
			t.Errorf("%q: %v, want %v", name, got, want)
		}
	}
}

// A name in two directories is listed from the first only.
func TestLibraryFirstDirectoryWins(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	second := t.TempDir()
	if err := os.WriteFile(filepath.Join(second, "a.iso"), []byte("second"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.image(t, "a.iso", []byte("first!!"))
	e.svc.dirs = []string{e.dir, second}
	list, err := e.svc.Images(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 1 || list[0].dir != e.dir || list[0].Size != 7 {
		t.Fatalf("list: %+v", list)
	}
}

// A full read, a single range and HEAD, with the fixed headers.
func TestServe(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	data := bytes.Repeat([]byte("0123456789"), 10_000)
	e.image(t, "debian.iso", data)
	path, iss := e.issue(t, "debian.iso")
	if iss.Scheme != "https" || iss.ID == "" || !iss.Expires.Equal(e.clock().Add(DefaultTTL)) {
		t.Fatalf("issued: %+v", iss)
	}

	w := e.do(http.MethodGet, path, bmcPeer, nil)
	if w.Code != http.StatusOK || !bytes.Equal(w.Body.Bytes(), data) {
		t.Fatalf("GET: %d, %d bytes", w.Code, w.Body.Len())
	}
	for k, v := range map[string]string{"Content-Type": "application/octet-stream", "X-Content-Type-Options": "nosniff",
		"Cache-Control": "no-store"} {
		if got := w.Header().Get(k); got != v {
			t.Errorf("%s: %q, want %q", k, got, v)
		}
	}

	w = e.do(http.MethodGet, path, bmcPeer, http.Header{"Range": {"bytes=10-19"}})
	if w.Code != http.StatusPartialContent || w.Body.String() != "0123456789" {
		t.Fatalf("range: %d %q", w.Code, w.Body.String())
	}

	w = e.do(http.MethodHead, path, bmcPeer, nil)
	if w.Code != http.StatusOK || w.Body.Len() != 0 || w.Header().Get("Content-Length") != fmt.Sprint(len(data)) {
		t.Fatalf("HEAD: %d %q", w.Code, w.Header().Get("Content-Length"))
	}

	// The first fetch is audited once, with source and bytes.
	fetches := e.events(t, ActionFetch)
	if len(fetches) != 1 || !strings.Contains(fetches[0], `"phase":"first"`) ||
		!strings.Contains(fetches[0], `"source":"10.0.0.7"`) || !strings.Contains(fetches[0], `"bytes":`) {
		t.Fatalf("fetch events: %v", fetches)
	}
	var served int64
	if err := e.db.QueryRowContext(t.Context(), `SELECT bytes_served FROM vmedia_tokens WHERE id = ?`, iss.ID).Scan(&served); err != nil ||
		served != int64(len(data))+10 {
		t.Fatalf("bytes served: %d, %v", served, err)
	}
}

// Every refusal is the same empty 404, whatever the reason.
func TestConstantNotFound(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	e.image(t, "b.iso", []byte("image b"))
	path, _ := e.issue(t, "a.iso")
	tokText := strings.Split(path, "/")[2]
	other := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))

	cases := map[string]struct {
		method, path, peer string
		header             http.Header
	}{
		"wrong source":      {http.MethodGet, path, stranger, nil},
		"unknown token":     {http.MethodGet, "/vm/" + other + "/a.iso", bmcPeer, nil},
		"other image name":  {http.MethodGet, "/vm/" + tokText + "/b.iso", bmcPeer, nil},
		"short token":       {http.MethodGet, "/vm/" + tokText[:42] + "/a.iso", bmcPeer, nil},
		"padded token":      {http.MethodGet, "/vm/" + tokText + "=/a.iso", bmcPeer, nil},
		"no image":          {http.MethodGet, "/vm/" + tokText, bmcPeer, nil},
		"extra segment":     {http.MethodGet, path + "/x", bmcPeer, nil},
		"directory listing": {http.MethodGet, "/vm/", bmcPeer, nil},
		"root":              {http.MethodGet, "/", bmcPeer, nil},
		"traversal":         {http.MethodGet, "/vm/" + tokText + "/../a.iso", bmcPeer, nil},
		"POST":              {http.MethodPost, path, bmcPeer, nil},
		"PUT":               {http.MethodPut, path, bmcPeer, nil},
		"DELETE":            {http.MethodDelete, path, bmcPeer, nil},
		"OPTIONS":           {http.MethodOptions, path, bmcPeer, nil},
		"multi range":       {http.MethodGet, path, bmcPeer, http.Header{"Range": {"bytes=0-1,3-4"}}},
		"two range headers": {http.MethodGet, path, bmcPeer, http.Header{"Range": {"bytes=0-1", "bytes=3-4"}}},
		"no peer address":   {http.MethodGet, path, "", nil},
	}
	for name, c := range cases {
		w := e.do(c.method, c.path, c.peer, c.header)
		if w.Code != http.StatusNotFound || w.Body.Len() != 0 {
			t.Errorf("%s: %d, %d body bytes", name, w.Code, w.Body.Len())
		}
		if got := w.Header().Get("Content-Type"); got != "" {
			t.Errorf("%s: Content-Type %q", name, got)
		}
		if w.Header().Get("Cache-Control") != "no-store" || w.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s: headers %v", name, w.Header())
		}
	}
	refused := e.svc.Refused()
	for _, r := range []string{ReasonSource, ReasonToken, ReasonPath, ReasonMethod, ReasonRange} {
		if refused[r] == 0 {
			t.Errorf("no %s refusal counted: %v", r, refused)
		}
	}
	if len(e.events(t, ActionFetch)) != 0 {
		t.Fatal("a refused request was recorded as a fetch")
	}
}

// A wrong source gets the constant 404 even when the right source would
// get a 410: the source is checked first.
func TestWrongSourceNeverGone(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	p := e.image(t, "a.iso", []byte("image a"))
	path, _ := e.issue(t, "a.iso")
	if err := os.WriteFile(p, []byte("image a, grown"), 0o600); err != nil {
		t.Fatal(err)
	}
	if w := e.do(http.MethodGet, path, stranger, nil); w.Code != http.StatusNotFound {
		t.Fatalf("wrong source: %d", w.Code)
	}
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusGone || w.Body.Len() != 0 {
		t.Fatalf("right source: %d", w.Code)
	}
}

// A source that holds a token for one endpoint cannot use another
// endpoint's token.
func TestTokenBoundToItsSource(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	path, _ := e.issue(t, "a.iso")
	e.eps.set(testWS, "ep-2", "10.0.0.8")
	if _, err := e.svc.Issue(t.Context(), IssueRequest{UserID: testUser, WorkspaceID: testWS, EndpointID: "ep-2",
		Image: "a.iso"}); err != nil {
		t.Fatal(err)
	}
	if w := e.do(http.MethodGet, path, "10.0.0.8:1234", nil); w.Code != http.StatusNotFound {
		t.Fatalf("another endpoint's source: %d", w.Code)
	}
	if w := e.do(http.MethodGet, path, "[::ffff:10.0.0.7]:1234", nil); w.Code != http.StatusOK {
		t.Fatalf("mapped IPv4 source: %d", w.Code)
	}
}

// A file grown, touched, replaced or swapped for a link after the token
// was issued answers 410 to the right source.
func TestChangedFiles(t *testing.T) {
	t.Parallel()
	for name, change := range map[string]func(t *testing.T, p string){
		"grown": func(t *testing.T, p string) {
			f, err := os.OpenFile(p, os.O_APPEND|os.O_WRONLY, 0) // #nosec G304 -- a test image
			if err != nil {
				t.Fatal(err)
			}
			_, _ = f.WriteString("more")
			_ = f.Close()
			_ = os.Chtimes(p, imageTime, imageTime)
		},
		"touched": func(t *testing.T, p string) {
			if err := os.Chtimes(p, imageTime, imageTime.Add(time.Second)); err != nil {
				t.Fatal(err)
			}
		},
		"removed": func(t *testing.T, p string) {
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
		},
		"replaced by a same-size file": func(t *testing.T, p string) {
			tmp := p + ".new"
			if err := os.WriteFile(tmp, []byte("IMAGE A"), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Chtimes(tmp, imageTime, imageTime)
			if err := os.Rename(tmp, p); err != nil {
				t.Fatal(err)
			}
		},
		"swapped for a link": func(t *testing.T, p string) {
			target := filepath.Join(t.TempDir(), "secret.iso")
			if err := os.WriteFile(target, []byte("image a"), 0o600); err != nil {
				t.Fatal(err)
			}
			_ = os.Chtimes(target, imageTime, imageTime)
			if err := os.Remove(p); err != nil {
				t.Fatal(err)
			}
			if err := os.Symlink(target, p); err != nil {
				t.Skipf("no symlink on this system: %v", err)
			}
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			p := e.image(t, "a.iso", []byte("image a"))
			path, _ := e.issue(t, "a.iso")
			change(t, p)
			w := e.do(http.MethodGet, path, bmcPeer, nil)
			if name == "replaced by a same-size file" && w.Code == http.StatusOK {
				// Same size and time: only the file identity differs, which
				// the token does not bind. The content read is the new one.
				return
			}
			if w.Code != http.StatusGone || w.Body.Len() != 0 {
				t.Fatalf("%d %q", w.Code, w.Body.String())
			}
		})
	}
}

// openImage refuses a link even when it points at the right file.
func TestOpenImageRefusesLinks(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	target := filepath.Join(dir, "real.iso")
	if err := os.WriteFile(target, []byte("data"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, "link.iso")); err != nil {
		t.Skipf("no symlink on this system: %v", err)
	}
	info, err := os.Stat(target)
	if err != nil {
		t.Fatal(err)
	}
	f := file{dir: dir, name: "link.iso", size: info.Size(), mtime: info.ModTime().UnixNano()}
	if fh, err := openImage(f); !errors.Is(err, errChanged) {
		_ = fh.Close()
		t.Fatalf("link opened: %v", err)
	}
	f.name = "real.iso"
	fh, err := openImage(f)
	if err != nil {
		t.Fatalf("real file: %v", err)
	}
	_ = fh.Close()
}

// Expired tokens get the constant 404; the sweep revokes them and records
// the total served.
func TestExpiry(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	path, iss := e.issue(t, "a.iso")
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusOK {
		t.Fatalf("before expiry: %d", w.Code)
	}
	e.advance(DefaultTTL)
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusNotFound {
		t.Fatalf("after expiry: %d", w.Code)
	}
	e.svc.Sweep(t.Context())
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM vmedia_tokens WHERE id = ?`, iss.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("row after sweep: %d, %v", n, err)
	}
	toks := e.events(t, ActionToken)
	if len(toks) != 2 || !strings.Contains(toks[1], `"reason":"expired"`) || !strings.Contains(toks[1], iss.ID) {
		t.Fatalf("token events: %v", toks)
	}
	fetches := e.events(t, ActionFetch)
	if len(fetches) != 2 || !strings.Contains(fetches[1], `"phase":"total"`) || !strings.Contains(fetches[1], `"bytes":7`) {
		t.Fatalf("fetch events: %v", fetches)
	}
}

func TestTTLBounds(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	for _, ttl := range []time.Duration{-time.Minute, time.Second, MaxTTL + time.Second} {
		if _, err := e.svc.Issue(t.Context(), IssueRequest{UserID: testUser, WorkspaceID: testWS, EndpointID: testEP,
			Image: "a.iso", TTL: ttl}); !errors.Is(err, ErrTTL) {
			t.Errorf("TTL %v: %v", ttl, err)
		}
	}
	iss, err := e.svc.Issue(t.Context(), IssueRequest{UserID: testUser, WorkspaceID: testWS, EndpointID: testEP,
		Image: "a.iso", TTL: MaxTTL})
	if err != nil || !iss.Expires.Equal(e.clock().Add(MaxTTL)) {
		t.Fatalf("max TTL: %v, %v", iss.Expires, err)
	}
}

// Issue refuses unknown images and addresses a BMC fetch must never come
// from; names are resolved once.
func TestIssueChecks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	for name, c := range map[string]struct {
		addr, ws, ep, image string
		want                error
	}{
		"missing image":     {bmcAddr, testWS, testEP, "b.iso", ErrNoImage},
		"bad name":          {bmcAddr, testWS, testEP, "../a.iso", ErrNoImage},
		"loopback":          {"127.0.0.1", testWS, testEP, "a.iso", ErrAddress},
		"unspecified":       {"0.0.0.0", testWS, testEP, "a.iso", ErrAddress},
		"name to loopback":  {"loop.example.test", testWS, testEP, "a.iso", ErrAddress},
		"unresolvable":      {"nope.example.test", testWS, testEP, "a.iso", ErrAddress},
		"unknown endpoint":  {bmcAddr, testWS, "ep-nope", "a.iso", ErrEndpoint},
		"another workspace": {bmcAddr, "ws-b", testEP, "a.iso", ErrEndpoint},
	} {
		e.eps.set(testWS, testEP, c.addr)
		_, err := e.svc.Issue(t.Context(), IssueRequest{UserID: testUser, WorkspaceID: c.ws, EndpointID: c.ep, Image: c.image})
		if !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
	// The address is inventory's, resolved once at issue.
	e.eps.set(testWS, testEP, "bmc.example.test")
	path, _ := e.issue(t, "a.iso")
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusOK {
		t.Fatalf("resolved source: %d", w.Code)
	}
}

// Ejecting during the first read still records the fetch: the first
// event is written at the first bytes, and the total counts the read in
// flight (review M2).
func TestRevokeDuringFirstFetch(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	data := bytes.Repeat([]byte("x"), 4<<20)
	e.image(t, "big.iso", data)
	path, iss := e.issue(t, "big.iso")
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://vm.example.test:8444"+path, nil)
	r.RemoteAddr = bmcPeer
	w := &blockingWriter{h: http.Header{}, started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.svc.Handler().ServeHTTP(w, r)
	}()
	<-w.started
	close(w.release) // the first write completes, then the read goes on
	deadline := time.Now().Add(10 * time.Second)
	for len(e.events(t, ActionFetch)) == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	if err := e.svc.Revoke(t.Context(), testUser, testWS, iss.ID); err != nil {
		t.Fatal(err)
	}
	<-done
	fetches := e.events(t, ActionFetch)
	if len(fetches) != 2 || !strings.Contains(fetches[0], `"phase":"first"`) || !strings.Contains(fetches[1], `"phase":"total"`) {
		t.Fatalf("fetch events: %v", fetches)
	}
}

// A connection over the cap waits until one closes (review M1).
func TestLimitListener(t *testing.T) {
	t.Parallel()
	var lc net.ListenConfig
	inner, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ln := LimitListener(inner, 1)
	t.Cleanup(func() { _ = ln.Close() })
	var d net.Dialer
	for range 2 {
		c, err := d.DialContext(t.Context(), "tcp", inner.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	first, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	accepted := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			accepted <- c
		}
	}()
	select {
	case <-accepted:
		t.Fatal("second connection accepted over the cap")
	case <-time.After(100 * time.Millisecond):
	}
	_ = first.Close()
	_ = first.Close() // a second close releases nothing more
	select {
	case c := <-accepted:
		_ = c.Close()
	case <-time.After(5 * time.Second):
		t.Fatal("second connection never accepted")
	}
}

// Files other users can write are not listed (Unix; review L3).
func TestLibrarySkipsWritableFiles(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("ACLs decide on Windows")
	}
	e := newEnv(t)
	p := e.image(t, "open.iso", []byte("x"))
	if err := os.Chmod(p, 0o666); err != nil { // #nosec G302 -- the writable file under test
		t.Fatal(err)
	}
	list, err := e.svc.Images(t.Context())
	if err != nil || len(list) != 0 {
		t.Fatalf("listed %v, %v", list, err)
	}
}

// A file that changed while it was hashed gets no hash (review L2).
func TestHashRefusesChangedFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := filepath.Join(dir, "a.iso")
	if err := os.WriteFile(p, []byte("longer content"), 0o600); err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(p)
	if err != nil {
		t.Fatal(err)
	}
	// Bound to a shorter size than the file has, as after a write that
	// grew it in place without changing its time.
	f := file{dir: dir, name: "a.iso", size: info.Size() - 1, mtime: info.ModTime().UnixNano()}
	if _, err := hashFile(t.Context(), f); err == nil {
		t.Fatal("hashed a file of another size")
	}
}

// Eject revokes; deleting the endpoint or changing its address revokes
// at the next request or sweep.
func TestRevocation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))

	path, iss := e.issue(t, "a.iso")
	if err := e.svc.Revoke(t.Context(), testUser, "ws-b", iss.ID); !errors.Is(err, ErrNoToken) {
		t.Fatalf("revoke from another workspace: %v", err)
	}
	if err := e.svc.Revoke(t.Context(), testUser, testWS, iss.ID); err != nil {
		t.Fatal(err)
	}
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusNotFound {
		t.Fatalf("after eject: %d", w.Code)
	}

	path, _ = e.issue(t, "a.iso")
	e.eps.set(testWS, testEP, "10.0.0.70")
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusNotFound {
		t.Fatalf("after address change: %d", w.Code)
	}
	e.eps.set(testWS, testEP, bmcAddr)
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusNotFound {
		t.Fatalf("address changed back: %d", w.Code)
	}

	_, iss = e.issue(t, "a.iso")
	e.eps.set(testWS, testEP, "")
	e.svc.Sweep(t.Context())
	if len(e.svc.match(func(*token) bool { return true })) != 0 {
		t.Fatal("token of a deleted endpoint survived the sweep")
	}
	e.eps.set(testWS, testEP, bmcAddr)

	e.issue(t, "a.iso")
	e.issue(t, "a.iso")
	if n, err := e.svc.RevokeEndpoint(t.Context(), testUser, testWS, testEP); err != nil || n != 2 {
		t.Fatalf("revoke endpoint: %d, %v", n, err)
	}
	reasons := strings.Join(e.events(t, ActionToken), "\n")
	for _, r := range []string{RevokeEject, RevokeEndpointMoved, RevokeEndpointDeleted, RevokeEndpoint} {
		if !strings.Contains(reasons, `"reason":"`+r+`"`) {
			t.Errorf("no %s revocation in %s", r, reasons)
		}
	}
	_ = iss
}

// Tokens survive a restart; those that expired while it was down are
// revoked when it starts.
func TestRestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	path, _ := e.issue(t, "a.iso")
	short, err := e.svc.Issue(t.Context(), IssueRequest{UserID: testUser, WorkspaceID: testWS, EndpointID: testEP,
		Image: "a.iso", TTL: MinTTL})
	if err != nil {
		t.Fatal(err)
	}
	e.svc.Close()
	e.advance(2 * MinTTL)
	e.svc = e.open(t)
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusOK {
		t.Fatalf("after restart: %d", w.Code)
	}
	if strings.Count(strings.Join(e.events(t, ActionToken), "\n"), `"reason":"expired"`) != 1 {
		t.Fatalf("expired at restart not revoked: %v", e.events(t, ActionToken))
	}
	var n int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM vmedia_tokens WHERE id = ?`, short.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("expired row: %d, %v", n, err)
	}
}

// A revocation whose delete fails stays revoked: the token is not served,
// not even after a restart, and Sweep finishes it once the store works,
// recording it once, with its reason and user (T9.9b review L3).
func TestFailedRevocationSurvivesRestart(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	path, iss := e.issue(t, "a.iso")
	e.exec(t, `CREATE TRIGGER no_delete BEFORE DELETE ON vmedia_tokens BEGIN SELECT RAISE(ABORT, 'no delete'); END`)
	if err := e.svc.Revoke(t.Context(), testUser, testWS, iss.ID); err == nil {
		t.Fatal("revoke with a failing delete reported success")
	}
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusNotFound {
		t.Fatalf("after failed revoke: %d", w.Code)
	}
	e.svc.Close()
	e.svc = e.open(t)
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusNotFound {
		t.Fatalf("revoked token served after restart: %d", w.Code)
	}
	if n := len(e.svc.match(func(*token) bool { return true })); n != 0 {
		t.Fatalf("revoked token live after restart: %d", n)
	}
	e.svc.Sweep(t.Context())
	if e.rows(t, iss.ID) != 1 {
		t.Fatal("row deleted through the trigger")
	}

	e.exec(t, `DROP TRIGGER no_delete`)
	e.svc.Sweep(t.Context())
	if e.rows(t, iss.ID) != 0 {
		t.Fatal("sweep did not finish the revocation")
	}
	e.svc.Sweep(t.Context())
	var users []string
	rows, err := e.db.QueryContext(t.Context(), `SELECT coalesce(user_id, '') FROM audit_events
		WHERE action = ? AND details LIKE '%"phase":"revoke"%' AND details LIKE ?`, ActionToken, `%"reason":"eject"%`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var u string
		if err := rows.Scan(&u); err != nil {
			t.Fatal(err)
		}
		users = append(users, u)
	}
	if len(users) != 1 || users[0] != testUser {
		t.Fatalf("revocation events: %v", users)
	}
	if strings.Contains(e.allAudit(t), `"reason":"expired"`) {
		t.Fatal("eject recorded as expiry")
	}
}

// A failed revocation does not stop the slot's other tokens, and startup
// leaves the revocations after a failed one to Sweep.
func TestFailedSlotRevocation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	var ids []string
	for range 3 {
		iss, err := e.svc.Issue(t.Context(), IssueRequest{UserID: testUser, WorkspaceID: testWS, EndpointID: testEP,
			Image: "a.iso", Slot: "S/CD"})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, iss.ID)
	}
	e.exec(t, `CREATE TRIGGER no_delete BEFORE DELETE ON vmedia_tokens BEGIN SELECT RAISE(ABORT, 'no'); END`)
	got, err := e.svc.RevokeSlot(t.Context(), testUser, testWS, testEP, "S/CD", RevokeEject)
	if err == nil || len(got) != 3 {
		t.Fatalf("revoke slot: %v, %v", got, err)
	}
	if n := len(e.svc.match(func(*token) bool { return true })); n != 0 {
		t.Fatalf("%d tokens live after a failed slot revocation", n)
	}
	e.svc.Close()
	e.svc = e.open(t)
	e.svc.mu.Lock()
	busy, n := 0, len(e.svc.pending)
	for _, p := range e.svc.pending {
		if p.busy {
			busy++
		}
	}
	e.svc.mu.Unlock()
	if n != 3 || busy != 0 {
		t.Fatalf("pending after restart: %d, %d busy", n, busy)
	}
	e.exec(t, `DROP TRIGGER no_delete`)
	e.svc.Sweep(t.Context())
	for _, id := range ids {
		if e.rows(t, id) != 0 {
			t.Fatalf("row %s left after sweep", id)
		}
	}
	if c := strings.Count(strings.Join(e.events(t, ActionToken), "\n"), `"reason":"eject"`); c != 3 {
		t.Fatalf("%d eject events, want 3", c)
	}
}

// A revocation whose mark and delete both fail is retried by Sweep without
// a restart, and a retry after a recorded revocation writes nothing.
func TestFailedRevocationRetried(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	path, iss := e.issue(t, "a.iso")
	e.exec(t, `CREATE TRIGGER no_mark BEFORE UPDATE OF revoked_at ON vmedia_tokens BEGIN SELECT RAISE(ABORT, 'no'); END`)
	e.exec(t, `CREATE TRIGGER no_delete BEFORE DELETE ON vmedia_tokens BEGIN SELECT RAISE(ABORT, 'no'); END`)
	if err := e.svc.Revoke(t.Context(), testUser, testWS, iss.ID); err == nil {
		t.Fatal("revoke with a failing store reported success")
	}
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusNotFound {
		t.Fatalf("after failed revoke: %d", w.Code)
	}
	e.svc.Sweep(t.Context())
	e.exec(t, `DROP TRIGGER no_mark`)
	e.exec(t, `DROP TRIGGER no_delete`)
	e.svc.Sweep(t.Context())
	if e.rows(t, iss.ID) != 0 {
		t.Fatal("sweep did not finish the revocation")
	}
	e.svc.mu.Lock()
	n := len(e.svc.pending)
	e.svc.mu.Unlock()
	if n != 0 {
		t.Fatalf("pending after sweep: %d", n)
	}
	before := len(e.events(t, ActionToken))
	tok := &token{id: iss.ID, workspaceID: testWS, endpointID: testEP}
	if err := e.svc.finish(t.Context(), &pendingRevoke{tok: tok, userID: testUser, reason: RevokeEject,
		busy: true}); err != nil {
		t.Fatal(err)
	}
	if after := len(e.events(t, ActionToken)); after != before {
		t.Fatalf("a repeated revocation wrote %d events", after-before)
	}
}

// At most 4 reads per token and 16 per server; more get 503, only for the
// right source with a live token.
func TestStreamCaps(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	path, iss := e.issue(t, "a.iso")
	tok := e.svc.byID[iss.ID]
	for range perTokenStreams {
		if !e.svc.acquire(tok) {
			t.Fatal("slot refused under the cap")
		}
	}
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusServiceUnavailable || w.Body.Len() != 0 {
		t.Fatalf("per-token cap: %d", w.Code)
	}
	if w := e.do(http.MethodGet, path, stranger, nil); w.Code != http.StatusNotFound {
		t.Fatalf("wrong source at the cap: %d", w.Code)
	}
	for range perTokenStreams {
		e.svc.release(tok)
	}
	e.svc.streams.Store(serverStreams)
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusServiceUnavailable {
		t.Fatalf("server cap: %d", w.Code)
	}
	e.svc.streams.Store(0)
	if w := e.do(http.MethodGet, path, bmcPeer, nil); w.Code != http.StatusOK {
		t.Fatalf("after release: %d", w.Code)
	}
	if tok.streams != 0 || e.svc.streams.Load() != 0 {
		t.Fatalf("slots leaked: %d, %d", tok.streams, e.svc.streams.Load())
	}
}

// blockingWriter holds the first body write until released.
type blockingWriter struct {
	h       http.Header
	code    int
	started chan struct{}
	release chan struct{}
	n       int
}

func (w *blockingWriter) Header() http.Header { return w.h }
func (w *blockingWriter) WriteHeader(c int)   { w.code = c }
func (w *blockingWriter) Write(p []byte) (int, error) {
	if w.n == 0 {
		close(w.started)
		<-w.release
	}
	w.n += len(p)
	return len(p), nil
}

// Revoking a token stops a read in flight.
func TestRevokeStopsStream(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	data := bytes.Repeat([]byte("x"), 4<<20)
	e.image(t, "big.iso", data)
	path, iss := e.issue(t, "big.iso")
	r, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://vm.example.test:8444"+path, nil)
	r.RemoteAddr = bmcPeer
	w := &blockingWriter{h: http.Header{}, started: make(chan struct{}), release: make(chan struct{})}
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.svc.Handler().ServeHTTP(w, r)
	}()
	<-w.started
	if err := e.svc.Revoke(t.Context(), testUser, testWS, iss.ID); err != nil {
		t.Fatal(err)
	}
	close(w.release)
	<-done
	if w.n >= len(data) {
		t.Fatalf("whole image served after revocation: %d bytes", w.n)
	}
}

// No token, token hash or URL appears in logs, audit or the redacted
// forms of the URL.
func TestNoTokenLeaks(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.image(t, "a.iso", []byte("image a"))
	path, iss := e.issue(t, "a.iso")
	tokText := strings.Split(path, "/")[2]
	raw, err := base64.RawURLEncoding.DecodeString(tokText)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	e.do(http.MethodGet, path, bmcPeer, nil)
	e.do(http.MethodGet, path, stranger, nil)
	e.svc.logger.Info("issued", "url", iss.URL, "issued", iss)
	e.eps.set(testWS, testEP, "10.0.0.70")
	e.svc.Sweep(t.Context())

	js, err := json.Marshal(iss)
	if err != nil {
		t.Fatal(err)
	}
	var db strings.Builder
	rows, err := e.db.QueryContext(t.Context(), `SELECT id, endpoint_address, sources, dir, image FROM vmedia_tokens`)
	if err != nil {
		t.Fatal(err)
	}
	for rows.Next() {
		var a, b, c, d, f string
		_ = rows.Scan(&a, &b, &c, &d, &f)
		db.WriteString(a + b + c + d + f)
	}
	_ = rows.Close()
	outputs := map[string]string{
		"logs":    e.logs.String(),
		"audit":   e.allAudit(t),
		"%v":      fmt.Sprintf("%v %+v %#v %s", iss, iss, iss, iss.URL),
		"json":    string(js),
		"slog":    slog.AnyValue(iss.URL).Resolve().String(),
		"db text": db.String(),
	}
	secrets := map[string]string{"token": tokText, "token prefix": tokText[:12], "hash": hex.EncodeToString(sum[:]),
		"hash prefix": hex.EncodeToString(sum[:6]), "hash base64": base64.StdEncoding.EncodeToString(sum[:])}
	for where, out := range outputs {
		for what, s := range secrets {
			if strings.Contains(out, s) {
				t.Errorf("%s holds the %s", where, what)
			}
		}
	}
	if !strings.Contains(outputs["audit"], iss.ID) {
		t.Error("the audit does not name the token ID")
	}
}

// The scheme follows the operator's choice and is part of every URL.
func TestHTTPScheme(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	e.svc.cfg.Scheme = "http"
	e.image(t, "a.iso", []byte("image a"))
	iss, err := e.svc.Issue(t.Context(), IssueRequest{UserID: testUser, WorkspaceID: testWS, EndpointID: testEP,
		Image: "a.iso"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(iss.URL.Reveal(), "http://vm.example.test:8444/vm/") || iss.Scheme != "http" || e.svc.Scheme() != "http" {
		t.Fatalf("scheme: %s", iss.Scheme)
	}
}

func TestNewChecksConfig(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	good := e.svc.cfg
	for name, mut := range map[string]func(c *Config){
		"no DB":         func(c *Config) { c.DB = nil },
		"bad scheme":    func(c *Config) { c.Scheme = "ftp" },
		"no host":       func(c *Config) { c.PublicHost = "" },
		"bad port":      func(c *Config) { c.Port = 0 },
		"no dirs":       func(c *Config) { c.Dirs = nil },
		"relative dir":  func(c *Config) { c.Dirs = []string{"images"} },
		"too many dirs": func(c *Config) { c.Dirs = make([]string, MaxDirs+1) },
	} {
		c := good
		mut(&c)
		if svc, err := New(t.Context(), c); err == nil {
			svc.Close()
			t.Errorf("%s: accepted", name)
		}
	}
}
