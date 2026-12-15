package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/vmedia"
)

// The fake BMC's virtual media: slot "1" (CD) of System.Embedded.1 on
// h1/e1, holding the last inserted Image until ejected.

func (f *fakeBMCs) mediaTarget(t rf.Target) bool {
	return t.WorkspaceID == f.ws && t.HostID == "h1" && t.EndpointID == "e1"
}

func (f *fakeBMCs) MediaSlots(_ context.Context, _ string, t rf.Target, system string, match rf.TokenMatch) (string, []rf.MediaSlot, error) {
	if !f.mediaTarget(t) {
		return "", nil, rf.ErrNotBMC
	}
	if system != "System.Embedded.1" {
		return "p1", nil, rf.ErrMediaNotOffered
	}
	f.mu.Lock()
	img := f.slotImage
	f.mu.Unlock()
	s := rf.MediaSlot{ID: "1", MediaTypes: []string{rf.MediaCD}, Inserted: img != ""}
	if img != "" {
		if id, name, ok := match(img); ok {
			s.TokenID, s.Image = id, name
		} else if u, err := url.Parse(img); err == nil {
			s.Host = u.Hostname()
		}
	}
	return "p1", []rf.MediaSlot{s}, nil
}

func (f *fakeBMCs) InsertMedia(ctx context.Context, _ string, t rf.Target, system, slot string, src rf.MediaSource) (string, error) {
	if !f.mediaTarget(t) {
		return "", rf.ErrNotBMC
	}
	if system != "System.Embedded.1" || slot != "1" || src.USB {
		return "p1", rf.ErrMediaNotOffered
	}
	u, err := src.URL(ctx)
	if err != nil {
		return "p1", err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.slotImage = u.Reveal()
	f.media = append(f.media, "insert")
	return "p1", nil
}

func (f *fakeBMCs) EjectMedia(ctx context.Context, a string, t rf.Target, system, _ string, match rf.TokenMatch) (string, rf.MediaSlot, error) {
	p, slots, err := f.MediaSlots(ctx, a, t, system, match)
	if err != nil {
		return p, rf.MediaSlot{}, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.slotImage = ""
	f.media = append(f.media, "eject")
	return p, slots[0], nil
}

func (f *fakeBMCs) BootOnce(_ context.Context, _ string, t rf.Target, _ string, _ rf.TokenMatch) (string, []rf.MediaSlot, error) {
	if !f.mediaTarget(t) {
		return "", nil, rf.ErrNotBMC
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.media = append(f.media, "boot")
	return "p1", nil, nil
}

func (f *fakeBMCs) BMCEndpointAddress(_ context.Context, ws, ep string) (string, error) {
	if ws != f.ws || ep != "e1" {
		return "", vmedia.ErrEndpointGone
	}
	return "10.0.0.1", nil
}

// prodHosts says h1 is "web-1" in prod.
type prodHosts struct{ ws string }

func (p prodHosts) Host(_ context.Context, ws, host string) (inventory.HostView, []inventory.Endpoint, error) {
	if ws != p.ws || host != "h1" {
		return inventory.HostView{}, nil, inventory.ErrNotFound
	}
	var v inventory.HostView
	v.ID, v.Name = "h1", "web-1"
	env := "prod"
	v.Environment.Value = &env
	return v, nil, nil
}

// newMediaHarness is the Redfish harness with virtual media over a real
// token store serving one image, rescue.iso.
func newMediaHarness(t *testing.T) (redfishHarness, *vmedia.Service) {
	t.Helper()
	var vm *vmedia.Service
	h := newRedfishHarnessWith(t, func(svc *rf.Service, f *fakeBMCs, db *store.DB, log *audit.Log) {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "rescue.iso"), []byte("iso"), 0o600); err != nil {
			t.Fatal(err)
		}
		var err error
		vm, err = vmedia.New(t.Context(), vmedia.Config{DB: db.DB, Audit: log, Endpoints: f, Dirs: []string{dir},
			Scheme: "https", PublicHost: "vm.example.test", Port: 8444})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(vm.Close)
		svc.EnableMedia(vm.RedfishTokens(), prodHosts{ws: f.ws})
	})
	return h, vm
}

// TestMediaRoutes: the library is read with view; slot reads and actions
// need power in the endpoint's workspace, the session's CSRF token and the
// app's Origin; the token never reaches an answer, the audit log or the
// server log (T9.9 M6, T79).
func TestMediaRoutes(t *testing.T) {
	t.Parallel()
	h, vm := newMediaHarness(t)
	ws := "/api/workspaces/" + h.a.ID
	base := ws + "/hosts/h1/endpoints/e1/redfish/virtual-media"
	const insert = `{"system":"System.Embedded.1","slot":"1","image":"rescue.iso","ttl_minutes":90}`

	rec := h.do(t, req{method: "GET", path: ws + "/virtual-media/images", cookie: h.viewer})
	if rec.Code != http.StatusOK || rec.Header().Get("Cache-Control") != "no-store" ||
		!strings.Contains(rec.Body.String(), `"enabled":true,"scheme":"https","images":[{"name":"rescue.iso","size":3`) {
		t.Fatalf("images: %d %s", rec.Code, rec.Body)
	}
	if rec := h.do(t, req{method: "GET", path: ws + "/virtual-media/images", cookie: h.otherTeam}); rec.Code != http.StatusNotFound {
		t.Fatalf("other team images: %d", rec.Code)
	}

	for _, tc := range []struct {
		name string
		r    req
		want int
	}{
		{"viewer slots", req{method: "GET", path: base + "?system=System.Embedded.1", cookie: h.viewer}, http.StatusForbidden},
		{"other team slots", req{method: "GET", path: base + "?system=System.Embedded.1", cookie: h.otherTeam}, http.StatusNotFound},
		{"viewer insert", req{method: "POST", path: base + "/insert", cookie: h.viewer, body: insert}, http.StatusForbidden},
		{"other team insert", req{method: "POST", path: base + "/insert", cookie: h.otherTeam, body: insert}, http.StatusNotFound},
		{"through another workspace", req{method: "POST", cookie: h.otherTeam, body: insert,
			path: "/api/workspaces/" + h.b.ID + "/hosts/h1/endpoints/e1/redfish/virtual-media/insert"}, http.StatusNotFound},
		{"no CSRF token", req{method: "POST", path: base + "/insert", cookie: h.ops, body: insert, csrf: "-"}, http.StatusForbidden},
		{"foreign Origin", req{method: "POST", path: base + "/eject", cookie: h.ops, origin: "https://evil.example",
			body: `{"system":"System.Embedded.1","slot":"1"}`}, http.StatusForbidden},
		{"no session", req{method: "POST", path: base + "/boot", body: `{"system":"System.Embedded.1"}`}, http.StatusUnauthorized},
		{"unknown field", req{method: "POST", path: base + "/insert", cookie: h.ops, body: `{"system":"x","y":1}`}, http.StatusBadRequest},
		// A URL with user info is refused.
		{"bad URL", req{method: "POST", path: base + "/insert", cookie: h.ops, //nolint:gosec // G101: a fake URL
			body: `{"system":"System.Embedded.1","slot":"1","url":"https://u:p@x.example/a.iso"}`}, http.StatusBadRequest},
		{"bad lifetime", req{method: "POST", path: base + "/insert", cookie: h.ops,
			body: `{"system":"System.Embedded.1","slot":"1","image":"rescue.iso","ttl_minutes":1441}`}, http.StatusBadRequest},
		{"oversized body", req{method: "POST", path: base + "/eject", cookie: h.ops,
			body: `{"system":"` + strings.Repeat("a", 1100) + `","slot":"1"}`}, http.StatusRequestEntityTooLarge},
		{"unknown endpoint", req{method: "POST", path: ws + "/hosts/h1/endpoints/nope/redfish/virtual-media/insert",
			cookie: h.ops, body: insert}, http.StatusNotFound},
	} {
		if rec := h.do(t, tc.r); rec.Code != tc.want {
			t.Errorf("%s: %d %s, want %d", tc.name, rec.Code, rec.Body, tc.want)
		}
	}
	if h.bmcs.slotImage != "" || len(h.bmcs.media) != 0 {
		t.Fatalf("a refused attempt acted: %v", h.bmcs.media)
	}

	rec = h.do(t, req{method: "POST", path: base + "/insert", cookie: h.ops, body: insert})
	if rec.Code != http.StatusOK {
		t.Fatalf("insert: %d %s", rec.Code, rec.Body)
	}
	got := decodeInto[insertedJSON](t, rec.Body.Bytes())
	if got.Scheme != "https" || got.TokenID == "" || got.Image != "rescue.iso" || got.ExpiresAt == nil ||
		time.Until(*got.ExpiresAt) < 89*time.Minute {
		t.Fatalf("inserted %+v", got)
	}
	u, err := url.Parse(h.bmcs.slotImage)
	if err != nil || u.Host != "vm.example.test:8444" || !strings.HasPrefix(u.Path, "/vm/") {
		t.Fatalf("mounted %q", h.bmcs.slotImage)
	}
	token := strings.Split(u.Path, "/")[2]
	answers := rec.Body.String()

	// The token serves the image to the BMC's address.
	get := func() int {
		r := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "http://vm.example.test:8444"+u.Path, nil)
		r.RemoteAddr = "10.0.0.1:40000"
		w := httptest.NewRecorder()
		vm.Handler().ServeHTTP(w, r)
		return w.Code
	}
	if code := get(); code != http.StatusOK {
		t.Fatalf("fetch: %d", code)
	}

	rec = h.do(t, req{method: "GET", path: base + "?system=System.Embedded.1", cookie: h.ops})
	answers += rec.Body.String()
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"image":"rescue.iso","token_id":"`+got.TokenID+`"`) {
		t.Fatalf("slots: %d %s", rec.Code, rec.Body)
	}

	// Within 10 s of the insert: rate limited, audited once.
	rec = h.do(t, req{method: "POST", path: base + "/eject", cookie: h.ops, body: `{"system":"System.Embedded.1","slot":"1"}`})
	if rec.Code != http.StatusTooManyRequests || !strings.Contains(rec.Body.String(), `"code":"rate_limited"`) {
		t.Fatalf("within 10 s: %d %s", rec.Code, rec.Body)
	}
	answers += rec.Body.String()

	// The boot override on prod needs the host's name; a refusal before
	// the BMC frees the endpoint at once.
	rec = h.do(t, req{method: "POST", path: base + "/boot", cookie: h.ops, body: `{"system":"System.Embedded.1"}`})
	if rec.Code != http.StatusConflict || !strings.Contains(rec.Body.String(), `"code":"confirm"`) {
		t.Fatalf("unconfirmed boot: %d %s", rec.Code, rec.Body)
	}
	if slices.Contains(h.bmcs.media, "boot") {
		t.Fatal("an unconfirmed boot reached the BMC")
	}

	for _, e := range h.mediaEvents(t) {
		if e.action == rf.ActionMediaInsert && e.result == "success" {
			if !strings.Contains(e.raw, `"image":"rescue.iso"`) || !strings.Contains(e.raw, `"token_id":"`+got.TokenID+`"`) ||
				!strings.Contains(e.raw, `"scheme":"https"`) || !strings.Contains(e.raw, `"profile":"p1"`) {
				t.Fatalf("insert event %s", e.raw)
			}
		}
	}

	// Eject after the gap revokes the token: the BMC's next read fails.
	h.waitGap(t, func() bool {
		rec = h.do(t, req{method: "POST", path: base + "/eject", cookie: h.ops, body: `{"system":"System.Embedded.1","slot":"1"}`})
		return rec.Code != http.StatusTooManyRequests
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("eject: %d %s", rec.Code, rec.Body)
	}
	if code := get(); code != http.StatusNotFound {
		t.Fatalf("fetch after eject: %d", code)
	}
	if !slices.Equal(h.bmcs.media, []string{"insert", "eject"}) {
		t.Fatalf("media %v", h.bmcs.media)
	}

	all := h.allAudit(t)
	for _, where := range []string{answers, all, h.logs.String()} {
		if strings.Contains(where, token) || strings.Contains(where, "/vm/") {
			t.Fatalf("the token leaked: %s", where)
		}
	}
	for _, want := range []string{rf.ActionMediaInsert, rf.ActionMediaEject, rf.ActionMediaBoot, rf.ActionMediaRead,
		vmedia.ActionToken, `"slot":"System.Embedded.1/1"`,
		`"reason":"eject"`, `"reason":"confirm"`, `"reason":"rate_limited"`, `"reason":"forbidden"`} {
		if !strings.Contains(all, want) {
			t.Errorf("no %s in the audit", want)
		}
	}
}

// waitGap retries try until the endpoint's 10 s gap has passed.
func (h redfishHarness) waitGap(t *testing.T, try func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !try() {
		if time.Now().After(deadline) {
			t.Fatal("the endpoint gap did not pass")
		}
		time.Sleep(200 * time.Millisecond)
	}
}

type mediaEvent struct{ action, result, raw string }

func (h redfishHarness) mediaEvents(t *testing.T) []mediaEvent {
	t.Helper()
	rows, err := h.db.QueryContext(t.Context(), `SELECT action, result, details FROM audit_events
		WHERE action LIKE 'vmedia.%' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var out []mediaEvent
	for rows.Next() {
		var e mediaEvent
		if err := rows.Scan(&e.action, &e.result, &e.raw); err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
	return out
}

func (h redfishHarness) allAudit(t *testing.T) string {
	t.Helper()
	var b strings.Builder
	for _, e := range h.mediaEvents(t) {
		b.WriteString(e.action + " " + e.result + " " + e.raw + "\n")
	}
	return b.String()
}

// TestMediaURLInsert: an operator URL is mounted as given; the answer and
// the audit show its host and digest, never its path or query.
func TestMediaURLInsert(t *testing.T) {
	t.Parallel()
	h, _ := newMediaHarness(t)
	base := "/api/workspaces/" + h.a.ID + "/hosts/h1/endpoints/e1/redfish/virtual-media"
	const raw = "http://images.example:8080/secret-dir/a.iso?sig=SIGNED-QUERY"
	rec := h.do(t, req{method: "POST", path: base + "/insert", cookie: h.ops,
		body: `{"system":"System.Embedded.1","slot":"1","url":"` + raw + `"}`})
	if rec.Code != http.StatusOK || strings.TrimSpace(rec.Body.String()) != `{"scheme":"http","host":"images.example"}` {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if h.bmcs.slotImage != raw {
		t.Fatalf("mounted %q", h.bmcs.slotImage)
	}
	all := h.allAudit(t)
	if !strings.Contains(all, `"url_host":"images.example"`) || !strings.Contains(all, `"url_sha256":"`) ||
		strings.Contains(all, "secret-dir") || strings.Contains(all, "SIGNED") ||
		strings.Contains(h.logs.String(), "SIGNED") {
		t.Fatalf("audit %s", all)
	}
}

// VisibleHostIDs lists no host: the fake has no visible set (T10.1b2b).
func (prodHosts) VisibleHostIDs(context.Context, rbac.VisibleSet) (map[string]bool, error) {
	return map[string]bool{}, nil
}
