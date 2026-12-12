package api

import (
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/prefs"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

func newLayoutHarness(t *testing.T) orgHarness {
	t.Helper()
	return newOrgHarnessWith(t, func(cfg *Config, db *store.DB, _ *audit.Log, _ *rbac.Service) {
		cfg.Layouts = prefs.New(db.DB)
	})
}

const layoutMarker = "MARKER-host-5e1f"

func layoutJSON(host string) string {
	return `{"windows":[{"tabs":[{"root":{"dir":"row","ratio":0.5,` +
		`"a":{"pane":{"host":"` + host + `","endpoint":"e1","kind":"terminal"}},` +
		`"b":{"pane":{"host":"h2","endpoint":"e2","kind":"sftp"}}}}]},` +
		`{"place":{"screen":1,"x":0,"y":0,"width":1280,"height":800},"tabs":[{"root":{"pane":{"host":"h3","endpoint":"e3","kind":"terminal"}}}]}]}`
}

func (oh orgHarness) mkLayout(t *testing.T, ws, tok, name string) layoutSummaryJSON {
	t.Helper()
	rec := oh.do(t, req{method: "POST", path: "/api/workspaces/" + ws + "/layouts", cookie: tok,
		body: `{"name":"` + name + `","layout":` + layoutJSON(layoutMarker) + `}`})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create layout: %d %s", rec.Code, rec.Body)
	}
	return decodeInto[layoutSummaryJSON](t, rec.Body.Bytes())
}

// TestLayoutRoutes: a member, viewers included, saves, lists, reads,
// renames, marks and deletes their own layouts in a workspace (T9.2d).
func TestLayoutRoutes(t *testing.T) {
	t.Parallel()
	oh := newLayoutHarness(t)
	base := "/api/workspaces/" + oh.a.ID + "/layouts"

	for _, tok := range []string{oh.viewer, oh.ops} {
		l := oh.mkLayout(t, oh.a.ID, tok, "Two screens")
		if l.ID == "" || l.Name != "Two screens" || l.OpenAtStart {
			t.Fatalf("created %+v", l)
		}
		rec := oh.do(t, req{method: "GET", path: base + "/" + l.ID, cookie: tok})
		if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"layout":{"windows":`) ||
			rec.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("get: %d %s", rec.Code, rec.Body)
		}
		rec = oh.do(t, req{method: "PATCH", path: base + "/" + l.ID, cookie: tok, body: `{"name":"Desk","openAtStart":true}`})
		if got := decodeInto[layoutSummaryJSON](t, rec.Body.Bytes()); rec.Code != http.StatusOK || got.Name != "Desk" || !got.OpenAtStart {
			t.Fatalf("patch: %d %s", rec.Code, rec.Body)
		}
		rec = oh.do(t, req{method: "GET", path: base, cookie: tok})
		list := decodeInto[map[string][]map[string]any](t, rec.Body.Bytes())["layouts"]
		if rec.Code != http.StatusOK || len(list) != 1 || list[0]["name"] != "Desk" {
			t.Fatalf("list: %d %s", rec.Code, rec.Body)
		}
		if _, ok := list[0]["layout"]; ok {
			t.Errorf("list carries documents: %s", rec.Body)
		}
		if rec := oh.do(t, req{method: "DELETE", path: base + "/" + l.ID, cookie: tok}); rec.Code != http.StatusNoContent {
			t.Fatalf("delete: %d %s", rec.Code, rec.Body)
		}
		if rec := oh.do(t, req{method: "GET", path: base + "/" + l.ID, cookie: tok}); rec.Code != http.StatusNotFound {
			t.Fatalf("after delete: %d", rec.Code)
		}
	}
}

// TestLayoutsPrivateRoutes: another user's layouts and another
// workspace's are unreachable and answer 404, never 403 (T12).
func TestLayoutsPrivateRoutes(t *testing.T) {
	t.Parallel()
	oh := newLayoutHarness(t)
	mine := oh.mkLayout(t, oh.a.ID, oh.ops, "Mine")
	a := "/api/workspaces/" + oh.a.ID + "/layouts/"
	b := "/api/workspaces/" + oh.b.ID + "/layouts/"

	// Another user in the same workspace: the viewer, and an instance
	// admin who is no member (who never reaches the workspace at all).
	for _, tok := range []string{oh.viewer, oh.root} {
		for _, r := range []req{
			{method: "GET", path: a + mine.ID}, {method: "PATCH", path: a + mine.ID, body: `{"name":"x"}`},
			{method: "DELETE", path: a + mine.ID},
		} {
			r.cookie = tok
			if rec := oh.do(t, r); rec.Code != http.StatusNotFound {
				t.Errorf("other user %s %s: %d", r.method, r.path, rec.Code)
			}
		}
		rec := oh.do(t, req{method: "GET", path: "/api/workspaces/" + oh.a.ID + "/layouts", cookie: tok})
		if strings.Contains(rec.Body.String(), mine.ID) {
			t.Errorf("other user lists it: %s", rec.Body)
		}
	}
	// Another workspace's path: the other team's member, and the owner.
	for _, tok := range []string{oh.otherTeam, oh.ops} {
		for _, r := range []req{
			{method: "GET", path: b + mine.ID}, {method: "PATCH", path: b + mine.ID, body: `{"name":"x"}`},
			{method: "DELETE", path: b + mine.ID},
		} {
			r.cookie = tok
			if rec := oh.do(t, r); rec.Code != http.StatusNotFound {
				t.Errorf("other workspace %s %s: %d", r.method, r.path, rec.Code)
			}
		}
	}
	if rec := oh.do(t, req{method: "GET", path: a + mine.ID, cookie: oh.ops}); rec.Code != http.StatusOK {
		t.Fatalf("still there: %d", rec.Code)
	}
}

// TestLayoutRoutesRefuse: bodies are bounded and strict, IDs checked,
// the cap holds, writes need CSRF, and no layout content reaches the log.
func TestLayoutRoutesRefuse(t *testing.T) {
	t.Parallel()
	oh := newLayoutHarness(t)
	base := "/api/workspaces/" + oh.a.ID + "/layouts"
	bad := map[string]string{
		"no name":         `{"layout":` + layoutJSON("h") + `}`,
		"no layout":       `{"name":"x"}`,
		"unknown field":   `{"name":"x","layout":` + layoutJSON("h") + `,"owner":"u-root"}`,
		"ticket in pane":  `{"name":"x","layout":{"windows":[{"tabs":[{"root":{"pane":{"host":"` + layoutMarker + `","endpoint":"e","kind":"terminal","ticket":"t"}}}]}]}}`,
		"bad host ID":     `{"name":"x","layout":` + layoutJSON(layoutMarker+"/..") + `}`,
		"bad name":        `{"name":" ` + layoutMarker + `","layout":` + layoutJSON("h") + `}`,
		"null layout":     `{"name":"x","layout":null}`,
		"layout too long": `{"name":"x","layout":` + layoutJSON(strings.Repeat("a", 65)) + `}`,
	}
	for name, body := range bad {
		if rec := oh.do(t, req{method: "POST", path: base, cookie: oh.ops, body: body}); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d %s", name, rec.Code, rec.Body)
		}
	}
	huge := `{"name":"x","layout":` + layoutJSON("h") + strings.Repeat(" ", maxLayoutBody) + `}`
	if rec := oh.do(t, req{method: "POST", path: base, cookie: oh.ops, body: huge}); rec.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("huge: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "POST", path: base, cookie: oh.ops, csrf: "-", body: `{"name":"x","layout":` + layoutJSON("h") + `}`}); rec.Code != http.StatusForbidden {
		t.Errorf("no CSRF: %d", rec.Code)
	}
	for _, id := range []string{"x", "0123456789ABCDEF", strings.Repeat("a", 17)} {
		if rec := oh.do(t, req{method: "GET", path: base + "/" + id, cookie: oh.ops}); rec.Code != http.StatusNotFound {
			t.Errorf("id %q: %d", id, rec.Code)
		}
	}

	first := oh.mkLayout(t, oh.a.ID, oh.ops, "L0")
	if rec := oh.do(t, req{method: "POST", path: base, cookie: oh.ops, body: `{"name":"l0","layout":` + layoutJSON("h") + `}`}); rec.Code != http.StatusConflict {
		t.Errorf("same name: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "PATCH", path: base + "/" + first.ID, cookie: oh.ops, body: `{"layout":{"windows":[]}}`}); rec.Code != http.StatusBadRequest {
		t.Errorf("patch bad layout: %d", rec.Code)
	}
	for i := 1; i < prefs.MaxLayouts; i++ {
		oh.mkLayout(t, oh.a.ID, oh.ops, "L"+strconv.Itoa(i))
	}
	if rec := oh.do(t, req{method: "POST", path: base, cookie: oh.ops, body: `{"name":"more","layout":` + layoutJSON("h") + `}`}); rec.Code != http.StatusConflict {
		t.Errorf("past the cap: %d", rec.Code)
	}

	if strings.Contains(oh.logs.String(), layoutMarker) || strings.Contains(oh.logs.String(), "1280") {
		t.Errorf("layout content in the log:\n%s", oh.logs)
	}
}

func TestLayoutRoutesWithoutService(t *testing.T) {
	t.Parallel()
	oh := newOrgHarness(t)
	rec := oh.do(t, req{method: "GET", path: "/api/workspaces/" + oh.a.ID + "/layouts", cookie: oh.ops})
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("nil service: %d", rec.Code)
	}
}
