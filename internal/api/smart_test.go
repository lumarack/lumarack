package api

import (
	"net/http"
	"strings"
	"testing"
)

type smartListJSON struct {
	SmartFolders []struct {
		ID      string         `json:"id"`
		Name    string         `json:"name"`
		Filter  map[string]any `json:"filter"`
		Corrupt bool           `json:"corrupt"`
	} `json:"smartFolders"`
}

func (oh orgHarness) mkSmart(t *testing.T, ws, cookie, body string) smartFolderJSON {
	t.Helper()
	rec := oh.do(t, req{method: "POST", path: "/api/workspaces/" + ws + "/smart-folders", cookie: cookie, body: body})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create smart folder %s: %d %s", body, rec.Code, rec.Body)
	}
	return decodeInto[smartFolderJSON](t, rec.Body.Bytes())
}

// TestSmartFolderAcceptanceAPI: the brief's smart folder lists exactly the
// prod iDRAC hosts of its own workspace, for a viewer.
func TestSmartFolderAcceptanceAPI(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	ids := map[string]string{}
	for ws, cookie := range map[string]string{oh.a.ID: oh.ops, oh.b.ID: oh.otherTeam} {
		base := "/api/workspaces/" + ws
		fra := decodeInto[folderJSON](t, oh.do(t, req{method: "POST", path: base + "/folders", cookie: cookie,
			body: `{"name":"Frankfurt"}`}).Body.Bytes())
		oh.do(t, req{method: "PUT", path: base + "/folders/" + fra.ID + "/settings", cookie: cookie, body: `{"environment":"prod"}`})
		for _, h := range []struct{ name, folder, driver string }{
			{"db-01", `"` + fra.ID + `"`, "idrac"}, {"web-01", `"` + fra.ID + `"`, "ilo"}, {"lab-01", "null", "idrac"},
		} {
			x := decodeInto[hostJSON](t, oh.do(t, req{method: "POST", path: base + "/hosts", cookie: cookie,
				body: `{"name":"` + h.name + `","folderId":` + h.folder + `}`}).Body.Bytes())
			if rec := oh.do(t, req{method: "POST", path: base + "/hosts/" + x.ID + "/endpoints", cookie: cookie,
				body: `{"kind":"bmc","address":"10.0.0.5","driver":"` + h.driver + `"}`}); rec.Code != http.StatusCreated {
				t.Fatalf("endpoint: %d %s", rec.Code, rec.Body)
			}
			ids[ws+h.name] = x.ID
		}
	}
	sf := oh.mkSmart(t, oh.a.ID, oh.ops, `{"name":"Prod iDRAC","filter":{"all": [{"field": "environment", "op": "eq", "value": "prod"}, {"field": "driver", "op": "eq", "value": "idrac"}]}}`)
	rec := oh.do(t, req{method: "GET", path: "/api/workspaces/" + oh.a.ID + "/smart-folders/" + sf.ID + "/hosts", cookie: oh.viewer})
	list := decodeInto[struct {
		Hosts []hostJSON `json:"hosts"`
	}](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || len(list.Hosts) != 1 || list.Hosts[0].ID != ids[oh.a.ID+"db-01"] {
		t.Fatalf("acceptance: %d %s", rec.Code, rec.Body)
	}
	rec = oh.do(t, req{method: "GET", path: "/api/workspaces/" + oh.a.ID + "/smart-folders", cookie: oh.viewer})
	sl := decodeInto[smartListJSON](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || len(sl.SmartFolders) != 1 || sl.SmartFolders[0].Name != "Prod iDRAC" ||
		!strings.Contains(rec.Body.String(), `"filter":{"all":[{"field":"environment","op":"eq","value":"prod"},`) {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
}

func TestSmartFolderRoutes(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	base := "/api/workspaces/" + oh.a.ID + "/smart-folders"
	sf := oh.mkSmart(t, oh.a.ID, oh.ops, `{"name":"DB","filter":{"field":"name","op":"prefix","value":"db"}}`)
	for _, c := range []struct {
		method, path, cookie, body string
		want                       int
	}{
		{"POST", base, oh.viewer, `{"name":"x","filter":{"field":"name","op":"eq","value":"x"}}`, http.StatusForbidden},
		{"PATCH", base + "/" + sf.ID, oh.viewer, `{"name":"x"}`, http.StatusForbidden},
		{"DELETE", base + "/" + sf.ID, oh.viewer, ``, http.StatusForbidden},
		{"POST", base, oh.ops, `{"name":"x"}`, http.StatusBadRequest},
		{"POST", base, oh.ops, `{"name":"db","filter":{"field":"name","op":"eq","value":"x"}}`, http.StatusConflict},
		{"POST", base, oh.ops, `{"name":"","filter":{"field":"name","op":"eq","value":"x"}}`, http.StatusBadRequest},
		{"POST", base, oh.ops, `{"name":"x","filter":{"field":"x' OR 1=1","op":"eq","value":"x"}}`, http.StatusBadRequest},
		{"POST", base, oh.ops, `{"name":"x","filter":` + strings.Repeat(`{"not":`, 6) +
			`{"field":"name","op":"eq","value":"x' OR 1=1"}` + strings.Repeat("}", 6) + `}`, http.StatusBadRequest},
		{"PATCH", base + "/" + sf.ID, oh.ops, `{"filter":{"all":[]}}`, http.StatusBadRequest},
		{"PATCH", base + "/" + sf.ID, oh.ops, `{}`, http.StatusBadRequest},
		{"PATCH", base + "/nope", oh.ops, `{"name":"x"}`, http.StatusNotFound},
		{"GET", base + "/nope/hosts", oh.viewer, ``, http.StatusNotFound},
		{"GET", base + "/" + sf.ID + "/hosts?limit=0", oh.viewer, ``, http.StatusBadRequest},
		{"GET", base + "/" + strings.Repeat("x", 65) + "/hosts", oh.viewer, ``, http.StatusNotFound},
		{"PATCH", base + "/" + sf.ID, oh.ops, `{"name":"Lab","filter":{"field":"environment","op":"in","value":["lab"]}}`, http.StatusOK},
		{"DELETE", base + "/" + sf.ID, oh.ops, ``, http.StatusNoContent},
		{"DELETE", base + "/" + sf.ID, oh.ops, ``, http.StatusNotFound},
	} {
		rec := oh.do(t, req{method: c.method, path: c.path, cookie: c.cookie, body: c.body})
		if rec.Code != c.want || strings.Contains(rec.Body.String(), "OR 1=1") {
			t.Errorf("%s %s %s: %d %s", c.method, c.path, c.body, rec.Code, rec.Body)
		}
	}
	var got []string
	for _, ev := range oh.auditTail(t, "smart_folder.") {
		// Events carry the filter's size, never its text.
		if strings.Contains(ev, "field") || strings.Contains(ev, "environment") {
			t.Errorf("filter text in event: %s", ev)
		}
		fields := strings.Fields(ev)
		got = append(got, fields[0]+" "+fields[1])
	}
	want := []string{"smart_folder.create success", "smart_folder.create failure", "smart_folder.create failure",
		"smart_folder.update failure", "smart_folder.update success", "smart_folder.delete success", "smart_folder.delete failure"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("events %q", got)
	}
}

// TestSmartFolderRoutesAreWorkspaceScoped (T12): non-members get 404 on
// every route, and B cannot reach A's smart folder through its own path.
func TestSmartFolderRoutesAreWorkspaceScoped(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	sf := oh.mkSmart(t, oh.a.ID, oh.ops, `{"name":"A","filter":{"field":"name","op":"eq","value":"x"}}`)
	sp := "/smart-folders/" + sf.ID
	routes := []struct{ method, suffix, body string }{
		{"GET", "/smart-folders", ""},
		{"POST", "/smart-folders", `{"name":"x","filter":{"field":"name","op":"eq","value":"x"}}`},
		{"PATCH", sp, `{"name":"x"}`},
		{"DELETE", sp, ""},
		{"GET", sp + "/hosts", ""},
	}
	for _, r := range routes {
		for name, tok := range map[string]string{"other workspace's admin": oh.otherTeam, "instance admin": oh.root} {
			rec := oh.do(t, req{method: r.method, path: "/api/workspaces/" + oh.a.ID + r.suffix, cookie: tok, body: r.body})
			if rec.Code != http.StatusNotFound {
				t.Errorf("%s %s as %s: %d", r.method, r.suffix, name, rec.Code)
			}
		}
		if rec := oh.do(t, req{method: r.method, path: "/api/workspaces/" + oh.a.ID + r.suffix, body: r.body}); rec.Code != http.StatusUnauthorized {
			t.Errorf("%s %s without session: %d", r.method, r.suffix, rec.Code)
		}
	}
	for _, r := range routes[2:] {
		rec := oh.do(t, req{method: r.method, path: "/api/workspaces/" + oh.b.ID + r.suffix, cookie: oh.otherTeam, body: r.body})
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s under B: %d %s", r.method, r.suffix, rec.Code, rec.Body)
		}
	}
	rec := oh.do(t, req{method: "GET", path: "/api/workspaces/" + oh.b.ID + "/smart-folders", cookie: oh.otherTeam})
	if sl := decodeInto[smartListJSON](t, rec.Body.Bytes()); len(sl.SmartFolders) != 0 {
		t.Fatalf("B lists %s", rec.Body)
	}
	rec = oh.do(t, req{method: "GET", path: "/api/workspaces/" + oh.a.ID + "/smart-folders", cookie: oh.viewer})
	if sl := decodeInto[smartListJSON](t, rec.Body.Bytes()); len(sl.SmartFolders) != 1 || sl.SmartFolders[0].Name != "A" {
		t.Fatalf("A's smart folder changed: %s", rec.Body)
	}
}

// TestSmartFolderCorruptAPI: a corrupt stored filter answers 500 for its
// hosts, not all hosts, and shows as corrupt in the list.
func TestSmartFolderCorruptAPI(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	oh.mkHost(t, oh.a.ID, `{"name":"db-01"}`)
	sf := oh.mkSmart(t, oh.a.ID, oh.ops, `{"name":"A","filter":{"field":"name","op":"eq","value":"x"}}`)
	if _, err := oh.db.ExecContext(t.Context(), `UPDATE smart_folders SET filter = '{}' WHERE id = ?`, sf.ID); err != nil {
		t.Fatal(err)
	}
	base := "/api/workspaces/" + oh.a.ID + "/smart-folders"
	if rec := oh.do(t, req{method: "GET", path: base + "/" + sf.ID + "/hosts", cookie: oh.viewer}); rec.Code != http.StatusInternalServerError ||
		strings.Contains(rec.Body.String(), "db-01") {
		t.Fatalf("hosts: %d %s", rec.Code, rec.Body)
	}
	rec := oh.do(t, req{method: "GET", path: base, cookie: oh.viewer})
	if sl := decodeInto[smartListJSON](t, rec.Body.Bytes()); len(sl.SmartFolders) != 1 || !sl.SmartFolders[0].Corrupt ||
		sl.SmartFolders[0].Filter != nil {
		t.Fatalf("list: %s", rec.Body)
	}
}
