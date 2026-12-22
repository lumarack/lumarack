package api

import (
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

func newInventoryHarness(t *testing.T) orgHarness {
	t.Helper()
	return newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		cfg.Inventory = inventory.New(db.DB, log, authz)
	})
}

func (oh orgHarness) mkHost(t *testing.T, ws, body string) hostJSON {
	t.Helper()
	rec := oh.do(t, req{method: "POST", path: "/api/workspaces/" + ws + "/hosts", cookie: oh.ops, body: body})
	if rec.Code != http.StatusCreated {
		t.Fatalf("create host %s: %d %s", body, rec.Code, rec.Body)
	}
	return decodeInto[hostJSON](t, rec.Body.Bytes())
}

// TestInventoryAcceptance: an operator creates db-01 in Frankfurt / DC1,
// adds a BMC endpoint, sees prod from Frankfurt, and cannot delete a host
// used as a jump host.
func TestInventoryAcceptance(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	ws := "/api/workspaces/" + oh.a.ID
	fra := oh.mkFolder(t, oh.a.ID, `{"name":"Frankfurt"}`)
	dc1 := oh.mkFolder(t, oh.a.ID, `{"name":"DC1","parentId":"`+fra.ID+`"}`)
	if rec := oh.do(t, req{method: "PUT", path: ws + "/folders/" + fra.ID + "/settings", cookie: oh.ops,
		body: `{"environment":"prod"}`}); rec.Code != http.StatusOK {
		t.Fatalf("folder settings: %d %s", rec.Code, rec.Body)
	}
	h := oh.mkHost(t, oh.a.ID, `{"name":"db-01","folderId":"`+dc1.ID+`"}`)
	if h.FolderID == nil || *h.FolderID != dc1.ID {
		t.Fatalf("host %+v", h)
	}

	rec := oh.do(t, req{method: "POST", path: ws + "/hosts/" + h.ID + "/endpoints", cookie: oh.ops,
		body: `{"kind":"bmc","address":"10.0.0.5","driver":"idrac"}`})
	if rec.Code != http.StatusCreated {
		t.Fatalf("endpoint: %d %s", rec.Code, rec.Body)
	}
	ep := decodeInto[endpointJSON](t, rec.Body.Bytes())
	if ep.Port != 443 || strings.Contains(rec.Body.String(), "tlsFingerprint") {
		t.Fatalf("endpoint %s", rec.Body)
	}

	rec = oh.do(t, req{method: "GET", path: ws + "/hosts/" + h.ID + "/settings", cookie: oh.viewer})
	if rec.Code != http.StatusOK {
		t.Fatalf("settings: %d %s", rec.Code, rec.Body)
	}
	got := decodeInto[struct {
		Resolved map[string]resolvedJSON `json:"resolved"`
	}](t, rec.Body.Bytes())
	env := got.Resolved["environment"]
	if env.Value != "prod" || env.Source != "folder" || env.FolderID != fra.ID || len(env.Path) != 1 || env.Path[0] != "Frankfurt" {
		t.Fatalf("environment %+v", env)
	}

	rec = oh.do(t, req{method: "GET", path: ws + "/hosts/" + h.ID, cookie: oh.viewer})
	detail := decodeInto[struct {
		Host      hostJSON       `json:"host"`
		Endpoints []endpointJSON `json:"endpoints"`
	}](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || detail.Host.Name != "db-01" || len(detail.Endpoints) != 1 || detail.Endpoints[0] != ep {
		t.Fatalf("detail: %d %s", rec.Code, rec.Body)
	}

	// Another host uses db-01 as its jump host.
	other := oh.mkHost(t, oh.a.ID, `{"name":"app-01"}`)
	if rec := oh.do(t, req{method: "PUT", path: ws + "/hosts/" + other.ID + "/settings", cookie: oh.ops,
		body: `{"jump_host":"` + h.ID + `"}`}); rec.Code != http.StatusOK {
		t.Fatalf("host settings: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "DELETE", path: ws + "/hosts/" + h.ID, cookie: oh.ops}); rec.Code != http.StatusConflict {
		t.Fatalf("delete jump host: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "DELETE", path: ws + "/hosts/" + other.ID, cookie: oh.ops}); rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "DELETE", path: ws + "/hosts/" + h.ID, cookie: oh.ops}); rec.Code != http.StatusNoContent {
		t.Fatalf("delete after: %d %s", rec.Code, rec.Body)
	}
}

func TestHostRoutes(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	ws := "/api/workspaces/" + oh.a.ID
	f := oh.mkFolder(t, oh.a.ID, `{"name":"F"}`)
	h := oh.mkHost(t, oh.a.ID, `{"name":"web-01","notes":"rack 4"}`)

	// Viewers read but do not write.
	if rec := oh.do(t, req{method: "GET", path: ws + "/hosts", cookie: oh.viewer}); rec.Code != http.StatusOK {
		t.Fatalf("viewer list: %d", rec.Code)
	}
	for _, r := range []req{
		{method: "POST", path: ws + "/hosts", body: `{"name":"x"}`},
		{method: "PATCH", path: ws + "/hosts/" + h.ID, body: `{"name":"x"}`},
		{method: "DELETE", path: ws + "/hosts/" + h.ID},
		{method: "POST", path: ws + "/hosts/" + h.ID + "/move", body: `{"folderId":null}`},
		{method: "PUT", path: ws + "/hosts/" + h.ID + "/settings", body: `{}`},
		{method: "POST", path: ws + "/hosts/" + h.ID + "/endpoints", body: `{"kind":"ssh","address":"10.0.0.1"}`},
	} {
		r.cookie = oh.viewer
		if rec := oh.do(t, r); rec.Code != http.StatusForbidden {
			t.Errorf("viewer %s %s: %d", r.method, r.path, rec.Code)
		}
	}

	rec := oh.do(t, req{method: "PATCH", path: ws + "/hosts/" + h.ID, cookie: oh.ops, body: `{"name":"web-02"}`})
	if rec.Code != http.StatusOK || *decodeInto[hostJSON](t, rec.Body.Bytes()).Notes != "rack 4" {
		t.Fatalf("rename: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "POST", path: ws + "/hosts/" + h.ID + "/move", cookie: oh.ops, body: `{}`}); rec.Code != http.StatusBadRequest {
		t.Fatalf("move without folderId: %d", rec.Code)
	}
	rec = oh.do(t, req{method: "POST", path: ws + "/hosts/" + h.ID + "/move", cookie: oh.ops, body: `{"folderId":"` + f.ID + `"}`})
	if rec.Code != http.StatusOK {
		t.Fatalf("move: %d %s", rec.Code, rec.Body)
	}
	rec = oh.do(t, req{method: "GET", path: ws + "/hosts?folder=" + f.ID, cookie: oh.viewer})
	list := decodeInto[struct {
		Hosts []hostJSON `json:"hosts"`
	}](t, rec.Body.Bytes())
	if len(list.Hosts) != 1 || list.Hosts[0].ID != h.ID || list.Hosts[0].Notes != nil {
		t.Fatalf("folder list %s", rec.Body)
	}

	for _, c := range []struct {
		r    req
		want int
	}{
		{req{method: "POST", path: ws + "/hosts", body: `{"name":"WEB-02"}`}, http.StatusConflict},
		{req{method: "POST", path: ws + "/hosts", body: `{"name":"\u0000"}`}, http.StatusBadRequest},
		{req{method: "POST", path: ws + "/hosts", body: `{"name":"x","extra":1}`}, http.StatusBadRequest},
		{req{method: "POST", path: ws + "/hosts", body: `{"name":"x","folderId":"nope"}`}, http.StatusNotFound},
		{req{method: "PUT", path: ws + "/hosts/" + h.ID + "/settings", body: `{"ssh_port":0}`}, http.StatusBadRequest},
		{req{method: "PUT", path: ws + "/hosts/" + h.ID + "/settings", body: `{"jump_host":"` + h.ID + `"}`}, http.StatusBadRequest},
		{req{method: "PUT", path: ws + "/hosts/" + h.ID + "/settings", body: `{"nope":1}`}, http.StatusBadRequest},
		{req{method: "POST", path: ws + "/hosts/" + h.ID + "/endpoints", body: `{"kind":"https","address":"169.254.169.254"}`}, http.StatusBadRequest},
		{req{method: "POST", path: ws + "/hosts/" + h.ID + "/endpoints", body: `{"kind":"ssh","address":"10.0.0.1","port":0.5}`}, http.StatusBadRequest},
		{req{method: "GET", path: ws + "/hosts/nope"}, http.StatusNotFound},
	} {
		c.r.cookie = oh.ops
		if rec := oh.do(t, c.r); rec.Code != c.want {
			t.Errorf("%s %s %s: %d %s, want %d", c.r.method, c.r.path, c.r.body, rec.Code, rec.Body, c.want)
		}
	}

	rec = oh.do(t, req{method: "POST", path: ws + "/hosts/" + h.ID + "/endpoints", cookie: oh.ops, body: `{"kind":"ssh","address":"Web-02.example.net"}`})
	ep := decodeInto[endpointJSON](t, rec.Body.Bytes())
	if rec.Code != http.StatusCreated || ep.Address != "web-02.example.net" || ep.Port != 22 {
		t.Fatalf("endpoint: %d %s", rec.Code, rec.Body)
	}
	rec = oh.do(t, req{method: "PATCH", path: ws + "/hosts/" + h.ID + "/endpoints/" + ep.ID, cookie: oh.ops, body: `{"port":2222}`})
	if rec.Code != http.StatusOK || decodeInto[endpointJSON](t, rec.Body.Bytes()).Port != 2222 {
		t.Fatalf("update endpoint: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "PATCH", path: ws + "/hosts/" + h.ID + "/endpoints/" + ep.ID, cookie: oh.ops,
		body: `{"tlsFingerprint":"x"}`}); rec.Code != http.StatusBadRequest {
		t.Fatalf("fingerprint is not writable: %d", rec.Code)
	}
	if rec := oh.do(t, req{method: "DELETE", path: ws + "/hosts/" + h.ID + "/endpoints/" + ep.ID, cookie: oh.ops}); rec.Code != http.StatusNoContent {
		t.Fatalf("delete endpoint: %d %s", rec.Code, rec.Body)
	}
}

// TestHostRoutesAreWorkspaceScoped (T12): a member of B and an instance
// admin without membership get 404 on every host route of A, and A's IDs
// do not work under B's path.
func TestHostRoutesAreWorkspaceScoped(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	h := oh.mkHost(t, oh.a.ID, `{"name":"in-a"}`)
	rec := oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.a.ID + "/hosts/" + h.ID + "/endpoints", cookie: oh.ops,
		body: `{"kind":"ssh","address":"10.0.0.1"}`})
	ep := decodeInto[endpointJSON](t, rec.Body.Bytes())
	fa := oh.mkFolder(t, oh.a.ID, `{"name":"in A"}`)
	hp, epp := "/hosts/"+h.ID, "/hosts/"+h.ID+"/endpoints/"+ep.ID
	routes := []struct{ method, suffix, body string }{
		{"GET", "/hosts", ""},
		{"POST", "/hosts", `{"name":"x"}`},
		{"GET", "/tags", ""},
		{"POST", "/hosts/filter", `{"filter":{"field":"name","op":"eq","value":"in-a"}}`},
		{"GET", hp, ""},
		{"PATCH", hp, `{"name":"x"}`},
		{"DELETE", hp, ""},
		{"POST", hp + "/move", `{"folderId":null}`},
		{"GET", hp + "/settings", ""},
		{"PUT", hp + "/settings", `{}`},
		{"PUT", hp + "/tags", `{"tags":["a:b"]}`},
		{"GET", hp + "/endpoints", ""},
		{"POST", hp + "/endpoints", `{"kind":"ssh","address":"10.0.0.2"}`},
		{"PATCH", epp, `{"port":2}`},
		{"DELETE", epp, ""},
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
	for _, r := range routes[4:] {
		rec := oh.do(t, req{method: r.method, path: "/api/workspaces/" + oh.b.ID + r.suffix, cookie: oh.otherTeam, body: r.body})
		if rec.Code != http.StatusNotFound {
			t.Errorf("%s %s under B: %d %s", r.method, r.suffix, rec.Code, rec.Body)
		}
	}
	for _, body := range []string{`{"name":"x","folderId":"` + fa.ID + `"}`} {
		if rec := oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.b.ID + "/hosts", cookie: oh.otherTeam, body: body}); rec.Code != http.StatusNotFound {
			t.Errorf("create in A's folder from B: %d", rec.Code)
		}
	}
	rec = oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.b.ID + "/hosts/filter", cookie: oh.otherTeam,
		body: `{"filter":{"field":"folder","op":"under","value":"` + fa.ID + `"}}`})
	if list := decodeInto[struct {
		Hosts []hostJSON `json:"hosts"`
	}](t, rec.Body.Bytes()); rec.Code != http.StatusOK || len(list.Hosts) != 0 {
		t.Fatalf("B filters A's folder: %d %s", rec.Code, rec.Body)
	}
	rec = oh.do(t, req{method: "GET", path: "/api/workspaces/" + oh.b.ID + "/hosts", cookie: oh.otherTeam})
	if list := decodeInto[struct {
		Hosts []hostJSON `json:"hosts"`
	}](t, rec.Body.Bytes()); len(list.Hosts) != 0 {
		t.Fatalf("B lists %s", rec.Body)
	}
	if got, eps, err := oh.inventory(t).Host(t.Context(), oh.a.ID, h.ID); err != nil || got.Name != "in-a" || len(eps) != 1 || eps[0].Port != 22 {
		t.Fatalf("A's host changed: %+v %+v %v", got, eps, err)
	}
}

func (oh orgHarness) inventory(_ *testing.T) *inventory.Service {
	return inventory.New(oh.db.DB, audit.New(oh.db.DB), rbac.New(oh.db.DB, audit.New(oh.db.DB)))
}

// TestInventoryWritesAreAudited (T18): writes and refusals leave events
// with the acting user.
func TestInventoryWritesAreAudited(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	h := oh.mkHost(t, oh.a.ID, `{"name":"a"}`)
	oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.a.ID + "/hosts", cookie: oh.ops, body: `{"name":"A"}`})
	rows, err := oh.db.QueryContext(t.Context(), `SELECT user_id, workspace_id, target, action, result FROM audit_events
		WHERE action = 'host.create' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	var got [][5]string
	for rows.Next() {
		var r [5]string
		if err := rows.Scan(&r[0], &r[1], &r[2], &r[3], &r[4]); err != nil {
			t.Fatal(err)
		}
		got = append(got, r)
	}
	if len(got) != 2 || got[0] != [5]string{"u-ops", oh.a.ID, "host:" + h.ID, "host.create", "success"} ||
		got[1][0] != "u-ops" || got[1][4] != "failure" {
		t.Fatalf("events %v", got)
	}
}

// TestTagsAcceptance: tags set on a host appear in GET /tags, removing the
// last use deletes the tag, and inherited default tags show with their
// source in the host and the list.
func TestTagsAcceptance(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	ws := "/api/workspaces/" + oh.a.ID
	fra := oh.mkFolder(t, oh.a.ID, `{"name":"Frankfurt"}`)
	if rec := oh.do(t, req{method: "PUT", path: ws + "/folders/" + fra.ID + "/settings", cookie: oh.ops,
		body: `{"environment":"prod","default_tags":["site:fra"]}`}); rec.Code != http.StatusOK {
		t.Fatalf("folder settings: %d %s", rec.Code, rec.Body)
	}
	h := oh.mkHost(t, oh.a.ID, `{"name":"db-01","folderId":"`+fra.ID+`"}`)
	hp := ws + "/hosts/" + h.ID

	rec := oh.do(t, req{method: "PUT", path: hp + "/tags", cookie: oh.ops, body: `{"tags":["role:db","rack:r1"]}`})
	if rec.Code != http.StatusOK || rec.Body.String() != `{"tags":["rack:r1","role:db"]}`+"\n" {
		t.Fatalf("set tags: %d %s", rec.Code, rec.Body)
	}
	tags := func() []tagJSON {
		rec := oh.do(t, req{method: "GET", path: ws + "/tags", cookie: oh.viewer})
		if rec.Code != http.StatusOK {
			t.Fatalf("tags: %d %s", rec.Code, rec.Body)
		}
		return decodeInto[struct {
			Tags []tagJSON `json:"tags"`
		}](t, rec.Body.Bytes()).Tags
	}
	if got := tags(); len(got) != 2 || got[0] != (tagJSON{Key: "rack", Value: "r1", Hosts: 1}) || got[1].Key != "role" {
		t.Fatalf("tags %+v", got)
	}

	rec = oh.do(t, req{method: "GET", path: hp, cookie: oh.viewer})
	detail := decodeInto[struct {
		Host hostJSON `json:"host"`
	}](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || detail.Host.Tags == nil || len(detail.Host.Tags.Own) != 2 ||
		detail.Host.Tags.Inherited.Source != "folder" || detail.Host.Tags.Inherited.FolderID != fra.ID ||
		len(detail.Host.Tags.Inherited.Path) != 1 || detail.Host.Environment.Value != "prod" {
		t.Fatalf("host: %d %s", rec.Code, rec.Body)
	}

	rec = oh.do(t, req{method: "GET", path: ws + "/hosts", cookie: oh.viewer})
	list := decodeInto[struct {
		Hosts []hostJSON `json:"hosts"`
		Next  *string    `json:"next"`
	}](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || len(list.Hosts) != 1 || list.Next != nil || list.Hosts[0].Notes != nil ||
		list.Hosts[0].Environment.Value != "prod" || list.Hosts[0].Tags.Inherited.FolderID != fra.ID ||
		fmt.Sprint(list.Hosts[0].Tags.Inherited.Value) != "[site:fra]" {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}

	if rec := oh.do(t, req{method: "PUT", path: hp + "/tags", cookie: oh.ops, body: `{"tags":["role:db"]}`}); rec.Code != http.StatusOK {
		t.Fatalf("remove tag: %d %s", rec.Code, rec.Body)
	}
	if got := tags(); len(got) != 1 || got[0].Key != "role" {
		t.Fatalf("tags after removal %+v", got)
	}

	for _, c := range []struct {
		method, path, cookie, body string
		code                       int
	}{
		{"PUT", hp + "/tags", oh.viewer, `{"tags":[]}`, http.StatusForbidden},
		{"PUT", hp + "/tags", oh.ops, `{}`, http.StatusBadRequest},
		{"PUT", hp + "/tags", oh.ops, `{"tags":["nocolon"]}`, http.StatusBadRequest},
		{"PUT", hp + "/tags", oh.ops, `{"tags":["a:b","a:b"]}`, http.StatusBadRequest},
		{"PUT", hp + "/tags", oh.ops, `{"tags":["a:` + strings.Repeat("x", 70<<10) + `"]}`, http.StatusRequestEntityTooLarge},
		{"GET", ws + "/hosts?limit=0", oh.viewer, "", http.StatusBadRequest},
		{"GET", ws + "/hosts?limit=1001", oh.viewer, "", http.StatusBadRequest},
		{"GET", ws + "/hosts?limit=x", oh.viewer, "", http.StatusBadRequest},
		{"GET", ws + "/hosts?cursor=bad!", oh.viewer, "", http.StatusBadRequest},
	} {
		if rec := oh.do(t, req{method: c.method, path: c.path, cookie: c.cookie, body: c.body}); rec.Code != c.code {
			t.Errorf("%s %s %.40s: %d %s, want %d", c.method, c.path, c.body, rec.Code, rec.Body, c.code)
		}
	}
}

// TestHostListPaging: GET /hosts pages with limit and next.
func TestHostListPaging(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	ws := "/api/workspaces/" + oh.a.ID
	for _, name := range []string{"c", "a", "b"} {
		oh.mkHost(t, oh.a.ID, `{"name":"`+name+`"}`)
	}
	var names []string
	path := ws + "/hosts?limit=2"
	for range 3 {
		rec := oh.do(t, req{method: "GET", path: path, cookie: oh.viewer})
		page := decodeInto[struct {
			Hosts []hostJSON `json:"hosts"`
			Next  *string    `json:"next"`
		}](t, rec.Body.Bytes())
		for _, h := range page.Hosts {
			names = append(names, h.Name)
		}
		if page.Next == nil {
			break
		}
		path = ws + "/hosts?limit=2&cursor=" + url.QueryEscape(*page.Next)
	}
	if strings.Join(names, ",") != "a,b,c" {
		t.Fatalf("names %v", names)
	}
}

// TestHostListUnfiled: GET /hosts?unfiled=true lists only the hosts
// outside any folder, of the caller's workspace only, and refuses a folder
// together with it or any value but "true".
func TestHostListUnfiled(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	ws := "/api/workspaces/" + oh.a.ID
	rec := oh.do(t, req{method: "POST", path: ws + "/folders", cookie: oh.ops, body: `{"name":"DC1"}`})
	f := decodeInto[folderJSON](t, rec.Body.Bytes())
	oh.mkHost(t, oh.a.ID, `{"name":"loose-b"}`)
	oh.mkHost(t, oh.a.ID, `{"name":"filed","folderId":"`+f.ID+`"}`)
	oh.mkHost(t, oh.a.ID, `{"name":"loose-a"}`)
	oh.mkHost(t, oh.a.ID, `{"name":"loose-a2","folderId":"`+f.ID+`"}`)
	if rec := oh.do(t, req{method: "POST", path: "/api/workspaces/" + oh.b.ID + "/hosts", cookie: oh.otherTeam,
		body: `{"name":"loose-a-other"}`}); rec.Code != http.StatusCreated {
		t.Fatalf("other workspace host: %d %s", rec.Code, rec.Body)
	}
	var names []string
	path := ws + "/hosts?unfiled=true&limit=1"
	for range 4 {
		rec := oh.do(t, req{method: "GET", path: path, cookie: oh.viewer})
		if rec.Code != http.StatusOK {
			t.Fatalf("unfiled: %d %s", rec.Code, rec.Body)
		}
		page := decodeInto[struct {
			Hosts []hostJSON `json:"hosts"`
			Next  *string    `json:"next"`
		}](t, rec.Body.Bytes())
		for _, h := range page.Hosts {
			names = append(names, h.Name)
		}
		if page.Next == nil {
			break
		}
		path = ws + "/hosts?unfiled=true&limit=1&cursor=" + url.QueryEscape(*page.Next)
	}
	if strings.Join(names, ",") != "loose-a,loose-b" {
		t.Fatalf("names %v", names)
	}
	// With a filter, whose parameters are numbered after unfiled's.
	rec = oh.do(t, req{method: "POST", path: ws + "/hosts/filter?unfiled=true&limit=1", cookie: oh.viewer,
		body: `{"filter":{"field":"name","op":"contains","value":"loose-a"}}`})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"loose-a"`) ||
		strings.Contains(rec.Body.String(), "loose-b") || strings.Contains(rec.Body.String(), `"next":"`) {
		t.Fatalf("filter unfiled: %d %s", rec.Code, rec.Body)
	}
	rec = oh.do(t, req{method: "POST", path: ws + "/hosts/filter?unfiled=true", cookie: oh.viewer,
		body: `{"filter":{"field":"name","op":"contains","value":"filed"}}`})
	if rec.Code != http.StatusOK || strings.Contains(rec.Body.String(), `"filed"`) {
		t.Fatalf("filter unfiled excludes filed: %d %s", rec.Code, rec.Body)
	}
	if rec := oh.do(t, req{method: "POST", path: ws + "/hosts/filter?unfiled=true&folder=" + f.ID, cookie: oh.viewer,
		body: `{"filter":{"field":"name","op":"contains","value":"a"}}`}); rec.Code != http.StatusBadRequest {
		t.Errorf("filter unfiled+folder: %d, want 400", rec.Code)
	}
	for _, q := range []string{"unfiled=1", "unfiled=", "unfiled=true&folder=" + f.ID} {
		if rec := oh.do(t, req{method: "GET", path: ws + "/hosts?" + q, cookie: oh.viewer}); rec.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", q, rec.Code)
		}
	}
}

// TestFilterHostsAcceptance: the brief's smart folder filter lists exactly
// the prod iDRAC hosts of its own workspace, for a viewer.
func TestFilterHostsAcceptance(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	for _, ws := range []string{oh.a.ID, oh.b.ID} {
		cookie := oh.ops
		if ws == oh.b.ID {
			cookie = oh.otherTeam
		}
		base := "/api/workspaces/" + ws
		rec := oh.do(t, req{method: "POST", path: base + "/folders", cookie: cookie, body: `{"name":"Frankfurt"}`})
		fra := decodeInto[folderJSON](t, rec.Body.Bytes())
		if rec := oh.do(t, req{method: "PUT", path: base + "/folders/" + fra.ID + "/settings", cookie: cookie,
			body: `{"environment":"prod"}`}); rec.Code != http.StatusOK {
			t.Fatalf("folder settings: %d %s", rec.Code, rec.Body)
		}
		for _, h := range []struct{ name, folder, driver string }{
			{"db-01", fra.ID, "idrac"}, {"web-01", fra.ID, "ilo"}, {"lab-01", "", "idrac"},
		} {
			rec := oh.do(t, req{method: "POST", path: base + "/hosts", cookie: cookie,
				body: `{"name":"` + h.name + `","folderId":` + map[bool]string{true: "null", false: `"` + h.folder + `"`}[h.folder == ""] + `}`})
			x := decodeInto[hostJSON](t, rec.Body.Bytes())
			if rec := oh.do(t, req{method: "POST", path: base + "/hosts/" + x.ID + "/endpoints", cookie: cookie,
				body: `{"kind":"bmc","address":"10.0.0.5","driver":"` + h.driver + `"}`}); rec.Code != http.StatusCreated {
				t.Fatalf("endpoint: %d %s", rec.Code, rec.Body)
			}
		}
	}
	path := "/api/workspaces/" + oh.a.ID + "/hosts/filter"
	rec := oh.do(t, req{method: "POST", path: path, cookie: oh.viewer, body: `{"filter":{"all":[
		{"field":"environment","op":"eq","value":"prod"},{"field":"driver","op":"eq","value":"idrac"}]}}`})
	list := decodeInto[struct {
		Hosts []hostJSON `json:"hosts"`
	}](t, rec.Body.Bytes())
	if rec.Code != http.StatusOK || len(list.Hosts) != 1 || list.Hosts[0].Name != "db-01" ||
		list.Hosts[0].Environment == nil || list.Hosts[0].Environment.Value != "prod" {
		t.Fatalf("acceptance: %d %s", rec.Code, rec.Body)
	}
	for _, c := range []struct {
		path, body string
		want       int
	}{
		{path, `{}`, http.StatusBadRequest},
		{path, `{"filter":{"field":"name","op":"eq","value":"x' OR 1=1"},"x":1}`, http.StatusBadRequest},
		{path, `{"filter":{"field":"x' OR 1=1","op":"eq","value":"x"}}`, http.StatusBadRequest},
		{path, `{"filter":{"field":"name","op":"eq","value":"x' OR 1=1"}}`, http.StatusOK},
		{path + "?limit=0", `{"filter":{"field":"name","op":"eq","value":"x"}}`, http.StatusBadRequest},
		{path + "?cursor=x", `{"filter":{"field":"name","op":"eq","value":"x"}}`, http.StatusBadRequest},
		// The filter's own bounds hold behind the 8 KiB body limit.
		{path, `{"filter":{"field":"name","op":"eq","value":"x' OR 1=1"` + strings.Repeat(" ", 4060) + `}}`, http.StatusBadRequest},
		{path, `{"filter":` + strings.Repeat(`{"not":`, 6) + `{"field":"name","op":"eq","value":"x' OR 1=1"}` +
			strings.Repeat("}", 6) + `}`, http.StatusBadRequest},
		{path, `{"filter":{"field":"name","op":"eq","value":"x"}` + strings.Repeat(" ", 8<<10) + `}`, http.StatusRequestEntityTooLarge},
	} {
		rec := oh.do(t, req{method: "POST", path: c.path, cookie: oh.viewer, body: c.body})
		if rec.Code != c.want || strings.Contains(rec.Body.String(), "OR 1=1") {
			t.Errorf("%s %s: %d %s", c.path, c.body, rec.Code, rec.Body)
		}
	}
}

// TestHostListEndpoints: a listed host names how it can be reached, so a
// click opens it without reading each host: no driver, no pin, and only the
// caller's workspace.
func TestHostListEndpoints(t *testing.T) {
	t.Parallel()
	oh := newInventoryHarness(t)
	ws := "/api/workspaces/" + oh.a.ID
	if rec := oh.do(t, req{method: "POST", path: ws + "/hosts", cookie: oh.ops, body: `{"name":"db-01","endpoints":[` +
		`{"kind":"ssh","address":"10.0.0.2"},{"kind":"bmc","address":"10.0.0.1","driver":"idrac"}]}`}); rec.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	oh.mkHost(t, oh.a.ID, `{"name":"empty"}`)
	rec := oh.do(t, req{method: "GET", path: ws + "/hosts", cookie: oh.viewer})
	if rec.Code != http.StatusOK {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	page := decodeInto[struct {
		Hosts []hostJSON `json:"hosts"`
	}](t, rec.Body.Bytes())
	got := map[string][]string{}
	for _, x := range page.Hosts {
		got[x.Name] = []string{}
		for _, e := range x.Endpoints {
			if e.ID == "" {
				t.Errorf("%s: endpoint without an ID", x.Name)
			}
			got[x.Name] = append(got[x.Name], fmt.Sprintf("%s %s:%d", e.Kind, e.Address, e.Port))
		}
	}
	want := map[string][]string{"db-01": {"bmc 10.0.0.1:443", "ssh 10.0.0.2:22"}, "empty": {}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("endpoints %v, want %v", got, want)
	}
	for _, secret := range []string{"driver", "idrac", "Fingerprint", "notes"} {
		if strings.Contains(rec.Body.String(), secret) {
			t.Errorf("the list holds %q: %s", secret, rec.Body)
		}
	}
}
