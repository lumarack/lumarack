package api

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/lumarack/lumarack/internal/core/alerts"
	"github.com/lumarack/lumarack/internal/core/assistant"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/serialx"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

// scopedRoutes lists every route declared scoped (T10.1): its handler has
// been reviewed to list through rbac.Visible or to check the declared
// object with rbac.AuthorizeHost or AuthorizeFolder. Adding one means
// updating this list on purpose, after review, and the route answering
// TestScopedMemberRoutes's not-found answer for folder B's IDs.
var scopedRoutes = map[string]string{
	// T10.1b1a: the inventory and organization reads.
	"GET /api/workspaces/{workspace}/folders":                   "workspace(view).scoped(list)",
	"GET /api/workspaces/{workspace}/folders/{folder}/settings": "workspace(view).scoped(folder {folder})",
	"GET /api/workspaces/{workspace}/hosts":                     "workspace(view).scoped(list)",
	"POST /api/workspaces/{workspace}/hosts/filter":             "workspace(view).scoped(query)",
	"GET /api/workspaces/{workspace}/hosts/{host}":              "workspace(view).scoped(host {host})",
	"GET /api/workspaces/{workspace}/hosts/{host}/settings":     "workspace(view).scoped(host {host})",
	"GET /api/workspaces/{workspace}/hosts/{host}/endpoints":    "workspace(view).scoped(host {host})",
	"GET /api/workspaces/{workspace}/tags":                      "workspace(view).scoped(list)",
	// R0.14: the report names only hosts the visible set shows, and no profile.
	"GET /api/workspaces/{workspace}/reports/hosts-without-login":     "workspace(view).scoped(list)",
	"GET /api/workspaces/{workspace}/reports/hosts-without-login/csv": "workspace(view).scoped(list)",
	"GET /api/workspaces/{workspace}/smart-folders":                   "workspace(view).scoped(list)",
	"GET /api/workspaces/{workspace}/smart-folders/{smart}/hosts":     "workspace(view).scoped(list)",
	// T10.1b1b: the inventory and organization writes. Creates check the
	// folder their body names in the core service; moves and folder
	// deletes also check the parent and the destination there, and every
	// settings write checks a chosen jump host.
	"POST /api/workspaces/{workspace}/folders":                                                   "workspace(edit).scoped(create)",
	"PATCH /api/workspaces/{workspace}/folders/{folder}":                                         "workspace(edit).scoped(folder {folder})",
	"DELETE /api/workspaces/{workspace}/folders/{folder}":                                        "workspace(edit).scoped(folder {folder})",
	"POST /api/workspaces/{workspace}/folders/{folder}/move":                                     "workspace(edit).scoped(folder {folder})",
	"PUT /api/workspaces/{workspace}/folders/{folder}/settings":                                  "workspace(edit).scoped(folder {folder})",
	"POST /api/workspaces/{workspace}/hosts":                                                     "workspace(edit).scoped(create)",
	"PATCH /api/workspaces/{workspace}/hosts/{host}":                                             "workspace(edit).scoped(host {host})",
	"DELETE /api/workspaces/{workspace}/hosts/{host}":                                            "workspace(edit).scoped(host {host})",
	"GET /api/workspaces/{workspace}/favorites":                                                  "workspace(view).scoped(own)",
	"PUT /api/workspaces/{workspace}/favorites/{host}":                                           "workspace(view).scoped(own)",
	"DELETE /api/workspaces/{workspace}/favorites/{host}":                                        "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/recent":                                                    "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools":                   "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/containers":        "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/containers/logs":   "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/services":          "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/services/status":   "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/journal":           "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/cron":              "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/cron/check":        "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/cron/system":       "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/containers/change": "workspace(change_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/services/change":   "workspace(change_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/cron/edit":         "workspace(change_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/cron/undo":         "workspace(change_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/vitals":            "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/files":             "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/files/read":        "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/security":          "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/updates":           "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/updates/plan":      "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/sudo/off":          "workspace(view_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/updates/refresh":   "workspace(change_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/updates/install":   "workspace(change_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/restart":           "workspace(change_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/shut-down":         "workspace(change_server_tools).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools/sudo":              "workspace(use_sudo).scoped(host {host})",
	"GET /api/workspaces/{workspace}/overview":                                                   "workspace(view).scoped(list)",
	"GET /api/workspaces/{workspace}/schedules":                                                  "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/schedules":                                                 "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/schedules/explain":                                         "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/schedules/{schedule}":                                       "workspace(view).scoped(own)",
	"PUT /api/workspaces/{workspace}/schedules/{schedule}":                                       "workspace(view).scoped(own)",
	"DELETE /api/workspaces/{workspace}/schedules/{schedule}":                                    "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/schedules/{schedule}/pause":                                "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/schedules/{schedule}/resume":                               "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/schedules/{schedule}/run":                                  "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/server-tools-policy":                                        "workspace(view).scoped(own)",
	"DELETE /api/workspaces/{workspace}/recent":                                                  "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/hosts/bulk/preview":                                        "workspace(edit).scoped(create)",
	"POST /api/workspaces/{workspace}/hosts/bulk/apply":                                          "workspace(edit).scoped(create)",
	"POST /api/workspaces/{workspace}/hosts/{host}/move":                                         "workspace(edit).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/duplicate":                                    "workspace(edit).scoped(host {host})",
	"PUT /api/workspaces/{workspace}/hosts/{host}/settings":                                      "workspace(edit).scoped(host {host})",
	"PUT /api/workspaces/{workspace}/hosts/{host}/tags":                                          "workspace(edit).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints":                                    "workspace(edit).scoped(host {host})",
	"PATCH /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}":                        "workspace(edit).scoped(host {host})",
	"DELETE /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}":                       "workspace(edit).scoped(host {host})",
	// T10.1b2a: SSH and Telnet. The router checks connect on the host; sshx
	// and telnetx check it again on open and on every recheck, with the
	// jump hosts as transit; the endpoint or target must be the host's.
	"GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/terminal":        "workspace(connect).scoped(host {host})",
	"GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/terminal/attach": "workspace(connect).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/typed-login":    "workspace(connect).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/ssh-key/open":                        "workspace(connect).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/ssh-password":   "workspace(connect).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp/list":      "workspace(connect).scoped(host {host})",
	"GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp/file":       "workspace(connect).scoped(host {host})",
	"PUT /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp/file":       "workspace(connect).scoped(host {host})",
	// R0.11: the file view. A transfer's other side is in the body and the
	// service checks connect on it; jobs are the login's own.
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp/mkdir":     "workspace(connect).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp/rename":    "workspace(connect).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp/delete":    "workspace(connect).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp/chmod":     "workspace(connect).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp/text":      "workspace(connect).scoped(host {host})",
	"PUT /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp/text":       "workspace(connect).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/sftp/transfers": "workspace(connect).scoped(host {host})",
	"GET /api/workspaces/{workspace}/transfers":                                         "workspace(connect).scoped(own)",
	"DELETE /api/workspaces/{workspace}/transfers":                                      "workspace(connect).scoped(own)",
	"DELETE /api/workspaces/{workspace}/transfers/{job}":                                "workspace(connect).scoped(own)",
	"GET /api/workspaces/{workspace}/hosts/{host}/telnet":                               "workspace(view).scoped(host {host})",
	"GET /api/workspaces/{workspace}/hosts/{host}/telnet/{target}/terminal":             "workspace(connect).scoped(host {host})",
	"GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/vnc":             "workspace(connect).scoped(host {host})",
	"GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/rdp":             "workspace(connect).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/rdp-check":      "workspace(connect).scoped(host {host})",
	"GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/rdp-file":        "workspace(connect).scoped(host {host})",
	// T10.1b2b: BMC and Redfish. The router checks the host with the route's
	// permission; rbac.CheckHost in the BMC proxy, the pin service, the
	// Redfish service and the credential use check connect, view or power
	// on it again, at redeem, per request and per action. The status table
	// lists through the visible set. Library and console release stay
	// workspace-wide and refuse scoped members.
	"GET /api/workspaces/{workspace}/redfish/status":                                                  "workspace(view).scoped(list)",
	"GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/redfish":                       "workspace(view).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/redfish/power":                "workspace(view).scoped(host {host})",
	"GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/redfish/virtual-media":         "workspace(view).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/redfish/virtual-media/insert": "workspace(view).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/redfish/virtual-media/eject":  "workspace(view).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/redfish/virtual-media/boot":   "workspace(view).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/bmc-ticket":                   "workspace(connect).scoped(host {host})",
	"POST /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/bmc-direct":                   "workspace(connect).scoped(host {host})",
	"GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/bmc-login":                     "workspace(connect).scoped(host {host})",
	"GET /api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/console":                       "workspace(connect).scoped(host {host})",
	// T10.1c: the image library lists for a scoped member only with power on
	// a visible host (rbac.AuthorizeSomeHost), and is empty otherwise.
	"GET /api/workspaces/{workspace}/virtual-media/images": "workspace(view).scoped(list)",
	// T10.1b2c: fleet, MultiExec and own objects. Own routes serve the
	// caller's own runs, recordings, personal macros, layouts and prefs, and
	// the shared macros; the service checks run_fleet on each target host
	// (rbac.CheckHost, fleet.resolve, the engine's recheck) and, for
	// MultiExec, on each member's host at join, toggle, recheck and line.
	// Writes that name no own object (fleet policy, recording policy,
	// personal and shared macro writes, the virtual media library) stay
	// workspace-wide and refuse scoped members.
	"POST /api/workspaces/{workspace}/runs/preview": "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/runs":         "workspace(view).scoped(own)",
	// The service checks run_fleet on every host of the targets, as for
	// Run Command (T10.2b).
	"POST /api/workspaces/{workspace}/runbooks/{runbook}/preview":    "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/runbook-runs":                  "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/runs":                           "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/runs/{run}":                     "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/runs/{run}/cancel":             "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/runs/{run}/hosts/{host}/output": "workspace(view).scoped(own)",
	// T10.2c: a runbook run's steps on one host and one step's output; the
	// service lets only the run's user and view_recordings holders read.
	"GET /api/workspaces/{workspace}/runs/{run}/hosts/{host}/steps":               "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/runs/{run}/hosts/{host}/steps/{step}/output": "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/macros":                                      "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/macros/shared/{macro}/revisions":             "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/macros-prefs":                                "workspace(view).scoped(own)",
	"PUT /api/workspaces/{workspace}/macros-prefs":                                "workspace(view).scoped(own)",
	// T10.2a: runbooks. A scoped member reads the list, one runbook without
	// its targets block and raw text, and its file names; the raw text, the
	// revisions and every write stay workspace-wide.
	"GET /api/workspaces/{workspace}/runbooks":                        "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/runbooks/{runbook}":              "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/runbooks/{runbook}/files":        "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/layouts":                         "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/layouts":                        "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/layouts/{layout}":                "workspace(view).scoped(own)",
	"PATCH /api/workspaces/{workspace}/layouts/{layout}":              "workspace(view).scoped(own)",
	"DELETE /api/workspaces/{workspace}/layouts/{layout}":             "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/recordings":                      "workspace(view).scoped(own)",
	"GET /api/workspaces/{workspace}/recordings/{recording}/cast":     "workspace(view).scoped(own)",
	"POST /api/workspaces/{workspace}/multiexec/lines":                "workspace(run_fleet).scoped(own)",
	"GET /api/workspaces/{workspace}/assistant":                       "workspace(connect).scoped(own)",
	"POST /api/workspaces/{workspace}/assistant/preview":              "workspace(connect).scoped(own)",
	"POST /api/workspaces/{workspace}/assistant/requests":             "workspace(connect).scoped(own)",
	"GET /api/workspaces/{workspace}/assistant/requests/{request}":    "workspace(connect).scoped(own)",
	"DELETE /api/workspaces/{workspace}/assistant/requests/{request}": "workspace(connect).scoped(own)",
}

// scopedFakeRBAC answers ErrScoped for the scoped user's workspace checks,
// as rbac does for a folder-scoped member, and grants view to "u-member".
type scopedFakeRBAC struct{}

func (scopedFakeRBAC) Authorize(_ context.Context, userID string, perm rbac.Permission, ws string) error {
	switch {
	case ws != "w":
		return rbac.ErrNotMember
	case userID == "u-scoped":
		return rbac.ErrScoped
	case userID == "u-member" && perm == rbac.PermView:
		return nil
	}
	return rbac.ErrForbidden
}

// AuthorizeHost: the scoped user may connect to h-in, only view h-view,
// and sees no other host.
func (scopedFakeRBAC) AuthorizeHost(_ context.Context, userID string, perm rbac.Permission, ws, host string) error {
	switch {
	case ws != "w" || userID != "u-scoped":
		return rbac.ErrForbidden
	case host == "h-in":
		return nil
	case host == "h-view" && perm == rbac.PermView:
		return nil
	case host == "h-view":
		return rbac.ErrForbidden
	}
	return rbac.ErrNotVisible
}

func (scopedFakeRBAC) AuthorizeFolder(context.Context, string, rbac.Permission, string, string) error {
	return rbac.ErrNotVisible
}

// Visible answers the zero set, which shows nothing, to members of "w".
func (scopedFakeRBAC) Visible(_ context.Context, _, ws string) (rbac.VisibleSet, error) {
	if ws != "w" {
		return rbac.VisibleSet{}, rbac.ErrNotMember
	}
	return rbac.VisibleSet{}, nil
}

func TestScopedDeclarations(t *testing.T) {
	t.Parallel()
	ok := []struct {
		pattern string
		access  access
		str     string
	}{
		{"GET /api/workspaces/{workspace}/hosts", workspace(rbac.PermView).scopedList(), "workspace(view).scoped(list)"},
		{"POST /api/workspaces/{workspace}/hosts/{host}/power", workspace(rbac.PermPower).scopedHost("host"), "workspace(power).scoped(host {host})"},
		{"PATCH /api/workspaces/{workspace}/folders/{folder}", workspace(rbac.PermEdit).scopedFolder("folder"), "workspace(edit).scoped(folder {folder})"},
		{"GET /api/workspaces/{workspace}/hosts/{host}", workspace(rbac.PermView), "workspace(view)"},
		{"POST /api/workspaces/{workspace}/hosts/filter", workspace(rbac.PermView).scopedQuery(), "workspace(view).scoped(query)"},
	}
	for _, tc := range ok {
		testRouter(&fakeAuth{}, &fakeRBAC{}, nil).handle(tc.pattern, tc.access, func(http.ResponseWriter, *http.Request) {})
		if tc.access.String() != tc.str {
			t.Errorf("%s: %s, want %s", tc.pattern, tc.access, tc.str)
		}
	}
	bad := []struct {
		pattern string
		access  access
	}{
		{"GET /api/admin/users", instance(rbac.PermManageUsers).scopedList()},
		{"GET /api/session", authenticated().scopedList()},
		{"GET /api/workspaces/{workspace}/members", workspace(rbac.PermManageWorkspace).scopedList()},
		{"GET /api/workspaces/{workspace}/credentials", workspace(rbac.PermViewCredentials).scopedList()},
		{"GET /api/workspaces/{workspace}/hosts/{host}", workspace(rbac.PermView).scopedList()},
		{"GET /api/workspaces/{workspace}/folders/{folder}", workspace(rbac.PermView).scopedList()},
		{"GET /api/workspaces/{workspace}/hosts/{host}", workspace(rbac.PermView).scopedHost("id")},
		{"GET /api/workspaces/{workspace}/hosts/{host}", workspace(rbac.PermView).scopedFolder("")},
		{"GET /api/workspaces/{workspace}/hosts", access{kind: accessWorkspace, perm: rbac.PermView, scoped: true}},
		{"POST /api/workspaces/{workspace}/hosts", workspace(rbac.PermEdit).scopedList()},
		{"GET /api/workspaces/{workspace}/hosts", workspace(rbac.PermView).scopedQuery()},
		{"PUT /api/workspaces/{workspace}/hosts", workspace(rbac.PermView).scopedQuery()},
		{"POST /api/workspaces/{workspace}/hosts/{host}/filter", workspace(rbac.PermView).scopedQuery()},
		{"POST /api/workspaces/{workspace}/filter", workspace(rbac.PermManageWorkspace).scopedQuery()},
		{"GET /api/workspaces/{workspace}/runs", workspace(rbac.PermRunFleet).scopedList()},
		{"POST /api/workspaces/{workspace}/filter", workspace(rbac.PermEdit).scopedQuery()},
	}
	for _, tc := range bad {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("%s %s: no panic", tc.pattern, tc.access)
				}
			}()
			testRouter(&fakeAuth{}, &fakeRBAC{}, nil).handle(tc.pattern, tc.access, func(http.ResponseWriter, *http.Request) {})
		}()
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("scoped WebSocket route carrying {host} without its object: no panic")
			}
		}()
		testRouter(&fakeAuth{}, &fakeRBAC{}, nil).websocket("GET /api/workspaces/{workspace}/hosts/{host}/terminal",
			workspace(rbac.PermConnect).scopedList(), func(http.ResponseWriter, *http.Request, liveSession) {})
	}()
}

// The router lets a folder-scoped member through to a scoped route's
// handler only; every other route refuses them with 403.
func TestScopedRouteRouter(t *testing.T) {
	t.Parallel()
	fa := &fakeAuth{}
	scoped, _ := fa.newSession("scoped", false)
	member, _ := fa.newSession("member", false)
	rt := testRouter(fa, scopedFakeRBAC{}, nil)
	reached := map[string]int{}
	h := func(name string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if ws, ok := workspaceFrom(r.Context()); !ok || ws != "w" {
				t.Errorf("%s: workspace %q", name, ws)
			}
			reached[name]++
			w.WriteHeader(http.StatusNoContent)
		}
	}
	rt.handle("GET /api/workspaces/{workspace}/scoped", workspace(rbac.PermView).scopedList(), h("scoped"))
	rt.handle("POST /api/workspaces/{workspace}/query", workspace(rbac.PermView).scopedQuery(), h("query"))
	rt.handle("GET /api/workspaces/{workspace}/plain", workspace(rbac.PermView), h("plain"))
	rt.handle("POST /api/workspaces/{workspace}/hosts/{host}/connect", workspace(rbac.PermConnect).scopedHost("host"), h("host"))
	rt.handle("GET /api/workspaces/{workspace}/folders/{folder}", workspace(rbac.PermView).scopedFolder("folder"), h("folder"))
	for _, tc := range []struct {
		cookie, path string
		want         int
	}{
		{scoped, "/api/workspaces/w/hosts/h-in/connect", http.StatusNoContent},
		{scoped, "/api/workspaces/w/hosts/h-view/connect", http.StatusForbidden},
		{scoped, "/api/workspaces/w/hosts/h-hidden/connect", http.StatusNotFound},
		{scoped, "/api/workspaces/w/folders/f-any", http.StatusNotFound},
		{scoped, "/api/workspaces/w/scoped", http.StatusNoContent},
		{scoped, "/api/workspaces/w/plain", http.StatusForbidden},
		{scoped, "/api/workspaces/other/scoped", http.StatusNotFound},
		{member, "/api/workspaces/w/scoped", http.StatusNoContent},
		{member, "/api/workspaces/w/plain", http.StatusNoContent},
		{scoped, "/api/workspaces/w/query", http.StatusNoContent},
		{member, "/api/workspaces/w/query", http.StatusNoContent},
	} {
		method := http.MethodGet
		if strings.HasSuffix(tc.path, "/connect") || strings.HasSuffix(tc.path, "/query") {
			method = http.MethodPost
		}
		r := httptest.NewRequestWithContext(t.Context(), method, tc.path, nil)
		r.AddCookie(&http.Cookie{Name: SessionCookie, Value: tc.cookie}) // #nosec G124 -- request side
		if method == http.MethodPost {
			r.Header.Set(CSRFHeader, csrfToken(tc.cookie))
		}
		rec := httptest.NewRecorder()
		rt.ServeHTTP(rec, r)
		if rec.Code != tc.want {
			t.Errorf("%s %s: %d, want %d", tc.cookie, tc.path, rec.Code, tc.want)
		}
	}
	if reached["scoped"] != 2 || reached["plain"] != 1 || reached["host"] != 1 || reached["folder"] != 0 || reached["query"] != 2 {
		t.Fatalf("handlers reached: %v", reached)
	}
	// An Authorizer without the object checks refuses scoped members on
	// a scoped host route.
	rt2 := testRouter(fa, onlyAuthorize{scopedFakeRBAC{}}, nil)
	rt2.handle("GET /api/workspaces/{workspace}/hosts/{host}", workspace(rbac.PermView).scopedHost("host"), h("bare"))
	r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/workspaces/w/hosts/h-in", nil)
	r.AddCookie(&http.Cookie{Name: SessionCookie, Value: scoped}) // #nosec G124 -- request side
	rec := httptest.NewRecorder()
	rt2.ServeHTTP(rec, r)
	if rec.Code != http.StatusForbidden || reached["bare"] != 0 {
		t.Fatalf("without object checks: %d", rec.Code)
	}
}

// onlyAuthorize hides every method but Authorize.
type onlyAuthorize struct{ a Authorizer }

func (o onlyAuthorize) Authorize(ctx context.Context, userID string, perm rbac.Permission, ws string) error {
	return o.a.Authorize(ctx, userID, perm, ws)
}

// TestScopedRoutesReviewed: the routes declared scoped are exactly the
// reviewed ones, each with the object its handler authorizes.
func TestScopedRoutesReviewed(t *testing.T) {
	t.Parallel()
	s := NewServer(testConfig(fstest.MapFS{}))
	// No desktop-only route is scoped: the desktop has no folder-scoped
	// members.
	for _, rt := range desktopOnlyRoutes(t) {
		if rt.access.scoped {
			t.Errorf("desktop-only route %s is scoped", rt.pattern)
		}
	}
	seen := 0
	for _, rt := range s.apiRoutes {
		if !rt.access.scoped {
			continue
		}
		seen++
		if scopedRoutes[rt.pattern] != rt.access.String() {
			t.Errorf("%s is %s; update scopedRoutes only after review", rt.pattern, rt.access)
		}
		_, path, _ := strings.Cut(rt.pattern, " ")
		carries := strings.Contains(path, "{host}") || strings.Contains(path, "{folder}")
		// An own route's {host} is an own run's host, which the handler
		// does not authorize (scopedOwn).
		if carries && rt.access.object.kind != "own" &&
			(rt.access.object.pathValue == "" || !strings.Contains(path, "{"+rt.access.object.pathValue+"}")) {
			t.Errorf("%s carries {host} or {folder} but authorizes %q", rt.pattern, rt.access.object.pathValue)
		}
	}
	if seen != len(scopedRoutes) {
		t.Errorf("%d scoped routes registered, %d reviewed", seen, len(scopedRoutes))
	}
}

// TestScopedMemberRoutes (T10.1 review H4) calls every workspace route as
// a folder-scoped member of workspace A, with the real rbac service: first
// with no grants, then with a grant on folder FA, each time with the host,
// endpoint and folder IDs of folder FB. A route not declared scoped
// refuses at the router (403, before its handler); a scoped host or folder
// route answers the not-found answer a missing ID gets; a scoped listing
// answers, and nothing of FB is in its answer.
func TestScopedMemberRoutes(t *testing.T) {
	t.Parallel()
	for _, granted := range []bool{false, true} {
		oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
			cfg.Users, cfg.Members = auth.New(db.DB, nil, log), authz
			cfg.Inventory = inventory.New(db.DB, log, authz)
			cfg.Assistant = assistant.New(assistant.Deps{DB: db.DB, Inv: inventory.New(db.DB, log, authz), Authz: authz,
				Vault: openVault{}, Audit: log})
			cfg.Alerts = alerts.New(alerts.Config{DB: db.DB, Audit: log, Authz: authz, Inventory: inventory.New(db.DB, log, authz)})
			cfg.Channels = notify.New(notify.Config{DB: db.DB, Audit: log, Authz: authz})
		})
		ctx := t.Context()
		a := oh.a.ID
		for _, q := range []string{
			`INSERT INTO users (id, username) VALUES ('u-scoped', 'scoped')`,
			`INSERT INTO folders (id, workspace_id, name) VALUES ('f-a', '` + a + `', 'FA'), ('f-b', '` + a + `', 'FB')`,
			`INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES ('h-a', '` + a + `', 'f-a', 'ha'), ('h-b', '` + a + `', 'f-b', 'hb')`,
			`INSERT INTO endpoints (id, host_id, kind, address, port) VALUES ('e-b', 'h-b', 'bmc', '192.0.2.1', 443)`,
			`INSERT INTO tags (id, workspace_id, key, value) VALUES ('t-b', '` + a + `', 'bkey', 'bvalue')`,
			`INSERT INTO host_tags (workspace_id, host_id, tag_id) VALUES ('` + a + `', 'h-b', 't-b')`,
			`INSERT INTO smart_folders (id, workspace_id, name, filter) VALUES ('s-b', '` + a + `', 'SB', '` + filterUnderFB + `')`,
			// Turned on, so that its routes get as far as the hosts.
			`INSERT INTO assistant_providers (id, name, is_default, enabled, provider, base_url, model, daily_limit, updated_at)
				VALUES ('p1', 'Test', 1, 1, 'local', 'http://127.0.0.1:1', 'm', 10, '2026-01-01T00:00:00Z')`,
		} {
			if _, err := oh.db.ExecContext(ctx, q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		oh.setScoped(t, a, granted)
		token, _ := oh.auth.newSession("scoped", false)
		values := map[string]string{"workspace": a, "host": "h-b", "folder": "f-b", "endpoint": "e-b", "smart": "s-b"}
		s := NewServer(testConfig(fstest.MapFS{}))
		for _, rt := range s.apiRoutes {
			if rt.access.kind != accessWorkspace {
				continue
			}
			method, path, _ := strings.Cut(rt.pattern, " ")
			path = wildcard.ReplaceAllStringFunc(path, func(w string) string {
				if v, ok := values[strings.Trim(w, "{}.")]; ok {
					return v
				}
				return "x"
			})
			hdr := upgradeHeader()
			hdr.Set("Sec-WebSocket-Protocol", terminalProtocol+", "+csrfProtocolPrefix+csrfToken(token))
			body := ""
			switch {
			case rt.access.object.kind == "query":
				body = `{"filter":` + filterUnderFB + `}`
			case rt.pattern == "POST /api/workspaces/{workspace}/runs/preview":
				// Hidden and missing host IDs both answer not_permitted.
				body = `{"command":"uptime","targets":{"hostIds":["h-b"]}}`
			case strings.HasPrefix(rt.pattern, "POST /api/workspaces/{workspace}/assistant/"):
				body = `{"kind":"command","question":"q","hostIds":["h-b"],"text":"","providerId":"p1","hash":"x"}`
				if strings.HasSuffix(rt.pattern, "/preview") {
					body = `{"kind":"command","question":"q","hostIds":["h-b"],"providerId":"p1"}`
				}
			case rt.pattern == "POST /api/workspaces/{workspace}/hosts":
				body = `{"name":"new","folderId":"f-b"}`
			case rt.pattern == "POST /api/workspaces/{workspace}/folders":
				body = `{"name":"new","parentId":"f-b"}`
			case strings.Contains(rt.pattern, "/hosts/bulk/"):
				body = `{"hosts":["h-b"],"action":"delete"}`
			}
			rec := oh.do(t, req{method: method, path: path + "?folder=f-b", cookie: token, origin: "http://" + testHost,
				header: hdr, ctype: routeCType(method, path), body: body})
			want := http.StatusForbidden
			switch {
			case strings.Contains(rt.pattern, "/hosts/bulk/"):
				// A bulk edit answers per host: a hidden one as a missing one,
				// by the ID the caller sent and nothing else.
				want = http.StatusOK
				// Every action, with a destination the member may name:
				// a hidden host answers as a missing one.
				for _, b := range []string{body, `{"hosts":["h-b"],"action":"move","folderId":"f-a"}`,
					`{"hosts":["h-b"],"action":"tags","addTags":["role:web"]}`,
					`{"hosts":["h-b"],"action":"environment","value":"lab"}`} {
					send := func(body string) string {
						return oh.do(t, req{method: method, path: path + "?folder=f-b", cookie: token,
							origin: "http://" + testHost, header: hdr, ctype: routeCType(method, path), body: body}).Body.String()
					}
					hidden, missing := send(b), send(strings.ReplaceAll(b, "h-b", "h-none"))
					if strings.ReplaceAll(missing, "h-none", "h-b") != hidden || strings.Contains(hidden, `"hb"`) ||
						!strings.Contains(hidden, "No such host") {
						t.Errorf("granted %v: %s %s: hidden %s, missing %s", granted, rt.pattern, b, hidden, missing)
					}
				}
			case !rt.access.scoped:
			case rt.access.object.kind == "list" || rt.access.object.kind == "query":
				want = http.StatusOK
				if rt.pattern == "GET /api/workspaces/{workspace}/redfish/status" ||
					rt.pattern == "GET /api/workspaces/{workspace}/virtual-media/images" {
					// This harness has no Redfish service, which answers 500 as it
					// does without one (TestRedfishNoService); the rows are covered in
					// internal/core/redfish (TestScopedStatuses, TestMediaImagesScoped).
					want = http.StatusInternalServerError
				}
				for _, hidden := range []string{"h-b", "f-b", "e-b", "hb", "FB", "bkey", "192.0.2.1", "under"} {
					if strings.Contains(rec.Body.String(), hidden) {
						t.Errorf("granted %v: %s answers %q: %s", granted, rt.pattern, hidden, rec.Body)
					}
				}
			default:
				want = http.StatusNotFound
				if rt.access.object.kind == "own" {
					// An own route serves the member's own objects, so its
					// status is not fixed: it must answer as a missing ID does and
					// name nothing of folder B.
					want = -1
					for _, hidden := range []string{"h-b", "f-b", "e-b", "hb", "FB", "192.0.2.1"} {
						if strings.Contains(rec.Body.String(), hidden) {
							t.Errorf("granted %v: %s answers %q: %s", granted, rt.pattern, hidden, rec.Body)
						}
					}
				}
				// A hidden ID answers exactly as a missing one (T10.1a L2).
				// A create names the hidden folder in its body.
				missing := strings.NewReplacer("/h-b", "/h-none", "/f-b", "/f-none").Replace(path)
				other := oh.do(t, req{method: method, path: missing, cookie: token, origin: "http://" + testHost,
					header: hdr, ctype: routeCType(method, missing), body: strings.NewReplacer(`"f-b"`, `"f-none"`, `"h-b"`, `"h-none"`).Replace(body)})
				if other.Code != rec.Code || other.Body.String() != rec.Body.String() {
					t.Errorf("granted %v: %s: hidden %d %s, missing %d %s", granted, rt.pattern,
						rec.Code, rec.Body, other.Code, other.Body)
				}
			}
			if want >= 0 && rec.Code != want {
				t.Errorf("granted %v: %s: %d %s, want %d", granted, rt.pattern, rec.Code, rec.Body, want)
			}
		}
		// Every refusal was the router's scoped refusal, not an earlier check.
		if n, want := strings.Count(oh.logs.String(), "reason=scoped"), workspaceRoutes(s)-len(scopedRoutes); n != want {
			t.Errorf("granted %v: %d scoped refusals logged, want %d", granted, n, want)
		}
	}
}

// desktopOnlyRoutes are the workspace routes the desktop serves and the web
// server does not.
func desktopOnlyRoutes(t *testing.T) []route {
	t.Helper()
	web := map[string]bool{}
	for _, rt := range NewServer(testConfig(fstest.MapFS{})).apiRoutes {
		web[rt.pattern] = true
	}
	cfg := testConfig(fstest.MapFS{})
	cfg.Desktop = &fakeDesktop{setUp: true}
	cfg.Serial = &serialx.Service{} // registration only: never called
	var out []route
	for _, rt := range NewServer(cfg).apiRoutes {
		if rt.access.kind == accessWorkspace && !web[rt.pattern] {
			out = append(out, rt)
		}
	}
	return out
}

// TestScopedMemberDesktopRoutes extends the sweep to the routes only the
// desktop serves (serial, port forwards, the save dialog): the router
// refuses a folder-scoped member on every one of them.
func TestScopedMemberDesktopRoutes(t *testing.T) {
	t.Parallel()
	routes := desktopOnlyRoutes(t)
	var patterns []string
	for _, rt := range routes {
		patterns = append(patterns, rt.pattern)
	}
	for _, want := range []string{"/serial/ports", "/serial/{port}/terminal", "/serial/prefs", "/forwards"} {
		if !strings.Contains(strings.Join(patterns, "\n"), want) {
			t.Fatalf("the sweep lost %s: %q", want, patterns)
		}
	}
	for _, granted := range []bool{false, true} {
		desk := &fakeDesktop{setUp: true}
		oh := newOrgHarnessWith(t, func(cfg *Config, _ *store.DB, log *audit.Log, authz *rbac.Service) {
			svc, err := serialx.New(serialx.Config{Backend: &fakeSerialBackend{}, Audit: log, Authz: authz})
			if err != nil {
				t.Fatal(err)
			}
			cfg.Members, cfg.Desktop, cfg.Serial = authz, desk, svc
			desk.auth = cfg.Auth.(*fakeAuth)
		})
		a := oh.a.ID
		for _, q := range []string{
			`INSERT INTO users (id, username) VALUES ('u-scoped', 'scoped')`,
			`INSERT INTO folders (id, workspace_id, name) VALUES ('f-a', '` + a + `', 'FA')`,
		} {
			if _, err := oh.db.ExecContext(t.Context(), q); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		oh.setScoped(t, a, granted)
		token, _ := oh.auth.newSession("scoped", false)
		desk.token = token
		for _, rt := range routes {
			method, path, _ := strings.Cut(rt.pattern, " ")
			path = wildcard.ReplaceAllStringFunc(path, func(w string) string {
				if strings.Trim(w, "{}.") == "workspace" {
					return a
				}
				return "x"
			})
			hdr := upgradeHeader()
			hdr.Set("Sec-WebSocket-Protocol", terminalProtocol+", "+csrfProtocolPrefix+csrfToken(token))
			rec := oh.do(t, req{method: method, path: "http://" + DesktopHost + path, cookie: token,
				origin: "http://" + DesktopHost, header: hdr})
			if rec.Code != http.StatusForbidden {
				t.Errorf("granted %v: %s: %d %s, want 403", granted, rt.pattern, rec.Code, rec.Body)
			}
		}
		if n := strings.Count(oh.logs.String(), "reason=scoped"); n != len(routes) {
			t.Errorf("granted %v: %d scoped refusals logged, want %d", granted, n, len(routes))
		}
	}
}

// filterUnderFB selects the hosts under folder FB.
const filterUnderFB = `{"field":"folder","op":"under","value":"f-b"}`

func workspaceRoutes(s *Server) int {
	n := 0
	for _, rt := range s.apiRoutes {
		if rt.access.kind == accessWorkspace {
			n++
		}
	}
	return n
}

// setScoped makes u-scoped a folder-scoped member of ws with no base role,
// and with an operator grant on f-a when granted.
func (oh orgHarness) setScoped(t *testing.T, ws string, granted bool) {
	t.Helper()
	authz := rbac.New(oh.db.DB, audit.New(oh.db.DB))
	if err := authz.SetScopedMembership(t.Context(), "u-root", "u-scoped", ws, rbac.RoleNone); err != nil {
		t.Fatal(err)
	}
	if granted {
		if err := authz.SetGrant(t.Context(), "u-root", "u-scoped", ws, "f-a", rbac.RoleOperator, true); err != nil {
			t.Fatal(err)
		}
	}
}

// TestFolderGrantRoutes (T10.1a): workspace admins and instance admins
// (on the admin route) make members folder-scoped and grant folders; no
// one else can, a scoped member can do nothing in the workspace, and every
// change is audited.
func TestFolderGrantRoutes(t *testing.T) {
	t.Parallel()
	oh := newUserHarness(t)
	ctx := t.Context()
	a, b := oh.a.ID, oh.b.ID
	for _, q := range []string{
		`INSERT INTO users (id, username) VALUES ('u-scoped', 'u-scoped')`,
		`INSERT INTO folders (id, workspace_id, name) VALUES ('f-a', '` + a + `', 'FA'), ('f-b', '` + b + `', 'FB')`,
		`INSERT INTO hosts (id, workspace_id, folder_id, name) VALUES ('h-a', '` + a + `', 'f-a', 'ha')`,
	} {
		if _, err := oh.db.ExecContext(ctx, q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	scoped, _ := oh.auth.newSession("scoped", false)
	authz := rbac.New(oh.db.DB, audit.New(oh.db.DB))
	adminB := func(method, path, body string) int {
		t.Helper()
		return oh.do(t, req{method: method, path: "/api/workspaces/" + b + "/members/" + path, cookie: oh.otherTeam, body: body}).Code
	}
	root := func(method, path, body string) int {
		t.Helper()
		return oh.do(t, req{method: method, path: "/api/admin/workspaces/" + a + "/members/" + path, cookie: oh.root, body: body}).Code
	}
	steps := []struct {
		name string
		code int
		want int
	}{
		{"scope a member in B", adminB("PUT", "u-scoped", `{"role":"none","scope":"folders"}`), 204},
		{"grant FB", adminB("PUT", "u-scoped/grants/f-b", `{"role":"operator","fleet":true}`), 204},
		{"grant another workspace's folder", adminB("PUT", "u-scoped/grants/f-a", `{"role":"viewer"}`), 404},
		{"grant a missing folder", adminB("PUT", "u-scoped/grants/nope", `{"role":"viewer"}`), 404},
		{"admin grant", adminB("PUT", "u-scoped/grants/f-b", `{"role":"admin"}`), 400},
		{"fleet on a viewer grant", adminB("PUT", "u-scoped/grants/f-b", `{"role":"viewer","fleet":true}`), 400},
		{"scoped operator base", adminB("PUT", "u-scoped", `{"role":"operator","scope":"folders"}`), 400},
		{"scoped base with fleet", adminB("PUT", "u-scoped", `{"role":"viewer","scope":"folders","fleet":true}`), 400},
		{"unknown scope", adminB("PUT", "u-scoped", `{"role":"viewer","scope":"hosts"}`), 400},
		{"grant on a workspace member", adminB("PUT", "u-other/grants/f-b", `{"role":"viewer"}`), 409},
		{"grant for an unknown user", adminB("PUT", "nobody/grants/f-b", `{"role":"viewer"}`), 404},
		{"revoke a missing grant", adminB("DELETE", "u-scoped/grants/nope", ""), 404},
		{"root scopes a member of A", root("PUT", "u-scoped", `{"role":"viewer","scope":"folders"}`), 204},
		{"root grants FA", root("PUT", "u-scoped/grants/f-a", `{"role":"viewer"}`), 204},
		{"root revokes FA", root("DELETE", "u-scoped/grants/f-a", ""), 204},
	}
	for _, s := range steps {
		if s.code != s.want {
			t.Errorf("%s: %d, want %d", s.name, s.code, s.want)
		}
	}
	if err := authz.AuthorizeHost(ctx, "u-scoped", rbac.PermView, a, "h-a"); err != nil {
		t.Fatalf("base viewer of A: %v", err)
	}
	if err := authz.AuthorizeFolder(ctx, "u-scoped", rbac.PermRunFleet, b, "f-b"); err != nil {
		t.Fatalf("operator grant with fleet on FB: %v", err)
	}

	// The listing shows scope and grants.
	rec := oh.do(t, req{method: "GET", path: "/api/workspaces/" + b + "/members", cookie: oh.otherTeam})
	list := decodeInto[struct {
		Members []memberJSON
		Grants  map[string][]grantJSON
	}](t, rec.Body.Bytes())
	found := false
	for _, m := range list.Members {
		switch m.Username {
		case "u-scoped":
			found = m.Scope == "folders" && m.Role == "none"
		case "u-other":
			if m.Scope != "" {
				t.Errorf("workspace member listed with scope %q", m.Scope)
			}
		}
	}
	if g := list.Grants["u-scoped"]; !found || len(g) != 1 || g[0] != (grantJSON{FolderID: "f-b", Role: "operator", Fleet: true}) {
		t.Fatalf("listing: %s", rec.Body)
	}

	// No one but admins changes grants, and non-members get 404.
	for _, tc := range []struct {
		cookie, path string
		want         int
	}{
		{oh.ops, "/api/workspaces/" + a + "/members/u-scoped/grants/f-a", http.StatusForbidden},
		{oh.viewer, "/api/workspaces/" + a + "/members/u-scoped/grants/f-a", http.StatusForbidden},
		{oh.ops, "/api/workspaces/" + b + "/members/u-scoped/grants/f-b", http.StatusNotFound},
		{scoped, "/api/workspaces/" + b + "/members/u-scoped/grants/f-b", http.StatusForbidden},
		{oh.otherTeam, "/api/admin/workspaces/" + b + "/members/u-scoped/grants/f-b", http.StatusForbidden},
	} {
		for _, m := range []string{"PUT", "DELETE"} {
			if rec := oh.do(t, req{method: m, path: tc.path, cookie: tc.cookie, body: `{"role":"operator","fleet":true}`}); rec.Code != tc.want {
				t.Errorf("%s %s: %d, want %d", m, tc.path, rec.Code, tc.want)
			}
		}
	}
	// A scoped member, even an operator on a folder, gets nothing from a
	// workspace-wide route.
	for _, path := range []string{"/api/workspaces/" + b + "/members", "/api/workspaces/" + b + "/credential-profiles"} {
		if rec := oh.do(t, req{method: "GET", path: path, cookie: scoped}); rec.Code != http.StatusForbidden {
			t.Errorf("scoped member GET %s: %d, want 403", path, rec.Code)
		}
	}

	// Back to workspace scope: grants go in the same change.
	if c := adminB("PUT", "u-scoped", `{"role":"viewer"}`); c != http.StatusNoContent {
		t.Fatalf("back to workspace scope: %d", c)
	}
	if g, err := authz.Grants(ctx, "u-scoped", b); err != nil || len(g) != 0 {
		t.Fatalf("grants after scope change: %+v, %v", g, err)
	}
	got := oh.auditTail(t, "membership.")
	want := []string{
		`membership.set success u-other user:u-scoped ` + b + ` {"role":"none","scope":"folders"}`,
		`membership.grant success u-other user:u-scoped ` + b + ` {"fleet":true,"folder":"f-b","role":"operator"}`,
		`membership.grant failure u-other user:u-scoped ` + b + ` {"error":"folder not found","fleet":false,"folder":"f-a","role":"viewer"}`,
		`membership.grant failure u-other user:u-scoped ` + b + ` {"error":"folder not found","fleet":false,"folder":"nope","role":"viewer"}`,
		`membership.grant failure u-other user ` + b + ` {"error":"a folder grant's role must be viewer or operator","fleet":false,"folder":"f-b","role":"admin","username":"u-scoped"}`,
		`membership.grant failure u-other user ` + b + ` {"error":"only operators can be granted run_fleet","fleet":true,"folder":"f-b","role":"viewer","username":"u-scoped"}`,
		`membership.set failure u-other user ` + b + ` {"error":"a folder-scoped membership's base role must be none or viewer","role":"operator","scope":"folders","username":"u-scoped"}`,
		`membership.grant failure u-other user:u-other ` + b + ` {"error":"the membership is not folder-scoped","fleet":false,"folder":"f-b","role":"viewer"}`,
		`membership.grant failure u-other user ` + b + ` {"error":"user, workspace or membership not found","username":"nobody"}`,
		`membership.revoke_grant failure u-other user:u-scoped ` + b + ` {"error":"folder grant not found","folder":"nope"}`,
		`membership.set success u-root user:u-scoped ` + a + ` {"role":"viewer","scope":"folders"}`,
		`membership.grant success u-root user:u-scoped ` + a + ` {"fleet":false,"folder":"f-a","role":"viewer"}`,
		`membership.revoke_grant success u-root user:u-scoped ` + a + ` {"fleet":false,"folder":"f-a","role":"viewer"}`,
		`membership.set success u-other user:u-scoped ` + b + ` {"grants_cleared":1,"previous_role":"none","previous_scope":"folders","role":"viewer","scope":"workspace"}`,
	}
	if len(got) < len(want) || strings.Join(got[len(got)-len(want):], "\n") != strings.Join(want, "\n") {
		t.Fatalf("events:\n%s\nwant to end with:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// all returns what a workspace-wide viewer of ws may list: everything.
func (oh orgHarness) all(t *testing.T, ws string) rbac.VisibleSet {
	t.Helper()
	for _, q := range []string{
		`INSERT OR IGNORE INTO users (id, username) VALUES ('lister', 'lister')`,
		`INSERT OR IGNORE INTO memberships (user_id, workspace_id, role) VALUES ('lister', '` + ws + `', 'viewer')`,
	} {
		if _, err := oh.db.ExecContext(t.Context(), q); err != nil {
			t.Fatalf("%s: %v", q, err)
		}
	}
	vis, err := rbac.New(oh.db.DB, audit.New(oh.db.DB)).Visible(t.Context(), "lister", ws)
	if err != nil || !vis.All() {
		t.Fatalf("visible set of %s: %v", ws, err)
	}
	return vis
}

// openVault is an unsealed vault that holds nothing.
type openVault struct{}

func (openVault) PutBoundSecretTx(context.Context, *sql.Tx, []byte, []byte) (string, error) {
	return "s", nil
}
func (openVault) BoundSecret(context.Context, vault.Querier, string, []byte) ([]byte, error) {
	return []byte("k"), nil
}
func (openVault) DeleteSecretTx(context.Context, *sql.Tx, string) error { return nil }
func (openVault) Status(context.Context) (vault.Status, error) {
	return vault.Status{State: vault.StateUnsealed}, nil
}
