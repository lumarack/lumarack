package api

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/login"
	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Inventory is what the HTTP layer needs from the inventory service.
type Inventory interface {
	CreateHost(ctx context.Context, actorID, workspaceID string, in inventory.NewHost) (inventory.Host, error)
	CreateHostSetup(ctx context.Context, actorID, workspaceID string, in inventory.HostSetup) (inventory.CreatedHost, error)
	UpdateHost(ctx context.Context, actorID, workspaceID, hostID string, u inventory.HostUpdate) (inventory.Host, error)
	MoveHost(ctx context.Context, actorID, workspaceID, hostID, folderID string) (inventory.Host, error)
	DeleteHost(ctx context.Context, actorID, workspaceID, hostID string) error
	HostsByIDs(ctx context.Context, vis rbac.VisibleSet, ids []string) ([]inventory.HostView, error)
	BulkPreview(ctx context.Context, actorID, workspaceID string, hostIDs []string, e inventory.BulkEdit) ([]inventory.BulkHost, error)
	BulkApply(ctx context.Context, actorID, workspaceID string, hostIDs []string, e inventory.BulkEdit) ([]inventory.BulkHost, error)
	DetectIcon(ctx context.Context, workspaceID, hostID, banner string) error
	DuplicateHost(ctx context.Context, actorID, workspaceID, hostID string) (inventory.Duplicate, error)
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
	Hosts(ctx context.Context, vis rbac.VisibleSet, q inventory.HostQuery) (inventory.HostPage, error)
	FilterHosts(ctx context.Context, vis rbac.VisibleSet, f inventory.Filter, q inventory.HostQuery) (inventory.HostPage, error)
	SetHostTags(ctx context.Context, actorID, workspaceID, hostID string, tags []string) ([]string, error)
	Tags(ctx context.Context, vis rbac.VisibleSet) ([]inventory.Tag, error)
	SetHostSettings(ctx context.Context, actorID, workspaceID, hostID string, st org.Settings) error
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
	CreateEndpoint(ctx context.Context, actorID, workspaceID, hostID string, in inventory.NewEndpoint) (inventory.Endpoint, error)
	UpdateEndpoint(ctx context.Context, actorID, workspaceID, hostID, endpointID string, u inventory.EndpointUpdate) (inventory.Endpoint, error)
	DeleteEndpoint(ctx context.Context, actorID, workspaceID, hostID, endpointID string) error
	LoginHosts(ctx context.Context, workspaceID, profileID string) ([]inventory.LoginHost, int, error)
	reportHosts
	Endpoints(ctx context.Context, workspaceID, hostID string) ([]inventory.Endpoint, error)
	CreateSmartFolder(ctx context.Context, actorID, workspaceID, name string, f inventory.Filter) (inventory.SmartFolder, error)
	UpdateSmartFolder(ctx context.Context, actorID, workspaceID, smartID string, u inventory.SmartFolderUpdate) (inventory.SmartFolder, error)
	DeleteSmartFolder(ctx context.Context, actorID, workspaceID, smartID string) error
	SmartFolders(ctx context.Context, vis rbac.VisibleSet) ([]inventory.SmartFolder, error)
	SmartFolderHosts(ctx context.Context, vis rbac.VisibleSet, smartID string, q inventory.HostQuery) (inventory.HostPage, error)
}

// inventoryHandlers serves hosts and their endpoints.
type inventoryHandlers struct {
	inv Inventory
	// logins creates a host together with its logins; nil refuses them.
	logins Logins
	names  ProfileNamer // nil: settings show no profile names
	// folders and objects redact answers to a folder-scoped member
	// (T10.1); without folders their host reads fail, without objects
	// every jump host is hidden from them.
	folders folderLister
	objects objectAuthorizer
	logger  *slog.Logger
}

func newInventoryHandlers(inv Inventory, logger *slog.Logger) *inventoryHandlers {
	return &inventoryHandlers{inv: inv, logger: logger}
}

func (h *inventoryHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/hosts"
	view, edit := workspace(rbac.PermView), workspace(rbac.PermEdit)
	viewHost, editHost := view.scopedHost("host"), edit.scopedHost("host")
	rt.handle("GET "+base, view.scopedList(), h.with(h.hosts))
	rt.handle("POST "+base, edit.scopedCreate(), h.with(h.createHost))
	rt.handle("POST "+base+"/filter", view.scopedQuery(), h.with(h.filterHosts))
	// Editing several hosts (R0.10): the service checks every host and the
	// destination, as for single changes; a hidden host answers as missing.
	rt.handle("POST "+base+"/bulk/preview", edit.scopedCreate(), h.with(h.bulk(false)))
	rt.handle("POST "+base+"/bulk/apply", edit.scopedCreate(), h.with(h.bulk(true)))
	rt.handle("GET "+base+"/{host}", viewHost, h.with(h.host))
	rt.handle("PATCH "+base+"/{host}", editHost, h.with(h.updateHost))
	rt.handle("DELETE "+base+"/{host}", editHost, h.with(h.deleteHost))
	rt.handle("POST "+base+"/{host}/move", editHost, h.with(h.moveHost))
	rt.handle("POST "+base+"/{host}/duplicate", editHost, h.with(h.duplicateHost))
	rt.handle("GET "+base+"/{host}/settings", viewHost, h.with(h.hostSettings))
	rt.handle("PUT "+base+"/{host}/settings", editHost, h.with(h.setHostSettings))
	rt.handle("PUT "+base+"/{host}/tags", editHost, h.with(h.setHostTags))
	rt.handle("GET /api/workspaces/{workspace}/tags", view.scopedList(), h.with(h.tags))
	rt.handle("GET "+base+"/{host}/endpoints", viewHost, h.with(h.endpoints))
	rt.handle("POST "+base+"/{host}/endpoints", editHost, h.with(h.createEndpoint))
	rt.handle("PATCH "+base+"/{host}/endpoints/{endpoint}", editHost, h.with(h.updateEndpoint))
	rt.handle("DELETE "+base+"/{host}/endpoints/{endpoint}", editHost, h.with(h.deleteEndpoint))
	const smart = "/api/workspaces/{workspace}/smart-folders"
	rt.handle("GET "+smart, view.scopedList(), h.with(h.smartFolders))
	rt.handle("POST "+smart, edit, h.with(h.createSmartFolder))
	rt.handle("PATCH "+smart+"/{smart}", edit, h.with(h.updateSmartFolder))
	rt.handle("DELETE "+smart+"/{smart}", edit, h.with(h.deleteSmartFolder))
	rt.handle("GET "+smart+"/{smart}/hosts", view.scopedList(), h.with(h.smartFolderHosts))
}

// with answers 500 when the server was built without an inventory service
// (tests).
func (h *inventoryHandlers) with(fn http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.inv == nil {
			h.internalError(w, "serving inventory", errors.New("no inventory service configured"))
			return
		}
		fn(w, r)
	}
}

const msgNoHost = "No such host, endpoint or folder."

type hostJSON struct {
	ID       string  `json:"id"`
	FolderID *string `json:"folderId"`
	Name     string  `json:"name"`
	Notes    *string `json:"notes,omitempty"`
	// Icon is the user's choice and DetectedIcon what a connection
	// suggested; names of a fixed list.
	Icon         string        `json:"icon,omitempty"`
	DetectedIcon string        `json:"detectedIcon,omitempty"`
	Environment  *resolvedJSON `json:"environment,omitempty"`
	Tags         *hostTagsJSON `json:"tags,omitempty"`
	// Endpoints is set in the host lists only.
	Endpoints []inventory.EndpointRef `json:"endpoints,omitempty"`
}

// hostTagsJSON are a host's own tags and its inherited default tags with
// their source.
type hostTagsJSON struct {
	Own       []string     `json:"own"`
	Inherited resolvedJSON `json:"inherited"`
}

type tagJSON struct {
	Key   string `json:"key"`
	Value string `json:"value"`
	Hosts int    `json:"hosts"`
}

type endpointJSON struct {
	ID      string `json:"id"`
	HostID  string `json:"hostId"`
	Kind    string `json:"kind"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Driver  string `json:"driver"`
	// ExperimentalLogin: an untried driver may log in to this BMC (R0.13).
	ExperimentalLogin bool `json:"experimentalLogin,omitempty"`
	// Via, Username, Domain and Share are a VNC or RDP endpoint's (R0.11).
	Via      string           `json:"via,omitempty"`
	Username string           `json:"username,omitempty"`
	Domain   string           `json:"domain,omitempty"`
	Share    *inventory.Share `json:"share,omitempty"`
	// Credential names a VNC endpoint's stored password (R0.12).
	Credential           string `json:"credential,omitempty"`
	CredentialUnverified bool   `json:"credentialUnverified,omitempty"`
	// CredentialPath is the path that consent was given for, so that a form
	// can say when it no longer applies.
	CredentialPath string `json:"credentialPath,omitempty"`
	// Former is the pin before the address or port changed (R0.13).
	Former *formerPinJSON `json:"former,omitempty"`
}

type formerPinJSON struct {
	Fingerprint string    `json:"fingerprint"`
	Address     string    `json:"address"`
	Port        int       `json:"port"`
	RemovedAt   time.Time `json:"removedAt"`
}

// toHostJSON returns a host with its notes; the host list leaves them out
// (listHostJSON) to keep the response small.
func toHostJSON(x inventory.Host) hostJSON {
	out := listHostJSON(x)
	notes := x.Notes
	out.Notes = &notes
	return out
}

func listHostJSON(x inventory.Host) hostJSON {
	out := hostJSON{ID: x.ID, Name: x.Name, Icon: x.Icon, DetectedIcon: x.DetectedIcon}
	if x.FolderID != "" {
		f := x.FolderID
		out.FolderID = &f
	}
	return out
}

// listHostViewJSON returns a host of the list with its resolved
// environment and effective tags.
func listHostViewJSON(v inventory.HostView) hostJSON {
	out := listHostJSON(v.Host)
	env := toResolvedJSON(v.Environment)
	inherited := toResolvedJSON(v.Tags.Inherited)
	if inherited.Value == nil {
		inherited.Value = []string{}
	}
	out.Environment, out.Tags = &env, &hostTagsJSON{Own: v.Tags.Own, Inherited: inherited}
	out.Endpoints = v.Endpoints
	return out
}

func toEndpointJSON(e inventory.Endpoint) endpointJSON {
	out := endpointJSON{ID: e.ID, HostID: e.HostID, Kind: e.Kind, Address: e.Address, Port: e.Port,
		Driver: e.Driver, Via: e.Via, Username: e.Username, Domain: e.Domain, Credential: e.Credential,
		CredentialUnverified: e.CredentialUnverified, CredentialPath: e.CredentialPath,
		ExperimentalLogin: e.ExperimentalLogin}
	if e.Former != nil {
		v := formerPinJSON(*e.Former)
		out.Former = &v
	}
	if e.Kind == inventory.KindRDP {
		out.Share = &e.Share
	}
	return out
}

func toEndpointsJSON(eps []inventory.Endpoint) []endpointJSON {
	out := make([]endpointJSON, 0, len(eps))
	for _, e := range eps {
		out = append(out, toEndpointJSON(e))
	}
	return out
}

// hostPath returns the workspace and host IDs of the request, or answers
// 404 for a host ID too long to exist.
func hostPath(w http.ResponseWriter, r *http.Request) (ws, hostID string, ok bool) {
	ws, _ = workspaceFrom(r.Context())
	hostID = r.PathValue("host")
	if hostID == "" || len(hostID) > maxPathID {
		writeError(w, http.StatusNotFound, msgNoHost)
		return "", "", false
	}
	return ws, hostID, true
}

// folderRef reads an optional folder ID from a body: nil or absent is
// none. It answers 404 for a value that cannot be an ID.
func folderRef(w http.ResponseWriter, v *string) (string, bool) {
	if v == nil {
		return "", true
	}
	if *v == "" || len(*v) > maxPathID {
		writeError(w, http.StatusNotFound, msgNoHost)
		return "", false
	}
	return *v, true
}

// maxHostLimit is the longest limit parameter accepted.
const maxHostLimit = 4

// hostQuery reads the folder or unfiled flag, cursor and limit of a host
// list from the query string, or answers 400 or 404.
func hostQuery(w http.ResponseWriter, r *http.Request) (inventory.HostQuery, bool) {
	query := r.URL.Query()
	folder := query.Get("folder")
	if len(folder) > maxPathID {
		writeError(w, http.StatusNotFound, msgNoHost)
		return inventory.HostQuery{}, false
	}
	q := inventory.HostQuery{FolderID: folder, Cursor: query.Get("cursor")}
	if query.Has("unfiled") {
		if query.Get("unfiled") != "true" || folder != "" {
			writeError(w, http.StatusBadRequest, "Give unfiled=true without a folder, or a folder.")
			return inventory.HostQuery{}, false
		}
		q.Unfiled = true
	}
	if v := query.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || len(v) > maxHostLimit || n < 1 || n > inventory.MaxPage {
			writeError(w, http.StatusBadRequest, "The limit must be between 1 and 1000.")
			return inventory.HostQuery{}, false
		}
		q.Limit = n
	}
	return q, true
}

// hosts answers a page of the hosts the caller may list (the request's
// visible set): a folder outside it lists nothing, as a missing one does.
func (h *inventoryHandlers) hosts(w http.ResponseWriter, r *http.Request) {
	q, ok := hostQuery(w, r)
	if !ok {
		return
	}
	page, err := h.inv.Hosts(r.Context(), visibleFrom(r.Context()), q)
	h.writeHostPage(w, r, page, err)
}

// filterHosts answers the page of hosts the caller may list that match an
// unsaved filter, for a preview. It reads only, so it is not audited.
func (h *inventoryHandlers) filterHosts(w http.ResponseWriter, r *http.Request) {
	q, ok := hostQuery(w, r)
	if !ok {
		return
	}
	var body struct {
		Filter json.RawMessage `json:"filter"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	if len(body.Filter) == 0 {
		writeError(w, http.StatusBadRequest, "Give filter: a filter object.")
		return
	}
	f, ok := parseFilter(w, body.Filter)
	if !ok {
		return
	}
	page, err := h.inv.FilterHosts(r.Context(), visibleFrom(r.Context()), f, q)
	h.writeHostPage(w, r, page, err)
}

func (h *inventoryHandlers) writeHostPage(w http.ResponseWriter, r *http.Request, page inventory.HostPage, err error) {
	if errors.Is(err, inventory.ErrInvalidPage) {
		writeError(w, http.StatusBadRequest, "The cursor is not valid. Start again from the first page.")
		return
	}
	if err != nil {
		h.internalError(w, "listing hosts", err)
		return
	}
	rd, err := requestRedactor(r, h.folders, h.objects)
	if err != nil {
		h.internalError(w, "listing hosts", err)
		return
	}
	out := make([]hostJSON, 0, len(page.Hosts))
	for _, x := range page.Hosts {
		j := listHostViewJSON(x)
		rd.hostView(&j)
		out = append(out, j)
	}
	resp := map[string]any{"hosts": out, "next": nil}
	if page.Next != "" {
		resp["next"] = page.Next
	}
	writeJSON(w, http.StatusOK, resp)
}

// maxTagsBodyBytes bounds a PUT of a host's tags: 64 tags of up to 193
// bytes, with room for JSON escapes.
const maxTagsBodyBytes = 64 << 10

func (h *inventoryHandlers) setHostTags(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	var body struct {
		Tags *[]string `json:"tags"`
	}
	if !decodeJSONMax(w, r, &body, maxTagsBodyBytes) {
		return
	}
	if body.Tags == nil {
		writeError(w, http.StatusBadRequest, "Give tags: a list of key:value tags, empty for none.")
		return
	}
	own, err := h.inv.SetHostTags(r.Context(), actor(r), ws, id, *body.Tags)
	if err != nil {
		h.inventoryError(w, "setting host tags", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tags": own})
}

// tags answers the workspace's tags; a folder-scoped member gets only the
// tags of the hosts they may list, counted over those hosts.
func (h *inventoryHandlers) tags(w http.ResponseWriter, r *http.Request) {
	list, err := h.inv.Tags(r.Context(), visibleFrom(r.Context()))
	if err != nil {
		h.internalError(w, "listing tags", err)
		return
	}
	out := make([]tagJSON, 0, len(list))
	for _, t := range list {
		out = append(out, tagJSON{Key: t.Key, Value: t.Value, Hosts: t.Hosts})
	}
	writeJSON(w, http.StatusOK, map[string]any{"tags": out})
}

// maxCreateHostBodyBytes bounds a POST of a host with its endpoints, tags
// and settings (U1): 4 KiB of notes, 8 KiB of settings, 64 tags and 16
// endpoints, with room for JSON escapes.
const maxCreateHostBodyBytes = 64 << 10

// maxCreateHostLoginBytes is that bound with logins (R0.13), which may hold
// private keys.
const maxCreateHostLoginBytes = maxCreateHostBodyBytes + 4*maxCredentialBody

// createdHostJSON is a host created with its endpoints and own tags.
type createdHostJSON struct {
	hostJSON
	Endpoints []endpointJSON `json:"endpoints"`
	Tags      []string       `json:"tags"`
}

// endpointBody is an endpoint in a request body.
type endpointBody struct {
	Kind    string `json:"kind"`
	Address string `json:"address"`
	Port    int    `json:"port"`
	Driver  string `json:"driver"`
	// Via, Username, Domain and Share are for VNC and RDP only.
	Via      string          `json:"via"`
	Username string          `json:"username"`
	Domain   string          `json:"domain"`
	Share    inventory.Share `json:"share"`
	// Credential and CredentialUnverified are a VNC endpoint's.
	Credential           string `json:"credential"`
	CredentialUnverified bool   `json:"credentialUnverified"`
}

func (b endpointBody) newEndpoint() inventory.NewEndpoint {
	return inventory.NewEndpoint{Kind: b.Kind, Address: b.Address, Port: b.Port, Driver: b.Driver,
		Remote: inventory.Remote{Via: b.Via, Username: b.Username, Domain: b.Domain, Share: b.Share,
			Credential: b.Credential, CredentialUnverified: b.CredentialUnverified}}
}

// createHost creates a host. With any of endpoints, tags or settings it
// creates them with the host in one transaction (U1): the same checks and
// events as their own routes, and nothing is created when one part is
// refused. A settings object naming a credential profile needs
// manage_credentials (T45); it is refused, never stripped.
func (h *inventoryHandlers) createHost(w http.ResponseWriter, r *http.Request) {
	ws, _ := workspaceFrom(r.Context())
	var body struct {
		FolderID  *string         `json:"folderId"`
		Name      string          `json:"name"`
		Notes     string          `json:"notes"`
		Endpoints *[]endpointBody `json:"endpoints"`
		Tags      *[]string       `json:"tags"`
		Settings  json.RawMessage `json:"settings"`
		Icon      string          `json:"icon"`
		// AsCopy takes "name (copy)" when the name is taken.
		AsCopy bool `json:"asCopy"`
		// Logins are stored and assigned with the host (R0.13).
		Logins []struct {
			hostLoginBody
			// Endpoint is the index of the VNC endpoint it is for.
			Endpoint int `json:"endpoint"`
		} `json:"logins"`
	}
	if !decodeJSONMax(w, r, &body, maxCreateHostLoginBytes) {
		return
	}
	if len(body.Logins) > maxHostLogins || len(body.Logins) > 0 && h.logins == nil {
		writeError(w, http.StatusBadRequest, "A host can be created with at most 8 logins.")
		return
	}
	logins := make([]login.Setup, 0, len(body.Logins))
	for _, l := range body.Logins {
		if !l.valid() {
			writeError(w, http.StatusBadRequest, msgLoginForm)
			return
		}
		logins = append(logins, login.Setup{Login: l.login(), Kind: credential.Kind(l.Kind), ForFolder: l.ForFolder,
			Endpoint: l.Endpoint})
	}
	folder, ok := folderRef(w, body.FolderID)
	if !ok {
		return
	}
	in := inventory.NewHost{FolderID: folder, Name: body.Name, Notes: body.Notes, Icon: body.Icon}
	if !body.AsCopy && len(logins) == 0 && body.Endpoints == nil && body.Tags == nil && (body.Settings == nil || string(body.Settings) == "null") {
		x, err := h.inv.CreateHost(r.Context(), actor(r), ws, in)
		if err != nil {
			h.inventoryError(w, "creating host", err)
			return
		}
		writeJSON(w, http.StatusCreated, toHostJSON(x))
		return
	}
	setup := inventory.HostSetup{Host: in, AsCopy: body.AsCopy}
	if body.Settings != nil && string(body.Settings) != "null" {
		st, err := org.DecodeSettings(body.Settings)
		if err != nil {
			writeError(w, http.StatusBadRequest, "Send settings as an object with known keys only.")
			return
		}
		setup.Settings = &st
	}
	if body.Tags != nil {
		setup.Tags = *body.Tags
		if setup.Tags == nil {
			setup.Tags = []string{}
		}
	}
	if body.Endpoints != nil {
		for _, e := range *body.Endpoints {
			setup.Endpoints = append(setup.Endpoints, e.newEndpoint())
		}
	}
	var created inventory.CreatedHost
	var err error
	if len(logins) > 0 {
		created, err = h.logins.CreateHost(r.Context(), actor(r), ws, setup, logins)
	} else {
		created, err = h.inv.CreateHostSetup(r.Context(), actor(r), ws, setup)
	}
	if err != nil {
		h.inventoryError(w, "creating host", err)
		return
	}
	writeJSON(w, http.StatusCreated, createdHostJSON{hostJSON: toHostJSON(created.Host),
		Endpoints: toEndpointsJSON(created.Endpoints), Tags: created.Tags})
}

func (h *inventoryHandlers) host(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	x, eps, err := h.inv.Host(r.Context(), ws, id)
	if err != nil {
		h.inventoryError(w, "reading host", err)
		return
	}
	rd, err := requestRedactor(r, h.folders, h.objects)
	if err != nil {
		h.internalError(w, "reading host", err)
		return
	}
	out := listHostViewJSON(x)
	rd.hostView(&out)
	notes := x.Notes
	out.Notes = &notes
	writeJSON(w, http.StatusOK, map[string]any{"host": out, "endpoints": toEndpointsJSON(eps)})
}

func (h *inventoryHandlers) updateHost(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	var body struct {
		Name  *string `json:"name"`
		Notes *string `json:"notes"`
		Icon  *string `json:"icon"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	x, err := h.inv.UpdateHost(r.Context(), actor(r), ws, id, inventory.HostUpdate{Name: body.Name, Notes: body.Notes, Icon: body.Icon})
	if err != nil {
		h.inventoryError(w, "updating host", err)
		return
	}
	writeJSON(w, http.StatusOK, toHostJSON(x))
}

// duplicateHost copies a host in place (R0.10). The request has no body:
// everything comes from the source, which the service reads.
func (h *inventoryHandlers) duplicateHost(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	d, err := h.inv.DuplicateHost(r.Context(), actor(r), ws, id)
	if err != nil {
		h.inventoryError(w, "duplicating host", err)
		return
	}
	writeJSON(w, http.StatusCreated, duplicateHostJSON{
		createdHostJSON: createdHostJSON{hostJSON: toHostJSON(d.Host), Endpoints: toEndpointsJSON(d.Endpoints), Tags: d.Tags},
		SkippedProfiles: d.SkippedProfiles,
		SkippedJumpHost: d.SkippedJumpHost})
}

type duplicateHostJSON struct {
	createdHostJSON
	SkippedProfiles bool `json:"skippedProfiles,omitempty"`
	SkippedJumpHost bool `json:"skippedJumpHost,omitempty"`
}

func (h *inventoryHandlers) moveHost(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	// folderId is required, null for outside any folder, so that a body
	// without it cannot move a host out of its folder by accident.
	var body struct {
		FolderID json.RawMessage `json:"folderId"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	var folder *string
	if len(body.FolderID) == 0 || json.Unmarshal(body.FolderID, &folder) != nil {
		writeError(w, http.StatusBadRequest, "Give folderId: a folder ID, or null for outside any folder.")
		return
	}
	folderID, ok := folderRef(w, folder)
	if !ok {
		return
	}
	x, err := h.inv.MoveHost(r.Context(), actor(r), ws, id, folderID)
	if err != nil {
		h.inventoryError(w, "moving host", err)
		return
	}
	writeJSON(w, http.StatusOK, toHostJSON(x))
}

func (h *inventoryHandlers) deleteHost(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	if err := h.inv.DeleteHost(r.Context(), actor(r), ws, id); err != nil {
		h.inventoryError(w, "deleting host", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// hostSettings answers the host's own overrides and its resolved settings
// with their sources, and the names of the referenced profiles.
func (h *inventoryHandlers) hostSettings(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	own, resolved, err := h.inv.HostSettings(r.Context(), ws, id)
	if err != nil {
		h.inventoryError(w, "reading host settings", err)
		return
	}
	rd, err := requestRedactor(r, h.folders, h.objects)
	if err != nil {
		h.internalError(w, "reading host settings", err)
		return
	}
	out, err := settingsBody(r.Context(), h.names, ws, own, resolved, rd)
	if err != nil {
		h.inventoryError(w, "reading host settings", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// setHostSettings replaces the host's overrides with the body, a settings
// object; an absent key inherits.
func (h *inventoryHandlers) setHostSettings(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	var raw json.RawMessage
	if !decodeJSON(w, r, &raw) {
		return
	}
	st, err := org.DecodeSettings(raw)
	if err != nil {
		writeError(w, http.StatusBadRequest, "Send a settings object with known keys only.")
		return
	}
	if err := h.inv.SetHostSettings(r.Context(), actor(r), ws, id, st); err != nil {
		h.inventoryError(w, "setting host settings", err)
		return
	}
	h.hostSettings(w, r)
}

func (h *inventoryHandlers) endpoints(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	eps, err := h.inv.Endpoints(r.Context(), ws, id)
	if err != nil {
		h.inventoryError(w, "listing endpoints", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"endpoints": toEndpointsJSON(eps)})
}

func (h *inventoryHandlers) createEndpoint(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	var body endpointBody
	if !decodeJSON(w, r, &body) {
		return
	}
	e, err := h.inv.CreateEndpoint(r.Context(), actor(r), ws, id, body.newEndpoint())
	if err != nil {
		h.inventoryError(w, "creating endpoint", err)
		return
	}
	writeJSON(w, http.StatusCreated, toEndpointJSON(e))
}

// endpointPath returns the endpoint ID of the request, or answers 404 for
// one too long to exist.
func endpointPath(w http.ResponseWriter, r *http.Request) (string, bool) {
	v := r.PathValue("endpoint")
	if v == "" || len(v) > maxPathID {
		writeError(w, http.StatusNotFound, msgNoHost)
		return "", false
	}
	return v, true
}

func (h *inventoryHandlers) updateEndpoint(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	eid, ok := endpointPath(w, r)
	if !ok {
		return
	}
	var body struct {
		Address  *string          `json:"address"`
		Port     *int             `json:"port"`
		Driver   *string          `json:"driver"`
		Via      *string          `json:"via"`
		Username *string          `json:"username"`
		Domain   *string          `json:"domain"`
		Share    *inventory.Share `json:"share"`

		Credential           *string `json:"credential"`
		CredentialUnverified *bool   `json:"credentialUnverified"`
		ExperimentalLogin    *bool   `json:"experimentalLogin"`
	}
	if !decodeJSON(w, r, &body) {
		return
	}
	e, err := h.inv.UpdateEndpoint(r.Context(), actor(r), ws, id, eid,
		inventory.EndpointUpdate{Address: body.Address, Port: body.Port, Driver: body.Driver,
			Via: body.Via, Username: body.Username, Domain: body.Domain, Share: body.Share,
			Credential: body.Credential, CredentialUnverified: body.CredentialUnverified,
			ExperimentalLogin: body.ExperimentalLogin})
	if err != nil {
		h.inventoryError(w, "updating endpoint", err)
		return
	}
	writeJSON(w, http.StatusOK, toEndpointJSON(e))
}

func (h *inventoryHandlers) deleteEndpoint(w http.ResponseWriter, r *http.Request) {
	ws, id, ok := hostPath(w, r)
	if !ok {
		return
	}
	eid, ok := endpointPath(w, r)
	if !ok {
		return
	}
	if err := h.inv.DeleteEndpoint(r.Context(), actor(r), ws, id, eid); err != nil {
		h.inventoryError(w, "deleting endpoint", err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// inventoryError answers a refused change with its status and message, and
// anything else with 500.
func (h *inventoryHandlers) inventoryError(w http.ResponseWriter, doing string, err error) {
	if errors.Is(err, inventory.ErrNotAudited) {
		h.logger.Error("writing audit event", "doing", doing, "err", err)
	}
	// A refused part of a host created with its setup (U1) names the part,
	// so the dialog can show the message next to it.
	part, prefix := partOf(err)
	fail := func(status int, msg string) {
		if part == "" {
			writeError(w, status, msg)
			return
		}
		writeJSON(w, status, map[string]string{"error": prefix + msg, "part": part})
	}
	switch {
	case errors.Is(err, inventory.ErrNotFound):
		fail(http.StatusNotFound, msgNoHost)
	case errors.Is(err, inventory.ErrInvalidName):
		fail(http.StatusBadRequest, "Names are 1 to 128 characters, without control characters.")
	case errors.Is(err, inventory.ErrInvalidNotes):
		fail(http.StatusBadRequest, "Notes are at most 4096 bytes of text.")
	case errors.Is(err, inventory.ErrInvalidIcon):
		fail(http.StatusBadRequest, "That icon is not one of the listed ones.")
	case errors.Is(err, inventory.ErrNameTaken):
		fail(http.StatusConflict, "A host with that name already exists in this workspace.")
	case errors.Is(err, inventory.ErrTooManyHosts):
		fail(http.StatusConflict, "This workspace already holds the maximum number of hosts.")
	case errors.Is(err, inventory.ErrTooManyEndpoints):
		fail(http.StatusConflict, "This host already has the maximum number of endpoints.")
	case errors.Is(err, inventory.ErrInUse):
		fail(http.StatusConflict, "This host is the jump host of folders or other hosts. Change those settings first.")
	case errors.Is(err, inventory.ErrInvalidKind):
		fail(http.StatusBadRequest, "The endpoint kind must be ssh, bmc, https, vnc or rdp.")
	case errors.Is(err, inventory.ErrInvalidAddress):
		fail(http.StatusBadRequest, "The address must be an IP address or DNS name, not loopback, link-local or multicast.")
	case errors.Is(err, inventory.ErrInvalidPort):
		fail(http.StatusBadRequest, "The port must be between 1 and 65535.")
	case errors.Is(err, inventory.ErrInvalidTags):
		fail(http.StatusBadRequest, "Tags are at most 64 distinct key:value tags: a key of letters, digits, '.', '_' or '-', and a value of text.")
	case errors.Is(err, inventory.ErrTooManyTags):
		fail(http.StatusConflict, "This workspace already holds the maximum number of tags.")
	case errors.Is(err, inventory.ErrInvalidCredential):
		writeError(w, http.StatusBadRequest, "That credential profile is not a VNC profile of this workspace, or this endpoint takes none.")
	case errors.Is(err, inventory.ErrInvalidVia):
		fail(http.StatusBadRequest, "That connection path, or a VNC or RDP setting, does not fit this kind of endpoint.")
	case errors.Is(err, inventory.ErrInvalidUsername):
		fail(http.StatusBadRequest, "The user name holds characters that are not allowed.")
	case errors.Is(err, inventory.ErrInvalidDomain):
		fail(http.StatusBadRequest, "The domain may hold letters, digits, dots, hyphens and underscores only.")
	case errors.Is(err, inventory.ErrInvalidDriver):
		fail(http.StatusBadRequest, "That driver is not valid for this endpoint kind.")
	case errors.Is(err, inventory.ErrSmartFolderNotFound):
		fail(http.StatusNotFound, msgNoSmartFolder)
	case errors.Is(err, inventory.ErrSmartFolderNameTaken):
		fail(http.StatusConflict, "A smart folder with that name already exists in this workspace.")
	case errors.Is(err, inventory.ErrTooManySmartFolders):
		fail(http.StatusConflict, "This workspace already holds the maximum number of smart folders.")
	case errors.Is(err, inventory.ErrInvalidFilter):
		fail(http.StatusBadRequest, "The filter is not valid.")
	case errors.Is(err, org.ErrInvalidSettings):
		fail(http.StatusBadRequest, "A setting is not valid: "+settingKey(err)+".")
	case errors.Is(err, org.ErrUnknownRef):
		fail(http.StatusBadRequest, "No such credential profile or jump host of the right kind in this workspace: "+settingKey(err)+".")
	case errors.Is(err, org.ErrProfileAssignment):
		fail(http.StatusForbidden, msgProfileAssignment)
	case errors.Is(err, org.ErrFolderPermission):
		fail(http.StatusForbidden, msgFolderPermission)
	case errors.Is(err, org.ErrJumpHostPermission):
		fail(http.StatusForbidden, msgJumpHostPermission)
	case errors.Is(err, inventory.ErrInvalidLogin), errors.Is(err, login.ErrInvalid):
		fail(http.StatusBadRequest, "This login does not fit here: a VNC login needs its endpoint, and a folder login a host in a folder.")
	default:
		if status, msg, ok := credentialRefusal(err); ok {
			fail(status, msg)
			return
		}
		h.internalError(w, doing, err)
	}
}

// partOf returns the refused part of a host setup ("settings", "tags",
// "endpoints" or "endpoints[i]") and the message prefix for it; "" for
// other errors.
func partOf(err error) (part, prefix string) {
	pe, ok := errors.AsType[*inventory.PartError](err)
	if !ok {
		return "", ""
	}
	switch {
	case pe.Part == "settings":
		return pe.Part, "Settings: "
	case pe.Part == "tags":
		return pe.Part, "Tags: "
	case strings.HasPrefix(pe.Part, "logins["):
		return pe.Part, "Login: "
	case strings.HasPrefix(pe.Part, "endpoints["):
		n, convErr := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(pe.Part, "endpoints["), "]"))
		if convErr == nil {
			return pe.Part, "Endpoint " + strconv.Itoa(n+1) + ": "
		}
	}
	return pe.Part, "Endpoints: "
}

func (h *inventoryHandlers) internalError(w http.ResponseWriter, doing string, err error) {
	h.logger.Error(doing, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}
