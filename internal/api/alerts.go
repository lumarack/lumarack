package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/lumarack/lumarack/internal/core/alerts"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/notify"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// Alerts checks chosen hosts by itself and knows how they are (R0.17, T202,
// T206). The service checks the rights again and audits.
type Alerts interface {
	Overview(ctx context.Context, actorID, workspaceID string, vis rbac.VisibleSet) (alerts.Overview, error)
	Settings(ctx context.Context, actorID, workspaceID string) (alerts.View, error)
	Save(ctx context.Context, actorID, workspaceID string, c alerts.Change) error
	Choose(ctx context.Context, actorID, workspaceID string, hosts, folders []string, add bool) error
	Retry(ctx context.Context, actorID, workspaceID, hostID string) error
	History(ctx context.Context, actorID, workspaceID string) ([]alerts.Problem, error)
}

// Channels are where messages go (R0.17, T204, T205).
type Channels interface {
	Channels(ctx context.Context, actorID, workspaceID string) ([]notify.Channel, error)
	Save(ctx context.Context, actorID, workspaceID, channelID string, ch notify.Change) (notify.Channel, error)
	Delete(ctx context.Context, actorID, workspaceID, channelID string) error
	Test(ctx context.Context, actorID, workspaceID, channelID string) error
}

type alertHandlers struct {
	alerts   Alerts
	channels Channels
	logger   *slog.Logger
}

func (h *alertHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}"
	manage := workspace(rbac.PermManageWorkspace)
	rt.handle("GET "+base+"/overview", workspace(rbac.PermView).scopedList(), h.with(h.overview))
	rt.handle("GET "+base+"/alerts", manage, h.with(h.settings))
	rt.handle("PUT "+base+"/alerts", manage, h.with(h.save))
	rt.handle("POST "+base+"/alerts/targets", manage, h.with(h.choose))
	rt.handle("GET "+base+"/alerts/problems", manage, h.with(h.history))
	rt.handle("POST "+base+"/alerts/hosts/{host}/retry", manage, h.with(h.retry))
	rt.handle("GET "+base+"/channels", manage, h.with(h.list))
	rt.handle("POST "+base+"/channels", manage, h.with(h.saveChannel))
	rt.handle("PUT "+base+"/channels/{channel}", manage, h.with(h.saveChannel))
	rt.handle("DELETE "+base+"/channels/{channel}", manage, h.with(h.deleteChannel))
	rt.handle("POST "+base+"/channels/{channel}/test", manage, h.with(h.test))
}

func (h *alertHandlers) with(fn func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.alerts == nil || h.channels == nil {
			h.fail(w, errors.New("no alerts configured"))
			return
		}
		for _, name := range []string{"host", "channel"} {
			if len(r.PathValue(name)) > maxPathID {
				h.fail(w, alerts.ErrNotFound)
				return
			}
		}
		ws, _ := workspaceFrom(r.Context())
		fn(w, r, ws)
	}
}

func (h *alertHandlers) fail(w http.ResponseWriter, err error) {
	for _, c := range []struct {
		err       error
		status    int
		code, msg string
	}{
		{rbac.ErrForbidden, http.StatusForbidden, "forbidden", "You do not have permission to do this."},
		{rbac.ErrNotMember, http.StatusForbidden, "forbidden", "You do not have permission to do this."},
		{alerts.ErrInvalid, http.StatusBadRequest, "invalid", "These settings are not valid."},
		{alerts.ErrNotFound, http.StatusNotFound, "not_found", "No such host or folder, or it is not checked."},
		{notify.ErrNotFound, http.StatusNotFound, "not_found", "No such channel."},
		{notify.ErrInvalid, http.StatusBadRequest, "invalid", "Check the fields: a webhook needs an https address, an email channel a server, a sender, at least one recipient, and a password where there is a user name."},
		{notify.ErrNameTaken, http.StatusConflict, "name_taken", "Another channel has this name."},
		{notify.ErrTooMany, http.StatusConflict, "too_many", "This workspace has the maximum number of channels."},
		{notify.ErrNeedsKey, http.StatusConflict, "needs_secret", "The server or its settings changed. Enter the password or the address again."},
		{notify.ErrLimited, http.StatusTooManyRequests, "limited", "Too many tests in a short time. Wait a minute."},
		{netguard.ErrPrivate, http.StatusConflict, "internal_address", "This is an address inside your own network. If that is right, tick that the server is internal."},
		{netguard.ErrDenied, http.StatusConflict, "denied_address", "This address is not allowed: it is Lumarack itself, or one that no message goes to."},
		{vault.ErrSealed, http.StatusServiceUnavailable, "sealed", "The vault is sealed."},
	} {
		if errors.Is(err, c.err) {
			writeErrorCode(w, c.status, c.code, c.msg)
			return
		}
	}
	h.logger.Error("serving alerts", "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong on the server. Check the server log.")
}

func (h *alertHandlers) done(w http.ResponseWriter, err error) {
	if err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type findingJSON struct {
	Kind   string `json:"kind"`
	State  string `json:"state"`
	Detail string `json:"detail"`
}

type problemJSON struct {
	Kind      string `json:"kind"`
	Detail    string `json:"detail"`
	Since     string `json:"since"`
	Until     string `json:"until"`
	HostID    string `json:"hostId,omitempty"`
	HostName  string `json:"hostName,omitempty"`
	EndReason string `json:"endReason,omitempty"`
}

func toProblems(list []alerts.Problem) []problemJSON {
	out := make([]problemJSON, 0, len(list))
	for _, p := range list {
		out = append(out, problemJSON{string(p.Kind), p.Detail, stamp(p.Started), stamp(p.Ended), p.HostID, p.HostName, p.EndReason})
	}
	return out
}

type overviewHostJSON struct {
	ID            string        `json:"id"`
	Name          string        `json:"name"`
	FolderID      string        `json:"folderId"`
	Environment   string        `json:"environment"`
	EndpointID    string        `json:"endpointId"`
	Chosen        bool          `json:"chosen"`
	Checked       string        `json:"checked"`
	Seen          string        `json:"seen"`
	Stale         bool          `json:"stale"`
	Reason        string        `json:"reason"`
	Findings      []findingJSON `json:"findings"`
	Problems      []problemJSON `json:"problems"`
	Hardware      string        `json:"hardware"`
	HardwareAt    string        `json:"hardwareAt"`
	HardwareStale bool          `json:"hardwareStale"`
}

func (h *alertHandlers) overview(w http.ResponseWriter, r *http.Request, ws string) {
	o, err := h.alerts.Overview(r.Context(), actor(r), ws, visibleFrom(r.Context()))
	if err != nil {
		h.fail(w, err)
		return
	}
	hosts := make([]overviewHostJSON, 0, len(o.Hosts))
	for _, x := range o.Hosts {
		j := overviewHostJSON{ID: x.ID, Name: x.Name, FolderID: x.FolderID, Environment: x.Environment, EndpointID: x.EndpointID, Chosen: x.Chosen,
			Checked: stamp(x.Checked), Seen: stamp(x.Seen), Stale: x.Stale, Reason: x.Reason, Findings: []findingJSON{}, Problems: toProblems(x.Problems),
			Hardware: x.Hardware, HardwareAt: stamp(x.HardwareAt), HardwareStale: x.HardwareStale}
		for _, k := range alerts.Kinds() {
			if f, ok := x.Findings[k]; ok {
				j.Findings = append(j.Findings, findingJSON{string(k), string(f.State), f.Detail})
			}
		}
		for i := range j.Problems { // the row names the host
			j.Problems[i].HostID, j.Problems[i].HostName = "", ""
		}
		hosts = append(hosts, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": hosts, "more": o.More, "enabled": o.Enabled, "pausedReason": o.PausedReason,
		"pausedSince": stamp(o.PausedSince), "lastRound": stamp(o.LastRound), "now": stamp(o.Now)})
}

type alertSettingsJSON struct {
	Enabled   bool                        `json:"enabled"`
	Rules     map[alerts.Kind]alerts.Rule `json:"rules"`
	QuietFrom int                         `json:"quietFrom"`
	QuietTo   int                         `json:"quietTo"`
	Zone      string                      `json:"zone"`
}

func (h *alertHandlers) settings(w http.ResponseWriter, r *http.Request, ws string) {
	v, err := h.alerts.Settings(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	type target struct {
		HostID   string `json:"hostId"`
		FolderID string `json:"folderId"`
		Name     string `json:"name"`
	}
	list := make([]target, 0, len(v.Targets))
	for _, t := range v.Targets {
		list = append(list, target(t))
	}
	writeJSON(w, http.StatusOK, map[string]any{"enabled": v.Enabled, "rules": v.Rules, "quietFrom": v.QuietFrom, "quietTo": v.QuietTo, "zone": v.Zone,
		"owner": v.OwnerName, "ownerIsYou": v.OwnerID == actor(r), "pausedReason": v.PausedReason, "pausedSince": stamp(v.PausedSince),
		"lastRound": stamp(v.LastRound), "targets": list, "hosts": v.Hosts, "limit": v.Limit, "everySeconds": int(alerts.Interval / time.Second)})
}

func (h *alertHandlers) save(w http.ResponseWriter, r *http.Request, ws string) {
	var in alertSettingsJSON
	if !decodeJSONMax(w, r, &in, 16<<10) {
		return
	}
	h.done(w, h.alerts.Save(r.Context(), actor(r), ws, alerts.Change{Enabled: in.Enabled, Rules: in.Rules, QuietFrom: in.QuietFrom, QuietTo: in.QuietTo,
		Zone: in.Zone}))
}

func (h *alertHandlers) choose(w http.ResponseWriter, r *http.Request, ws string) {
	var in struct {
		Hosts   []string `json:"hosts"`
		Folders []string `json:"folders"`
		Add     bool     `json:"add"`
	}
	if !decodeJSONMax(w, r, &in, 128<<10) {
		return
	}
	h.done(w, h.alerts.Choose(r.Context(), actor(r), ws, in.Hosts, in.Folders, in.Add))
}

func (h *alertHandlers) retry(w http.ResponseWriter, r *http.Request, ws string) {
	h.done(w, h.alerts.Retry(r.Context(), actor(r), ws, r.PathValue("host")))
}

func (h *alertHandlers) history(w http.ResponseWriter, r *http.Request, ws string) {
	list, err := h.alerts.History(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"problems": toProblems(list)})
}

type mailJSON struct {
	Host     string   `json:"host"`
	Port     int      `json:"port"`
	Implicit bool     `json:"implicit"`
	Username string   `json:"username"`
	From     string   `json:"from"`
	To       []string `json:"to"`
}

type channelJSON struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Kind        string   `json:"kind"`
	Enabled     bool     `json:"enabled"`
	Mail        mailJSON `json:"mail"`
	Server      string   `json:"server"`
	Internal    bool     `json:"internal"`
	CA          string   `json:"ca"`
	HasSecret   bool     `json:"hasSecret"`
	LastOK      string   `json:"lastOk"`
	LastError   string   `json:"lastError"`
	LastErrorAt string   `json:"lastErrorAt"`
}

func toChannel(c notify.Channel) channelJSON {
	j := channelJSON{ID: c.ID, Name: c.Name, Kind: string(c.Kind), Enabled: c.Enabled, Mail: mailJSON(c.Mail), Server: c.Server, Internal: c.Internal,
		CA: c.CA, HasSecret: c.HasSecret, LastOK: stamp(c.LastOK), LastError: c.LastError, LastErrorAt: stamp(c.LastErrorAt)}
	j.Mail.To = append([]string{}, c.Mail.To...)
	return j
}

func (h *alertHandlers) list(w http.ResponseWriter, r *http.Request, ws string) {
	list, err := h.channels.Channels(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]channelJSON, 0, len(list))
	for _, c := range list {
		out = append(out, toChannel(c))
	}
	writeJSON(w, http.StatusOK, map[string]any{"channels": out})
}

// channelBody is a channel to save. secret is a mail server's password or a
// webhook's address, null to keep the one there is. It is never logged or
// echoed.
type channelBody struct {
	Name     string   `json:"name"`
	Kind     string   `json:"kind"`
	Enabled  bool     `json:"enabled"`
	Mail     mailJSON `json:"mail"`
	Internal bool     `json:"internal"`
	CA       string   `json:"ca"`
	Secret   *string  `json:"secret"`
}

func (channelBody) String() string { return "api.channelBody{" + redacted + "}" }

// GoString implements fmt.GoStringer for %#v.
func (b channelBody) GoString() string { return b.String() }

// LogValue implements slog.LogValuer.
func (b channelBody) LogValue() slog.Value { return slog.StringValue(b.String()) }

// MarshalJSON encodes the redacted form.
func (b channelBody) MarshalJSON() ([]byte, error) { return []byte(`"` + redacted + `"`), nil }

func (h *alertHandlers) saveChannel(w http.ResponseWriter, r *http.Request, ws string) {
	var in channelBody
	if !decodeJSONMax(w, r, &in, 128<<10) {
		return
	}
	ch := notify.Change{Name: in.Name, Kind: notify.Kind(in.Kind), Enabled: in.Enabled, Mail: notify.Mail(in.Mail), Internal: in.Internal, CA: in.CA}
	if in.Secret != nil {
		ch.Secret = append([]byte{}, *in.Secret...)
		defer clear(ch.Secret)
	}
	c, err := h.channels.Save(r.Context(), actor(r), ws, r.PathValue("channel"), ch)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toChannel(c))
}

func (h *alertHandlers) deleteChannel(w http.ResponseWriter, r *http.Request, ws string) {
	h.done(w, h.channels.Delete(r.Context(), actor(r), ws, r.PathValue("channel")))
}

// test answers how the message went. What went wrong is a word of notify.Code,
// never the server's.
func (h *alertHandlers) test(w http.ResponseWriter, r *http.Request, ws string) {
	err := h.channels.Test(r.Context(), actor(r), ws, r.PathValue("channel"))
	code := notify.Code(err)
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "error": ""})
	case code == "forbidden", code == "not_found", code == "limited", code == "internal", code == "sealed":
		h.fail(w, err)
	default:
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "error": code})
	}
}
