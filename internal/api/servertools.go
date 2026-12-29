package api

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/servertools"
	"github.com/lumarack/lumarack/internal/core/servertools/cron"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// ServerTools shows and changes what runs on a host (R0.15, T184 to T188).
// The service checks the policy and the rights again and audits.
type ServerTools interface {
	Policy(ctx context.Context, workspaceID string) (servertools.Mode, error)
	SetPolicy(ctx context.Context, actorID, workspaceID string, m servertools.Mode) error
	Overview(ctx context.Context, who servertools.Caller) (servertools.Overview, error)
	Containers(ctx context.Context, who servertools.Caller) ([]servertools.Container, bool, error)
	ContainerLogs(ctx context.Context, who servertools.Caller, q servertools.ContainerLogQuery) (servertools.Log, error)
	ChangeContainer(ctx context.Context, who servertools.Caller, id, name, action string, c servertools.Confirm) error
	Units(ctx context.Context, who servertools.Caller) ([]servertools.Unit, error)
	Unit(ctx context.Context, who servertools.Caller, name string) (servertools.UnitStatus, error)
	ChangeUnit(ctx context.Context, who servertools.Caller, name, action string, c servertools.Confirm) error
	Journal(ctx context.Context, who servertools.Caller, q servertools.JournalQuery) (servertools.Log, error)
	Crontab(ctx context.Context, who servertools.Caller) (servertools.Crontab, error)
	CheckJob(ctx context.Context, who servertools.Caller, line string) (servertools.JobLine, error)
	EditCrontab(ctx context.Context, who servertools.Caller, hash string, e cron.Edit, c servertools.Confirm) (servertools.Crontab, error)
	UndoCrontab(ctx context.Context, who servertools.Caller, hash, previousHash string, c servertools.Confirm) (servertools.Crontab, error)
	SystemCron(ctx context.Context, who servertools.Caller) (servertools.SystemCron, error)
	Vitals(ctx context.Context, who servertools.Caller) (servertools.Vitals, error)
	LogFiles(ctx context.Context, who servertools.Caller) (servertools.LogFiles, error)
	LogFile(ctx context.Context, who servertools.Caller, q servertools.LogFileQuery) (servertools.Log, error)
	Updates(ctx context.Context, who servertools.Caller, fresh bool) (servertools.Updates, error)
	Security(ctx context.Context, who servertools.Caller) (servertools.SecurityReport, error)
	PlanUpdates(ctx context.Context, who servertools.Caller, list []servertools.Choice) (servertools.Plan, error)
	RefreshUpdates(ctx context.Context, who servertools.Caller, c servertools.Confirm) error
	InstallUpdates(ctx context.Context, who servertools.Caller, list []servertools.Choice, hash string, removals bool, c servertools.Confirm) error
	PowerHost(ctx context.Context, who servertools.Caller, off bool, c servertools.Confirm) error
	TurnOnSudo(ctx context.Context, who servertools.Caller, password []byte, valid func(context.Context) bool) (time.Time, error)
	TurnOffSudo(who servertools.Caller, left bool)
	SudoWait(who servertools.Caller) time.Duration
	SudoHosts(ctx context.Context, actorID, workspaceID string) ([]servertools.SudoHost, error)
	AllowSudo(ctx context.Context, actorID, workspaceID, hostID string, allow bool) error
	CloseSession(session string)
	EndSession(session string)
}

const (
	// toolRequestsPerUser bounds one user's requests: following a log asks
	// every 3 seconds, in a few panels at once.
	toolRequestsPerUser = 240
	toolRequestWindow   = time.Minute
	maxToolBody         = 16 << 10
)

type serverToolHandlers struct {
	s      ServerTools
	logger *slog.Logger
	rate   *limiter
}

func newServerToolHandlers(s ServerTools, logger *slog.Logger, now func() time.Time) *serverToolHandlers {
	return &serverToolHandlers{s: s, logger: logger, rate: newLimiter(toolRequestsPerUser, toolRequestWindow, limiterKeys, now)}
}

func (h *serverToolHandlers) register(rt *router) {
	rt.handle("GET /api/workspaces/{workspace}/server-tools-policy", workspace(rbac.PermView).scopedOwn(), h.policy)
	rt.handle("PUT /api/workspaces/{workspace}/server-tools-policy", workspace(rbac.PermManageWorkspace), h.setPolicy)
	// Reads are POSTs too: they open a connection and are audited, so they
	// carry the CSRF check and are never prefetched or cached.
	const base = "/api/workspaces/{workspace}/hosts/{host}/endpoints/{endpoint}/tools"
	view := workspace(rbac.PermViewServerTools).scopedHost("host")
	change := workspace(rbac.PermChangeServerTools).scopedHost("host")
	rt.handle("POST "+base, view, h.on(h.overview))
	rt.handle("POST "+base+"/containers", view, h.on(h.containers))
	rt.handle("POST "+base+"/containers/logs", view, h.on(h.containerLogs))
	rt.handle("POST "+base+"/containers/change", change, h.on(h.changeContainer))
	rt.handle("POST "+base+"/services", view, h.on(h.units))
	rt.handle("POST "+base+"/services/status", view, h.on(h.unit))
	rt.handle("POST "+base+"/services/change", change, h.on(h.changeUnit))
	rt.handle("POST "+base+"/journal", view, h.on(h.journal))
	rt.handle("POST "+base+"/cron", view, h.on(h.crontab))
	rt.handle("POST "+base+"/cron/check", view, h.on(h.checkJob))
	rt.handle("POST "+base+"/cron/edit", change, h.on(h.editCrontab))
	rt.handle("POST "+base+"/cron/undo", change, h.on(h.undoCrontab))
	rt.handle("POST "+base+"/cron/system", view, h.on(h.systemCron))
	rt.handle("POST "+base+"/vitals", view, h.on(h.vitals))
	rt.handle("POST "+base+"/files", view, h.on(h.logFiles))
	rt.handle("POST "+base+"/files/read", view, h.on(h.logFile))
	rt.handle("POST "+base+"/security", view, h.on(h.security))
	rt.handle("POST "+base+"/updates", view, h.on(h.updates))
	rt.handle("POST "+base+"/updates/plan", view, h.on(h.planUpdates))
	rt.handle("POST "+base+"/updates/refresh", change, h.on(h.refreshUpdates))
	rt.handle("POST "+base+"/updates/install", change, h.on(h.installUpdates))
	rt.handle("POST "+base+"/restart", change, h.on(h.power(false)))
	rt.handle("POST "+base+"/shut-down", change, h.on(h.power(true)))
	sudo := workspace(rbac.PermUseSudo).scopedHost("host")
	rt.handle("POST "+base+"/sudo", sudo, h.on(h.turnOnSudo))
	// Forgetting a password needs no more than the right to see the tools.
	rt.handle("POST "+base+"/sudo/off", view, h.on(h.turnOffSudo))
	rt.handle("GET /api/workspaces/{workspace}/sudo-hosts", workspace(rbac.PermManageWorkspace), h.sudoHosts)
	rt.handle("PUT /api/workspaces/{workspace}/sudo-hosts/{host}", workspace(rbac.PermManageWorkspace), h.allowSudo(true))
	rt.handle("DELETE /api/workspaces/{workspace}/sudo-hosts/{host}", workspace(rbac.PermManageWorkspace), h.allowSudo(false))
}

// on names the caller and host for fn, under the user's request limit. No
// answer may be kept by a cache.
func (h *serverToolHandlers) on(fn func(http.ResponseWriter, *http.Request, servertools.Caller)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.s == nil {
			h.fail(w, errors.New("no server tools configured"))
			return
		}
		ws, _ := workspaceFrom(r.Context())
		live, _ := liveFrom(r.Context())
		who := servertools.Caller{Session: live.key, UserID: actor(r), WorkspaceID: ws, HostID: r.PathValue("host"),
			EndpointID: r.PathValue("endpoint")}
		if len(who.HostID) > maxPathID || len(who.EndpointID) > maxPathID || who.EndpointID == "" {
			h.fail(w, sshx.ErrNotFound)
			return
		}
		// Forgetting a password is never refused.
		if ok, wait := h.rate.take(who.UserID); !ok && !strings.HasSuffix(r.URL.Path, "/tools/sudo/off") {
			tooMany(w, wait)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		fn(w, r, who)
	}
}

type toolPolicyJSON struct {
	Mode string `json:"mode"`
}

func (h *serverToolHandlers) policy(w http.ResponseWriter, r *http.Request) {
	if h.s == nil {
		h.fail(w, errors.New("no server tools configured"))
		return
	}
	ws, _ := workspaceFrom(r.Context())
	m, err := h.s.Policy(r.Context(), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toolPolicyJSON{string(m)})
}

func (h *serverToolHandlers) setPolicy(w http.ResponseWriter, r *http.Request) {
	if h.s == nil {
		h.fail(w, errors.New("no server tools configured"))
		return
	}
	var in toolPolicyJSON
	if !decodeJSONMax(w, r, &in, 1<<10) {
		return
	}
	ws, _ := workspaceFrom(r.Context())
	if err := h.s.SetPolicy(r.Context(), actor(r), ws, servertools.Mode(in.Mode)); err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, in)
}

type toolOverviewJSON struct {
	Policy    string `json:"policy"`
	MayChange bool   `json:"mayChange"`
	Linux     bool   `json:"linux"`
	User      string `json:"user"`
	Root      string `json:"root"`
	Docker    struct {
		State    string `json:"state"`
		Version  string `json:"version"`
		Podman   bool   `json:"podman"`
		Rootless bool   `json:"rootless"`
	} `json:"docker"`
	Systemd struct {
		Available bool   `json:"available"`
		Version   string `json:"version"`
		Journal   string `json:"journal"`
	} `json:"systemd"`
	Cron struct {
		Available bool `json:"available"`
		Installed bool `json:"installed"`
	} `json:"cron"`
	Zone        string `json:"zone"`
	ZoneFixed   bool   `json:"zoneFixed"`
	Now         string `json:"now"`
	SkewSeconds int64  `json:"skewSeconds"`
	System      string `json:"system"`
	Kernel      string `json:"kernel"`
	Packages    string `json:"packages"`
	Sudo        struct {
		// Seconds until the password is forgotten; 0 while sudo is off.
		Seconds     int64  `json:"seconds"`
		Blocked     string `json:"blocked"`
		WaitSeconds int64  `json:"waitSeconds"`
		MayAllow    bool   `json:"mayAllow"`
	} `json:"sudo"`
}

func (h *serverToolHandlers) overview(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	o, err := h.s.Overview(r.Context(), who)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := toolOverviewJSON{Policy: string(o.Policy), MayChange: o.MayChange, Linux: o.Linux, User: o.User, Root: string(o.Root),
		Zone: o.Zone, ZoneFixed: o.ZoneFixed, Now: o.Now.Format(time.RFC3339), SkewSeconds: int64(o.ClockSkew / time.Second)}
	out.Docker.State, out.Docker.Version, out.Docker.Podman, out.Docker.Rootless = string(o.Docker), o.DockerVersion, o.Podman, o.Rootless
	out.Systemd.Available, out.Systemd.Version, out.Systemd.Journal = o.Systemd, o.SystemdVersion, string(o.Journal)
	out.Cron.Available, out.Cron.Installed = o.Crontab, o.CronRuns
	out.System, out.Kernel, out.Packages = o.System, o.Kernel, o.Packages
	out.Sudo.Seconds, out.Sudo.Blocked, out.Sudo.WaitSeconds, out.Sudo.MayAllow = seconds(o.Sudo.Left), o.Sudo.Blocked,
		seconds(o.Sudo.Wait), o.Sudo.MayAllow
	writeJSON(w, http.StatusOK, out)
}

type containerJSON struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Image   string `json:"image"`
	State   string `json:"state"`
	Status  string `json:"status"`
	Ports   string `json:"ports"`
	Created string `json:"created"`
	Project string `json:"project"`
}

func (h *serverToolHandlers) containers(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	list, more, err := h.s.Containers(r.Context(), who)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]containerJSON, 0, len(list))
	for _, c := range list {
		out = append(out, containerJSON{c.ID, c.Name, c.Image, c.State, c.Status, c.Ports, c.Created, c.Project})
	}
	writeJSON(w, http.StatusOK, map[string]any{"containers": out, "more": more})
}

type logLineJSON struct {
	Time     string `json:"time"`
	Source   string `json:"source,omitempty"`
	Text     string `json:"text"`
	Priority int    `json:"priority"`
}

func writeLog(w http.ResponseWriter, l servertools.Log) {
	out := make([]logLineJSON, 0, len(l.Lines))
	for _, x := range l.Lines {
		j := logLineJSON{Source: x.Source, Text: x.Text, Priority: x.Priority}
		if !x.Time.IsZero() {
			j.Time = x.Time.UTC().Format(time.RFC3339Nano)
		}
		out = append(out, j)
	}
	writeJSON(w, http.StatusOK, map[string]any{"lines": out, "cut": l.Cut, "next": l.Next})
}

func (h *serverToolHandlers) containerLogs(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		ID     string `json:"id"`
		Lines  int    `json:"lines"`
		After  string `json:"after"`
		Search string `json:"search"`
	}
	if !decodeJSONMax(w, r, &in, maxToolBody) {
		return
	}
	l, err := h.s.ContainerLogs(r.Context(), who, servertools.ContainerLogQuery(in))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeLog(w, l)
}

// toolConfirmJSON is what the user confirmed: the host's name typed on a prod
// host, and that the change can cut the connection.
type toolConfirmJSON struct {
	Host     string `json:"host"`
	Critical bool   `json:"critical"`
}

func (c toolConfirmJSON) confirm() servertools.Confirm { return servertools.Confirm(c) }

func (h *serverToolHandlers) done(w http.ResponseWriter, err error) {
	if err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *serverToolHandlers) changeContainer(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		ID      string          `json:"id"`
		Name    string          `json:"name"`
		Action  string          `json:"action"`
		Confirm toolConfirmJSON `json:"confirm"`
	}
	if !decodeJSONMax(w, r, &in, maxToolBody) {
		return
	}
	h.done(w, h.s.ChangeContainer(r.Context(), who, in.ID, in.Name, in.Action, in.Confirm.confirm()))
}

type unitJSON struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Load        string `json:"load"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Enabled     string `json:"enabled"`
}

func (h *serverToolHandlers) units(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	list, err := h.s.Units(r.Context(), who)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := make([]unitJSON, 0, len(list))
	for _, u := range list {
		out = append(out, unitJSON(u))
	}
	writeJSON(w, http.StatusOK, map[string]any{"services": out})
}

type unitStatusJSON struct {
	unitJSON
	Names       []string `json:"names"`
	Since       string   `json:"since"`
	File        string   `json:"file"`
	Result      string   `json:"result"`
	PID         int64    `json:"pid"`
	Tasks       int64    `json:"tasks"`
	Restarts    int64    `json:"restarts"`
	Exit        int64    `json:"exit"`
	Memory      int64    `json:"memory"`
	TriggeredBy string   `json:"triggeredBy"`
	Critical    string   `json:"critical"`
}

func (h *serverToolHandlers) unit(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Name string `json:"name"`
	}
	if !decodeJSONMax(w, r, &in, maxToolBody) {
		return
	}
	u, err := h.s.Unit(r.Context(), who, in.Name)
	if err != nil {
		h.fail(w, err)
		return
	}
	names := u.Names
	if names == nil {
		names = []string{}
	}
	writeJSON(w, http.StatusOK, unitStatusJSON{unitJSON(u.Unit), names, u.Since, u.File, u.Result, u.PID, u.Tasks, u.Restarts,
		u.Exit, u.Memory, u.TriggeredBy, u.Critical})
}

func (h *serverToolHandlers) changeUnit(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Name    string          `json:"name"`
		Action  string          `json:"action"`
		Confirm toolConfirmJSON `json:"confirm"`
	}
	if !decodeJSONMax(w, r, &in, maxToolBody) {
		return
	}
	h.done(w, h.s.ChangeUnit(r.Context(), who, in.Name, in.Action, in.Confirm.confirm()))
}

func (h *serverToolHandlers) journal(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Source   string     `json:"source"`
		Unit     string     `json:"unit"`
		Since    *time.Time `json:"since"`
		Until    *time.Time `json:"until"`
		Priority int        `json:"priority"`
		Lines    int        `json:"lines"`
		After    string     `json:"after"`
		Search   string     `json:"search"`
	}
	if !decodeJSONMax(w, r, &in, maxToolBody) {
		return
	}
	q := servertools.JournalQuery{Source: in.Source, Unit: in.Unit, Priority: in.Priority, Lines: in.Lines, After: in.After, Search: in.Search}
	if in.Since != nil {
		q.Since = *in.Since
	}
	if in.Until != nil {
		q.Until = *in.Until
	}
	l, err := h.s.Journal(r.Context(), who, q)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeLog(w, l)
}

type jobRunJSON struct {
	At   string `json:"at"`
	Zone string `json:"zone"`
	Note string `json:"note,omitempty"`
}

type warningJSON struct {
	Code  string `json:"code"`
	Level string `json:"level"`
	Text  string `json:"text"`
}

type jobLineJSON struct {
	Index    int           `json:"index"`
	Kind     string        `json:"kind"`
	Raw      string        `json:"raw"`
	Text     string        `json:"text"`
	Spec     string        `json:"spec,omitempty"`
	User     string        `json:"user,omitempty"`
	Command  string        `json:"command,omitempty"`
	Input    string        `json:"input,omitempty"`
	Words    string        `json:"words,omitempty"`
	Runs     []jobRunJSON  `json:"runs"`
	Warnings []warningJSON `json:"warnings"`
	Problem  string        `json:"problem,omitempty"`
	Name     string        `json:"name,omitempty"`
	Last     *lastRunJSON  `json:"last,omitempty"`
}

type lastRunJSON struct {
	State string `json:"state"`
	At    string `json:"at"`
	Exit  int64  `json:"exit"`
	Since string `json:"since"`
}

func toJobLine(l servertools.JobLine) jobLineJSON {
	out := jobLineJSON{Index: l.Index, Kind: string(l.Kind), Raw: l.Raw, Text: l.Text, Spec: l.Spec, User: l.User,
		Command: l.Command, Input: l.Input, Words: l.Words, Problem: l.Problem, Name: l.Name, Runs: []jobRunJSON{}, Warnings: []warningJSON{}}
	for _, r := range l.Runs {
		out.Runs = append(out.Runs, jobRunJSON{r.At.Format(time.RFC3339), r.Zone, r.Note})
	}
	for _, w := range l.Warnings {
		out.Warnings = append(out.Warnings, warningJSON(w))
	}
	if l.Last != nil {
		out.Last = &lastRunJSON{string(l.Last.State), stamp(l.Last.At), l.Last.Exit, stamp(l.Last.Since)}
	}
	return out
}

func toJobLines(ls []servertools.JobLine) []jobLineJSON {
	out := make([]jobLineJSON, 0, len(ls))
	for _, l := range ls {
		out = append(out, toJobLine(l))
	}
	return out
}

type crontabJSON struct {
	User         string        `json:"user"`
	Allowed      bool          `json:"allowed"`
	Editable     bool          `json:"editable"`
	Lines        []jobLineJSON `json:"lines"`
	Hash         string        `json:"hash"`
	Previous     *string       `json:"previous"`
	PreviousHash string        `json:"previousHash"`
	Zone         string        `json:"zone"`
	ZoneFixed    bool          `json:"zoneFixed"`
}

func (h *serverToolHandlers) writeCrontab(w http.ResponseWriter, c servertools.Crontab, err error) {
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, crontabJSON{User: c.User, Allowed: c.Allowed, Editable: c.Editable, Lines: toJobLines(c.Lines),
		Hash: c.Hash, Previous: c.Previous, PreviousHash: c.PreviousHash, Zone: c.Zone, ZoneFixed: c.ZoneFixed})
}

func (h *serverToolHandlers) crontab(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	c, err := h.s.Crontab(r.Context(), who)
	h.writeCrontab(w, c, err)
}

func (h *serverToolHandlers) checkJob(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Line string `json:"line"`
	}
	if !decodeJSONMax(w, r, &in, maxToolBody) {
		return
	}
	l, err := h.s.CheckJob(r.Context(), who, in.Line)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toJobLine(l))
}

func (h *serverToolHandlers) editCrontab(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Hash    string          `json:"hash"`
		Op      string          `json:"op"`
		Index   int             `json:"index"`
		Old     string          `json:"old"`
		New     string          `json:"new"`
		Name    *string         `json:"name"`
		Confirm toolConfirmJSON `json:"confirm"`
	}
	// A line that is there may be long.
	if !decodeJSONMax(w, r, &in, 1<<20) {
		return
	}
	c, err := h.s.EditCrontab(r.Context(), who, in.Hash, cron.Edit{Op: cron.Op(in.Op), Index: in.Index, Old: in.Old, New: in.New, Name: in.Name},
		in.Confirm.confirm())
	h.writeCrontab(w, c, err)
}

func (h *serverToolHandlers) undoCrontab(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Hash         string          `json:"hash"`
		PreviousHash string          `json:"previousHash"`
		Confirm      toolConfirmJSON `json:"confirm"`
	}
	if !decodeJSONMax(w, r, &in, maxToolBody) {
		return
	}
	c, err := h.s.UndoCrontab(r.Context(), who, in.Hash, in.PreviousHash, in.Confirm.confirm())
	h.writeCrontab(w, c, err)
}

func (h *serverToolHandlers) systemCron(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	c, err := h.s.SystemCron(r.Context(), who)
	if err != nil {
		h.fail(w, err)
		return
	}
	type file struct {
		Path     string        `json:"path"`
		Readable bool          `json:"readable"`
		Cut      bool          `json:"cut"`
		Lines    []jobLineJSON `json:"lines"`
	}
	files := make([]file, 0, len(c.Files))
	for _, f := range c.Files {
		files = append(files, file{f.Path, f.Readable, f.Cut, toJobLines(f.Lines)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": files, "scripts": c.Scripts, "cut": c.Cut, "zone": c.Zone})
}

// fail answers a refusal with a code and a constant message; the host's own
// text is never in it.
func (h *serverToolHandlers) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, sshx.ErrNotAudited) || errors.Is(err, servertools.ErrUnrecorded) {
		h.logger.Error("writing a server tools event", "err", err)
	}
	for _, c := range []struct {
		err       error
		status    int
		code, msg string
	}{
		{servertools.ErrUnrecorded, http.StatusInternalServerError, "unrecorded", "The change was made, but could not be recorded in the audit log. Check the server log."},
		{servertools.ErrUnknownOutcome, http.StatusGatewayTimeout, "unknown", "The host took too long to answer. The change may still happen or have happened: refresh to see the state."},
		{servertools.ErrDisabled, http.StatusForbidden, "tools_off", "Server tools are off in this workspace."},
		{servertools.ErrViewOnly, http.StatusForbidden, "view_only", "Server tools only show in this workspace; changes are off."},
		{servertools.ErrInvalidPolicy, http.StatusBadRequest, "invalid_policy", "Choose off, view or change."},
		{servertools.ErrClosing, http.StatusServiceUnavailable, "closing", "Lumarack is shutting down."},
		{servertools.ErrLimit, http.StatusTooManyRequests, "limit", "You have server tools open for several hosts already. Close some, or wait two minutes."},
		{servertools.ErrInput, http.StatusBadRequest, "invalid", "The request is not valid."},
		{servertools.ErrNeedsRoot, http.StatusForbidden, "needs_root", "This needs root. Turn on sudo on the host's page, if a workspace admin allows it for this host."},
		{servertools.ErrSudoOff, http.StatusForbidden, "sudo_off", "Sudo is off, or its time is over. Type the password again."},
		{servertools.ErrSudoNotAllowed, http.StatusForbidden, "sudo_not_allowed", "A workspace admin has not allowed sudo for this host."},
		{servertools.ErrSudoWait, http.StatusTooManyRequests, "sudo_wait", "Too many wrong sudo passwords for this host. Lumarack waits so that the host does not lock the account."},
		{servertools.ErrSudoTrying, http.StatusConflict, "sudo_trying", "Somebody is typing a sudo password for this host right now. Try again in a moment."},
		{servertools.ErrSudoBroke, http.StatusBadGateway, "sudo_broke", "The connection broke while sudo was asked. It may count as a wrong password. Try again."},
		{servertools.ErrSudoNeedless, http.StatusConflict, "sudo_not_needed", "This login has root without a password."},
		{sshx.ErrSudoCounts, http.StatusForbidden, "sudo_wrong_last", "sudo did not accept the password. This host counts wrong passwords and may lock the account, so Lumarack tries again only after 15 minutes. sudo in a terminal still works."},
		{sshx.ErrSudoPassword, http.StatusForbidden, "sudo_wrong", "sudo did not accept the password."},
		{sshx.ErrSudoDenied, http.StatusForbidden, "sudo_denied", "This login may not use sudo for everything on the host."},
		{sshx.ErrSudoTerminal, http.StatusConflict, "sudo_terminal", "sudo on this host asks for a terminal, so it works only there."},
		{sshx.ErrLoginChanged, http.StatusConflict, "login_changed", "The host's address or login changed. The sudo password was forgotten; open the host again."},
		{servertools.ErrBusy, http.StatusConflict, "busy", "The host's package manager is at work. Wait until it is done."},
		{servertools.ErrPlanChanged, http.StatusConflict, "plan_changed", "The host would now install something else than was shown. Nothing was started. Look at the list again."},
		{servertools.ErrRemovals, http.StatusConflict, "removals", "This would remove packages. Confirm that first."},
		{servertools.ErrBinary, http.StatusConflict, "binary", "This file is not plain text, so it is not shown."},
		{servertools.ErrUnreadable, http.StatusForbidden, "unreadable", "This login may not read the file."},
		{servertools.ErrUnavailable, http.StatusConflict, "unavailable", "This tool cannot be used on the host."},
		{servertools.ErrGone, http.StatusConflict, "gone", "It is not there on the host any more. Refresh the list."},
		{servertools.ErrChanged, http.StatusConflict, "changed", "The crontab changed on the host meanwhile. Nothing was changed. Refresh and try again."},
		{servertools.ErrFailed, http.StatusBadGateway, "failed", "The host refused or could not do it. Look at the status and the logs."},
		{servertools.ErrProdUnconfirmed, http.StatusConflict, "prod_unconfirmed", "This is a prod host. Type its name to confirm."},
		{servertools.ErrCritical, http.StatusConflict, "critical", "This can cut your connection to the host. Confirm it first."},
		{servertools.ErrNoWayBack, http.StatusBadGateway, "no_way_back", "The previous crontab could not be kept in the login's home directory, so nothing was changed."},
		{servertools.ErrNotEditable, http.StatusConflict, "not_editable", "This crontab holds something that cannot be edited here without loss. Edit it in a terminal."},
		{sshx.ErrToolOutput, http.StatusBadGateway, "not_understood", "The host's answer is not understood. The login may have a restricted shell."},
		{sshx.ErrExecTooLarge, http.StatusBadGateway, "too_large", "The host's answer is too large. Ask for less."},
		{sshx.ErrExecTimeout, http.StatusGatewayTimeout, "timeout", "The host did not answer in time. Ask for less, or try again."},
		{sshx.ErrExecRefused, http.StatusBadGateway, "refused", "The host refused to run the command, or the connection was lost."},
		{rbac.ErrForbidden, http.StatusForbidden, "forbidden", "You do not have permission to do this."},
	} {
		if errors.Is(err, c.err) {
			writeJSON(w, c.status, map[string]string{"error": c.msg, "code": c.code})
			return
		}
	}
	status, code, msg := remoteRefusal(err)
	if code == "internal" {
		h.logger.Error("serving server tools", "err", err)
	}
	out := map[string]string{"error": msg, "code": code}
	if id, name, at := lockedKeyOf(err); id != "" {
		out["profileId"], out["profile"], out["at"] = id, name, at
	}
	writeJSON(w, status, out)
}

// seconds rounds up, so that 0 means over.
func seconds(d time.Duration) int64 {
	if d <= 0 {
		return 0
	}
	return int64((d + time.Second - 1) / time.Second)
}

func stamp(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.Format(time.RFC3339)
}

func (h *serverToolHandlers) turnOnSudo(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Password string `json:"password"`
	}
	if !decodeJSONMax(w, r, &in, maxToolBody) {
		return
	}
	password := []byte(in.Password)
	defer clear(password)
	live, _ := liveFrom(r.Context())
	valid := func(ctx context.Context) bool {
		if live.check == nil {
			return false
		}
		s, err := live.check(ctx, false)
		return err == nil && !s.User.PasswordChangeRequired
	}
	if _, err := h.s.TurnOnSudo(r.Context(), who, password, valid); err != nil {
		if errors.Is(err, servertools.ErrSudoWait) {
			w.Header().Set("Retry-After", strconv.FormatInt(max(seconds(h.s.SudoWait(who)), 1), 10))
		}
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]int64{"seconds": seconds(servertools.SudoFor)})
}

func (h *serverToolHandlers) turnOffSudo(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Left bool `json:"left"`
	}
	if !decodeJSONMax(w, r, &in, 1<<10) {
		return
	}
	h.s.TurnOffSudo(who, in.Left)
	w.WriteHeader(http.StatusNoContent)
}

func (h *serverToolHandlers) sudoHosts(w http.ResponseWriter, r *http.Request) {
	if h.s == nil {
		h.fail(w, errors.New("no server tools configured"))
		return
	}
	ws, _ := workspaceFrom(r.Context())
	list, err := h.s.SudoHosts(r.Context(), actor(r), ws)
	if err != nil {
		h.fail(w, err)
		return
	}
	type host struct {
		ID        string `json:"id"`
		Name      string `json:"name"`
		AllowedAt string `json:"allowedAt"`
	}
	out := make([]host, 0, len(list))
	for _, x := range list {
		out = append(out, host{x.HostID, x.Name, stamp(x.AllowedAt)})
	}
	writeJSON(w, http.StatusOK, map[string]any{"hosts": out})
}

func (h *serverToolHandlers) allowSudo(allow bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.s == nil {
			h.fail(w, errors.New("no server tools configured"))
			return
		}
		ws, _ := workspaceFrom(r.Context())
		id := r.PathValue("host")
		if id == "" || len(id) > maxPathID {
			h.fail(w, sshx.ErrNotFound)
			return
		}
		h.done(w, h.s.AllowSudo(r.Context(), actor(r), ws, id, allow))
	}
}

type diskJSON struct {
	Mount   string `json:"mount"`
	Total   int64  `json:"total"`
	Used    int64  `json:"used"`
	Percent int    `json:"percent"`
}

type processJSON struct {
	PID    int64   `json:"pid"`
	Name   string  `json:"name"`
	User   string  `json:"user"`
	CPU    float64 `json:"cpu"`
	Memory float64 `json:"memory"`
}

func (h *serverToolHandlers) vitals(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	v, err := h.s.Vitals(r.Context(), who)
	if err != nil {
		h.fail(w, err)
		return
	}
	disks, procs, failed := []diskJSON{}, []processJSON{}, []unitJSON{}
	for _, d := range v.Disks {
		disks = append(disks, diskJSON(d))
	}
	for _, p := range v.Processes {
		procs = append(procs, processJSON(p))
	}
	for _, u := range v.Failed {
		failed = append(failed, unitJSON(u))
	}
	up := int64(-1)
	if v.Uptime >= 0 {
		up = int64(v.Uptime / time.Second)
	}
	writeJSON(w, http.StatusOK, map[string]any{"cpu": v.CPU, "cores": v.Cores, "load": v.Load, "memTotal": v.MemTotal, "memUsed": v.MemUsed,
		"swapTotal": v.SwapTotal, "swapUsed": v.SwapUsed, "uptimeSeconds": up, "since": stamp(v.Since), "disks": disks, "processes": procs,
		"failed": failed, "failedKnown": v.FailedKnown, "restart": string(v.Restart), "restartFor": v.RestartFor})
}

func (h *serverToolHandlers) logFiles(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	l, err := h.s.LogFiles(r.Context(), who)
	if err != nil {
		h.fail(w, err)
		return
	}
	type file struct {
		Path     string `json:"path"`
		Size     int64  `json:"size"`
		Changed  string `json:"changed"`
		Readable bool   `json:"readable"`
		Kind     string `json:"kind"`
	}
	out := make([]file, 0, len(l.Files))
	for _, f := range l.Files {
		out = append(out, file{f.Path, f.Size, stamp(f.Changed), f.Readable, f.Kind})
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": out, "hidden": l.Hidden, "cut": l.Cut})
}

func (h *serverToolHandlers) logFile(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Path   string `json:"path"`
		Lines  int    `json:"lines"`
		After  string `json:"after"`
		Search string `json:"search"`
	}
	if !decodeJSONMax(w, r, &in, maxToolBody) {
		return
	}
	l, err := h.s.LogFile(r.Context(), who, servertools.LogFileQuery(in))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeLog(w, l)
}

type packageJSON struct {
	Name     string `json:"name"`
	Old      string `json:"old"`
	New      string `json:"new"`
	Security bool   `json:"security"`
	Origin   string `json:"origin"`
}

func toPackages(list []servertools.Package) []packageJSON {
	out := make([]packageJSON, 0, len(list))
	for _, p := range list {
		out = append(out, packageJSON(p))
	}
	return out
}

func (h *serverToolHandlers) updates(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		// Fresh asks the servers of pacman, as root, beside the system's list.
		Fresh bool `json:"fresh"`
	}
	if r.ContentLength != 0 && !decodeJSONMax(w, r, &in, 1<<10) {
		return
	}
	u, err := h.s.Updates(r.Context(), who, in.Fresh)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"supported": u.Supported, "manager": u.Manager, "mode": string(u.Mode),
		"rootPlan": u.RootPlan, "known": u.Known, "hasSecurity": u.HasSecurity, "configFiles": append([]string{}, u.ConfigFiles...), "packages": toPackages(u.Packages),
		"new": u.New, "removed": u.Removed, "listed": stamp(u.Listed), "restart": string(u.Restart), "restartFor": u.RestartFor,
		"canInstall": u.CanInstall, "broken": u.Broken, "run": map[string]any{"state": u.Run.State, "kind": u.Run.Kind, "exit": u.Run.Exit,
			"started": u.Run.Started, "ended": u.Run.Ended, "error": u.Run.Error, "packages": u.Run.Packages, "again": u.Run.Again}})
}

func (h *serverToolHandlers) security(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	rep, err := h.s.Security(r.Context(), who)
	if err != nil {
		h.fail(w, err)
		return
	}
	type result struct {
		ID     string `json:"id"`
		State  string `json:"state"`
		Detail string `json:"detail"`
		Why    string `json:"why"`
	}
	out := make([]result, 0, len(rep.Results))
	for _, x := range rep.Results {
		out = append(out, result{x.ID, string(x.State), x.Detail, x.Why})
	}
	writeJSON(w, http.StatusOK, map[string]any{"at": stamp(rep.At), "system": rep.System, "asRoot": rep.AsRoot, "results": out})
}

type choiceJSON struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

func toChoices(list []choiceJSON) []servertools.Choice {
	out := make([]servertools.Choice, 0, len(list))
	for _, c := range list {
		out = append(out, servertools.Choice(c))
	}
	return out
}

func (h *serverToolHandlers) planUpdates(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Packages []choiceJSON `json:"packages"`
	}
	if !decodeJSONMax(w, r, &in, 1<<20) {
		return
	}
	p, err := h.s.PlanUpdates(r.Context(), who, toChoices(in.Packages))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"packages": toPackages(p.Packages), "hash": p.Hash, "conflicts": append([]string{}, p.Conflicts...)})
}

func (h *serverToolHandlers) refreshUpdates(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Confirm toolConfirmJSON `json:"confirm"`
	}
	if !decodeJSONMax(w, r, &in, maxToolBody) {
		return
	}
	h.done(w, h.s.RefreshUpdates(r.Context(), who, in.Confirm.confirm()))
}

func (h *serverToolHandlers) installUpdates(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
	var in struct {
		Packages []choiceJSON    `json:"packages"`
		Hash     string          `json:"hash"`
		Removals bool            `json:"removals"`
		Confirm  toolConfirmJSON `json:"confirm"`
	}
	if !decodeJSONMax(w, r, &in, 1<<20) {
		return
	}
	h.done(w, h.s.InstallUpdates(r.Context(), who, toChoices(in.Packages), in.Hash, in.Removals, in.Confirm.confirm()))
}

func (h *serverToolHandlers) power(off bool) func(http.ResponseWriter, *http.Request, servertools.Caller) {
	return func(w http.ResponseWriter, r *http.Request, who servertools.Caller) {
		var in struct {
			Confirm toolConfirmJSON `json:"confirm"`
		}
		if !decodeJSONMax(w, r, &in, maxToolBody) {
			return
		}
		h.done(w, h.s.PowerHost(r.Context(), who, off, in.Confirm.confirm()))
	}
}
