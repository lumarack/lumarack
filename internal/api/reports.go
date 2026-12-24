package api

import (
	"bufio"
	"context"
	"errors"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/csvsafe"
)

// ActionReportExport is the audit action of downloading a report.
const ActionReportExport = "report.export"

const (
	// maxReportRows is how many rows a report shows on screen; the CSV
	// holds all of them, up to audit.MaxExport.
	maxReportRows = 1000
	defaultDays   = 90
	maxDays       = 3650
	// connectionDays is the time of the connections report without a range.
	connectionDays = 30
	// maxReportHosts is how many hosts one credential lists on screen.
	maxReportHosts = 50
)

// reportHosts is what the reports need from the inventory.
type reportHosts interface {
	HostsWithoutLogin(ctx context.Context, vis rbac.VisibleSet) ([]inventory.LoginGap, error)
	LoginUse(ctx context.Context, workspaceID string) (map[string][]inventory.LoginHost, error)
}

// reportProfiles is what they need from the credential service: no secret.
type reportProfiles interface {
	Profiles(ctx context.Context, workspaceID string) ([]credential.Profile, error)
}

// reportHandlers serves the fixed reports of a workspace (R0.14, T179):
// names and times only, never a secret value.
type reportHandlers struct {
	*auditHandlers
	hosts    reportHosts
	profiles reportProfiles
}

// report is one fixed report.
type report struct {
	name   string
	access access
	header []string
	// rows returns the report's rows as JSON values and as CSV records, at
	// most limit+1 of the first.
	rows func(h *reportHandlers, r *http.Request, limit int) (rows []any, records [][]string, err error)
	// params are the query parameters it reads.
	params []string
}

var errReportParam = errors.New("invalid report parameter")

func reports() []report {
	return []report{
		// Who did what is audit data.
		{name: "connections", access: workspace(rbac.PermViewAudit), params: []string{"from", "to"},
			header: []string{"time", "user", "host", "connection", "address"}, rows: (*reportHandlers).connections},
		{name: "quiet-hosts", access: workspace(rbac.PermViewAudit), params: []string{"days"},
			header: []string{"host", "last_connection"}, rows: (*reportHandlers).quietHosts},
		// Every member, for the hosts they see.
		{name: "hosts-without-login", access: workspace(rbac.PermView).scopedList(),
			header: []string{"host", "environment", "missing"}, rows: (*reportHandlers).hostsWithoutLogin},
		// Whoever can change them.
		{name: "old-credentials", access: workspace(rbac.PermManageCredentials), params: []string{"days"},
			header: []string{"credential", "kind", "type", "username", "last_changed", "host", "inherited"},
			rows:   (*reportHandlers).oldCredentials},
	}
}

func (h *reportHandlers) register(rt *router) {
	const base = "/api/workspaces/{workspace}/reports/"
	for _, rep := range reports() {
		reads, exports := h.reads, h.exports
		if rep.access.perm == rbac.PermView {
			reads, exports = h.memberReads, h.memberExports
		}
		rt.handle("GET "+base+rep.name, rep.access, h.with(reads, h.show(rep)))
		rt.stream("GET "+base+rep.name+"/csv", rep.access, h.with(exports, h.csv(rep)))
	}
}

// known refuses a mistyped parameter of a report that takes any.
func (rep report) known(q url.Values) bool {
	if len(rep.params) == 0 {
		return true
	}
	for k, v := range q {
		if len(v) != 1 || !slices.Contains(rep.params, k) {
			return false
		}
	}
	return true
}

func (h *reportHandlers) show(rep report) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		rows, _, err := h.run(rep, r, maxReportRows)
		if err != nil {
			h.refuse(w, err)
			return
		}
		more := len(rows) > maxReportRows
		writeJSON(w, http.StatusOK, map[string]any{"rows": rows[:min(len(rows), maxReportRows)], "more": more})
	}
}

func (h *reportHandlers) csv(rep report) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ws, _ := workspaceFrom(r.Context())
		ev := audit.Event{UserID: actor(r), WorkspaceID: ws, Target: "report:" + rep.name, Action: ActionReportExport,
			Result: "success", Details: map[string]any{}}
		rows, records, err := h.run(rep, r, audit.MaxExport)
		if err != nil {
			if !errors.Is(err, errReportParam) {
				h.failedExport(r, ev, exportReason(err))
			}
			h.refuse(w, err)
			return
		}
		if len(rows) > audit.MaxExport {
			h.failedExport(r, ev, "too_many")
			writeErrorCode(w, http.StatusBadRequest, "too_many", "The report has more than 100,000 rows. Choose a shorter time range.")
			return
		}
		ev.Details["rows"] = len(records)
		if !auditedExport(w, r, h.audit, h.logger, ev) {
			return
		}
		still := h.still(r, rep.access)
		h.sendExport(w, r, ev, "lumarack-"+rep.name+"-"+h.now().UTC().Format("20060102")+".csv", "text/csv; charset=utf-8",
			func(bw *bufio.Writer) error {
				csvsafe.WriteRow(bw, rep.header)
				for _, rec := range records {
					if err := still(); err != nil {
						return err
					}
					csvsafe.WriteValues(bw, rec...)
				}
				return nil
			})
	}
}

func (h *reportHandlers) run(rep report, r *http.Request, limit int) ([]any, [][]string, error) {
	if h.hosts == nil {
		return nil, nil, errors.New("no inventory configured")
	}
	if !rep.known(r.URL.Query()) {
		return nil, nil, errReportParam
	}
	return rep.rows(h, r, limit)
}

func (h *reportHandlers) refuse(w http.ResponseWriter, err error) {
	if errors.Is(err, errReportParam) {
		writeError(w, http.StatusBadRequest, "The report’s time range is not valid.")
		return
	}
	h.fail(w, "making a report", err)
}

// since returns the time ?days= ago.
func (h *reportHandlers) since(r *http.Request) (time.Time, error) {
	days := defaultDays
	if v := r.URL.Query().Get("days"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxDays {
			return time.Time{}, errReportParam
		}
		days = n
	}
	return h.now().AddDate(0, 0, -days), nil
}

func csvTime(t *time.Time) string {
	if t == nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

type connectionJSON struct {
	Time    time.Time    `json:"time"`
	User    auditRefJSON `json:"user"`
	Host    auditRefJSON `json:"host"`
	Kind    string       `json:"kind"`
	Address string       `json:"address"`
}

// connections lists who connected to which host, newest first.
func (h *reportHandlers) connections(r *http.Request, limit int) ([]any, [][]string, error) {
	q := r.URL.Query()
	to := h.now()
	from := to.AddDate(0, 0, -connectionDays)
	if v := q.Get("from"); v != "" && !queryTime(v, &from) {
		return nil, nil, errReportParam
	}
	if v := q.Get("to"); v != "" && !queryTime(v, &to) {
		return nil, nil, errReportParam
	}
	if !from.Before(to) {
		return nil, nil, errReportParam
	}
	ws, _ := workspaceFrom(r.Context())
	list, err := h.log.Connections(r.Context(), ws, from, to, limit+1)
	if err != nil {
		return nil, nil, err
	}
	rows, records := make([]any, 0, len(list)), make([][]string, 0, len(list))
	for _, c := range list {
		kind := audit.ConnectionKinds[c.Action]
		rows = append(rows, connectionJSON{Time: c.At, User: auditRefJSON{ID: c.UserID, Name: c.Username},
			Host: auditRefJSON{ID: c.HostID, Name: c.Host}, Kind: kind, Address: c.Address})
		records = append(records, []string{csvTime(&c.At), nameOr(c.Username, c.UserID), nameOr(c.Host, c.HostID), kind, c.Address})
	}
	return rows, records, nil
}

// nameOr is the ID of a user or host that is gone.
func nameOr(name, id string) string {
	if name == "" {
		return id
	}
	return name
}

type quietHostJSON struct {
	ID   string     `json:"id"`
	Name string     `json:"name"`
	Last *time.Time `json:"last"`
}

// quietHosts lists the hosts nobody connected to for ?days=.
func (h *reportHandlers) quietHosts(r *http.Request, limit int) ([]any, [][]string, error) {
	since, err := h.since(r)
	if err != nil {
		return nil, nil, err
	}
	ws, _ := workspaceFrom(r.Context())
	list, err := h.log.QuietHosts(r.Context(), ws, since, limit+1)
	if err != nil {
		return nil, nil, err
	}
	rows, records := make([]any, 0, len(list)), make([][]string, 0, len(list))
	for _, q := range list {
		rows = append(rows, quietHostJSON(q))
		records = append(records, []string{q.Name, csvTime(q.Last)})
	}
	return rows, records, nil
}

type loginGapJSON struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Environment string   `json:"environment"`
	Missing     []string `json:"missing"`
}

// hostsWithoutLogin lists the visible hosts with an endpoint that nothing is
// saved for.
func (h *reportHandlers) hostsWithoutLogin(r *http.Request, _ int) ([]any, [][]string, error) {
	list, err := h.hosts.HostsWithoutLogin(r.Context(), visibleFrom(r.Context()))
	if err != nil {
		return nil, nil, err
	}
	rows, records := make([]any, 0, len(list)), make([][]string, 0, len(list))
	for _, g := range list {
		rows = append(rows, loginGapJSON{ID: g.ID, Name: g.Name, Environment: g.Environment, Missing: g.Kinds})
		records = append(records, []string{g.Name, g.Environment, strings.Join(g.Kinds, " ")})
	}
	return rows, records, nil
}

type oldCredentialJSON struct {
	ID         string           `json:"id"`
	Name       string           `json:"name"`
	Kind       string           `json:"kind"`
	SecretType string           `json:"secretType"`
	Username   string           `json:"username"`
	ChangedAt  *time.Time       `json:"changedAt"`
	Hosts      []reportHostJSON `json:"hosts"`
	HostTotal  int              `json:"hostTotal"`
}

type reportHostJSON struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Inherited bool   `json:"inherited"`
}

// oldCredentials lists the logins whose secret is older than ?days=, the
// oldest first, with the hosts that use them.
func (h *reportHandlers) oldCredentials(r *http.Request, _ int) ([]any, [][]string, error) {
	since, err := h.since(r)
	if err != nil {
		return nil, nil, err
	}
	if h.profiles == nil {
		return nil, nil, errors.New("no credentials configured")
	}
	ws, _ := workspaceFrom(r.Context())
	profiles, err := h.profiles.Profiles(r.Context(), ws)
	if err != nil {
		return nil, nil, err
	}
	use, err := h.hosts.LoginUse(r.Context(), ws)
	if err != nil {
		return nil, nil, err
	}
	changed := func(p credential.Profile) time.Time {
		if p.RotatedAt != nil {
			return *p.RotatedAt
		}
		return p.CreatedAt
	}
	profiles = slices.DeleteFunc(profiles, func(p credential.Profile) bool { return !changed(p).Before(since) })
	slices.SortStableFunc(profiles, func(a, b credential.Profile) int { return changed(a).Compare(changed(b)) })
	rows, records := make([]any, 0, len(profiles)), [][]string{}
	for _, p := range profiles {
		hosts := use[p.ID]
		j := oldCredentialJSON{ID: p.ID, Name: p.Name, Kind: string(p.Kind), SecretType: string(p.SecretType),
			Username: p.Username, Hosts: []reportHostJSON{}, HostTotal: len(hosts)}
		// A login whose secret is missing has no time.
		if at := changed(p); !at.IsZero() {
			j.ChangedAt = &at
		}
		rec := []string{p.Name, j.Kind, j.SecretType, p.Username, csvTime(j.ChangedAt), "", ""}
		if len(hosts) == 0 {
			records = append(records, rec)
		}
		for i, x := range hosts {
			if i < maxReportHosts {
				j.Hosts = append(j.Hosts, reportHostJSON{ID: x.ID, Name: x.Name, Inherited: x.Inherited})
			}
			line := slices.Clone(rec)
			line[5], line[6] = x.Name, strconv.FormatBool(x.Inherited)
			records = append(records, line)
		}
		rows = append(rows, j)
	}
	return rows, records, nil
}
