package servertools

import (
	"context"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/sshx"
	"github.com/lumarack/lumarack/internal/termtext"
)

// Unit is one systemd service in the list.
type Unit struct {
	Name, Description, Load, Active, Sub string
	// Enabled is the unit file's state, such as "enabled" or "static".
	Enabled string
}

// UnitStatus is one service in detail.
type UnitStatus struct {
	Unit
	Names                      []string
	Since, File, Result        string
	PID, Tasks, Restarts, Exit int64 // -1 when unknown
	Memory                     int64
	TriggeredBy                string
	// Critical says why stopping it could cut the connection, or "".
	Critical string
}

// unitPattern is a service's name: no wildcard, no leading dash, no space.
var unitPattern = regexp.MustCompile(`^[A-Za-z0-9_:.\\@][A-Za-z0-9_:.\\@-]{0,240}\.service$`)

var wordPattern = regexp.MustCompile(`^[a-z-]{1,32}$`)

func word(s string) string {
	if wordPattern.MatchString(s) {
		return s
	}
	return "unknown"
}

// Units lists the host's services.
func (s *Service) Units(ctx context.Context, who Caller) ([]Unit, error) {
	var list []Unit
	err := s.with(ctx, who, false, func(c *conn) error {
		if !c.probe.systemd {
			return ErrUnavailable
		}
		if err := s.viewed(ctx, c, "services"); err != nil {
			return err
		}
		res, err := s.run(ctx, c, sshx.ToolUnits, nil, nil)
		if err != nil {
			return err
		}
		if res.Status != 0 {
			return ErrUnavailable
		}
		list, err = parseUnits(string(res.Output))
		return err
	})
	return list, err
}

func parseUnits(out string) ([]Unit, error) {
	loaded, files, ok := strings.Cut(out, "@@LRT:files@@\n")
	if !ok {
		return nil, sshx.ErrToolOutput
	}
	list := []Unit{}
	at := map[string]int{}
	for line := range strings.Lines(loaded) {
		// Old versions mark failed units with a dot in front.
		f := strings.Fields(strings.TrimLeft(line, " *●○×↻"))
		if len(f) < 4 || !unitPattern.MatchString(f[0]) {
			continue
		}
		if _, dup := at[f[0]]; dup {
			continue
		}
		at[f[0]] = len(list)
		list = append(list, Unit{Name: f[0], Load: word(f[1]), Active: word(f[2]), Sub: word(f[3]),
			Description: short(strings.Join(f[4:], " "))})
	}
	for line := range strings.Lines(files) {
		f := strings.Fields(line)
		if len(f) < 2 || !unitPattern.MatchString(f[0]) {
			continue
		}
		if i, ok := at[f[0]]; ok {
			list[i].Enabled = word(f[1])
		} else if !strings.HasSuffix(f[0], "@.service") && f[1] != "alias" {
			// Installed, but neither running nor wanted by anything.
			at[f[0]] = len(list)
			list = append(list, Unit{Name: f[0], Load: "not-loaded", Active: "inactive", Sub: "dead", Enabled: word(f[1])})
		}
	}
	slices.SortFunc(list, func(a, b Unit) int { return strings.Compare(a.Name, b.Name) })
	return list, nil
}

// Unit reads one service.
func (s *Service) Unit(ctx context.Context, who Caller, name string) (UnitStatus, error) {
	var u UnitStatus
	if !unitPattern.MatchString(name) {
		return u, ErrInput
	}
	err := s.with(ctx, who, false, func(c *conn) error {
		if !c.probe.systemd {
			return ErrUnavailable
		}
		if err := s.viewed(ctx, c, "services"); err != nil {
			return err
		}
		var err error
		u, err = s.unit(ctx, c, name)
		return err
	})
	return u, err
}

func (s *Service) unit(ctx context.Context, c *conn, name string) (UnitStatus, error) {
	res, err := s.run(ctx, c, sshx.ToolUnit, []string{name}, nil)
	if err != nil {
		return UnitStatus{}, err
	}
	return parseUnit(string(res.Output))
}

func parseUnit(out string) (UnitStatus, error) {
	kv := map[string]string{}
	for line := range strings.Lines(out) {
		if k, v, ok := strings.Cut(strings.TrimSuffix(line, "\n"), "="); ok {
			kv[k] = v
		}
	}
	if !unitPattern.MatchString(kv["Id"]) || kv["LoadState"] == "" {
		return UnitStatus{}, sshx.ErrToolOutput
	}
	if kv["LoadState"] == "not-found" {
		return UnitStatus{}, ErrGone
	}
	num := func(k string) int64 {
		n, err := strconv.ParseInt(kv[k], 10, 64)
		if err != nil || n < 0 { // "[not set]", or the largest number
			return -1
		}
		return n
	}
	u := UnitStatus{Unit: Unit{Name: kv["Id"], Description: short(kv["Description"]), Load: word(kv["LoadState"]),
		Active: word(kv["ActiveState"]), Sub: word(kv["SubState"])}, File: short(kv["FragmentPath"]),
		Result: word(kv["Result"]), PID: num("MainPID"), Tasks: num("TasksCurrent"), Restarts: num("NRestarts"),
		Exit: num("ExecMainStatus"), Memory: num("MemoryCurrent"), TriggeredBy: short(kv["TriggeredBy"]),
		Since: short(kv["ActiveEnterTimestamp"])}
	if kv["UnitFileState"] != "" {
		u.Enabled = word(kv["UnitFileState"])
	}
	if u.Active != "active" && kv["InactiveEnterTimestamp"] != "" {
		u.Since = short(kv["InactiveEnterTimestamp"])
	}
	names := strings.Fields(kv["Names"])
	for _, n := range names {
		if unitPattern.MatchString(n) && len(u.Names) < 20 {
			u.Names = append(u.Names, n)
		}
	}
	u.Critical = critical(append(names, u.Name))
	return u, nil
}

// criticalUnits are services a connection to the host may depend on.
var criticalUnits = []struct{ prefix, why string }{
	{"ssh.", "ssh"}, {"sshd.", "ssh"}, {"sshd@", "ssh"}, {"ssh@", "ssh"}, {"dropbear", "ssh"}, {"tinyssh", "ssh"},
	{"networking.", "network"}, {"network.", "network"}, {"NetworkManager", "network"}, {"systemd-networkd", "network"},
	{"systemd-resolved", "network"}, {"wicked", "network"}, {"connman", "network"}, {"netplan", "network"},
	{"netctl", "network"}, {"dhcpcd", "network"}, {"ifup@", "network"}, {"wpa_supplicant", "network"}, {"iwd.", "network"},
	{"cloud-init", "network"}, {"firewalld", "firewall"}, {"ufw.", "firewall"}, {"nftables", "firewall"}, {"iptables", "firewall"},
	{"ip6tables", "firewall"}, {"netfilter-persistent", "firewall"}, {"shorewall", "firewall"},
	{"tailscaled", "vpn"}, {"wg-quick@", "vpn"}, {"openvpn", "vpn"}, {"strongswan", "vpn"}, {"ipsec", "vpn"},
	{"zerotier", "vpn"}, {"cloudflared", "vpn"}, {"netbird", "vpn"}, {"nebula", "vpn"},
	{"dbus", "system"}, {"systemd-logind", "system"}, {"sssd", "login"}, {"winbind", "login"}, {"nslcd", "login"},
}

func critical(names []string) string {
	for _, n := range names {
		for _, c := range criticalUnits {
			if strings.HasPrefix(strings.ToLower(n), strings.ToLower(c.prefix)) {
				return c.why
			}
		}
	}
	return ""
}

// risky reports whether action on a service that is critical for why can cut
// the connection. A firewall, a VPN or a network service can do that when it
// starts, too.
func risky(why, action string) bool {
	switch action {
	case "stop", "restart", "disable":
		return true
	}
	return why == "firewall" || why == "vpn" || why == "network"
}

// ChangeUnit starts, stops, restarts, enables or disables a service. It reads
// the service first: one that carries the connection, under any of its names,
// needs a confirmation of its own.
func (s *Service) ChangeUnit(ctx context.Context, who Caller, name, action string, confirm Confirm) error {
	if !unitPattern.MatchString(name) || !slices.Contains([]string{"start", "stop", "restart", "enable", "disable"}, action) {
		return ErrInput
	}
	details := map[string]any{"tool": "services", "action": action, "object": name}
	return s.changing(ctx, who, details, func(c *conn) error {
		if !c.probe.systemd {
			return ErrUnavailable
		}
		if !s.canRoot(c) {
			return ErrNeedsRoot
		}
		details["root"] = s.how(c)
		u, err := s.unit(ctx, c, name)
		if err != nil {
			return err
		}
		if u.Critical == "" {
			u.Critical = critical([]string{name})
		}
		if u.Critical != "" && risky(u.Critical, action) {
			if !confirm.Critical {
				return ErrCritical
			}
			details["critical_confirmed"] = u.Critical
		}
		return s.change(ctx, c, confirm, details, func(ctx context.Context) error {
			res, err := s.root(ctx, c, sshx.ToolUnitChange, true, []string{name, action}, nil)
			if err == nil && res.Status != 0 {
				err = statusError(res.Status)
			}
			return err
		})
	})
}

// JournalQuery asks for the newest Lines entries that match, or with After (a
// Log's Next) for those that came since. Unit "" is the whole system, and
// Source narrows it to "kernel", "ssh" or "cron". Priority is the least important shown, 0 to 7.
type JournalQuery struct {
	Source, Unit string
	Since, Until time.Time
	Priority     int
	Lines        int
	After        string
	Search       string
}

var cursorPattern = regexp.MustCompile(`^[a-z]=[0-9a-f]{1,64}(;[a-z]=[0-9a-f]{1,64}){0,9}$`)

func epoch(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return strconv.FormatInt(t.Unix(), 10)
}

func validTime(t time.Time) bool { return t.IsZero() || t.Unix() >= 0 && t.Year() < 2200 }

// Journal reads the systemd journal.
func (s *Service) Journal(ctx context.Context, who Caller, q JournalQuery) (Log, error) {
	if !slices.Contains([]string{"", "kernel", "ssh", "cron"}, q.Source) || q.Unit != "" && !unitPattern.MatchString(q.Unit) || !validTime(q.Since) || !validTime(q.Until) || q.Priority < 0 ||
		q.Priority > 7 || !validLines(q.Lines) || q.After != "" && !cursorPattern.MatchString(q.After) || !validSearch(q.Search) {
		return Log{}, ErrInput
	}
	var out Log
	err := s.with(ctx, who, false, func(c *conn) error {
		if c.probe.journal == JournalNone {
			return ErrUnavailable
		}
		source := "system"
		switch {
		case q.Unit != "":
			source = "unit"
		case q.Source != "":
			source = q.Source
		}
		if err := s.readLog(ctx, c, source, q.Unit); err != nil {
			return err
		}
		res, err := s.root(ctx, c, sshx.ToolJournal, false, []string{q.Source, q.Unit, epoch(q.Since), epoch(q.Until),
			strconv.Itoa(q.Priority), strconv.Itoa(q.Lines), q.After, jsonText(q.Search)}, nil)
		if err != nil {
			return err
		}
		out = parseJournal(string(res.Output), q)
		return nil
	})
	return out, err
}

// jsonText is s as it stands inside a JSON string, for the search on the
// host. The answer is searched again here.
func jsonText(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s)
}

type journalEntry struct {
	Cursor   string          `json:"__CURSOR"`
	Time     string          `json:"__REALTIME_TIMESTAMP"`
	Priority json.RawMessage `json:"PRIORITY"`
	ID       json.RawMessage `json:"SYSLOG_IDENTIFIER"`
	Comm     json.RawMessage `json:"_COMM"`
	Unit     json.RawMessage `json:"_SYSTEMD_UNIT"`
	Message  json.RawMessage `json:"MESSAGE"`
}

// fieldText reads a field: a string, or a list of bytes when it is no plain
// text.
func fieldText(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var b []int
	if json.Unmarshal(raw, &b) != nil {
		return ""
	}
	out := make([]byte, 0, len(b))
	for _, v := range b {
		out = append(out, byte(v&0xff)) // #nosec G115 -- masked
	}
	return string(out)
}

// parseJournal reads entries: newest first, or oldest first after a cursor. A
// line that is no entry, such as the one where an answer was cut, is left out.
func parseJournal(out string, q JournalQuery) Log {
	l := Log{Lines: []LogLine{}, Next: q.After}
	n, size := 0, 0
	entries := strings.SplitAfter(strings.TrimSuffix(out, "\n"), "\n")
	if q.After != "" {
		slices.Reverse(entries)
	}
	for _, line := range entries {
		var e journalEntry
		if json.Unmarshal([]byte(line), &e) != nil {
			continue
		}
		us, err := strconv.ParseInt(e.Time, 10, 64)
		if err != nil {
			continue
		}
		if l.Next == q.After && cursorPattern.MatchString(e.Cursor) {
			l.Next = e.Cursor
		}
		x := LogLine{Time: time.UnixMicro(us).UTC(), Priority: -1}
		text := fieldText(e.Message)
		// A message of several lines keeps them as separate lines.
		if p, err := strconv.Atoi(fieldText(e.Priority)); err == nil && p >= 0 && p <= 7 {
			x.Priority = p
		}
		for _, src := range []json.RawMessage{e.ID, e.Comm, e.Unit} {
			if x.Source = short(fieldText(src)); x.Source != "" {
				break
			}
		}
		if q.Search != "" && !containsFold(termtext.Line(strings.ReplaceAll(text, "\n", " ")), q.Search) &&
			!containsFold(text, q.Search) {
			continue
		}
		if n++; n > q.Lines {
			break
		}
		parts := strings.Split(strings.TrimRight(text, "\n"), "\n")
		slices.Reverse(parts)
		for _, p := range parts[:min(len(parts), 200)] {
			x.Text = logText(p)
			l.Lines = append(l.Lines, x)
		}
		if size += len(text); size > maxLogBytes || len(l.Lines) >= q.Lines {
			l.Cut = true
			break
		}
	}
	l.Cut = l.Cut || n >= q.Lines
	slices.Reverse(l.Lines)
	// One entry can hold many lines, so the lines are bounded by themselves.
	if lines, cut := newest(l.Lines, q.Lines); cut {
		l.Lines, l.Cut = lines, true
	}
	return l
}
