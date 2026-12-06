package api

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/core/sshx"
)

// setHostStats sets the harness host's host_stats (nil clears it), keeping
// its profile.
func (th terminalHarness) setHostStats(t *testing.T, on *bool) {
	t.Helper()
	own, _, err := th.inv.HostSettings(t.Context(), th.a.ID, th.host.ID)
	if err != nil {
		t.Fatal(err)
	}
	own.HostStats = on
	if err := th.inv.SetHostSettings(t.Context(), "u-root", th.a.ID, th.host.ID, own); err != nil {
		t.Fatal(err)
	}
}

// nextStats reads until a stats message arrives and returns it decoded.
func nextStats(t *testing.T, c *websocket.Conn) map[string]any {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	for {
		typ, b, err := c.Read(ctx)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if typ != websocket.MessageText {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal(b, &m); err != nil || m["type"] != "stats" {
			t.Fatalf("message %s", b)
		}
		return m
	}
}

func onOff(on bool) string {
	if on {
		return `{"type":"stats","on":true}`
	}
	return `{"type":"stats","on":false}`
}

// With host_stats unset, stats on is answered disabled and nothing runs.
func TestTerminalStatsDisabled(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	c := th.open(t, th.ops)
	send(t, c, websocket.MessageText, onOff(true))
	if m := nextStats(t, c); m["state"] != "disabled" || len(m) != 2 {
		t.Fatalf("message %v", m)
	}
	time.Sleep(100 * time.Millisecond)
	if n := len(th.shell.ran()); n != 0 {
		t.Fatalf("ran %d commands", n)
	}
	if evs := th.events(t, sshx.ActionStats); len(evs) != 0 {
		t.Fatalf("events %v", evs)
	}
}

// With host_stats on, samples are numbers only and arrive until off; one
// event pair per session; a recheck after host_stats is turned off stops
// them as disabled, and the terminal goes on.
func TestTerminalStats(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	on := true
	th.setHostStats(t, &on)
	c := th.open(t, th.ops)
	// The admin's own terminal on the same host gets nothing of it.
	other := th.open(t, th.root)
	send(t, c, websocket.MessageText, onOff(true))
	first := nextStats(t, c)
	for _, k := range []string{"mem_total", "mem_used", "swap_total", "swap_used", "disk_total", "disk_used", "uptime"} {
		if _, ok := first[k].(float64); !ok {
			t.Fatalf("%s in %v", k, first)
		}
	}
	if _, ok := first["cpu"]; ok {
		t.Fatalf("cpu on the first sample: %v", first)
	}
	if first["mem_total"] != float64(8000) || first["mem_used"] != float64(6000) || first["uptime"] != float64(3600) {
		t.Fatalf("first %v", first)
	}
	second := nextStats(t, c)
	if _, ok := second["rx"].(float64); !ok {
		t.Fatalf("second %v", second)
	}
	for range 3 {
		nextStats(t, c)
	}
	for _, cmd := range th.shell.ran() {
		if strings.Contains(cmd, "@@") == false || !strings.HasPrefix(cmd, "env -i LC_ALL=C ") {
			t.Fatalf("ran %q", cmd)
		}
	}
	send(t, c, websocket.MessageText, onOff(false))
	if evs := th.events(t, sshx.ActionStats); len(evs) != 1 || !strings.Contains(evs[0].details, `"phase":"start"`) {
		t.Fatalf("events after 5 samples: %v", evs)
	}
	// Nothing on the other user's socket but its own terminal.
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	_, b, err := other.Read(ctx)
	cancel()
	if err == nil {
		t.Fatalf("other socket got %s", b)
	}

	send(t, c, websocket.MessageText, onOff(true))
	nextStats(t, c)
	th.setHostStats(t, nil)
	for {
		if m := nextStats(t, c); m["state"] != nil {
			if m["state"] != "disabled" {
				t.Fatalf("state %v", m)
			}
			break
		}
	}
	evs := th.events(t, sshx.ActionStats)
	if len(evs) != 2 || !strings.Contains(evs[1].details, `"reason":"disabled"`) {
		t.Fatalf("events %v", evs)
	}
	// The terminal itself still works.
	send(t, c, websocket.MessageBinary, "still here\n")
	for {
		typ, b := read(t, c)
		if typ == websocket.MessageBinary {
			if string(b) != "echo: still here\r\n" {
				t.Fatalf("echo %q", b)
			}
			break
		}
	}
	for _, e := range th.events(t, sshx.ActionStats) {
		if strings.Contains(e.details, "Linux") || strings.Contains(e.details, "eth0") {
			t.Fatalf("event holds output: %s", e.details)
		}
	}
}

// The stats setting round-trips through the settings API as a boolean.
func TestHostStatsSetting(t *testing.T) {
	t.Parallel()
	th := newTerminalHarness(t)
	on := true
	if err := th.inv.SetHostSettings(t.Context(), "u-root", th.a.ID, th.host.ID, org.Settings{HostStats: &on}); err != nil {
		t.Fatal(err)
	}
	_, r, err := th.inv.HostSettings(t.Context(), th.a.ID, th.host.ID)
	if err != nil || r.HostStats.Value == nil || !*r.HostStats.Value || r.HostStats.Source.Kind != org.SourceHost {
		t.Fatalf("resolved %+v, %v", r.HostStats, err)
	}
	j := resolvedSettingsJSON(r, nil)
	b, _ := json.Marshal(j["host_stats"])
	if !strings.Contains(string(b), `"value":true`) {
		t.Fatalf("json %s", b)
	}
}
