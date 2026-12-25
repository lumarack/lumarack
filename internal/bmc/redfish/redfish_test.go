package redfish

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/drivers/drivertest"
	"github.com/lumarack/lumarack/internal/bmc/redfish/redfishtest"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// keeper records every credential handed out, to check it was cleared.
type keeper struct {
	Credentials
	seen []*credential.Credential
}

func (k *keeper) keep(c credential.Credential, err error) (credential.Credential, error) {
	// The Reader gets a copy sharing Secret's array; clearing it clears
	// this one too.
	k.seen = append(k.seen, &c)
	return c, err
}

func (k *keeper) UseForHost(ctx context.Context, actor, ws, host, p string, kind credential.Kind, to credential.Address) (credential.Credential, error) {
	return k.keep(k.Credentials.UseForHost(ctx, actor, ws, host, p, kind, to))
}

func (k *keeper) UseUnattended(ctx context.Context, ws, p string, kind credential.Kind, to credential.Address) (credential.Credential, error) {
	return k.keep(k.Credentials.UseUnattended(ctx, ws, p, kind, to))
}

func (k *keeper) cleared(t *testing.T) {
	t.Helper()
	if len(k.seen) == 0 {
		t.Fatal("no credential was read")
	}
	for _, c := range k.seen {
		if c.Secret != nil && !bytes.Equal(c.Secret, make([]byte, len(c.Secret))) {
			t.Fatal("a credential was not cleared")
		}
	}
}

type env struct {
	*drivertest.Env
	fake  *redfishtest.Service
	creds *keeper
	r     *Reader
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := drivertest.NewEnv(t)
	fake := redfishtest.New("root", drivertest.Password)
	e.BMC.Serve(fake.ServeHTTP)
	k := &keeper{Credentials: e.Creds}
	r := New(e.Pins, e.Inventory, k)
	// The request bound stays the production one: a TLS handshake in a
	// loaded -race run of the whole module can take longer than a fraction
	// of a second. A case that must end on a timeout sets its own.
	r.poll, r.reset = 10*time.Second, 3*time.Second
	return &env{Env: e, fake: fake, creds: k, r: r}
}

func (e *env) target() rf.Target {
	return rf.Target{WorkspaceID: e.WS, HostID: e.Host.ID, EndpointID: e.Endpoint.ID,
		Fingerprint: e.Fingerprint, ProfileID: e.Profile.ID}
}

// paths returns the paths the BMC was asked for.
func (e *env) paths() []string {
	var out []string
	for _, s := range e.BMC.Requests() {
		out = append(out, s.Path)
	}
	return out
}

// rlo is U+202E, a bidi override a hostile BMC may send.
var rlo = string(rune(0x202e))

func f(v float64) *float64 { return &v }

// TestCollect: the iDRAC9-shaped fixture becomes the expected snapshot,
// with nothing kept that the brief rules out.
func TestCollect(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	snap, err := e.r.Collect(context.Background(), e.target())
	if err != nil {
		t.Fatal(err)
	}
	want := rf.Snapshot{
		Systems: []rf.System{{ID: redfishtest.System, PowerState: "On", Health: "Warning", HealthRollup: "Critical",
			Conditions: []rf.Condition{{Severity: "Warning", MessageID: "PSU0003",
				Message: "The power input for power supply 2 is lost.", Timestamp: "2026-12-01T10:00:00-06:00"}},
			ResetTypes: []string{"On", "GracefulShutdown", "ForceOff", "GracefulRestart"}}},
		Chassis: []rf.Chassis{
			{ID: redfishtest.System, Health: "OK", HealthRollup: "Warning", Conditions: []rf.Condition{},
				Temperatures: []rf.Reading{{Name: "System Board Inlet Temp", Value: f(21), Units: "Cel", Health: "OK"},
					{Name: "CPU1 Temp", Value: f(48.5), Units: "Cel", Health: "OK"}},
				Fans: []rf.Reading{{Name: "System Board Fan1A", Value: f(7560), Units: "RPM", Health: "OK"},
					{Name: "System Board Fan2A", Value: f(0), Units: "RPM", Health: "Critical"}}},
			{ID: "Enclosure.2", Health: "OK", Conditions: []rf.Condition{},
				Temperatures: []rf.Reading{{Name: "Inlet", Value: f(24), Units: "Cel"}},
				Fans:         []rf.Reading{{Name: "Fan 1", Value: f(42), Units: "Percent", Health: "OK"}}},
		},
	}
	got, _ := json.Marshal(snap)
	exp, _ := json.Marshal(want)
	if !bytes.Equal(got, exp) {
		t.Fatalf("snapshot\n got %s\nwant %s", got, exp)
	}
	for _, never := range []string{"SERIAL", "4c4c4544", "redfish/v1", drivertest.Password} {
		if strings.Contains(string(got), never) {
			t.Fatalf("snapshot holds %q", never)
		}
	}
	e.creds.cleared(t)
	for _, s := range e.BMC.Requests() {
		if !strings.HasPrefix(s.Authorization, "Basic ") || s.Method != http.MethodGet {
			t.Fatalf("request %s %s without Basic auth", s.Method, s.Path)
		}
	}
	if n := len(e.BMC.Requests()); n > maxRequests {
		t.Fatalf("%d requests", n)
	}
}

// TestConfine: links stay on the BMC's own Redfish paths, under their parent.
func TestConfine(t *testing.T) {
	t.Parallel()
	ok := []struct{ parent, ref, want string }{
		{"/redfish/v1/Systems", "/redfish/v1/Systems/1", "/redfish/v1/Systems/1"},
		{"/redfish/v1/Systems", "/redfish/v1/Systems/System.Embedded.1/", "/redfish/v1/Systems/System.Embedded.1"},
		{"/redfish/v1", "/redfish/v1/Chassis", "/redfish/v1/Chassis"},
	}
	for _, tc := range ok {
		if got, ok := confine(tc.parent, tc.ref, 1); !ok || got != tc.want {
			t.Errorf("confine(%q, %q) = %q, %v", tc.parent, tc.ref, got, ok)
		}
	}
	bad := []string{"", "https://evil/x", "//evil/x", "/redfish/v1/Systems/../../x", "/redfish/v1/Systems/./1",
		"/redfish/v1/Systems/1?a", "/redfish/v1/Systems/1#x", "/redfish/v1/Systems/%2e%2e", "/redfish/v1/Systems//1",
		"/redfish/v1/Systems/a\\b", "/redfish/v1/Systems/a b", "/redfish/v1/Chassis/1", "/redfish/v1/Systems",
		"/redfish/v1/Systems/1/Bios", "/redfish/v1/SystemsX/1", "redfish/v1/Systems/1", "/redfish/v1/Systems/" + rlo + "1", "/redfish/v1/Systems/..;", "/redfish/v1/Systems/.x",
		"/redfish/v1/Systems/" + strings.Repeat("a", 256)}
	for _, ref := range bad {
		if got, ok := confine("/redfish/v1/Systems", ref, 1); ok {
			t.Errorf("confine(%q) = %q, want refused", ref, got)
		}
	}
	if _, ok := confine(redfishtest.SysPath+"/Actions", redfishtest.ResetPath, 0); !ok {
		t.Error("reset target refused")
	}
}

// TestPrescan: depth, token count and shape are checked before decoding.
func TestPrescan(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in string
		ok bool
	}{
		{`{"a":[1,{"b":2}]}`, true},
		{strings.Repeat(`{"a":`, maxDepth) + `1` + strings.Repeat(`}`, maxDepth), true},
		{strings.Repeat(`{"a":`, maxDepth+1) + `1` + strings.Repeat(`}`, maxDepth+1), false},
		{`[1]`, false}, {`1`, false}, {``, false}, {`{} {}`, false}, {`{"a":NaN}`, false}, {`{"a":1`, false},
		{`{"a":[` + strings.Repeat(`1,`, maxTokens) + `1]}`, false},
	} {
		if err := prescan([]byte(tc.in)); (err == nil) != tc.ok {
			n := len(tc.in)
			if n > 40 {
				n = 40
			}
			t.Errorf("prescan(%s…) = %v", tc.in[:n], err)
		}
	}
}

func write(status int, ctype, body string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if ctype != "" {
			w.Header().Set("Content-Type", ctype)
		}
		w.WriteHeader(status)
		_, _ = io.WriteString(w, body)
	}
}

// notFollowed fails if any requested path contains one of parts.
func notFollowed(t *testing.T, paths []string, parts ...string) {
	t.Helper()
	for _, p := range paths {
		for _, part := range parts {
			if strings.Contains(p, part) {
				t.Fatalf("followed %s", p)
			}
		}
	}
}

// TestHostile: each hostile answer ends within its bounds, with a
// constant error or a dropped or skipped item, and no confined-out path
// is requested.
func TestHostile(t *testing.T) {
	t.Parallel()
	sysCol := "/redfish/v1/Systems"
	enc2 := "/redfish/v1/Chassis/Enclosure.2"
	big := `{"a":"` + strings.Repeat("x", maxBodyBytes) + `"}`
	members := func(n int) string {
		var b strings.Builder
		b.WriteString(`{"Members":[`)
		for i := range n {
			if i > 0 {
				b.WriteByte(',')
			}
			fmt.Fprintf(&b, `{"@odata.id":"/redfish/v1/Systems/S%d"}`, i)
		}
		b.WriteString(`]}`)
		return b.String()
	}
	tests := []struct {
		name    string
		path    string
		h       http.HandlerFunc
		body    string // replaces the resource instead of h
		wantErr error
		check   func(t *testing.T, s rf.Snapshot, paths []string)
		request time.Duration // overrides the request bound
	}{
		{name: "huge root", path: "/redfish/v1/", h: write(200, "application/json", big), wantErr: rf.ErrNoRedfish},
		{name: "html root", path: "/redfish/v1/", h: write(200, "text/html", "<html>"), wantErr: rf.ErrNoRedfish},
		{name: "404 root", path: "/redfish/v1/", h: write(404, "", ""), wantErr: rf.ErrNoRedfish},
		{name: "401", path: "/redfish/v1/", h: write(401, "application/json", "{}"), wantErr: rf.ErrAuth},
		{name: "redirect root", path: "/redfish/v1/", h: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.test/redfish/v1/", http.StatusFound)
		}, wantErr: rf.ErrNoRedfish},
		{name: "lying length", path: "/redfish/v1/", h: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Content-Length", "100")
			_, _ = io.WriteString(w, `{"a":`)
		}, wantErr: rf.ErrUnreachable},
		{name: "slow drip", path: "/redfish/v1/", h: func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"a":"`)
			for r.Context().Err() == nil {
				_, _ = io.WriteString(w, "x")
				w.(http.Flusher).Flush()
				time.Sleep(50 * time.Millisecond)
			}
		}, wantErr: rf.ErrTimeout, request: 500 * time.Millisecond},
		{name: "deep system", path: redfishtest.SysPath,
			body: strings.Repeat(`{"a":`, 10000) + strings.Repeat(`}`, 10000),
			check: func(t *testing.T, s rf.Snapshot, _ []string) {
				if len(s.Systems) != 0 || s.Dropped == 0 {
					t.Fatalf("deep system kept: %+v", s)
				}
			}},
		{name: "many members", path: sysCol, body: members(10000),
			check: func(t *testing.T, s rf.Snapshot, paths []string) {
				n := 0
				for _, p := range paths {
					if strings.HasPrefix(p, sysCol+"/S") {
						n++
					}
				}
				if n != maxSystems || s.Dropped < 10000-maxSystems {
					t.Fatalf("followed %d systems, dropped %d", n, s.Dropped)
				}
			}},
		{name: "links out", path: sysCol, body: `{"Members":[{"@odata.id":"https://evil.test/redfish/v1/Systems/1"},
			{"@odata.id":"//evil.test/x"},{"@odata.id":"/redfish/v1/Systems/../../etc"},{"@odata.id":"/redfish/v1/Systems/1?a=b"},
			{"@odata.id":"/redfish/v1/Systems/%2e%2e"},{"@odata.id":"/redfish/v1/Chassis/1"},{"@odata.id":7}]}`,
			check: func(t *testing.T, s rf.Snapshot, paths []string) {
				if s.Skipped != 6 || s.Dropped != 1 || len(s.Systems) != 0 {
					t.Fatalf("skipped %d dropped %d systems %d", s.Skipped, s.Dropped, len(s.Systems))
				}
				for _, p := range paths {
					if strings.HasPrefix(p, sysCol+"/") || strings.Contains(p, "etc") {
						t.Fatalf("followed %s", p)
					}
				}
			}},
		{name: "thermal outside chassis", path: redfishtest.ChPath,
			body: `{"Status":{"Health":"OK"},"Thermal":{"@odata.id":"/redfish/v1/Chassis/Other/Thermal"}}`,
			check: func(t *testing.T, s rf.Snapshot, paths []string) {
				for _, p := range paths {
					if strings.Contains(p, "Other") {
						t.Fatal("followed a link outside its chassis")
					}
				}
				if s.Skipped == 0 {
					t.Fatal("not counted")
				}
			}},
		{name: "thermal metrics outside chassis", path: enc2 + "/ThermalSubsystem",
			body: `{"ThermalMetrics":{"@odata.id":"/redfish/v1/Chassis/Other/ThermalSubsystem/ThermalMetrics"},
				"Fans":{"@odata.id":"` + enc2 + `/ThermalSubsystem/Fans"}}`,
			check: func(t *testing.T, s rf.Snapshot, paths []string) {
				ch := s.Chassis[1]
				if len(ch.Temperatures) != 0 || len(ch.Fans) != 1 || s.Skipped != 1 {
					t.Fatalf("chassis %+v skipped %d", ch, s.Skipped)
				}
				notFollowed(t, paths, "Other")
			}},
		{name: "fans outside chassis", path: enc2 + "/ThermalSubsystem",
			body: `{"ThermalMetrics":{"@odata.id":"` + enc2 + `/ThermalSubsystem/ThermalMetrics"},
				"Fans":{"@odata.id":"/redfish/v1/Chassis/Other/ThermalSubsystem/Fans"}}`,
			check: func(t *testing.T, s rf.Snapshot, paths []string) {
				ch := s.Chassis[1]
				if len(ch.Temperatures) != 1 || len(ch.Fans) != 0 || s.Skipped != 1 {
					t.Fatalf("chassis %+v skipped %d", ch, s.Skipped)
				}
				notFollowed(t, paths, "Other")
			}},
		{name: "fan member outside fans", path: enc2 + "/ThermalSubsystem/Fans",
			body: `{"Members":[{"@odata.id":"` + enc2 + `/Fans/9"},{"@odata.id":"/redfish/v1/Chassis/Other/Fans/1"},
				{"@odata.id":"` + enc2 + `/ThermalSubsystem/Fans/../../Sensors"},{"@odata.id":"` + enc2 + `/ThermalSubsystem/Fans/1"}]}`,
			check: func(t *testing.T, s rf.Snapshot, paths []string) {
				if ch := s.Chassis[1]; len(ch.Fans) != 1 || s.Skipped != 3 {
					t.Fatalf("chassis %+v skipped %d", ch, s.Skipped)
				}
				notFollowed(t, paths, "Other", enc2+"/Fans/", "Sensors")
			}},
		{name: "system redirect", path: redfishtest.SysPath, h: func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://evil.test"+redfishtest.SysPath, http.StatusTemporaryRedirect)
		}, check: func(t *testing.T, s rf.Snapshot, _ []string) {
			if len(s.Systems) != 0 || s.Dropped != 1 || len(s.Chassis) != 2 {
				t.Fatalf("snapshot %+v", s)
			}
		}},
		{name: "system 401", path: redfishtest.SysPath, h: write(401, "application/json", "{}"), wantErr: rf.ErrAuth},
		{name: "fan 403", path: enc2 + "/ThermalSubsystem/Fans/1", h: write(403, "", ""), wantErr: rf.ErrAuth},
		{name: "hostile values", path: redfishtest.SysPath,
			body: `{"PowerState":"<script>","Status":{"Health":"Fine","Conditions":[{"Severity":"Critical",
				"Message":"a\u0000b` + rlo + `c` + strings.Repeat("m", 400) + `","MessageId":7},{"Severity":"Critical","Message":"ok"}]}}`,
			check: func(t *testing.T, s rf.Snapshot, _ []string) {
				sys := s.Systems[0]
				if sys.PowerState != "" || sys.Health != "" || len(sys.ResetTypes) != 0 || len(sys.Conditions) != 1 ||
					sys.Conditions[0].Message != "ok" || s.Dropped != 1 {
					t.Fatalf("system %+v dropped %d", sys, s.Dropped)
				}
			}},
		{name: "odd readings", path: redfishtest.ChPath + "/Thermal",
			body: `{"Temperatures":[{"Name":"a\u0007b","ReadingCelsius":1e308},{"Name":"x","ReadingCelsius":"hot"},
				{"Name":"y","ReadingCelsius":1e400}],"Fans":[{"Name":"f","Reading":-5,"ReadingUnits":"bogus"}]}`,
			check: func(t *testing.T, s rf.Snapshot, _ []string) {
				ch := s.Chassis[0]
				if len(ch.Temperatures) != 1 || ch.Temperatures[0].Value != nil || ch.Temperatures[0].Name != "a?b" ||
					len(ch.Fans) != 1 || ch.Fans[0].Value != nil || ch.Fans[0].Units != "" {
					t.Fatalf("chassis %+v", ch)
				}
			}},
		{name: "system 503", path: redfishtest.SysPath, h: write(503, "", ""),
			check: func(t *testing.T, s rf.Snapshot, _ []string) {
				if len(s.Systems) != 0 || len(s.Chassis) != 2 {
					t.Fatalf("snapshot %+v", s)
				}
			}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			if tc.request > 0 {
				e.r.request = tc.request
			}
			if tc.h != nil {
				e.fake.Override(tc.path, tc.h)
			} else {
				e.fake.Set(tc.path, tc.body)
			}
			start := time.Now()
			snap, err := e.r.Collect(context.Background(), e.target())
			if d := time.Since(start); d > e.r.poll+time.Second {
				t.Fatalf("took %v", d)
			}
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("err %v, want %v", err, tc.wantErr)
				}
			} else if err != nil {
				t.Fatal(err)
			}
			if err != nil && strings.Contains(err.Error(), "evil") {
				t.Fatalf("error carries BMC data: %v", err)
			}
			if len(e.BMC.Requests()) > maxRequests {
				t.Fatalf("%d requests", len(e.BMC.Requests()))
			}
			for _, p := range e.paths() {
				if !strings.HasPrefix(p, "/redfish/v1/") {
					t.Fatalf("request for %s", p)
				}
			}
			e.creds.cleared(t)
			if tc.check != nil {
				tc.check(t, snap, e.paths())
			}
		})
	}
}

// TestRequestBudget: a BMC with many chassis readings stops at 32 requests.
func TestRequestBudget(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	var fans strings.Builder
	fans.WriteString(`{"Members":[`)
	for i := range maxFanMembers {
		if i > 0 {
			fans.WriteByte(',')
		}
		fmt.Fprintf(&fans, `{"@odata.id":"/redfish/v1/Chassis/Enclosure.2/ThermalSubsystem/Fans/F%d"}`, i)
	}
	fans.WriteString(`]}`)
	e.fake.Set("/redfish/v1/Chassis/Enclosure.2/ThermalSubsystem/Fans", fans.String())
	e.fake.Set("/redfish/v1/Chassis", `{"Members":[{"@odata.id":"/redfish/v1/Chassis/Enclosure.2"},
		{"@odata.id":"/redfish/v1/Chassis/Enclosure.3"}]}`)
	for i := range maxFanMembers {
		e.fake.Set(fmt.Sprintf("/redfish/v1/Chassis/Enclosure.2/ThermalSubsystem/Fans/F%d", i), `{"Name":"f"}`)
	}
	if _, err := e.r.Collect(context.Background(), e.target()); err != nil {
		t.Fatal(err)
	}
	if n := len(e.BMC.Requests()); n > maxRequests {
		t.Fatalf("%d requests", n)
	}
}

// TestCollectRefusals: nothing reaches the BMC without a confirmed pin,
// with another pin, sealed, or for a profile the host no longer resolves;
// a wrong password is ErrAuth.
func TestCollectRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	t.Run("pin reset", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		if err := e.Pins.ResetPin(ctx, e.Admin, e.WS, e.Host.ID, e.Endpoint.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := e.r.Collect(ctx, e.target()); !errors.Is(err, rf.ErrPin) || len(e.BMC.Requests()) != 0 {
			t.Fatalf("err %v, %d requests", err, len(e.BMC.Requests()))
		}
		if len(e.creds.seen) != 0 {
			t.Fatal("a credential was read for an unpinned endpoint")
		}
	})
	t.Run("certificate changed", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.SwapCertificate()
		if _, err := e.r.Collect(ctx, e.target()); !errors.Is(err, rf.ErrPin) || len(e.BMC.Requests()) != 0 {
			t.Fatalf("err %v, %d requests", err, len(e.BMC.Requests()))
		}
	})
	t.Run("other fingerprint", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		tg := e.target()
		tg.Fingerprint = "sha256:" + strings.Repeat("0", 64)
		if _, err := e.r.Collect(ctx, tg); !errors.Is(err, rf.ErrPin) || len(e.BMC.Requests()) != 0 {
			t.Fatalf("err %v, %d requests", err, len(e.BMC.Requests()))
		}
		if len(e.creds.seen) != 0 {
			t.Fatal("a credential was read for another pin")
		}
	})
	t.Run("sealed", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		e.Vault.Seal()
		if _, err := e.r.Collect(ctx, e.target()); !errors.Is(err, vault.ErrSealed) || len(e.BMC.Requests()) != 0 {
			t.Fatalf("err %v, %d requests", err, len(e.BMC.Requests()))
		}
	})
	t.Run("profile changed", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		tg := e.target()
		tg.ProfileID = "other"
		if _, err := e.r.Collect(ctx, tg); !errors.Is(err, rf.ErrNoProfile) || len(e.BMC.Requests()) != 0 {
			t.Fatalf("err %v", err)
		}
		e.AssignProfile(t, "")
		if _, err := e.r.Collect(ctx, e.target()); !errors.Is(err, rf.ErrNoProfile) {
			t.Fatalf("err %v", err)
		}
	})
	t.Run("wrong password", func(t *testing.T) {
		t.Parallel()
		e := newEnv(t)
		p, err := e.Creds.CreateProfile(ctx, e.Admin, e.WS, credential.NewProfile{Name: "wrong", Kind: credential.KindBMC,
			SecretType: credential.SecretPassword, Username: "root", Secret: []byte("wrong-password")})
		if err != nil {
			t.Fatal(err)
		}
		e.AssignProfile(t, p.ID)
		tg := e.target()
		tg.ProfileID = p.ID
		if _, err := e.r.Collect(ctx, tg); !errors.Is(err, rf.ErrAuth) || len(e.BMC.Requests()) != 1 {
			t.Fatalf("err %v, %d requests", err, len(e.BMC.Requests()))
		}
		e.creds.cleared(t)
	})
}

// TestReset: an operator's reset is posted after a fresh read; values the
// BMC does not allow, unknown systems and targets outside the system are
// refused without a POST; a viewer is refused before any request.
func TestReset(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	if p, err := e.r.Reset(ctx, e.Oper, e.target(), redfishtest.System, "GracefulShutdown"); err != nil ||
		p != e.target().ProfileID {
		t.Fatalf("%q %v", p, err)
	}
	if got := e.fake.Resets(); len(got) != 1 || got[0] != "GracefulShutdown" {
		t.Fatalf("resets %v", got)
	}
	e.creds.cleared(t)

	viewer := e.Member(t, rbac.RoleViewer)
	n := len(e.BMC.Requests())
	if _, err := e.r.Reset(ctx, viewer, e.target(), redfishtest.System, "On"); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	if len(e.BMC.Requests()) != n {
		t.Fatal("a viewer's reset reached the BMC")
	}
	for _, tc := range []struct{ name, system, reset string }{
		{"not one of the four", redfishtest.System, "PowerCycle"},
		{"bad system id", "../x", "On"},
		{"unknown system", "System.Embedded.9", "On"},
	} {
		if _, err := e.r.Reset(ctx, e.Oper, e.target(), tc.system, tc.reset); !errors.Is(err, rf.ErrNotAllowed) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	e.fake.Set(redfishtest.SysPath, `{"Actions":{"#ComputerSystem.Reset":{"target":"`+redfishtest.ResetPath+
		`","ResetType@Redfish.AllowableValues":["On"]}}}`)
	if _, err := e.r.Reset(ctx, e.Oper, e.target(), redfishtest.System, "ForceOff"); !errors.Is(err, rf.ErrNotAllowed) {
		t.Fatalf("not allowed by the BMC: %v", err)
	}
	e.fake.Set(redfishtest.SysPath, `{"Actions":{"#ComputerSystem.Reset":{"target":"/redfish/v1/Systems/Other/Actions/ComputerSystem.Reset"}}}`)
	if _, err := e.r.Reset(ctx, e.Oper, e.target(), redfishtest.System, "On"); !errors.Is(err, rf.ErrNotAllowed) {
		t.Fatalf("target outside the system: %v", err)
	}
	e.fake.Set(redfishtest.SysPath, `{"Actions":{"#ComputerSystem.Reset":{"target":"`+redfishtest.ResetPath+`"}}}`)
	e.fake.Override(redfishtest.ResetPath, write(400, "application/json", `{"error":"evil text"}`))
	if _, err := e.r.Reset(ctx, e.Oper, e.target(), redfishtest.System, "On"); !errors.Is(err, rf.ErrResetRefused) {
		t.Fatalf("refused by the BMC: %v", err)
	}
	if got := e.fake.Resets(); len(got) != 1 {
		t.Fatalf("resets %v", got)
	}
	posts := 0
	for _, s := range e.BMC.Requests() {
		if s.Method == http.MethodPost {
			posts++
		}
	}
	if posts != 2 {
		t.Fatalf("%d posts, want 2", posts)
	}
}

// TestNoSecrets: an answer that echoes the credential (the secret, the
// user:secret pair or its base64 form) is dropped, and errors, snapshots
// and logs hold no credential.
func TestNoSecrets(t *testing.T) {
	t.Parallel()
	echoes := map[string]func(r *http.Request) string{
		"header": func(r *http.Request) string { return r.Header.Get("Authorization") },
		"secret": func(*http.Request) string { return drivertest.Password },
		"pair":   func(*http.Request) string { return "root:" + drivertest.Password },
	}
	for name, echo := range echoes {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			e := newEnv(t)
			e.fake.Override(redfishtest.SysPath, func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				_ = json.NewEncoder(w).Encode(map[string]any{"PowerState": "On",
					"Status": map[string]any{"Conditions": []any{map[string]string{"Message": echo(r)}}}})
			})
			snap, err := e.r.Collect(context.Background(), e.target())
			if err != nil {
				t.Fatal(err)
			}
			if len(snap.Systems) != 0 || snap.Dropped == 0 {
				t.Fatalf("echoing system kept: %+v", snap)
			}
			auth := e.BMC.Requests()[0].Authorization
			var logs bytes.Buffer
			slog.New(slog.NewJSONHandler(&logs, nil)).Info("x", "snap", snap, "reader", e.r)
			js, _ := json.Marshal(snap)
			out := string(js) + logs.String() + fmt.Sprintf("%+v %#v", snap, e.r)
			if auth == "" || strings.Contains(out, drivertest.Password) || strings.Contains(out, strings.TrimPrefix(auth, "Basic ")) {
				t.Fatal("credential leaked")
			}
		})
	}
}

// TestResetRefusals: no reset request reaches the BMC without a confirmed
// pin or while sealed, and the credential is cleared when a reset fails.
func TestResetRefusals(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	e.fake.Override(redfishtest.ResetPath, write(500, "", ""))
	if _, err := e.r.Reset(ctx, e.Oper, e.target(), redfishtest.System, "On"); !errors.Is(err, rf.ErrResetRefused) {
		t.Fatalf("refused: %v", err)
	}
	e.creds.cleared(t)
	n := len(e.BMC.Requests())
	if err := e.Pins.ResetPin(ctx, e.Admin, e.WS, e.Host.ID, e.Endpoint.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.r.Reset(ctx, e.Oper, e.target(), redfishtest.System, "On"); !errors.Is(err, rf.ErrPin) {
		t.Fatalf("pin reset: %v", err)
	}
	if len(e.BMC.Requests()) != n {
		t.Fatal("a reset reached the BMC without a confirmed pin")
	}
	e.ConfirmPin(t)
	n = len(e.BMC.Requests())
	e.Vault.Seal()
	if _, err := e.r.Reset(ctx, e.Oper, e.target(), redfishtest.System, "On"); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
	if len(e.BMC.Requests()) != n {
		t.Fatal("a refused reset reached the BMC")
	}
}

// TestPinState: the collector reads an endpoint's pin with no user: the
// confirmed fingerprint, or a constant state; another workspace's
// endpoint is not found (T12). Nothing reaches the BMC.
func TestPinState(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	if fp, err := e.r.PinState(ctx, e.WS, e.Host.ID, e.Endpoint.ID); err != nil || fp != e.Fingerprint {
		t.Fatalf("fp %q, err %v", fp, err)
	}
	if _, err := e.r.PinState(ctx, "other", e.Host.ID, e.Endpoint.ID); !errors.Is(err, rf.ErrNotBMC) {
		t.Fatalf("other workspace: %v", err)
	}
	if _, err := e.r.PinState(ctx, e.WS, e.Host.ID, "nope"); !errors.Is(err, rf.ErrNotBMC) {
		t.Fatalf("unknown endpoint: %v", err)
	}
	if len(e.BMC.Requests()) != 0 {
		t.Fatal("PinState reached the BMC")
	}
	e.SwapCertificate()
	// A user's scan records the other certificate as pending.
	_, _ = e.Pins.ScanCertificate(ctx, e.Oper, e.WS, e.Host.ID, e.Endpoint.ID)
	if _, err := e.r.PinState(ctx, e.WS, e.Host.ID, e.Endpoint.ID); !errors.Is(err, rf.ErrPinChanged) {
		t.Fatalf("changed: %v", err)
	}
	if err := e.Pins.ResetPin(ctx, e.Admin, e.WS, e.Host.ID, e.Endpoint.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.r.PinState(ctx, e.WS, e.Host.ID, e.Endpoint.ID); !errors.Is(err, rf.ErrPinUnconfirmed) {
		t.Fatalf("reset: %v", err)
	}
}

// TestBMCEndpoints: the collector's polled set lists BMC endpoints with
// their own workspace, and no SSH or HTTPS endpoint.
func TestBMCEndpoints(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	e := newEnv(t)
	if _, err := e.Inventory.CreateEndpoint(ctx, "actor", e.WS, e.Host.ID,
		inventory.NewEndpoint{Kind: "ssh", Address: "10.9.9.9"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.Inventory.CreateEndpoint(ctx, "actor", e.WS, e.Host.ID,
		inventory.NewEndpoint{Kind: "https", Address: "10.9.9.8"}); err != nil {
		t.Fatal(err)
	}
	got, err := e.Inventory.BMCEndpoints(ctx)
	if err != nil {
		t.Fatal(err)
	}
	want := []inventory.BMCEndpoint{{WorkspaceID: e.WS, HostID: e.Host.ID, EndpointID: e.Endpoint.ID,
		Address: e.Endpoint.Address, Port: e.Endpoint.Port}}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}
