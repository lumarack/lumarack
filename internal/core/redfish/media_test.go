package redfish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// tokenText stands for a token in a library URL.
const tokenText = "TOKEN-SECRET-abcdefghijklmnopqrstuvwxyz0123"

// fakeMedia is a MediaReader over the harness's world: an endpoint the
// world does not hold under the target's workspace and host is ErrNotBMC.
type fakeMedia struct {
	w *world

	mu       sync.Mutex
	calls    []string
	preErr   error // returned before the URL is asked for
	postErr  error // returned after it
	slot     MediaSlot
	noEcho   bool // the BMC shows no Image for an inserted slot
	block    chan struct{}
	inAction chan struct{}
	urls     []MediaURL
}

func (f *fakeMedia) found(t Target) (string, bool) {
	f.w.mu.Lock()
	defer f.w.mu.Unlock()
	for _, e := range f.w.eps {
		if e.WorkspaceID == t.WorkspaceID && e.HostID == t.HostID && e.EndpointID == t.EndpointID {
			return f.w.assigned[t.HostID], true
		}
	}
	return "", false
}

func (f *fakeMedia) run(t Target, call string) (string, error) {
	profile, ok := f.found(t)
	if !ok {
		return "", ErrNotBMC
	}
	f.mu.Lock()
	block, in := f.block, f.inAction
	f.calls = append(f.calls, t.EndpointID+":"+call)
	err := f.preErr
	f.mu.Unlock()
	if block != nil {
		in <- struct{}{}
		<-block
	}
	return profile, err
}

func (f *fakeMedia) MediaSlots(_ context.Context, _ string, t Target, system string, match TokenMatch) (string, []MediaSlot, error) {
	p, err := f.run(t, "slots:"+system)
	if err != nil {
		return p, nil, err
	}
	s := MediaSlot{ID: "1", MediaTypes: []string{MediaCD}, Inserted: true}
	s.TokenID, s.Image, _ = match("https://vm/vm/" + tokenText + "/rescue.iso")
	return p, []MediaSlot{s}, nil
}

func (f *fakeMedia) InsertMedia(ctx context.Context, _ string, t Target, system, slot string, src MediaSource) (string, error) {
	p, err := f.run(t, fmt.Sprintf("insert:%s:%s:usb=%v", system, slot, src.USB))
	if err != nil {
		return p, err
	}
	u, err := src.URL(ctx)
	if err != nil {
		return p, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.urls = append(f.urls, u)
	return p, f.postErr
}

func (f *fakeMedia) EjectMedia(_ context.Context, _ string, t Target, system, slot string, match TokenMatch) (string, MediaSlot, error) {
	p, err := f.run(t, "eject:"+system+":"+slot)
	if err != nil {
		return p, MediaSlot{}, err
	}
	f.mu.Lock()
	s := f.slot
	f.mu.Unlock()
	if s.Host == "" && !f.noEcho {
		s.TokenID, s.Image, _ = match("https://vm/vm/" + tokenText + "/rescue.iso")
	}
	return p, s, f.postErr
}

func (f *fakeMedia) BootOnce(_ context.Context, _ string, t Target, system string, match TokenMatch) (string, []MediaSlot, error) {
	p, err := f.run(t, "boot:"+system)
	if err != nil {
		return p, nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var mounted []MediaSlot
	if f.slot.Inserted {
		s := f.slot
		if s.Host == "" {
			s.TokenID, s.Image, _ = match("https://vm/vm/" + tokenText + "/rescue.iso")
		}
		mounted = append(mounted, s)
	}
	return p, mounted, f.postErr
}

func (f *fakeMedia) ncalls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// fakeTokens is a token store: tokens are numbered, and a URL with
// tokenText matches the last token issued for that endpoint.
type fakeTokens struct {
	mu       sync.Mutex
	issued   []string // ws:endpoint:image:ttl
	revoked  []string // id:reason
	last     map[string]string
	slots    map[string]string // token ID: ws:endpoint:slot
	gone     map[string]bool
	issueErr error
}

func (f *fakeTokens) Images(context.Context) ([]LibraryImage, error) {
	return []LibraryImage{{Name: "rescue.iso", Size: 10, SHA256: "ab12"}}, nil
}

func (*fakeTokens) Scheme() string { return "http" }

func (f *fakeTokens) Issue(_ context.Context, _, ws, ep, slot, image string, ttl time.Duration) (MediaToken, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.issueErr != nil {
		return MediaToken{}, f.issueErr
	}
	id := fmt.Sprintf("tok-%d", len(f.issued)+1)
	f.issued = append(f.issued, ws+":"+ep+":"+image+":"+ttl.String())
	if f.last == nil {
		f.last = map[string]string{}
	}
	f.last[ws+":"+ep] = id
	if f.slots == nil {
		f.slots, f.gone = map[string]string{}, map[string]bool{}
	}
	f.slots[id] = ws + ":" + ep + ":" + slot
	return MediaToken{ID: id, URL: NewMediaURL("https://vm/vm/" + tokenText + "/" + image),
		Image: LibraryImage{Name: image, SHA256: "ab12"}, Scheme: "http", Expires: t0.Add(ttl)}, nil
}

func (f *fakeTokens) Revoke(_ context.Context, _, _, id, reason string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.gone[id] {
		f.revoked = append(f.revoked, id+":"+reason)
		f.gone[id] = true
	}
	return nil
}

func (f *fakeTokens) RevokeSlot(_ context.Context, _, ws, ep, slot, reason string) ([]string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var ids []string
	for i := 1; i <= len(f.issued); i++ {
		id := fmt.Sprintf("tok-%d", i)
		if f.slots[id] == ws+":"+ep+":"+slot && !f.gone[id] {
			f.revoked = append(f.revoked, id+":"+reason)
			f.gone[id] = true
			ids = append(ids, id)
		}
	}
	return ids, nil
}

func (f *fakeTokens) Match(ws, ep, raw string) (string, string, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	id, ok := f.last[ws+":"+ep]
	if !ok || f.gone[id] || !strings.Contains(raw, tokenText) {
		return "", "", false
	}
	return id, "rescue.iso", true
}

func (f *fakeTokens) state() (issued, revoked []string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.issued), slices.Clone(f.revoked)
}

// fakeHosts names hosts h<x> "host-<x>"; hA is in prod.
type fakeHosts struct{}

func (fakeHosts) Host(_ context.Context, ws, host string) (inventory.HostView, []inventory.Endpoint, error) {
	if !strings.HasPrefix(host, "h") || len(host) != 2 || (host == "hA") != (ws == "A") {
		return inventory.HostView{}, nil, inventory.ErrNotFound
	}
	var v inventory.HostView
	v.ID, v.Name = host, "host-"+host[1:]
	env := "staging"
	if host == "hA" {
		env = "prod"
	}
	v.Environment.Value = &env
	return v, nil, nil
}

// mediaHarness is powerHarness with media enabled over fakes.
func mediaHarness(t *testing.T) (*harness, *Service, *fakeMedia, *fakeTokens) {
	t.Helper()
	h, s := powerHarness(t)
	toks := &fakeTokens{}
	s.EnableMedia(toks, fakeHosts{})
	m := &fakeMedia{w: h.w}
	s.media = m
	return h, s, m, toks
}

// mediaDetails are the only details a media event may hold.
var mediaDetails = []string{"host", "system", "slot", "scheme", "image", "image_sha256", "token_id", "expires_at",
	"url_host", "url_sha256", "profile", "reason", "suppressed", "requested_workspace", "environment", "revoke_failed"}

// mediaEvents returns the events of action, checking each holds only
// allowlisted details and no token, URL path or query.
func (w *world) mediaEvents(t *testing.T, action string) []audit.Event {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	var out []audit.Event
	for _, e := range w.events {
		if e.Action != action {
			continue
		}
		raw, _ := json.Marshal(e)
		for _, never := range []string{tokenText, "/vm/", "SIGNED", "secret-path", "pw@"} {
			if strings.Contains(string(raw), never) {
				t.Fatalf("%q in %s", never, raw)
			}
		}
		for k := range e.Details {
			if !slices.Contains(mediaDetails, k) {
				t.Fatalf("detail %q outside the allowlist: %s", k, raw)
			}
		}
		out = append(out, e)
	}
	return out
}

var libInsert = InsertRequest{System: "S1", Slot: "1", Image: "rescue.iso"}

// TestMediaAuthz: every media action needs power in the endpoint's own
// workspace, through rbac.Authorize, before the reader or the token store
// is called; refusals are audited (T79, G3, T12).
func TestMediaAuthz(t *testing.T) {
	t.Parallel()
	h, s, m, toks := mediaHarness(t)
	ctx := context.Background()
	act := func(user, ws, host, ep string) []error {
		h.t = h.t.Add(time.Minute) // past the gate and the limits
		_, ierr := s.InsertMedia(ctx, user, ws, host, ep, libInsert)
		return []error{ierr, s.EjectMedia(ctx, user, ws, host, ep, "S1", "1"),
			s.BootMedia(ctx, user, ws, host, ep, "S1", "host-A")}
	}
	for _, tc := range []struct {
		user, ws, host, ep string
		want               error
	}{
		{"viewer", "A", "hA", "eA", rbac.ErrForbidden},
		{"stranger", "A", "hA", "eA", rbac.ErrNotMember},
		{"oper", "B", "hA", "eA", ErrNotFound},
	} {
		for i, err := range act(tc.user, tc.ws, tc.host, tc.ep) {
			if !errors.Is(err, tc.want) {
				t.Errorf("%s %d: %v, want %v", tc.user, i, err, tc.want)
			}
		}
		if _, err := s.MediaSlots(ctx, tc.user, tc.ws, tc.host, tc.ep, "S1"); !errors.Is(err, tc.want) {
			t.Errorf("%s slots: %v", tc.user, err)
		}
	}
	if issued, _ := toks.state(); len(issued) != 0 {
		t.Fatalf("tokens issued %v", issued)
	}
	// Only "oper" through B reached the reader, which refused the endpoint.
	for _, c := range m.calls {
		if !strings.HasPrefix(c, "eA:") {
			t.Fatalf("call %q", c)
		}
	}
	for _, action := range []string{ActionMediaInsert, ActionMediaEject, ActionMediaBoot} {
		evs := h.w.mediaEvents(t, action)
		if len(evs) != 3 {
			t.Fatalf("%s: %d events", action, len(evs))
		}
		for i, reason := range []string{"forbidden", "not_member", "not_found"} {
			if e := evs[i]; e.Details["reason"] != reason || e.Result != "failure" || e.Target != "endpoint:eA" {
				t.Errorf("%s %d: %+v", action, i, e)
			}
		}
		if evs[1].WorkspaceID != "" || evs[1].Details["requested_workspace"] != "A" {
			t.Errorf("not-member event %+v", evs[1])
		}
	}
	h.t = h.t.Add(time.Minute)
	if _, err := s.InsertMedia(ctx, "oper", "A", "hA", "eA", libInsert); err != nil {
		t.Fatalf("operator: %v", err)
	}
	if issued, _ := toks.state(); len(issued) != 1 || issued[0] != "A:eA:rescue.iso:4h0m0s" {
		t.Fatalf("issued %v", issued)
	}
}

// TestMediaValidation: only valid systems, slots, library names, URLs and
// lifetimes pass; nothing invalid reaches the reader or issues a token,
// and a refused URL is never recorded (T9.9 Decision 6).
func TestMediaValidation(t *testing.T) {
	t.Parallel()
	h, s, m, toks := mediaHarness(t)
	ctx := context.Background()
	for i, req := range []InsertRequest{
		{System: "S1", Slot: "1"},
		{System: "S1", Slot: "1", Image: "rescue.iso", URL: "https://x.example/a.iso"},
		{System: "S1", Slot: "1", Image: "../etc/passwd"},
		{System: "S1", Slot: "1", Image: "rescue.exe"},
		{System: "S1", Slot: "1", Image: ".hidden.iso"},
		{System: "../x", Slot: "1", Image: "rescue.iso"},
		{System: "S1", Slot: "a/b", Image: "rescue.iso"},
		{System: "S1", Slot: "1", Image: "rescue.iso", TTL: 30 * time.Second},
		{System: "S1", Slot: "1", Image: "rescue.iso", TTL: 25 * time.Hour},
		{System: "S1", Slot: "1", URL: "ftp://x.example/a.iso"},
		{System: "S1", Slot: "1", URL: "https://user:pw@x.example/secret-path.iso"}, //nolint:gosec // G101: a URL with user info, refused
		{System: "S1", Slot: "1", URL: "https://x.example/a.iso#frag"},
		{System: "S1", Slot: "1", URL: "https://x.example:0/a.iso"},
		{System: "S1", Slot: "1", URL: "https://x.example:70000/a.iso"},
		{System: "S1", Slot: "1", URL: "https://x.example:/a.iso"},
		{System: "S1", Slot: "1", URL: "https:///a.iso"},
		{System: "S1", Slot: "1", URL: "https://x.example/a b.iso"},
		{System: "S1", Slot: "1", URL: "https://x.example/\u202e.iso"},
		{System: "S1", Slot: "1", URL: "https://ex_ample!/a.iso"},
		{System: "S1", Slot: "1", URL: "https://x.example/" + strings.Repeat("a", MaxMediaURL)},
		{System: "S1", Slot: "1", URL: "mailto:a@x.example"},
	} {
		h.t = h.t.Add(time.Minute)
		if _, err := s.InsertMedia(ctx, "oper", "A", "hA", "eA", req); !errors.Is(err, ErrInvalidMedia) {
			t.Errorf("%d %+v: %v", i, req, err)
		}
	}
	for i, tc := range [][2]string{{"../x", "1"}, {"S1", ""}, {"S1", strings.Repeat("s", 65)}} {
		h.t = h.t.Add(time.Minute)
		if err := s.EjectMedia(ctx, "oper", "A", "hA", "eA", tc[0], tc[1]); !errors.Is(err, ErrInvalidMedia) {
			t.Errorf("eject %d: %v", i, err)
		}
	}
	if _, err := s.MediaSlots(ctx, "oper", "A", "hA", "eA", "a/b"); !errors.Is(err, ErrInvalidMedia) {
		t.Errorf("slots: %v", err)
	}
	if n := m.ncalls(); n != 0 {
		t.Fatalf("%d reader calls", n)
	}
	if issued, _ := toks.state(); len(issued) != 0 {
		t.Fatalf("issued %v", issued)
	}
	for _, e := range h.w.mediaEvents(t, ActionMediaInsert) {
		if e.Details["reason"] != "invalid" || e.Details["url_host"] != nil {
			t.Errorf("event %+v", e)
		}
	}
	// A valid URL: its host and digest are recorded, not its path, and a
	// .img path needs a USB slot.
	h.t = h.t.Add(time.Minute)
	out, err := s.InsertMedia(ctx, "oper", "A", "hA", "eA", InsertRequest{System: "S1", Slot: "2",
		URL: "https://images.example:8443/secret-path/a.IMG?sig=SIGNED"})
	if err != nil || out.Host != "images.example" || out.Scheme != "https" || out.TokenID != "" {
		t.Fatalf("%+v %v", out, err)
	}
	if m.calls[0] != "eA:insert:S1:2:usb=true" || len(m.urls) != 1 ||
		m.urls[0].Reveal() != "https://images.example:8443/secret-path/a.IMG?sig=SIGNED" {
		t.Fatalf("calls %v", m.calls)
	}
	evs := h.w.mediaEvents(t, ActionMediaInsert)
	if e := evs[len(evs)-1]; e.Result != "success" || e.Details["url_host"] != "images.example" ||
		len(e.Details["url_sha256"].(string)) != 64 || e.Details["scheme"] != "https" || e.Details["image"] != nil {
		t.Fatalf("URL event %+v", e)
	}
}

// TestMediaLimits: one media action in flight per endpoint, one per
// endpoint per 10 s, 10 per user a minute (T9.9 Decision 5); refusals
// pass through the gate.
func TestMediaLimits(t *testing.T) {
	t.Parallel()
	h := newHarness(t, 5*time.Minute)
	for i := range 12 {
		h.w.add("A", "hA", fmt.Sprintf("e%d", i))
	}
	s := newOnService(h.Collector, roles{"oper/A": powerPerms, "other/A": powerPerms})
	s.EnableMedia(&fakeTokens{}, fakeHosts{})
	m := &fakeMedia{w: h.w}
	s.media = m
	ctx := context.Background()
	boot := func(user, ep string) error { return s.BootMedia(ctx, user, "A", "hA", ep, "S1", "host-A") }

	if err := boot("oper", "e0"); err != nil {
		t.Fatal(err)
	}
	h.t = h.t.Add(9 * time.Second)
	if err := s.EjectMedia(ctx, "other", "A", "hA", "e0", "S1", "1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("within 10 s: %v", err)
	}
	h.t = h.t.Add(time.Second)
	if err := boot("other", "e0"); err != nil {
		t.Fatalf("after 10 s: %v", err)
	}
	// Power and media actions share the endpoint's slot and gap (review
	// L1), but not the per-user count.
	if err := s.Power(ctx, "other", "A", "hA", "e0", "S1", "On"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("power within the media gap: %v", err)
	}
	h.t = h.t.Add(10 * time.Second)
	if err := s.Power(ctx, "other", "A", "hA", "e0", "S1", "On"); err != nil {
		t.Fatalf("power: %v", err)
	}

	block, in := make(chan struct{}), make(chan struct{}, 1)
	m.mu.Lock()
	m.block, m.inAction = block, in
	m.mu.Unlock()
	h.t = h.t.Add(time.Minute)
	done := make(chan error)
	go func() { done <- boot("oper", "e1") }()
	<-in
	if _, err := s.InsertMedia(ctx, "other", "A", "hA", "e1", libInsert); !errors.Is(err, ErrBusy) {
		t.Fatalf("in flight: %v", err)
	}
	if err := s.Power(ctx, "other", "A", "hA", "e1", "S1", "On"); !errors.Is(err, ErrBusy) {
		t.Fatalf("power while a media action is in flight: %v", err)
	}
	close(block)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	m.mu.Lock()
	m.block = nil
	m.mu.Unlock()

	h.t = h.t.Add(time.Minute)
	for i := range 10 {
		if err := boot("oper", fmt.Sprintf("e%d", i+2)); err != nil {
			t.Fatalf("action %d: %v", i, err)
		}
	}
	if err := boot("oper", "e0"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("11th: %v", err)
	}
	if err := boot("oper", "e1"); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("12th: %v", err)
	}
	evs := h.w.mediaEvents(t, ActionMediaBoot)
	limited := 0
	for _, e := range evs {
		if e.Details["reason"] == "rate_limited" && e.UserID == "oper" {
			limited++
		}
	}
	if limited != 1 {
		t.Fatalf("%d rate_limited events for oper, want 1 through the gate", limited)
	}
}

// TestMediaTokens: a library token is issued only when the reader asks for
// the URL, is revoked when the insert fails, and is revoked on eject even
// when the BMC refuses the eject; the API answer and the events never hold
// the token.
func TestMediaTokens(t *testing.T) {
	t.Parallel()
	h, s, m, toks := mediaHarness(t)
	ctx := context.Background()

	out, err := s.InsertMedia(ctx, "oper", "A", "hA", "eA", InsertRequest{System: "S1", Slot: "1",
		Image: "rescue.iso", TTL: 2 * time.Hour})
	if err != nil || out.TokenID != "tok-1" || out.Image != "rescue.iso" || out.SHA256 != "ab12" || out.Scheme != "http" ||
		!out.Expires.Equal(t0.Add(2*time.Hour)) || out.Host != "" {
		t.Fatalf("%+v %v", out, err)
	}
	if strings.Contains(fmt.Sprintf("%+v %#v", out, m.urls), tokenText) {
		t.Fatal("the token reached the answer or a printed URL")
	}
	evs := h.w.mediaEvents(t, ActionMediaInsert)
	if e := evs[0]; e.Result != "success" || e.Details["image"] != "rescue.iso" || e.Details["image_sha256"] != "ab12" ||
		e.Details["token_id"] != "tok-1" || e.Details["scheme"] != "http" || e.Details["profile"] != "p-A" ||
		e.Details["expires_at"] != t0.Add(2*time.Hour).Format(time.RFC3339) {
		t.Fatalf("insert event %+v", e)
	}

	// The slot read shows the matched token, not the URL.
	h.t = h.t.Add(time.Minute)
	slots, err := s.MediaSlots(ctx, "oper", "A", "hA", "eA", "S1")
	if err != nil || len(slots) != 1 || slots[0].TokenID != "tok-1" || slots[0].Image != "rescue.iso" {
		t.Fatalf("%+v %v", slots, err)
	}

	// A refused eject still revokes the token.
	h.t = h.t.Add(time.Minute)
	m.mu.Lock()
	m.postErr = ErrMediaRefused
	m.mu.Unlock()
	if err := s.EjectMedia(ctx, "oper", "A", "hA", "eA", "S1", "1"); !errors.Is(err, ErrMediaRefused) {
		t.Fatal(err)
	}
	if _, revoked := toks.state(); !slices.Equal(revoked, []string{"tok-1:eject"}) {
		t.Fatalf("revoked %v", revoked)
	}
	if issued, _ := toks.state(); issued[0] != "A:eA:rescue.iso:2h0m0s" || toks.slots["tok-1"] != "A:eA:S1/1" {
		t.Fatalf("token not bound to its slot: %v %v", issued, toks.slots)
	}
	ej := h.w.mediaEvents(t, ActionMediaEject)
	if e := ej[0]; e.Details["token_id"] != "tok-1" || e.Details["image"] != "rescue.iso" || e.Details["reason"] != "refused" {
		t.Fatalf("eject event %+v", e)
	}

	// A failed insert revokes its token; one refused before the URL was
	// asked for issued none.
	h.t = h.t.Add(time.Minute)
	if _, err := s.InsertMedia(ctx, "oper", "A", "hA", "eA", libInsert); !errors.Is(err, ErrMediaRefused) {
		t.Fatal(err)
	}
	issued, revoked := toks.state()
	if len(issued) != 2 || !slices.Equal(revoked, []string{"tok-1:eject", "tok-2:insert_failed"}) {
		t.Fatalf("issued %v revoked %v", issued, revoked)
	}
	m.mu.Lock()
	m.preErr, m.postErr = ErrMediaInserted, nil
	m.mu.Unlock()
	h.t = h.t.Add(time.Minute)
	if _, err := s.InsertMedia(ctx, "oper", "A", "hA", "eA", libInsert); !errors.Is(err, ErrMediaInserted) {
		t.Fatal(err)
	}
	if issued, _ := toks.state(); len(issued) != 2 {
		t.Fatalf("issued %v", issued)
	}

	// The token store's refusals map to constant reasons.
	m.mu.Lock()
	m.preErr = nil
	m.mu.Unlock()
	toks.mu.Lock()
	toks.issueErr = ErrNoImage
	toks.mu.Unlock()
	h.t = h.t.Add(time.Minute)
	if _, err := s.InsertMedia(ctx, "oper", "A", "hA", "eA", libInsert); !errors.Is(err, ErrNoImage) {
		t.Fatal(err)
	}
	evs = h.w.mediaEvents(t, ActionMediaInsert)
	if e := evs[len(evs)-1]; e.Details["reason"] != "no_image" {
		t.Fatalf("event %+v", e)
	}

	// Without built-in serving, a library image is refused; a URL is not.
	s.EnableMedia(nil, fakeHosts{})
	s.media = m
	h.t = h.t.Add(time.Minute)
	if _, err := s.InsertMedia(ctx, "oper", "A", "hA", "eA", libInsert); !errors.Is(err, ErrNoLibrary) {
		t.Fatal(err)
	}
	if _, err := s.InsertMedia(ctx, "oper", "A", "hA", "eA", InsertRequest{System: "S1", Slot: "1",
		URL: "http://10.1.2.3/a.iso"}); err != nil {
		t.Fatal(err)
	}
	lib, err := s.MediaImages(ctx, "viewer", "A", rbac.VisibleSet{})
	if err != nil || lib.Enabled || len(lib.Images) != 0 {
		t.Fatalf("%+v %v", lib, err)
	}
}

// TestMediaBootConfirm: the boot override on a prod host needs its name
// typed; other environments do not.
func TestMediaBootConfirm(t *testing.T) {
	t.Parallel()
	h, s, m, _ := mediaHarness(t)
	ctx := context.Background()
	for _, confirm := range []string{"", "host-a", "host-A ", "hA"} {
		h.t = h.t.Add(time.Minute)
		if err := s.BootMedia(ctx, "oper", "A", "hA", "eA", "S1", confirm); !errors.Is(err, ErrConfirm) {
			t.Fatalf("%q: %v", confirm, err)
		}
	}
	if m.ncalls() != 0 {
		t.Fatal("an unconfirmed boot reached the reader")
	}
	evs := h.w.mediaEvents(t, ActionMediaBoot)
	if len(evs) != 4 || evs[0].Details["reason"] != "confirm" || evs[0].Details["environment"] != "prod" {
		t.Fatalf("events %+v", evs)
	}
	h.t = h.t.Add(time.Minute)
	if err := s.BootMedia(ctx, "oper", "A", "hA", "eA", "S1", "host-A"); err != nil {
		t.Fatal(err)
	}
	h.t = h.t.Add(time.Minute)
	if err := s.BootMedia(ctx, "oper", "B", "hB", "eB", "S1", ""); err != nil {
		t.Fatalf("staging: %v", err)
	}
	if got := m.calls; !slices.Equal(got, []string{"eA:boot:S1", "eB:boot:S1"}) {
		t.Fatalf("calls %v", got)
	}
}

// TestMediaImages: the library is listed for view members of the
// workspace only.
func TestMediaImages(t *testing.T) {
	t.Parallel()
	_, s, _, _ := mediaHarness(t)
	ctx := context.Background()
	lib, err := s.MediaImages(ctx, "viewer", "A", rbac.VisibleSet{})
	if err != nil || !lib.Enabled || lib.Scheme != "http" || len(lib.Images) != 1 || lib.Images[0].Name != "rescue.iso" {
		t.Fatalf("%+v %v", lib, err)
	}
	if _, err := s.MediaImages(ctx, "stranger", "A", rbac.VisibleSet{}); !errors.Is(err, rbac.ErrNotMember) {
		t.Fatalf("stranger: %v", err)
	}
}

// TestMediaSlotBinding: tokens are bound to their slot, so an eject
// revokes the slot's token even when the BMC shows no Image, and a new
// insert into a slot the BMC shows empty revokes its stale token (review
// M1, L2). The boot event names the mounted image (L5) and slot reads are
// audited (M2).
func TestMediaSlotBinding(t *testing.T) {
	t.Parallel()
	h, s, m, toks := mediaHarness(t)
	ctx := context.Background()
	insert := func() {
		t.Helper()
		h.t = h.t.Add(time.Minute)
		if _, err := s.InsertMedia(ctx, "oper", "B", "hB", "eB", libInsert); err != nil {
			t.Fatal(err)
		}
	}
	insert()
	insert() // the BMC (fake) showed the slot empty: tok-1 is stale
	if _, revoked := toks.state(); !slices.Equal(revoked, []string{"tok-1:slot_reused"}) {
		t.Fatalf("revoked %v", revoked)
	}

	// Boot names the image in the CD slot.
	m.mu.Lock()
	m.slot = MediaSlot{ID: "1", MediaTypes: []string{MediaCD}, Inserted: true}
	m.mu.Unlock()
	h.t = h.t.Add(time.Minute)
	if err := s.BootMedia(ctx, "oper", "B", "hB", "eB", "S1", ""); err != nil {
		t.Fatal(err)
	}
	if e := h.w.mediaEvents(t, ActionMediaBoot)[0]; e.Details["token_id"] != "tok-2" || e.Details["image"] != "rescue.iso" ||
		e.Details["slot"] != "1" {
		t.Fatalf("boot event %+v", e)
	}

	// The BMC shows no Image: the eject still revokes the slot's token.
	m.mu.Lock()
	m.noEcho = true
	m.mu.Unlock()
	h.t = h.t.Add(time.Minute)
	if err := s.EjectMedia(ctx, "oper", "B", "hB", "eB", "S1", "1"); err != nil {
		t.Fatal(err)
	}
	if _, revoked := toks.state(); !slices.Equal(revoked, []string{"tok-1:slot_reused", "tok-2:eject"}) {
		t.Fatalf("revoked %v", revoked)
	}
	if e := h.w.mediaEvents(t, ActionMediaEject)[0]; e.Details["token_id"] != "tok-2" || e.Result != "success" {
		t.Fatalf("eject event %+v", e)
	}

	// Slot reads are audited.
	h.t = h.t.Add(time.Minute)
	if _, err := s.MediaSlots(ctx, "oper", "B", "hB", "eB", "S1"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.MediaSlots(ctx, "viewer", "A", "hA", "eA", "S1"); !errors.Is(err, rbac.ErrForbidden) {
		t.Fatal(err)
	}
	evs := h.w.mediaEvents(t, ActionMediaRead)
	if len(evs) != 2 || evs[0].Result != "success" || evs[0].Details["profile"] != "p-B" || evs[0].Details["system"] != "S1" ||
		evs[1].Details["reason"] != "forbidden" {
		t.Fatalf("read events %+v", evs)
	}
}

// VisibleHostIDs lists no host: the fake has no visible set (T10.1b2b).
func (fakeHosts) VisibleHostIDs(context.Context, rbac.VisibleSet) (map[string]bool, error) {
	return map[string]bool{}, nil
}
