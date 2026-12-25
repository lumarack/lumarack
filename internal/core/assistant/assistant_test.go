package assistant

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/vault/vaulttest"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

type fakeInv map[string]string

func (f fakeInv) Host(_ context.Context, _, id string) (inventory.HostView, []inventory.Endpoint, error) {
	name, ok := f[id]
	if !ok {
		return inventory.HostView{}, nil, inventory.ErrNotFound
	}
	return inventory.HostView{Host: inventory.Host{ID: id, Name: name, DetectedIcon: "debian"}}, nil, nil
}

// fakeAuthz lets "u" connect to every host but "hidden".
type fakeAuthz struct{}

func (fakeAuthz) AuthorizeHost(_ context.Context, user string, _ rbac.Permission, _, host string) error {
	if user != "u" && user != "v" || host == "hidden" {
		return rbac.ErrForbidden
	}
	return nil
}

func (fakeAuthz) AuthorizeSomeHost(_ context.Context, user string, _ rbac.Permission, _ string) error {
	if user != "u" && user != "v" {
		return rbac.ErrForbidden
	}
	return nil
}

type fakeVault struct {
	mu      sync.Mutex
	secrets map[string]string
	n       int
	sealed  bool
}

func (v *fakeVault) PutBoundSecretTx(_ context.Context, _ *sql.Tx, _, p []byte) (string, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.n++
	id := "s" + strings.Repeat("x", v.n)
	v.secrets[id] = string(p)
	return id, nil
}

func (v *fakeVault) BoundSecret(_ context.Context, _ vault.Querier, id string, _ []byte) ([]byte, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return []byte(v.secrets[id]), nil
}

func (v *fakeVault) DeleteSecretTx(_ context.Context, _ *sql.Tx, id string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.secrets, id)
	return nil
}

// sealed is what the fake vault reports.
func (v *fakeVault) Status(context.Context) (vault.Status, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.sealed {
		return vault.Status{State: vault.StateSealed}, nil
	}
	return vault.Status{State: vault.StateUnsealed}, nil
}

type fakeAudit struct {
	mu     sync.Mutex
	events []audit.Event
}

func (a *fakeAudit) Append(_ context.Context, e audit.Event) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.events = append(a.events, e)
	return nil
}

func (a *fakeAudit) AppendTx(ctx context.Context, _ *sql.Tx, e audit.Event) error {
	return a.Append(ctx, e)
}

type publicResolver map[string]string

func (r publicResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	ip, ok := r[host]
	if !ok {
		return nil, errors.New("no such host")
	}
	return []netip.Addr{netip.MustParseAddr(ip)}, nil
}

type rig struct {
	*Service
	vault *fakeVault
	log   *fakeAudit
}

func newRig(t *testing.T) rig {
	t.Helper()
	v, a := &fakeVault{secrets: map[string]string{}}, &fakeAudit{}
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	s := New(Deps{DB: db.DB, Inv: fakeInv{"h1": "web-01", "hidden": "secret-db"}, Authz: fakeAuthz{},
		Vault: v, Audit: a, Guard: netguard.Guard{
			Resolver: publicResolver{"api.example.com": "203.0.113.7", "api.anthropic.com": "203.0.113.8",
				"generativelanguage.googleapis.com": "203.0.113.9",
				"inside.example.com":                "127.0.0.1", "lan": "10.0.0.5", "meta": "169.254.169.254"},
			Own: func() ([]netip.Prefix, error) { return nil, nil },
		}})
	return rig{s, v, a}
}

// only is the ID of the first provider, or "".
func (r rig) only(ctx context.Context) string {
	if list, err := r.Providers(ctx); err == nil && len(list) > 0 {
		return list[0].ID
	}
	return ""
}

// Configure, Preview and Start are the service's for the tests of one provider.
func (r rig) Configure(ctx context.Context, actor string, ch Change) (Config, error) {
	if ch.Name == "" {
		ch.Name = "Test"
	}
	return r.Service.Configure(ctx, actor, r.only(ctx), ch)
}

func (r rig) Preview(ctx context.Context, user, ws string, in Input) (Preview, error) {
	in.ProviderID = r.only(ctx)
	return r.Service.Preview(ctx, user, ws, in)
}

func (r rig) Start(ctx context.Context, user, ws string, session Session, in Input, hash string) (Job, error) {
	in.ProviderID = r.only(ctx)
	return r.Service.Start(ctx, user, ws, session, in, hash)
}

// provider is a fake model that answers with reply in the stream format of
// its path.
func provider(t *testing.T, reply func(w http.ResponseWriter, r *http.Request)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(reply))
	t.Cleanup(srv.Close)
	return srv
}

const openAIAnswer = `data: {"choices":[{"delta":{"content":"Run "}}]}

data: {"choices":[{"delta":{"content":"uptime."},"finish_reason":"stop"}]}

data: [DONE]

`

func local(t *testing.T, s rig, url string) {
	t.Helper()
	if _, err := s.Configure(t.Context(), "admin", Change{Enabled: true, Provider: ProviderLocal, BaseURL: url + "/v1",
		Model: "llama3.3", DailyLimit: 100, Key: []byte("k-local")}); err != nil {
		t.Fatal(err)
	}
}

func wait(t *testing.T, s *Service, id string) Job {
	t.Helper()
	for range 500 {
		j, err := s.Job("u", "w", id)
		if err != nil {
			t.Fatal(err)
		}
		if j.State != StateRunning {
			return j
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("still running")
	return Job{}
}

func TestAskSendsWhatWasShown(t *testing.T) {
	t.Parallel()
	var got struct {
		auth, path string
		body       map[string]any
	}
	srv := provider(t, func(w http.ResponseWriter, r *http.Request) {
		got.auth, got.path = r.Header.Get("Authorization"), r.URL.Path
		_ = json.NewDecoder(r.Body).Decode(&got.body)
		_, _ = io.WriteString(w, openAIAnswer)
	})
	s := newRig(t)
	local(t, s, srv.URL)
	in := Input{Kind: KindCommand, Question: "show load, password=hunter2", HostIDs: []string{"h1", "h1"},
		Text: "mysql -u a\x1b[31m\nAuthorization: Bearer abcdefghijkl"}
	p, err := s.Preview(t.Context(), "u", "w", in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(p.Message, "hunter2") || strings.Contains(p.Message, "abcdefghijkl") ||
		strings.ContainsRune(p.Message, 0x1b) || p.Redacted < 2 || !strings.Contains(p.Message, `"web-01"`) {
		t.Errorf("preview:\n%s", p.Message)
	}
	if _, err := s.Start(t.Context(), "u", "w", testSession, in, "other"); !errors.Is(err, ErrChanged) {
		t.Fatalf("a different hash: %v", err)
	}
	j, err := s.Start(t.Context(), "u", "w", testSession, in, p.Hash)
	if err != nil {
		t.Fatal(err)
	}
	done := wait(t, s.Service, j.ID)
	if done.State != StateDone || done.Text != "Run uptime." {
		t.Fatalf("%+v", done)
	}
	msgs, _ := got.body["messages"].([]any)
	if got.path != "/v1/chat/completions" || got.auth != "Bearer k-local" || len(msgs) != 2 ||
		msgs[1].(map[string]any)["content"] != p.Message || msgs[0].(map[string]any)["content"] != p.System {
		t.Errorf("sent %s %s %v", got.path, got.auth, got.body)
	}
	// The record says who, where and which hosts, never the text.
	s.log.mu.Lock()
	var last audit.Event
	for _, e := range s.log.events {
		if e.Action == ActionRequest {
			last = e
		}
	}
	s.log.mu.Unlock()
	b, _ := json.Marshal(last)
	if last.Action != ActionRequest || last.UserID != "u" || !strings.Contains(string(b), "h1") ||
		strings.Contains(string(b), "load") || strings.Contains(string(b), "uptime") {
		t.Errorf("audit: %s", b)
	}
	// Another user, or another workspace, does not see it.
	for _, who := range [][2]string{{"v", "w"}, {"u", "x"}} {
		if _, err := s.Job(who[0], who[1], j.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v: %v", who, err)
		}
		if err := s.Cancel(who[0], who[1], j.ID); !errors.Is(err, ErrNotFound) {
			t.Errorf("%v cancels: %v", who, err)
		}
	}
}

func TestPreviewRefusals(t *testing.T) {
	t.Parallel()
	s := newRig(t)
	ok := Input{Kind: KindCommand, Question: "q"}
	if _, err := s.Preview(t.Context(), "u", "w", ok); !errors.Is(err, ErrOff) {
		t.Fatalf("before configuring: %v", err)
	}
	local(t, s, "http://127.0.0.1:1")
	for name, tc := range map[string]struct {
		user string
		in   Input
		want error
	}{
		"a hidden host":      {"u", Input{Kind: KindCommand, Question: "q", HostIDs: []string{"hidden"}}, ErrNotFound},
		"a missing host":     {"u", Input{Kind: KindCommand, Question: "q", HostIDs: []string{"nope"}}, ErrNotFound},
		"no connect right":   {"x", ok, ErrNotFound},
		"an unknown kind":    {"u", Input{Kind: "run", Question: "q"}, ErrInvalid},
		"no question":        {"u", Input{Kind: KindCommand}, ErrInvalid},
		"nothing to explain": {"u", Input{Kind: KindExplain, Question: "q"}, ErrInvalid},
		"too much text":      {"u", Input{Kind: KindExplain, Text: strings.Repeat("a", MaxTextBytes+1)}, ErrInvalid},
		"bad UTF-8":          {"u", Input{Kind: KindExplain, Text: "\xff"}, ErrInvalid},
		"too many hosts":     {"u", Input{Kind: KindCommand, Question: "q", HostIDs: strings.Fields(strings.Repeat("h1 h2 h3 ", 1) + numbered(60))}, ErrInvalid},
	} {
		if _, err := s.Preview(t.Context(), tc.user, "w", tc.in); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func numbered(n int) string {
	var b strings.Builder
	for i := range n {
		b.WriteString("x" + string(rune('A'+i%26)) + strings.Repeat("y", i/26) + " ")
	}
	return b.String()
}

func TestConfigure(t *testing.T) {
	t.Parallel()
	s := newRig(t)
	base := Change{Enabled: true, Provider: ProviderClaude, BaseURL: DefaultClaudeURL, Model: DefaultClaudeModel,
		DailyLimit: 10, Key: []byte("sk-test")}
	for name, change := range map[string]func(*Change){
		"no key":                    func(c *Change) { c.Key = nil },
		"plain HTTP":                func(c *Change) { c.BaseURL = "http://api.example.com" },
		"a name inside":             func(c *Change) { c.BaseURL = "https://inside.example.com" },
		"a metadata address":        func(c *Change) { c.BaseURL = "https://meta" },
		"loopback for a cloud one":  func(c *Change) { c.BaseURL = "https://127.0.0.1:8443" },
		"a user in the address":     func(c *Change) { c.BaseURL = "https://a:b@api.example.com" },
		"a query":                   func(c *Change) { c.BaseURL = "https://api.example.com?x=1" },
		"a local model on internet": func(c *Change) { c.Provider, c.BaseURL = ProviderLocal, "http://api.example.com" },
		"a local model on metadata": func(c *Change) { c.Provider, c.BaseURL = ProviderLocal, "http://meta" },
		"an unknown provider":       func(c *Change) { c.Provider = "other" },
		"a model with spaces":       func(c *Change) { c.Model = "a b" },
		"a key with a line break":   func(c *Change) { c.Key = []byte("a\r\nX-Other: 1") },
		"no limit":                  func(c *Change) { c.DailyLimit = 0 },
	} {
		ch := base
		change(&ch)
		if _, err := s.Configure(t.Context(), "admin", ch); err == nil {
			t.Errorf("%s was accepted", name)
		}
	}
	if len(s.vault.secrets) != 0 {
		t.Fatalf("keys left behind by refused changes: %d", len(s.vault.secrets))
	}
	cfg, err := s.Configure(t.Context(), "admin", base)
	if err != nil || !cfg.HasKey {
		t.Fatal(cfg, err)
	}
	// Kept while the address stays; gone when it moves.
	again := base
	again.Key, again.Model = nil, "claude-sonnet-5-6"
	if cfg, err = s.Configure(t.Context(), "admin", again); err != nil || !cfg.HasKey {
		t.Fatal("key not kept:", cfg, err)
	}
	moved := again
	moved.Provider, moved.BaseURL, moved.Enabled = ProviderOpenAI, "https://api.example.com/v1", true
	if cfg, err = s.Configure(t.Context(), "admin", moved); err != nil || cfg.HasKey || len(s.vault.secrets) != 0 {
		t.Fatal("the key went along to another address:", cfg, err, len(s.vault.secrets))
	}
	for _, e := range s.log.events {
		b, _ := json.Marshal(e)
		if strings.Contains(string(b), "sk-test") {
			t.Fatal("the key is in the audit log")
		}
	}
	b, _ := json.Marshal(cfg)
	if strings.Contains(string(b), "secret") {
		t.Errorf("%s", b)
	}
}

func TestClaudeRequest(t *testing.T) {
	t.Parallel()
	cfg := Config{Provider: ProviderClaude, BaseURL: DefaultClaudeURL, Model: DefaultClaudeModel}
	req, err := newRequest(t.Context(), cfg, Preview{System: "s", Message: "m"}, []byte("sk-test"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(req.Body)
	if req.URL.String() != DefaultClaudeURL+"/v1/messages" || req.Header.Get("X-Api-Key") != "sk-test" ||
		req.Header.Get("Anthropic-Version") != anthropicVersion || req.Header.Get("Authorization") != "" ||
		!strings.Contains(string(body), `"fallbacks":"default"`) || strings.Contains(string(body), "tools") {
		t.Errorf("%s %v %s", req.URL, req.Header, body)
	}
	// A gateway or another model is not asked for a fallback.
	cfg.BaseURL = "https://api.example.com"
	req, _ = newRequest(t.Context(), cfg, Preview{}, nil)
	if req.Header.Get("Anthropic-Beta") != "" {
		t.Error("fallback asked of a gateway")
	}
}

// Gemini has one fixed address and needs a key, which goes only there.
func TestGemini(t *testing.T) {
	t.Parallel()
	s := newRig(t)
	ch := Change{Enabled: true, Provider: ProviderGemini, BaseURL: "https://elsewhere.example.com", Model: "gemini-x", DailyLimit: 10}
	if _, err := s.Configure(t.Context(), "admin", ch); !errors.Is(err, ErrInvalid) {
		t.Fatal("turned on without a key:", err)
	}
	ch.Key = []byte("g-test")
	cfg, err := s.Configure(t.Context(), "admin", ch)
	if err != nil || cfg.BaseURL != GeminiURL || !cfg.HasKey {
		t.Fatal(cfg, err)
	}
	req, err := newRequest(t.Context(), cfg, Preview{System: "s", Message: "m"}, []byte("g-test"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(req.Body)
	if req.URL.String() != GeminiURL+"/chat/completions" || req.Header.Get("Authorization") != "Bearer g-test" ||
		req.Header.Get("X-Api-Key") != "" || !strings.Contains(string(body), `"stream":true`) {
		t.Errorf("%s %v %s", req.URL, req.Header, body)
	}
}

func TestReadStream(t *testing.T) {
	t.Parallel()
	claude := func(stop string) string {
		return `event: message_start
data: {"type":"message_start","message":{}}

data: {"type":"content_block_delta","delta":{"type":"thinking_delta","thinking":"hm"}}

data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hi"}}

data: {"type":"message_delta","delta":{"stop_reason":"` + stop + `"}}

data: {"type":"message_stop"}
`
	}
	for name, tc := range map[string]struct {
		claude    bool
		stream    string
		text      string
		truncated bool
		err       error
	}{
		"claude":                {true, claude("end_turn"), "hi", false, nil},
		"claude cut at length":  {true, claude("max_tokens"), "hi", true, nil},
		"claude declined":       {true, claude("refusal"), "hi", false, errRefused},
		"claude without an end": {true, `data: {"type":"content_block_delta","delta":{"type":"text_delta","text":"hi"}}`, "hi", false, errCutShort},
		"openai":                {false, openAIAnswer, "Run uptime.", false, nil},
		"openai without done":   {false, `data: {"choices":[{"delta":{"content":"a"},"finish_reason":"stop"}]}`, "a", false, nil},
		"openai cut short":      {false, `data: {"choices":[{"delta":{"content":"a"}}]}`, "a", false, errCutShort},
		"openai filtered":       {false, `data: {"choices":[{"delta":{},"finish_reason":"content_filter"}]}`, "", false, errRefused},
		"not JSON":              {false, `data: <html>`, "", false, errBadReply},
		"a web page":            {false, `<html>`, "", false, errCutShort},
	} {
		var text strings.Builder
		truncated, err := readStream(strings.NewReader(tc.stream), tc.claude, func(s string) error {
			text.WriteString(s)
			return nil
		})
		if !errors.Is(err, tc.err) || truncated != tc.truncated || text.String() != tc.text {
			t.Errorf("%s: %q %v %v", name, text.String(), truncated, err)
		}
	}
}

func TestLimitsCancelAndFailures(t *testing.T) {
	t.Parallel()
	release := make(chan struct{})
	var mu sync.Mutex
	status := 0
	srv := provider(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		mu.Lock()
		code := status
		mu.Unlock()
		switch {
		case code == http.StatusFound:
			http.Redirect(w, r, "http://127.0.0.1:1/", code)
		case code != 0:
			http.Error(w, "the key k-local is wrong", code)
		default:
			_ = http.NewResponseController(w).Flush()
			select {
			case <-release:
			case <-r.Context().Done():
			}
		}
	})
	s := newRig(t)
	local(t, s, srv.URL)
	in := Input{Kind: KindCommand, Question: "q"}
	p, err := s.Preview(t.Context(), "u", "w", in)
	if err != nil {
		t.Fatal(err)
	}
	j, err := s.Start(t.Context(), "u", "w", testSession, in, p.Hash)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Start(t.Context(), "u", "w", testSession, in, p.Hash); !errors.Is(err, ErrBusy) {
		t.Errorf("a second at once: %v", err)
	}
	if err := s.Cancel("u", "w", j.ID); err != nil {
		t.Fatal(err)
	}
	if got := wait(t, s.Service, j.ID); got.State != StateCancelled {
		t.Errorf("%+v", got)
	}
	close(release)
	for _, code := range []int{http.StatusUnauthorized, http.StatusFound, http.StatusInternalServerError} {
		mu.Lock()
		status = code
		mu.Unlock()
		j, err := s.Start(t.Context(), "u", "w", testSession, in, p.Hash)
		if err != nil {
			t.Fatal(err)
		}
		got := wait(t, s.Service, j.ID)
		if got.State != StateFailed || got.Error != string(statusFailure(code)) || strings.Contains(got.Error, "k-local") {
			t.Errorf("%d: %+v", code, got)
		}
	}
	for range maxPerHour {
		j, err := s.Start(t.Context(), "u", "w", testSession, in, p.Hash)
		if errors.Is(err, ErrLimit) {
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		wait(t, s.Service, j.ID)
	}
	t.Error("no hourly limit")
}

// The guard is the one that dials, so a name that changes its mind after the
// configuration was saved is still refused (T151).
func TestDialIsChecked(t *testing.T) {
	t.Parallel()
	s := newRig(t)
	s.Guard.Resolver = publicResolver{"api.example.com": "127.0.0.1"}
	d := &recording{}
	s.Guard.Dialer = d
	defer func() {
		if d.dialled {
			t.Error("the address was dialled")
		}
	}()
	_, err := s.ask(t.Context(), Config{Provider: ProviderOpenAI, BaseURL: "https://api.example.com/v1", Model: "m"},
		Preview{}, []byte("sk-test"), func(string) error { return nil })
	if err == nil || strings.Contains(err.Error(), "sk-test") {
		t.Fatal(err)
	}
}

type recording struct{ dialled bool }

func (r *recording) DialContext(context.Context, string, string) (net.Conn, error) {
	r.dialled = true
	return nil, errors.New("refused")
}

// A sealed vault means no request, with a key or without; a session that ends
// takes its requests with it (T150).
func TestSealedAndEndedSessions(t *testing.T) {
	t.Parallel()
	srv := provider(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		_ = http.NewResponseController(w).Flush()
		<-r.Context().Done()
	})
	s := newRig(t)
	in := Input{Kind: KindCommand, Question: "q"}
	if _, err := s.Configure(t.Context(), "admin", Change{Enabled: true, Provider: ProviderLocal, BaseURL: srv.URL,
		Model: "m", DailyLimit: 10}); err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(t.Context(), "u", "w", in)
	if err != nil {
		t.Fatal(err)
	}
	s.vault.sealed = true
	if _, err := s.Start(t.Context(), "u", "w", testSession, in, p.Hash); !errors.Is(err, vault.ErrSealed) {
		t.Fatalf("sealed: %v", err)
	}
	s.vault.sealed = false
	s.recheck = 10 * time.Millisecond
	var ended atomic.Bool
	expiring, err := s.Start(t.Context(), "u", "w", Session{Ref: "old", Valid: func(context.Context) bool { return !ended.Load() }}, in, p.Hash)
	if err != nil {
		t.Fatal(err)
	}
	ended.Store(true)
	if got := wait(t, s.Service, expiring.ID); got.State != StateCancelled {
		t.Errorf("session expired while running: %+v", got)
	}
	sealing, err := s.Start(t.Context(), "u", "w", testSession, in, p.Hash)
	if err != nil {
		t.Fatal(err)
	}
	s.vault.mu.Lock()
	s.vault.sealed = true
	s.vault.mu.Unlock()
	if got := wait(t, s.Service, sealing.ID); got.State != StateCancelled {
		t.Errorf("sealed while running: %+v", got)
	}
	s.vault.mu.Lock()
	s.vault.sealed = false
	s.vault.mu.Unlock()
	j, err := s.Start(t.Context(), "u", "w", testSession, in, p.Hash)
	if err != nil {
		t.Fatal(err)
	}
	s.EndSession("another")
	if _, err := s.Job("u", "w", j.ID); err != nil {
		t.Fatal(err)
	}
	s.EndSession("sess")
	if _, err := s.Job("u", "w", j.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after the session ended: %v", err)
	}
}

// The key stays where it was entered (T150).
func TestKeyNeedsEncryption(t *testing.T) {
	t.Parallel()
	s := newRig(t)
	ch := Change{Enabled: true, Provider: ProviderLocal, BaseURL: "http://lan:11434/v1", Model: "m", DailyLimit: 10,
		Key: []byte("k")}
	if _, err := s.Configure(t.Context(), "admin", ch); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a key over plain HTTP on a network: %v", err)
	}
	ch.Key = nil
	if _, err := s.Configure(t.Context(), "admin", ch); err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(t.Context(), "u", "w", Input{Kind: KindCommand, Question: "q"})
	if err != nil || !p.Unencrypted {
		t.Errorf("%v %v", p.Unencrypted, err)
	}
	s.OwnPorts = []int{8443}
	ch.BaseURL = "http://127.0.0.1:8443/v1"
	if _, err := s.Configure(t.Context(), "admin", ch); !errors.Is(err, netguard.ErrDenied) {
		t.Errorf("Lumarack's own listener: %v", err)
	}
	last := s.log.events[len(s.log.events)-1]
	if last.Action != ActionConfigure || last.Result != "failure" {
		t.Errorf("%+v", last)
	}
}

func FuzzReadStream(f *testing.F) {
	f.Add([]byte(openAIAnswer), false)
	f.Add([]byte(`data: {"type":"message_stop"}`), true)
	f.Fuzz(func(_ *testing.T, b []byte, claude bool) {
		_, _ = readStream(strings.NewReader(string(b)), claude, func(string) error { return nil })
	})
}

func FuzzRedact(f *testing.F) {
	f.Add("password: x\n-----BEGIN RSA PRIVATE KEY-----\nabc")
	f.Add("https://user:pw@host/ token=abc")
	f.Fuzz(func(t *testing.T, s string) {
		out, n := redact(s)
		if n == 0 && out != s {
			t.Errorf("changed without counting: %q -> %q", s, out)
		}
	})
}

func TestRedact(t *testing.T) {
	t.Parallel()
	for in, secret := range map[string]string{ //nolint:gosec // made-up secrets to be redacted
		"DB_PASSWORD=s3cret":                             "s3cret",
		"X-Auth-Token: Bearer abcdefghijk":               "abcdefghijk",
		"credential: Basic dXNlcjpwYXNz":                 "dXNlcjpwYXNz",
		`"password": "ab\"cdef"`:                         "cdef",
		"password=ab,cdefgh":                             "cdefgh",
		`password="s3cretcut`:                            "s3cretcut",
		"username x secret 0 foobarbaz":                  "foobarbaz",
		"-----BEGIN PGP PRIVATE KEY BLOCK-----\nlQOYBF":  "lQOYBF",
		"curl -s -u bob:s3cret https://x":                "s3cret",
		`{"api_key": "abc123def"}`:                       "abc123def",
		"mysql --password s3cret -h db":                  "s3cret",
		"git clone https://bob:s3cret@example.com/r.git": "s3cret",
		"sshpass -ps3cret ssh a":                         "s3cret",
		"snmp community public-ro":                       "public-ro",
		"root:$6$abcdefgh$ijklmnopqrstuvwxyz0123:1:":     "ijklmnop",
		"-----BEGIN OPENSSH PRIVATE KEY-----\nb3Blbn":    "b3Blbn",
		"x eyJhbGciOiJ.eyJzdWIiOiIx.sig y":               "eyJzdWIi",
		"key sk-" + "proj-abcdefghijklmnop":              "abcdefghijklmnop",
	} {
		out, n := redact(in)
		if n == 0 || strings.Contains(out, secret) {
			t.Errorf("%q -> %q", in, out)
		}
	}
	for _, plain := range []string{"df -h /var", "systemctl status nginx", "the load is 4.2"} {
		if out, _ := redact(plain); out != plain {
			t.Errorf("%q -> %q", plain, out)
		}
	}
}

// The vault itself holds the key to the address it was entered for: an
// edited row cannot send it anywhere else (T8, T150).
func TestKeyIsBoundToItsAddress(t *testing.T) {
	t.Parallel()
	asked := false
	srv := provider(t, func(http.ResponseWriter, *http.Request) { asked = true })
	s := newRig(t)
	v := vault.New(s.DB)
	if err := v.Initialize(t.Context(), vault.InitOptions{Key: bytes.Repeat([]byte{7}, 32)}); err != nil {
		t.Fatal(err)
	}
	s.Vault = v
	local(t, s, "http://127.0.0.1:9")
	vaulttest.Owns(t, s.DB, v, StoredSecrets, 1)
	in := Input{Kind: KindCommand, Question: "q"}
	if _, err := s.DB.ExecContext(t.Context(), `UPDATE assistant_providers SET base_url = ?`, srv.URL+"/v1"); err != nil {
		t.Fatal(err)
	}
	p, err := s.Preview(t.Context(), "u", "w", in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Start(t.Context(), "u", "w", testSession, in, p.Hash); !errors.Is(err, vault.ErrCorrupt) || asked {
		t.Fatalf("%v, asked %v", err, asked)
	}
}

// testSession never ends by itself.
var testSession = Session{Ref: "sess", Valid: func(context.Context) bool { return true }}

// TestProviders: several at once, each with its own key and limit, one default,
// and a request goes to the one it names or nowhere (T201).
func TestProviders(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	var mu sync.Mutex
	got := map[string]string{}
	serve := func(name string) string {
		return provider(t, func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			got[name] += r.Header.Get("Authorization") + ";"
			mu.Unlock()
			_, _ = io.WriteString(w, openAIAnswer)
		}).URL + "/v1"
	}
	r := newRig(t)
	s := r.Service
	add := func(name, url string, limit int) Config {
		t.Helper()
		c, err := s.Configure(ctx, "admin", "", Change{Name: name, Enabled: true, Provider: ProviderLocal, BaseURL: url, Model: "m",
			DailyLimit: limit, Key: []byte("key-" + name)})
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	a, b := add("Alpha", serve("a"), 1), add("Beta", serve("b"), 5)
	if !a.Default || b.Default || a.ID == b.ID {
		t.Fatalf("defaults %+v %+v", a, b)
	}
	ask := func(id string) error {
		in := Input{Kind: KindCommand, Question: "q", ProviderID: id}
		p, err := s.Preview(ctx, "u", "w", in)
		if err != nil {
			return err
		}
		j, err := s.Start(ctx, "u", "w", testSession, in, p.Hash)
		if err == nil {
			wait(t, s, j.ID)
		}
		return err
	}
	if err := errors.Join(ask(b.ID), ask(a.ID)); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	if got["a"] != "Bearer key-Alpha;" || got["b"] != "Bearer key-Beta;" {
		t.Errorf("sent %v", got)
	}
	mu.Unlock()
	// Each has its own daily limit.
	if err := ask(a.ID); !errors.Is(err, ErrLimit) {
		t.Errorf("over the limit of one: %v", err)
	}
	if err := ask(b.ID); err != nil {
		t.Errorf("the other: %v", err)
	}
	// What was shown for one is not sent to another, even with the same text.
	in := Input{Kind: KindCommand, Question: "q", ProviderID: b.ID}
	p, err := s.Preview(ctx, "u", "w", in)
	if err != nil || p.Name != "Beta" {
		t.Fatal(p.Name, err)
	}
	in.ProviderID = a.ID
	if _, err := s.Start(ctx, "u", "w", testSession, in, p.Hash); !errors.Is(err, ErrChanged) {
		t.Errorf("another provider with the same hash: %v", err)
	}
	// One that is off, gone or not named is not replaced by another.
	off := Change{Name: "Alpha", Default: true, Provider: ProviderLocal, BaseURL: a.BaseURL, Model: "m", DailyLimit: 1}
	if c, err := s.Configure(ctx, "admin", a.ID, off); err != nil || !c.HasKey || !c.Default {
		t.Fatal(c, err)
	}
	for _, id := range []string{a.ID, "", "nope"} {
		if err := ask(id); !errors.Is(err, ErrOff) {
			t.Errorf("%q: %v", id, err)
		}
	}
	if list, err := s.Offered(ctx, "u", "w"); err != nil || len(list) != 1 || list[0].ID != b.ID {
		t.Errorf("offered %+v, %v", list, err)
	}
	// Names are unique, whatever their case; a new default takes the place.
	for name, ch := range map[string]Change{"taken": {Name: "ALPHA"}, "empty": {Name: ""}, "spaces": {Name: " x"}, "hidden": {Name: "a\u202eb"},
		"long": {Name: strings.Repeat("x", 61)}} {
		ch.Provider, ch.BaseURL, ch.Model, ch.DailyLimit = ProviderLocal, b.BaseURL, "m", 1
		if _, err := s.Configure(ctx, "admin", b.ID, ch); !errors.Is(err, ErrNameTaken) && !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := s.Configure(ctx, "admin", b.ID, Change{Name: "Beta", Enabled: true, Default: true, Provider: ProviderLocal, BaseURL: b.BaseURL,
		Model: "m", DailyLimit: 5}); err != nil {
		t.Fatal(err)
	}
	if list, err := s.Providers(ctx); err != nil || len(list) != 2 || list[0].ID != b.ID || !list[0].Default || list[1].Default {
		t.Errorf("list %+v, %v", list, err)
	}
	if err := errors.Join(s.SetDefault(ctx, "admin", a.ID), s.SetDefault(ctx, "admin", b.ID)); err != nil {
		t.Fatal(err)
	}
	if list, err := s.Providers(ctx); err != nil || !list[0].Default || list[0].ID != b.ID || !list[0].HasKey || list[1].Default || list[1].Enabled {
		t.Errorf("after choosing the default: %+v, %v", list, err)
	}
	if err := s.SetDefault(ctx, "admin", "nope"); !errors.Is(err, ErrNoProvider) {
		t.Errorf("a default that does not exist: %v", err)
	}
	if err := s.Remove(ctx, "admin", b.ID); err != nil {
		t.Fatal(err)
	}
	if err := s.Remove(ctx, "admin", b.ID); !errors.Is(err, ErrNoProvider) {
		t.Errorf("removed twice: %v", err)
	}
	if _, err := s.Configure(ctx, "admin", b.ID, off); !errors.Is(err, ErrNoProvider) {
		t.Errorf("changed after it was removed: %v", err)
	}
	if list, err := s.Providers(ctx); err != nil || len(list) != 1 || list[0].Default || len(r.vault.secrets) != 1 {
		t.Errorf("after removing the default: %+v, %d keys, %v", list, len(r.vault.secrets), err)
	}
}

// TestChangeStopsOnlyItsOwn: changing one provider leaves the requests to the
// others alone.
func TestChangeStopsOnlyItsOwn(t *testing.T) {
	t.Parallel()
	js := &jobs{byID: map[string]*job{}}
	stopped := map[string]bool{}
	for _, p := range []string{"a", "b"} {
		js.byID[p] = &job{Job: Job{ID: p, State: StateRunning}, provider: p, cancel: func() { stopped[p] = true }}
	}
	js.changed("a")
	if !stopped["a"] || stopped["b"] || js.byID["b"].State != StateRunning {
		t.Errorf("stopped %v", stopped)
	}
}

// TestMigratedKey: what 0.15 stored works after migration 0041 without its key
// being entered again.
func TestMigratedKey(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	auth := make(chan string, 1)
	srv := provider(t, func(w http.ResponseWriter, r *http.Request) {
		auth <- r.Header.Get("Authorization")
		_, _ = io.WriteString(w, openAIAnswer)
	})
	s := newRig(t)
	v := vault.New(s.DB)
	if err := v.Initialize(ctx, vault.InitOptions{Key: bytes.Repeat([]byte{7}, 32)}); err != nil {
		t.Fatal(err)
	}
	s.Vault = v
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := srv.URL + "/v1"
	id, err := v.PutBoundSecretTx(ctx, tx, keyBinding(ProviderLocal, base), []byte("k-old"))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	migration, err := os.ReadFile("../../store/migrations/0041_assistant_providers.sql")
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{`DROP TABLE assistant_providers`,
		`CREATE TABLE assistant_config (id INTEGER PRIMARY KEY, enabled INTEGER, provider TEXT, base_url TEXT, model TEXT, secret_id TEXT, daily_limit INTEGER, updated_at TEXT) STRICT`,
		`INSERT INTO assistant_config VALUES (1, 1, 'local', '` + base + `', 'llama', '` + id + `', 7, 'then')`, string(migration)} {
		if _, err := s.DB.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	list, err := s.Providers(ctx)
	if err != nil || len(list) != 1 || !list[0].Default || !list[0].Enabled || !list[0].HasKey || list[0].Name != "Local model" || list[0].DailyLimit != 7 {
		t.Fatalf("%+v, %v", list, err)
	}
	in := Input{Kind: KindCommand, Question: "q"}
	p, err := s.Preview(ctx, "u", "w", in)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Start(ctx, "u", "w", testSession, in, p.Hash); err != nil {
		t.Fatal(err)
	}
	if got := <-auth; got != "Bearer k-old" {
		t.Errorf("sent %q", got)
	}
}
