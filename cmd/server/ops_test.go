package main

import (
	"bytes"
	"context"
	"encoding/pem"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/auditexport"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/metrics"
)

func TestOpsConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	base := []string{"--data-dir", dir}
	ok := []struct {
		name  string
		args  []string
		check func(config) bool
	}{
		{"off by default", nil, func(c config) bool {
			return c.metricsListen == "" && c.auditFile == "" && c.syslogAddress == "" && c.syslogTransport == ""
		}},
		{"loopback metrics without token", []string{"--metrics-listen", "127.0.0.1:9464"},
			func(c config) bool { return c.metricsListen == "127.0.0.1:9464" }},
		{"network metrics with token", []string{"--metrics-listen", ":9464", "--metrics-token-file", "tok"},
			func(c config) bool { return c.metricsTokenFile == "tok" }},
		{"stdout export", []string{"--audit-export-file", "-"}, func(c config) bool { return c.auditFile == "-" }},
		{"syslog tls default", []string{"--audit-export-syslog-address", "siem.example:6514"},
			func(c config) bool { return c.syslogTransport == "tls" }},
		{"syslog udp", []string{"--audit-export-syslog-address", "[2001:db8::1]:514", "--audit-export-syslog-transport", "udp"},
			func(c config) bool { return c.syslogTransport == "udp" }},
	}
	for _, tc := range ok {
		c, err := parseConfig(append(append([]string{}, base...), tc.args...), envMap(nil), io.Discard)
		if err != nil || !tc.check(c) {
			t.Errorf("%s: %+v, %v", tc.name, c, err)
		}
	}
	bad := []struct {
		name, want string
		args       []string
	}{
		{"network metrics without token", "metrics.token_file", []string{"--metrics-listen", "0.0.0.0:9464"}},
		{"all interfaces without token", "metrics.token_file", []string{"--metrics-listen", ":9464"}},
		{"token without listen", "metrics.listen", []string{"--metrics-token-file", "tok"}},
		{"metrics on the app listener", "differ", []string{"--metrics-listen", "127.0.0.1:8443"}},
		{"metrics bad port", "metrics.listen", []string{"--metrics-listen", "127.0.0.1:0"}},
		{"metrics no port", "metrics.listen", []string{"--metrics-listen", "127.0.0.1"}},
		{"syslog tcp", "transport", []string{"--audit-export-syslog-address", "s:514", "--audit-export-syslog-transport", "tcp"}},
		{"syslog no port", "address", []string{"--audit-export-syslog-address", "siem.example"}},
		{"syslog no host", "address", []string{"--audit-export-syslog-address", ":6514"}},
		{"syslog ca without address", "address", []string{"--audit-export-syslog-ca-file", "ca.pem"}},
		{"syslog udp without address", "address", []string{"--audit-export-syslog-transport", "udp"}},
		{"udp with ca", "tls transport", []string{"--audit-export-syslog-address", "s:514", "--audit-export-syslog-transport", "udp",
			"--audit-export-syslog-ca-file", "ca.pem"}},
	}
	for _, tc := range bad {
		_, err := parseConfig(append(append([]string{}, base...), tc.args...), envMap(nil), io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want one containing %q", tc.name, err, tc.want)
		}
	}
	// The environment and the file set them too.
	c, err := parseConfig(base, envMap(map[string]string{"LUMARACK_AUDIT_EXPORT_FILE": "/var/log/a.jsonl"}), io.Discard)
	if err != nil || c.auditFile != "/var/log/a.jsonl" {
		t.Errorf("env: %+v %v", c, err)
	}
	fdir := t.TempDir()
	path := writeConfig(t, fdir, "metrics:\n  listen: 127.0.0.1:9464\naudit_export:\n  syslog:\n    address: siem.example:6514\n    server_name: siem.example\n")
	if c, err = parseConfig([]string{"--config", path}, envMap(nil), io.Discard); err != nil ||
		c.metricsListen != "127.0.0.1:9464" || c.syslogServerName != "siem.example" {
		t.Errorf("file: %+v %v", c, err)
	}
}

// TestHelpListsOpsSettings: --help documents every new setting.
func TestHelpListsOpsSettings(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	_, _ = parseConfig([]string{"--help"}, envMap(nil), &out)
	for _, f := range []string{"-metrics-listen", "-metrics-token-file", "-audit-export-file", "-audit-export-syslog-address",
		"-audit-export-syslog-transport", "-audit-export-syslog-ca-file", "-audit-export-syslog-server-name",
		"LUMARACK_AUDIT_EXPORT_SYSLOG_ADDRESS"} {
		if !strings.Contains(out.String(), f) {
			t.Errorf("--help lacks %s", f)
		}
	}
}

func serveAPI(t *testing.T, cfg api.Config) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg.UI = fstest.MapFS{}
	cfg.Auth = auth.New(nil, nil, nil)
	if cfg.AllowedHosts == nil {
		cfg.AllowedHosts = []string{ln.Addr().String()}
	}
	go func() {
		defer close(done)
		_ = api.NewServer(cfg).Serve(ctx, ln)
	}()
	t.Cleanup(func() { cancel(); <-done })
	return ln.Addr().String()
}

// TestHealthcheckCommand (T7.1 Decision 4): the probe passes over plain
// HTTP and over TLS verified against the configured chain, dials a
// wildcard listen address on loopback, and fails when nothing answers.
func TestHealthcheckCommand(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	addr := serveAPI(t, api.Config{})
	_, port, _ := net.SplitHostPort(addr)
	var errOut bytes.Buffer
	if code := healthcheckCommand(t.Context(), []string{"--data-dir", dir, "--listen", addr, "--allowed-hosts", addr},
		envMap(nil), &errOut); code != 0 {
		t.Fatalf("plain: exit %d: %s", code, errOut.String())
	}
	if code := healthcheckCommand(t.Context(), []string{"--data-dir", dir, "--listen", "0.0.0.0:" + port,
		"--allowed-hosts", addr}, envMap(nil), &errOut); code != 0 {
		t.Fatalf("wildcard: exit %d: %s", code, errOut.String())
	}

	cert := certFor(t, "lumarack.test")
	certFile := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsAddr := serveAPI(t, api.Config{TLSCertificate: cert, AllowedHosts: []string{"lumarack.test"}})
	tlsArgs := []string{"--data-dir", dir, "--listen", tlsAddr, "--allowed-hosts", "lumarack.test",
		"--tls-cert-file", certFile, "--tls-key-file", "unused.pem"}
	if code := healthcheckCommand(t.Context(), tlsArgs, envMap(nil), &errOut); code != 0 {
		t.Fatalf("tls: exit %d: %s", code, errOut.String())
	}
	// Another certificate in the file: the server's does not verify.
	other := certFor(t, "lumarack.test")
	otherFile := filepath.Join(dir, "other.pem")
	if err := os.WriteFile(otherFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsArgs[7] = otherFile
	if code := healthcheckCommand(t.Context(), tlsArgs, envMap(nil), io.Discard); code != 1 {
		t.Fatalf("unverified certificate: exit %d", code)
	}

	var lc net.ListenConfig
	ln, _ := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	dead := ln.Addr().String()
	_ = ln.Close()
	if code := healthcheckCommand(t.Context(), []string{"--data-dir", dir, "--listen", dead}, envMap(nil), io.Discard); code != 1 {
		t.Fatalf("down: exit %d", code)
	}
	if code := healthcheckCommand(t.Context(), []string{"--nope"}, envMap(nil), io.Discard); code != 2 {
		t.Fatalf("bad flag: exit %d", code)
	}
}

// TestOpsMetrics (T55): the families render, and every label is one of
// the fixed values.
func TestOpsMetrics(t *testing.T) {
	t.Parallel()
	db, err := openStore(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	log := audit.New(db.DB)
	for range 3 {
		if err := log.Append(t.Context(), audit.Event{Target: "host:srv01.example.com", Action: "ssh.connect",
			Result: "success", Details: map[string]any{"ip": "10.0.0.5"}}); err != nil {
			t.Fatal(err)
		}
	}
	exp := auditexport.New(log, slog.New(slog.NewTextHandler(io.Discard, nil)),
		auditexport.NewFileSink(filepath.Join(t.TempDir(), "a.jsonl")), auditexport.NewStreamSink(io.Discard))
	m := opsMetrics{vault: api.VaultService(vault.New(db.DB)), log: log, export: exp, requests: &api.RequestCounts{},
		started: time.Unix(1700000000, 0)}
	out := string(metrics.Write(t.Context(), m.families()))
	for _, want := range []string{"lumarack_up 1\n", "lumarack_vault_sealed 1\n", "lumarack_audit_head_seq 3\n",
		`lumarack_audit_export_lag_events{sink="file"} 3`, `lumarack_audit_export_seq{sink="stdout"} 0`,
		`lumarack_http_requests_total{side="bmc"} 0`, "lumarack_process_start_time_seconds 1.7e+09\n", "go_goroutines "} {
		if !strings.Contains(out, want) {
			t.Errorf("metrics lack %q:\n%s", want, out)
		}
	}
	for _, l := range regexp.MustCompile(`\{[^}]*\}`).FindAllString(out, -1) {
		if !regexp.MustCompile(`^\{(sink="(file|stdout|syslog)"|side="(app|bmc)")\}$`).MatchString(l) {
			t.Errorf("unexpected label set %s", l)
		}
	}
	if strings.Contains(out, "srv01") || strings.Contains(out, "10.0.0.5") {
		t.Error("an audit target leaked into metrics")
	}
}

// TestStartMetrics: the listener serves with the token from a file and
// refuses a short one.
func TestStartMetrics(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	tokFile := filepath.Join(dir, "token")
	token := strings.Repeat("a1", 20)
	if err := os.WriteFile(tokFile, []byte(token+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	var lc net.ListenConfig
	ln, _ := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	_ = ln.Close()
	cfg := config{metricsListen: addr, metricsTokenFile: tokFile}
	m := opsMetrics{vault: errlessVault{}, requests: &api.RequestCounts{}, started: time.Now()}
	stop, err := startMetrics(t.Context(), cfg, m, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	get := func(auth string) int {
		req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet, "http://"+addr+"/metrics", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := get("Bearer " + token); code != 200 {
		t.Fatalf("with token: %d", code)
	}
	if code := get(""); code != 401 {
		t.Fatalf("without token: %d", code)
	}
	if err := os.WriteFile(tokFile, []byte("short"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := startMetrics(t.Context(), config{metricsListen: "127.0.0.1:1", metricsTokenFile: tokFile}, m,
		slog.New(slog.NewTextHandler(io.Discard, nil))); err == nil || !strings.Contains(err.Error(), "at least") {
		t.Fatalf("short token: %v", err)
	}
}

type errlessVault struct{}

func (errlessVault) Status(context.Context) (vault.Status, error) {
	return vault.Status{State: vault.StateSealed}, nil
}

func (errlessVault) PrepareUnseal(context.Context, []byte) (api.PendingUnseal, error) {
	return nil, vault.ErrNotInitialized
}

// TestRecordOpsConfig: a change is audited once, never the token.
func TestRecordOpsConfig(t *testing.T) {
	t.Parallel()
	db, err := openStore(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	log := audit.New(db.DB)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	on := config{metricsListen: ":9464", metricsTokenFile: "/run/secrets/metrics_token", auditFile: "/var/log/a.jsonl"}
	for _, c := range []config{{}, {}, on, on} {
		if err := recordOpsConfig(t.Context(), c, log, logger); err != nil {
			t.Fatal(err)
		}
	}
	recs, _ := log.Records(t.Context(), 0, 100)
	if len(recs) != 2 || recs[1].Action != "server.ops_config" {
		t.Fatalf("events %+v", recs)
	}
	if !strings.Contains(recs[1].Details, `"metrics_token":true`) || strings.Contains(recs[1].Details, "/run/secrets") {
		t.Fatalf("details %s", recs[1].Details)
	}
}

// TestAuditExportCarriesNoSecrets (T7.1 Decision 9, G1): a real setup, a
// wrong-password login, a login and an unseal through the API, exported
// to a file: no password or passphrase appears, and the file verifies
// with `lumarack audit verify-export`.
func TestAuditExportCarriesNoSecrets(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := openStore(ctx, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	auditLog := audit.New(db.DB)
	const (
		password  = "pw-SECRET-correct horse" // #nosec G101 -- a test password
		wrongPass = "pw-SECRET-wrong battery"
		pass      = "vp-SECRET-staple passphrase"
	)
	first := vault.New(db.DB)
	if _, err := auth.New(db.DB, first.SetupWithPassphrase, auditLog).Setup(ctx, auth.SetupInput{
		Username: "admin", Password: []byte(password), VaultPassphrase: []byte(pass)}); err != nil {
		t.Fatalf("setup: %v", err)
	}
	vlt := vault.New(db.DB)
	users := auth.New(db.DB, vlt.SetupWithPassphrase, auditLog)
	const host = "127.0.0.1:8443"
	h := api.NewServer(api.Config{Addr: host, AllowedHosts: []string{host}, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)),
		UI: fstest.MapFS{}, Auth: users, Vault: api.VaultService(vlt), RBAC: rbac.New(db.DB, auditLog), Audit: auditLog}).Handler()
	csrfOf := map[string]string{}
	do := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, method, "http://"+host+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:5000"
		r.Header.Set("Origin", "http://"+host)
		r.Header.Set("Content-Type", "application/json")
		if cookie != nil {
			r.Header.Set("X-CSRF-Token", csrfOf[cookie.Value])
			r.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value}) // #nosec G124 -- request side
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		recordCSRF(csrfOf, rec)
		return rec
	}
	if rec := do(http.MethodPost, "/api/login", `{"username":"admin","password":"`+wrongPass+`"}`, nil); rec.Code == http.StatusOK {
		t.Fatal("wrong password logged in")
	}
	login := do(http.MethodPost, "/api/login", `{"username":"admin","password":"`+password+`"}`, nil)
	var cookie *http.Cookie
	for _, c := range login.Result().Cookies() {
		if c.Name == api.SessionCookie {
			cookie = c
		}
	}
	if cookie == nil {
		t.Fatalf("login: %d %s", login.Code, login.Body)
	}
	if rec := do(http.MethodPost, "/api/vault/unseal", `{"passphrase":"`+wrongPass+`"}`, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong passphrase: %d", rec.Code)
	}
	if rec := do(http.MethodPost, "/api/vault/unseal", `{"passphrase":"`+pass+`"}`, cookie); rec.Code != http.StatusNoContent {
		t.Fatalf("unseal: %d %s", rec.Code, rec.Body)
	}

	head, _ := auditLog.Head(ctx)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	exp := auditexport.New(auditLog, slog.New(slog.NewTextHandler(io.Discard, nil)), auditexport.NewFileSink(path))
	ectx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); exp.Run(ectx) }()
	deadline := time.Now().Add(10 * time.Second)
	for exp.Stats()[0].Seq < head.Seq && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	cancel()
	<-done
	data, err := os.ReadFile(path) // #nosec G304 -- a test file
	if err != nil {
		t.Fatal(err)
	}
	if head.Seq < 5 || bytes.Count(data, []byte("\n")) != int(head.Seq) {
		t.Fatalf("exported %d lines, head %d", bytes.Count(data, []byte("\n")), head.Seq)
	}
	for _, needle := range []string{"SECRET", password, wrongPass, pass, "correct horse", "staple"} {
		if bytes.Contains(data, []byte(needle)) {
			t.Errorf("export contains %q", needle)
		}
	}
	for _, action := range []string{auth.ActionFirstAdmin, "auth.login", "vault.unseal"} {
		if !bytes.Contains(data, []byte(`"action":"`+action+`"`)) {
			t.Errorf("export lacks %s", action)
		}
	}

	var out bytes.Buffer
	if code := auditCommand(ctx, []string{"verify-export", "--anchor", head.String(), path}, &out, io.Discard); code != exitOK {
		t.Fatalf("verify-export: %d %s", code, out.String())
	}
	tampered := filepath.Join(t.TempDir(), "tampered.jsonl")
	edited := bytes.Replace(data, []byte(`"result":"failure"`), []byte(`"result":"success"`), 1)
	if err := os.WriteFile(tampered, edited, 0o600); err != nil { // #nosec G703 -- a test file
		t.Fatal(err)
	}
	if code := auditCommand(ctx, []string{"verify-export", tampered}, &out, io.Discard); code != exitBroken {
		t.Fatalf("tampered export: exit %d", code)
	}
	if code := auditCommand(ctx, []string{"verify-export"}, &out, io.Discard); code != exitUsage {
		t.Fatalf("no file: exit %d", code)
	}
}
