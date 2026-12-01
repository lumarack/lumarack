package main

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// After a restart the vault is sealed; the admin logs in and unseals it
// over the API with the real services, and the attempt is in the audit log.
func TestUnsealAfterRestart(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := openStore(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	auditLog := audit.New(db.DB)
	const pass = "vault passphrase!"
	first := vault.New(db.DB)
	if _, err := auth.New(db.DB, first.SetupWithPassphrase, auditLog).Setup(ctx, auth.SetupInput{
		Username: "admin", Password: []byte("a long enough password"), VaultPassphrase: []byte(pass)}); err != nil {
		t.Fatalf("setup: %v", err)
	}

	// The restart: a fresh vault service starts sealed.
	vlt := vault.New(db.DB)
	users := auth.New(db.DB, vlt.SetupWithPassphrase, auditLog)
	const host = "127.0.0.1:8443"
	var logs bytes.Buffer
	h := api.NewServer(api.Config{Addr: host, AllowedHosts: []string{host}, Logger: slog.New(slog.NewJSONHandler(&logs, nil)),
		UI: fstest.MapFS{}, Auth: users, Vault: api.VaultService(vlt), RBAC: rbac.New(db.DB, auditLog), Audit: auditLog}).Handler()
	csrfOf := map[string]string{} // session cookie -> CSRF token
	do := func(method, path, body string, cookie *http.Cookie) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, method, "http://"+host+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:5000"
		if method != http.MethodGet {
			r.Header.Set("Origin", "http://"+host)
			r.Header.Set("Content-Type", "application/json")
		}
		if method != http.MethodGet && cookie != nil {
			// The CSRF token comes from the session body (T19).
			r.Header.Set("X-CSRF-Token", csrfOf[cookie.Value])
		}
		if cookie != nil {
			r.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value}) // #nosec G124 -- request side
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		recordCSRF(csrfOf, rec)
		return rec
	}

	login := do(http.MethodPost, "/api/login", `{"username":"admin","password":"a long enough password"}`, nil)
	if login.Code != http.StatusOK {
		t.Fatalf("login: %d %s", login.Code, login.Body)
	}
	var cookie *http.Cookie
	for _, c := range login.Result().Cookies() {
		if c.Name == api.SessionCookie {
			cookie = c
		}
	}
	if rec := do(http.MethodGet, "/api/vault/status", "", cookie); !strings.Contains(rec.Body.String(), `"sealed"`) {
		t.Fatalf("status after restart: %d %s", rec.Code, rec.Body)
	}
	if rec := do(http.MethodPost, "/api/vault/unseal", `{"passphrase":"not the passphrase"}`, cookie); rec.Code != http.StatusBadRequest {
		t.Fatalf("wrong passphrase: %d %s", rec.Code, rec.Body)
	}
	if st, err := vlt.Status(ctx); err != nil || st.State != vault.StateSealed {
		t.Fatalf("after a wrong passphrase: %v, %v", st.State, err)
	}
	if rec := do(http.MethodPost, "/api/vault/unseal", `{"passphrase":"`+pass+`"}`, cookie); rec.Code != http.StatusNoContent {
		t.Fatalf("unseal: %d %s", rec.Code, rec.Body)
	}
	if st, err := vlt.Status(ctx); err != nil || st.State != vault.StateUnsealed {
		t.Fatalf("vault status = %v, %v", st.State, err)
	}

	var results []string
	rows, err := db.QueryContext(ctx, `SELECT result, details FROM audit_events WHERE action = 'vault.unseal' ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var result, details string
		if err := rows.Scan(&result, &details); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(details, "passphrase") {
			t.Errorf("details mention the passphrase: %s", details)
		}
		results = append(results, result)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if strings.Join(results, ",") != "failure,success" {
		t.Fatalf("vault.unseal results = %v", results)
	}
	if rep, err := auditLog.Verify(ctx); err != nil || !rep.OK() {
		t.Fatalf("verify: %+v, %v", rep, err)
	}
	if strings.Contains(logs.String(), pass) {
		t.Fatal("passphrase in the server log")
	}
}
