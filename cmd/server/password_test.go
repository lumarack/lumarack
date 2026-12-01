package main

import (
	"bytes"
	"encoding/json"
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

// A reset admin logs in with the one-time password, can do nothing but
// change it, and then works normally, with the real services (T1.6).
func TestResetPasswordRoundTrip(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	db, err := openStore(ctx, t.TempDir())
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	auditLog := audit.New(db.DB)
	vlt := vault.New(db.DB)
	users := auth.New(db.DB, vlt.SetupWithPassphrase, auditLog)
	const oldPW, newPW = "a long enough password", "the admin's new password" // #nosec G101 -- test passwords
	if _, err := users.Setup(ctx, auth.SetupInput{Username: "admin", Password: []byte(oldPW),
		VaultPassphrase: []byte("vault passphrase!")}); err != nil {
		t.Fatalf("setup: %v", err)
	}
	const host = "127.0.0.1:8443"
	var logs bytes.Buffer
	h := api.NewServer(api.Config{Addr: host, AllowedHosts: []string{host}, Logger: slog.New(slog.NewJSONHandler(&logs, nil)),
		UI: fstest.MapFS{}, Auth: users, Vault: api.VaultService(vlt), RBAC: rbac.New(db.DB, auditLog), Audit: auditLog}).Handler()
	csrfOf := map[string]string{} // session cookie -> CSRF token
	do := func(method, path, body, cookie string) *httptest.ResponseRecorder {
		r := httptest.NewRequestWithContext(ctx, method, "http://"+host+path, strings.NewReader(body))
		r.RemoteAddr = "127.0.0.1:5000"
		if method != http.MethodGet {
			r.Header.Set("Origin", "http://"+host)
			r.Header.Set("Content-Type", "application/json")
		}
		if method != http.MethodGet && cookie != "" {
			// The CSRF token comes from the session body (T19).
			r.Header.Set("X-CSRF-Token", csrfOf[cookie])
		}
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: api.SessionCookie, Value: cookie}) // #nosec G124 -- request side
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		recordCSRF(csrfOf, rec)
		return rec
	}
	cookieOf := func(rec *httptest.ResponseRecorder) string {
		for _, c := range rec.Result().Cookies() {
			if c.Name == api.SessionCookie {
				return c.Value
			}
		}
		return ""
	}
	login := func(pw string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"username": "admin", "password": pw})
		return do(http.MethodPost, "/api/login", string(body), "")
	}

	before := cookieOf(login(oldPW))
	otp, _, err := users.ResetPassword(ctx, "admin")
	if err != nil {
		t.Fatalf("reset: %v", err)
	}
	if rec := do(http.MethodGet, "/api/session", "", before); rec.Code != http.StatusUnauthorized {
		t.Fatalf("session from before the reset: %d", rec.Code)
	}
	if rec := login(oldPW); rec.Code != http.StatusUnauthorized {
		t.Fatalf("old password: %d", rec.Code)
	}
	rec := login(otp)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"passwordChangeRequired":true`) {
		t.Fatalf("one-time login: %d %s", rec.Code, rec.Body)
	}
	restricted := cookieOf(rec)
	for _, path := range []string{"/api/vault/status", "/api/admin/session-policy"} {
		if rec := do(http.MethodGet, path, "", restricted); rec.Code != http.StatusForbidden {
			t.Fatalf("%s while restricted: %d %s", path, rec.Code, rec.Body)
		}
	}
	change, _ := json.Marshal(map[string]string{"currentPassword": otp, "newPassword": newPW})
	rec = do(http.MethodPost, "/api/password", string(change), restricted)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"passwordChangeRequired":false`) {
		t.Fatalf("change: %d %s", rec.Code, rec.Body)
	}
	fresh := cookieOf(rec)
	if rec := do(http.MethodGet, "/api/vault/status", "", fresh); rec.Code != http.StatusOK {
		t.Fatalf("after the change: %d %s", rec.Code, rec.Body)
	}
	if rec := do(http.MethodGet, "/api/session", "", restricted); rec.Code != http.StatusUnauthorized {
		t.Fatalf("restricted session after the change: %d", rec.Code)
	}
	if rec := login(otp); rec.Code != http.StatusUnauthorized {
		t.Fatalf("one-time password after the change: %d", rec.Code)
	}
	if rec := login(newPW); rec.Code != http.StatusOK {
		t.Fatalf("new password: %d", rec.Code)
	}

	var actions []string
	rows, err := db.QueryContext(ctx, `SELECT action || ' ' || result, details FROM audit_events
		WHERE action IN ('user.password_reset', 'auth.password_change') ORDER BY seq`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	for rows.Next() {
		var a, details string
		if err := rows.Scan(&a, &details); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(details, otp) || strings.Contains(details, newPW) {
			t.Fatalf("password in audit details: %s", details)
		}
		actions = append(actions, a)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(actions, ","); got != "user.password_reset success,auth.password_change success" {
		t.Fatalf("events = %s", got)
	}
	if rep, err := auditLog.Verify(ctx); err != nil || !rep.OK() {
		t.Fatalf("verify: %+v, %v", rep, err)
	}
	for _, secret := range []string{otp, oldPW, newPW} {
		if strings.Contains(logs.String(), secret) {
			t.Fatal("password in the server log")
		}
	}
}

// recordCSRF remembers the CSRF token of a session body under the session
// cookie set with it, as the web client does (T19).
func recordCSRF(csrfOf map[string]string, rec *httptest.ResponseRecorder) {
	var body struct {
		CSRFToken string `json:"csrfToken"`
	}
	if json.Unmarshal(rec.Body.Bytes(), &body) != nil || body.CSRFToken == "" {
		return
	}
	for _, c := range rec.Result().Cookies() {
		if c.Name == api.SessionCookie {
			csrfOf[c.Value] = body.CSRFToken
		}
	}
}
