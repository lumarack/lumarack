package api

import (
	"net/http"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/assistant"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/netguard"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/store"
)

// Only an instance admin sets the assistant up, and the key never comes back
// (T150, T151).
func TestAssistantSettings(t *testing.T) {
	t.Parallel()
	oh := newOrgHarnessWith(t, func(cfg *Config, db *store.DB, log *audit.Log, authz *rbac.Service) {
		cfg.Assistant = assistant.New(assistant.Deps{DB: db.DB, Inv: inventory.New(db.DB, log, authz), Authz: authz,
			Vault: openVault{}, Audit: log, Guard: netguard.Guard{}})
	})
	body := `{"enabled":true,"provider":"local","baseUrl":"http://127.0.0.1:11434/v1","model":"m","dailyLimit":5,` +
		`"apiKey":"sk-very-secret"}`
	send := func(token, method, path, ctype, body string) (int, string) {
		rec := oh.do(t, req{method: method, path: path, cookie: token, origin: "http://" + testHost, ctype: ctype,
			body: body})
		return rec.Code, rec.Body.String()
	}
	for _, token := range []string{oh.ops, oh.viewer} {
		if code, _ := send(token, http.MethodPut, "/api/admin/assistant", "application/json", body); code != http.StatusForbidden {
			t.Errorf("not an admin: %d", code)
		}
	}
	if code, got := send(oh.root, http.MethodPut, "/api/admin/assistant", "application/json", body); code != http.StatusOK ||
		strings.Contains(got, "very-secret") || !strings.Contains(got, `"hasKey":true`) {
		t.Errorf("saving: %d %s", code, got)
	}
	if code, got := send(oh.root, http.MethodGet, "/api/admin/assistant", "", ""); code != http.StatusOK ||
		strings.Contains(got, "very-secret") {
		t.Errorf("reading: %d %s", code, got)
	}
	big := `{"kind":"explain","text":"` + strings.Repeat("a", maxAssistantBody) + `"}`
	if code, _ := send(oh.ops, http.MethodPost, "/api/workspaces/"+oh.a.ID+"/assistant/preview", "application/json",
		big); code != http.StatusRequestEntityTooLarge && code != http.StatusBadRequest {
		t.Errorf("an oversized body: %d", code)
	}
}
