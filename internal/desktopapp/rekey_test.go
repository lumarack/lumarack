package desktopapp

import (
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/desktop"
)

// TestNewDataKey: a new data key through the whole app (T212): a backup first,
// every stored password still readable, the keychain still opens the vault at
// the next start, and the old recovery key does not.
func TestNewDataKey(t *testing.T) {
	if testing.Short() {
		t.Skip("runs Argon2id at the default cost")
	}
	t.Parallel()
	const pass = "correct horse battery staple"
	dir, err := desktop.PrepareDataDir(filepath.Join(t.TempDir(), "Lumarack"))
	if err != nil {
		t.Fatal(err)
	}
	keys := &memKeychain{items: map[string][]byte{}}
	app := open(t, dir, keys, io.Discard)
	h := app.Handler()
	if rec := call(t, h, http.MethodPost, "/api/desktop/setup", `{"passphrase":"`+pass+`","keychain":true}`, nil); rec.Code != http.StatusCreated {
		t.Fatalf("setup: %d %s", rec.Code, rec.Body)
	}
	login := func(h http.Handler) http.Header {
		return http.Header{api.CSRFHeader: {jsonField(t, call(t, h, http.MethodGet, "/api/session", "", nil), "csrfToken")}}
	}
	csrf := login(h)
	ws := jsonField(t, call(t, h, http.MethodGet, "/api/workspaces", "", nil), "id")
	profiles := "/api/workspaces/" + ws + "/credential-profiles"
	p := jsonField(t, call(t, h, http.MethodPost, profiles, `{"name":"root","kind":"ssh","secretType":"password","username":"root","secret":"stored-Secret-7"}`, csrf), "id")
	oldKey := jsonField(t, call(t, h, http.MethodPost, "/api/vault/recovery-key", `{"passphrase":"`+pass+`"}`, csrf), "secret")

	backups := func() int {
		list, _ := os.ReadDir(filepath.Join(dir, "backups"))
		return len(list)
	}
	if rec := call(t, h, http.MethodPost, "/api/vault/data-key", `{"passphrase":"not the passphrase"}`, csrf); rec.Code != http.StatusForbidden || backups() != 0 {
		t.Fatalf("a wrong passphrase: %d %s, %d backups", rec.Code, rec.Body, backups())
	}
	rec := call(t, h, http.MethodPost, "/api/vault/data-key", `{"passphrase":"`+pass+`"}`, csrf)
	if rec.Code != http.StatusOK || backups() != 1 || !strings.Contains(rec.Body.String(), `"unreadable":0`) {
		t.Fatalf("a new data key: %d %s, %d backups", rec.Code, rec.Body, backups())
	}
	newKey := jsonField(t, rec, "recoveryKey")
	if newKey == oldKey {
		t.Error("the recovery key stayed")
	}
	unseen := func(want string) {
		t.Helper()
		if rec := call(t, h, http.MethodGet, "/api/vault/recovery-key", "", nil); !strings.Contains(rec.Body.String(), `"unseen":`+want) {
			t.Errorf("the recovery key's state: %s, want unseen %s", rec.Body, want)
		}
	}
	// Until a page says that it shows it, and not by a word about another one.
	unseen("true")
	call(t, h, http.MethodPost, "/api/vault/data-key/shown", `{"number":7}`, csrf)
	unseen("true")
	newKey = jsonField(t, call(t, h, http.MethodPost, "/api/vault/recovery-key", `{"passphrase":"`+pass+`"}`, csrf), "secret")
	unseen("true") // the answer with another one can get lost, too
	call(t, h, http.MethodPost, "/api/vault/data-key/shown", `{"number":1}`, csrf)
	unseen("false")
	reveal := func(h http.Handler, csrf http.Header) {
		t.Helper()
		if rec := call(t, h, http.MethodPost, profiles+"/"+p+"/reveal", `{"passphrase":"`+pass+`"}`, csrf); !strings.Contains(rec.Body.String(), "stored-Secret-7") {
			t.Errorf("reveal: %d %s", rec.Code, rec.Body)
		}
	}
	reveal(h, csrf)
	app.Close()

	again := open(t, dir, keys, io.Discard) // unlocked by the keychain
	h = again.Handler()
	csrf = login(h)
	reveal(h, csrf)
	call(t, h, http.MethodPost, "/api/desktop/lock", "{}", csrf)
	if rec := call(t, h, http.MethodPost, "/api/vault/unseal", `{"recoveryKey":"`+oldKey+`"}`, csrf); rec.Code == http.StatusNoContent {
		t.Error("the old recovery key still opens the vault")
	}
	if rec := call(t, h, http.MethodPost, "/api/vault/unseal", `{"recoveryKey":"`+newKey+`"}`, csrf); rec.Code != http.StatusNoContent {
		t.Errorf("the new recovery key: %d %s", rec.Code, rec.Body)
	}
	if rec := call(t, h, http.MethodGet, "/api/admin/audit?action=vault.rekey", "", nil); strings.Contains(rec.Body.String(), newKey) || !strings.Contains(rec.Body.String(), `"success"`) {
		t.Errorf("event: %s", rec.Body)
	}
}
