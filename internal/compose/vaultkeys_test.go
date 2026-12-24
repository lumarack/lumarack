package compose

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/store"
)

// TestSecretOwners: every column that names a vault secret is read by one of
// the owners (T212). A new one fails here until its owner lists it; until then
// a new data key is refused, never half done.
func TestSecretOwners(t *testing.T) {
	t.Parallel()
	db, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatal(err)
	}
	covered := []string{"assistant_providers.secret_id", "credential_previous.secret_ref", "credential_profiles.secret_ref", "directory_config.secret_id",
		"fleet_run_hosts.head_secret", "fleet_run_hosts.key_secret", "fleet_runbook_runs.spec_secret", "fleet_runbook_steps.head_secret",
		"fleet_runbook_steps.key_secret", "fleet_runs.command_secret", "notify_channels.secret_id", "recordings.key_secret", "run_schedules.spec_secret",
		"users.totp_secret_ref"}
	rows, err := db.QueryContext(t.Context(), `SELECT m.name || '.' || c.name FROM sqlite_master m JOIN pragma_table_info(m.name) c WHERE m.type = 'table' ORDER BY 1`)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rows.Close() }()
	name := regexp.MustCompile(`\.(secret_id|secret_ref|.*_secret|.*_secret_ref)$`)
	var found []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			t.Fatal(err)
		}
		if name.MatchString(c) {
			found = append(found, c)
		}
	}
	if !slices.Equal(found, covered) {
		t.Errorf("columns with secrets:\n%s\nwant\n%s", strings.Join(found, "\n"), strings.Join(covered, "\n"))
	}
	var refs int
	if err := db.QueryRowContext(t.Context(), `SELECT count(*) FROM sqlite_master m JOIN pragma_foreign_key_list(m.name) f WHERE m.type = 'table' AND f."table" = 'secrets'`).Scan(&refs); err != nil {
		t.Fatal(err)
	}
	if want := len(covered) - 2; refs != want { // the assistant's and the directory's have no foreign key
		t.Errorf("%d foreign keys to secrets, want %d", refs, want)
	}
	for _, owner := range secretOwners {
		if _, err := owner(t.Context(), db); err != nil {
			t.Error(err)
		}
	}
}
