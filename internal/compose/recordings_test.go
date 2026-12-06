package compose

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/rbac"
	"github.com/lumarack/lumarack/internal/core/vault"
)

// TestStartRecordings: the recordings directory is created private, a
// recording left running by the last process is closed as incomplete at
// start, and stop returns.
func TestStartRecordings(t *testing.T) {
	t.Parallel()
	db, err := openTestStore(t)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()
	if _, err := db.ExecContext(t.Context(), `INSERT INTO workspaces (id, name) VALUES ('ws', 'A');
		INSERT INTO secrets (id, ciphertext, nonce, created_at) VALUES ('k1', x'00', zeroblob(12), 't');
		INSERT INTO recordings (id, workspace_id, user_id, username, host_id, host_name, environment, endpoint_id,
		connection_id, key_secret, started_at, status) VALUES ('0193b3c4-0000-7000-8000-000000000000', 'ws', 'u', 'u',
		'h', 'h', '', 'e', 'c', 'k1', '2026-12-06T10:00:00.000000000Z', 'recording')`); err != nil {
		t.Fatal(err)
	}
	lg := audit.New(db.DB)
	authz := rbac.New(db.DB, lg)
	dir := t.TempDir()
	var logs bytes.Buffer
	_, stop, err := StartRecordings(t.Context(), dir, db.DB, lg, authz, inventory.New(db.DB, lg, authz), vault.New(db.DB),
		slog.New(slog.NewTextHandler(&logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	stop()
	var status string
	if err := db.QueryRowContext(t.Context(), `SELECT status FROM recordings`).Scan(&status); err != nil ||
		status != "incomplete" || !strings.Contains(logs.String(), "recordings=1") {
		t.Fatalf("status %q %v, log %q", status, err, logs.String())
	}
	info, err := os.Stat(filepath.Join(dir, RecordingsDirName))
	if err != nil || !info.IsDir() {
		t.Fatalf("recordings directory: %v", err)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 && os.PathSeparator == '/' {
		t.Errorf("recordings directory mode %v", perm)
	}
}
