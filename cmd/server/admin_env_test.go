package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Without --data-dir, the admin CLI uses the server's data directory:
// LUMARACK_DATA_DIR, then data_dir in the file LUMARACK_CONFIG names, then
// ./data (T1.7a follow-up).
func TestAdminDataDir(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	envDir, fileDir := filepath.Join(dir, "env-data"), filepath.Join(dir, "file-data")
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	// Single quotes keep Windows backslashes literal in YAML.
	cfg := write("lumarack.yaml", "data_dir: '"+fileDir+"'\n")
	empty := write("empty.yaml", "listen: 127.0.0.1:8080\n")
	relative := write("relative.yaml", "data_dir: state\n")
	tests := []struct {
		name string
		env  map[string]string
		want string
		err  bool
	}{
		{"nothing", nil, defaultDataDir, false},
		{"env", map[string]string{"LUMARACK_DATA_DIR": envDir, "LUMARACK_CONFIG": cfg}, envDir, false},
		{"blank env", map[string]string{"LUMARACK_DATA_DIR": "  "}, defaultDataDir, false},
		{"relative env", map[string]string{"LUMARACK_DATA_DIR": "data"}, "", true},
		{"config", map[string]string{"LUMARACK_CONFIG": cfg}, fileDir, false},
		{"config without data_dir", map[string]string{"LUMARACK_CONFIG": empty}, defaultDataDir, false},
		{"relative config", map[string]string{"LUMARACK_CONFIG": relative}, "", true},
		{"missing config", map[string]string{"LUMARACK_CONFIG": filepath.Join(dir, "nope.yaml")}, "", true},
	}
	for _, tc := range tests {
		got, err := adminDataDir(envMap(tc.env))
		if (err != nil) != tc.err || got != tc.want {
			t.Errorf("%s: adminDataDir = %q, %v; want %q", tc.name, got, err, tc.want)
		}
	}
	if got, err := adminDataDir(nil); err != nil || got != defaultDataDir {
		t.Errorf("nil getenv: %q, %v", got, err)
	}
}

// The environment reaches the commands; --data-dir still wins, and restore
// still requires it.
func TestAdminDataDirCommands(t *testing.T) {
	t.Parallel()
	// A new directory: setup creates it private (t.TempDir() is 0755 on Unix).
	dir := filepath.Join(t.TempDir(), "data")
	code, _, stderr := runAdminEnv(t, setupConsole("admin", cliPassword, cliPassphrase),
		map[string]string{"LUMARACK_DATA_DIR": dir}, "setup")
	if code != exitOK || !strings.Contains(stderr, filepath.Join(dir, dbFileName)) {
		t.Fatalf("setup from env: %d %s", code, stderr)
	}
	other := filepath.Join(t.TempDir(), "other")
	code, _, stderr = runAdminEnv(t, &fakeConsole{}, map[string]string{"LUMARACK_DATA_DIR": dir},
		"reset-password", "--data-dir", other, "admin")
	if code != exitFailed || !strings.Contains(stderr, "no database") {
		t.Fatalf("--data-dir over env: %d %s", code, stderr)
	}
	code, _, stderr = runAdminEnv(t, &fakeConsole{tty: true}, map[string]string{"LUMARACK_DATA_DIR": t.TempDir()},
		"restore", "backup.lrbk")
	if code == exitOK || !strings.Contains(stderr, "--data-dir") {
		t.Fatalf("restore without --data-dir: %d %s", code, stderr)
	}
	code, _, stderr = runAdminEnv(t, &fakeConsole{}, map[string]string{"LUMARACK_CONFIG": filepath.Join(dir, "nope.yaml")},
		"reset-password", "admin")
	if code != exitFailed || !strings.Contains(stderr, "config file") {
		t.Fatalf("broken config: %d %s", code, stderr)
	}
}

func runAdminEnv(t *testing.T, c console, env map[string]string, args ...string) (code int, stdout, stderr string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code = adminCommand(t.Context(), args, adminIO{console: c, stdout: &out, stderr: &errOut, getenv: envMap(env)})
	return code, out.String(), errOut.String()
}

// A signal while a secret is read restores the terminal, then exits; a read
// that ends first leaves the terminal alone (T1.6b follow-up).
func TestReadRestoring(t *testing.T) {
	t.Parallel()
	t.Run("signal", func(t *testing.T) {
		t.Parallel()
		sigs := make(chan os.Signal, 1)
		unblock := make(chan struct{})
		var order []string
		exited := make(chan int, 1)
		go func() { sigs <- os.Interrupt }()
		_, err := readRestoring(sigs, func() ([]byte, error) {
			<-unblock
			return nil, errors.New("interrupted")
		}, func() { order = append(order, "restore") }, func(code int) {
			order = append(order, "exit")
			exited <- code
			close(unblock)
		})
		if err == nil {
			t.Fatal("read error lost")
		}
		select {
		case code := <-exited:
			if code != exitInterrupted || strings.Join(order, ",") != "restore,exit" {
				t.Fatalf("exit %d after %v", code, order)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("no exit")
		}
	})
	t.Run("no signal", func(t *testing.T) {
		t.Parallel()
		sigs := make(chan os.Signal, 1)
		restored := false
		b, err := readRestoring(sigs, func() ([]byte, error) { return []byte("x"), nil },
			func() { restored = true }, func(int) { t.Error("exit") })
		sigs <- os.Interrupt // after the read: nobody acts on it
		if err != nil || string(b) != "x" || restored {
			t.Fatalf("read %q %v restored %v", b, err, restored)
		}
	})
}
