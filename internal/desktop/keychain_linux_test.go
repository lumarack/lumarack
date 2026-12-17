//go:build linux

package desktop

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestSSAttrs(t *testing.T) {
	t.Parallel()
	a, b := ssAttrs("Lumarack/vault-key/aaaa"), ssAttrs("Lumarack/vault-key/bbbb")
	if a["application"] != "lumarack" || len(a["target"]) != 32 || a["target"] == b["target"] {
		t.Fatalf("attrs = %v, %v", a, b)
	}
	if bytes.Contains([]byte(a["target"]), []byte("aaaa")) {
		t.Fatal("target stored in the clear")
	}
}

// TestSecretServiceRoundTrip runs against a real Secret Service (CI's
// gnome-keyring, a desktop) and is skipped where none answers.
func TestSecretServiceRoundTrip(t *testing.T) {
	kc := SystemKeychain()
	if !kc.Available() {
		t.Skip("no Secret Service on the session bus")
	}
	target := KeychainTarget(t.TempDir())
	t.Cleanup(func() { _ = kc.Delete(target) })
	if _, err := kc.Get(target); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Get before Set = %v", err)
	}
	key := bytes.Repeat([]byte{7}, 32)
	if err := kc.Set(target, key); err != nil {
		t.Fatal(err)
	}
	if err := kc.Set(target, key); err != nil {
		t.Fatalf("replacing: %v", err)
	}
	got, err := kc.Get(target)
	if err != nil || !bytes.Equal(got, key) {
		t.Fatalf("Get = %x, %v", got, err)
	}
	if err := kc.Delete(target); err != nil {
		t.Fatal(err)
	}
	if err := kc.Delete(target); err != nil {
		t.Fatalf("deleting twice: %v", err)
	}
	if _, err := kc.Get(target); !errors.Is(err, ErrNoKey) {
		t.Fatalf("Get after Delete = %v", err)
	}
	if err := kc.Set(target, nil); err == nil {
		t.Fatal("empty secret accepted")
	}
}

func TestSecretServiceUnavailableWithoutBus(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/nonexistent/bus")
	kc := SystemKeychain()
	if kc.Available() {
		t.Fatal("available without a bus")
	}
	if _, err := kc.Get("x"); !errors.Is(err, ErrKeychainUnavailable) {
		t.Fatalf("Get = %v", err)
	}
}

func TestSessionBusAddress(t *testing.T) {
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "tcp:host=evil,port=1")
	if _, err := sessionBusAddress(); err == nil {
		t.Fatal("a tcp bus address was accepted")
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	if _, err := sessionBusAddress(); err == nil {
		t.Fatal("a missing socket was accepted")
	}
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path=/run/user/1/bus")
	if a, err := sessionBusAddress(); err != nil || a == "" {
		t.Fatalf("unix address: %q, %v", a, err)
	}
}

// TestNoDbusLaunch: with no bus address, a dbus-launch on PATH is never run.
func TestNoDbusLaunch(t *testing.T) {
	dir := t.TempDir()
	marker := filepath.Join(dir, "ran")
	script := "#!/bin/sh\ntouch " + marker + "\n"
	if err := os.WriteFile(filepath.Join(dir, "dbus-launch"), []byte(script), 0o700); err != nil { // #nosec G306 -- a test helper that must run
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("DBUS_SESSION_BUS_ADDRESS", "")
	t.Setenv("XDG_RUNTIME_DIR", t.TempDir())
	if SystemKeychain().Available() {
		t.Fatal("available without a bus")
	}
	if _, err := os.Stat(marker); err == nil {
		t.Fatal("dbus-launch was run")
	}
}
