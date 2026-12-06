//go:build windows

package desktop

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

func TestCredentialManagerRoundTrip(t *testing.T) {
	t.Parallel()
	k := SystemKeychain()
	if !k.Available() {
		t.Fatal("the Credential Manager is not available")
	}
	raw := make([]byte, 8)
	_, _ = rand.Read(raw)
	target := "Lumarack/test/" + hex.EncodeToString(raw)
	t.Cleanup(func() { _ = k.Delete(target) })

	if _, err := k.Get(target); !errors.Is(err, ErrNoKey) {
		t.Fatalf("missing: got %v, want ErrNoKey", err)
	}
	secret := bytes.Repeat([]byte{0xA5}, keySize)
	if err := k.Set(target, secret); err != nil {
		t.Fatalf("set: %v", err)
	}
	got, err := k.Get(target)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("get: %x, %v", got, err)
	}
	other := bytes.Repeat([]byte{0x5A}, keySize)
	if err := k.Set(target, other); err != nil {
		t.Fatalf("replace: %v", err)
	}
	if got, _ := k.Get(target); !bytes.Equal(got, other) {
		t.Fatalf("after replace: %x", got)
	}
	if err := k.Delete(target); err != nil {
		t.Fatalf("delete: %v", err)
	}
	if _, err := k.Get(target); !errors.Is(err, ErrNoKey) {
		t.Fatalf("after delete: got %v, want ErrNoKey", err)
	}
	if err := k.Delete(target); err != nil {
		t.Fatalf("second delete: %v", err)
	}
	if err := k.Set(target, nil); err == nil {
		t.Fatal("an empty secret was stored")
	}
}

// aces returns the SIDs of the allow entries in path's DACL and whether
// it is protected from inheritance.
func aces(t *testing.T, path string) ([]*windows.SID, bool) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatalf("reading the DACL of %s: %v", path, err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatalf("control: %v", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatalf("DACL: %v", err)
	}
	var sids []*windows.SID
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			t.Fatalf("ace %d: %v", i, err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("ace %d has type %d", i, ace.Header.AceType)
		}
		sids = append(sids, (*windows.SID)(unsafe.Pointer(&ace.SidStart))) // #nosec G103 -- the SID follows the ACE header
	}
	return sids, control&windows.SE_DACL_PROTECTED != 0
}

func onlyUserAndSystem(t *testing.T, path string, wantProtected bool) {
	t.Helper()
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	sids, protected := aces(t, path)
	if wantProtected && !protected {
		t.Errorf("%s: DACL is not protected", path)
	}
	if len(sids) != 2 {
		t.Fatalf("%s: %d entries, want 2", path, len(sids))
	}
	var sawUser, sawSystem bool
	for _, s := range sids {
		switch {
		case s.Equals(user):
			sawUser = true
		case s.IsWellKnown(windows.WinLocalSystemSid):
			sawSystem = true
		default:
			t.Errorf("%s: unexpected entry for %s", path, s)
		}
	}
	if !sawUser || !sawSystem {
		t.Errorf("%s: user %v, system %v", path, sawUser, sawSystem)
	}
}

func TestPrepareDataDirACL(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "Lumarack")
	got, err := PrepareDataDir(dir)
	if err != nil {
		t.Fatalf("prepare: %v", err)
	}
	onlyUserAndSystem(t, got, true)

	// Files created inside inherit the private DACL.
	db := filepath.Join(got, DBFileName)
	if err := os.WriteFile(db, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	onlyUserAndSystem(t, db, false)

	// A widened DACL is narrowed again at the next launch.
	if out, err := exec.CommandContext(t.Context(), "icacls", got, "/grant", "*S-1-1-0:(OI)(CI)F").CombinedOutput(); err != nil { // #nosec G204 -- fixed test command
		t.Fatalf("icacls: %v\n%s", err, out)
	}
	if _, err := PrepareDataDir(dir); err != nil {
		t.Fatalf("second prepare: %v", err)
	}
	onlyUserAndSystem(t, got, true)
	onlyUserAndSystem(t, db, false)
}

func TestPrepareDataDirRefusesJunctions(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	target := filepath.Join(base, "elsewhere")
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(base, "Lumarack")
	if out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J", link, target).CombinedOutput(); err != nil { // #nosec G204 -- fixed test command
		t.Fatalf("mklink: %v\n%s", err, out)
	}
	if _, err := PrepareDataDir(link); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("junction data directory: got %v, want ErrReparsePoint", err)
	}

	// A junction in place of the database is refused too.
	dir := filepath.Join(base, "real")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J", filepath.Join(dir, DBFileName), target).CombinedOutput(); err != nil { // #nosec G204 -- fixed test command
		t.Fatalf("mklink: %v\n%s", err, out)
	}
	if _, err := PrepareDataDir(dir); !errors.Is(err, ErrReparsePoint) {
		t.Fatalf("junction database: got %v, want ErrReparsePoint", err)
	}
}

// TestPrepareDataDirChecksExistingEntries covers a directory that was not
// private before: an entry another account could have planted stops the
// launch (T57).
func TestPrepareDataDirChecksExistingEntries(t *testing.T) {
	t.Parallel()
	icacls := func(args ...string) {
		t.Helper()
		if out, err := exec.CommandContext(t.Context(), "icacls", args...).CombinedOutput(); err != nil { // #nosec G204 -- fixed test command
			t.Fatalf("icacls: %v\n%s", err, out)
		}
	}
	existing := func(t *testing.T) string {
		t.Helper()
		dir := filepath.Join(t.TempDir(), "Lumarack")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		return dir
	}

	t.Run("explicit entry for another account", func(t *testing.T) {
		t.Parallel()
		dir := existing(t)
		wal := filepath.Join(dir, DBFileName+"-wal")
		if err := os.WriteFile(wal, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		icacls(wal, "/grant", "*S-1-1-0:F")
		if _, err := PrepareDataDir(dir); err == nil || !strings.Contains(err.Error(), "another account") {
			t.Fatalf("got %v, want a refusal", err)
		}
	})
	t.Run("hard link", func(t *testing.T) {
		t.Parallel()
		dir := existing(t)
		outside := filepath.Join(filepath.Dir(dir), "outside.log")
		if err := os.WriteFile(outside, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Link(outside, filepath.Join(dir, "desktop.log")); err != nil {
			t.Fatal(err)
		}
		if _, err := PrepareDataDir(dir); err == nil || !strings.Contains(err.Error(), "hard link") {
			t.Fatalf("got %v, want a refusal", err)
		}
	})
	t.Run("nested junction", func(t *testing.T) {
		t.Parallel()
		dir := existing(t)
		if err := os.MkdirAll(filepath.Join(dir, "webview", "Default"), 0o700); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.CommandContext(t.Context(), "cmd", "/c", "mklink", "/J", // #nosec G204 -- fixed test command
			filepath.Join(dir, "webview", "Default", "Cache"), t.TempDir()).CombinedOutput(); err != nil {
			t.Fatalf("mklink: %v\n%s", err, out)
		}
		if _, err := PrepareDataDir(dir); !errors.Is(err, ErrReparsePoint) {
			t.Fatalf("got %v, want ErrReparsePoint", err)
		}
	})
	t.Run("clean entries pass and become private", func(t *testing.T) {
		t.Parallel()
		dir := existing(t)
		db := filepath.Join(dir, DBFileName)
		if err := os.WriteFile(db, []byte("x"), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := PrepareDataDir(dir); err != nil {
			t.Fatalf("prepare: %v", err)
		}
		onlyUserAndSystem(t, dir, true)
		onlyUserAndSystem(t, db, false)
	})
}

func TestDefaultDataDir(t *testing.T) {
	t.Parallel()
	dir, err := DefaultDataDir()
	if err != nil {
		t.Fatal(err)
	}
	local, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		t.Fatal(err)
	}
	if dir != filepath.Join(local, "Lumarack") {
		t.Fatalf("data dir = %s", dir)
	}
}
