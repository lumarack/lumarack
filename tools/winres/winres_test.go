//nolint:gosec // G204: the test builds its own throwaway module.
package main

import (
	"bytes"
	"image/png"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/assets/logo"
)

// The committed icon is the one the shapes draw.
func TestCommittedIcon(t *testing.T) {
	t.Parallel()
	want, err := parseICO(logo.ICO)
	if err != nil {
		t.Fatal(err)
	}
	drawn, err := encodeICO(iconSizes)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseICO(drawn)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != len(want) {
		t.Fatalf("%d images drawn, %d committed: run `go run ./tools/winres icon`", len(got), len(want))
	}
	for i := range got {
		// PNG bytes may differ between Go versions, so only bitmaps are
		// compared byte for byte.
		if got[i].size != want[i].size || got[i].size < 256 && !bytes.Equal(got[i].data, want[i].data) {
			t.Errorf("the %dpx image differs: run `go run ./tools/winres icon`", got[i].size)
		}
	}
	img, err := png.Decode(bytes.NewReader(logo.PNG()))
	if err != nil || img.Bounds().Dx() != 256 {
		t.Fatalf("logo.PNG is not the 256px image: %v", err)
	}
}

// The lit unit survives at 16px, on the dark tile.
func TestSmallIcon(t *testing.T) {
	t.Parallel()
	img := render(16)
	if c := img.NRGBAAt(5, 8); c.R < 200 || c.G < 120 || c.B > 90 {
		t.Errorf("the lit unit is %v, want amber", c)
	}
	if c := img.NRGBAAt(0, 0); c.A == 255 {
		t.Errorf("the corner is opaque: %v", c)
	}
}

func TestVersion(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		in   string
		want [4]uint16
		ok   bool
	}{
		{"0.9.0-rc.2", [4]uint16{0, 9, 0, 0}, true},
		{"12.3.456", [4]uint16{12, 3, 456, 0}, true},
		{"1.2", [4]uint16{}, false},
		{"v1.2.3", [4]uint16{}, false},
		{"70000.0.0", [4]uint16{}, false},
		{"", [4]uint16{}, false},
	} {
		got, err := quad(tc.in)
		if (err == nil) != tc.ok || tc.ok && got != tc.want {
			t.Errorf("quad(%q) = %v, %v", tc.in, got, err)
		}
	}
}

// A Go executable built with the object carries the icon and version, and
// one built without it fails the check.
func TestBuiltExecutable(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two executables")
	}
	t.Parallel()
	dir := t.TempDir()
	write := func(name, content string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write("go.mod", "module probe\n\ngo 1.26\n")
	write("main.go", "package main\n\nfunc main() {}\n")
	build := func(out string) string {
		cmd := exec.CommandContext(t.Context(), "go", "build", "-o", out, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "GOOS=windows", "GOARCH=amd64", "CGO_ENABLED=0", "GOFLAGS=", "GOWORK=off")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build: %v\n%s", err, b)
		}
		return filepath.Join(dir, out)
	}
	bare := build("bare.exe")
	if err := checkExe(bare, logo.ICO, "", true); err == nil {
		t.Error("an executable without resources passed")
	}

	obj, err := buildSyso(logo.ICO, "0.9.0-rc.2")
	if err != nil {
		t.Fatal(err)
	}
	write("rsrc_windows_amd64.syso", string(obj))
	exe := build("iconed.exe")
	if err := checkExe(exe, logo.ICO, "0.9.0-rc.2", true); err != nil {
		t.Fatal(err)
	}
	if err := checkExe(exe, logo.ICO, "0.9.0-rc.3", true); err == nil || !strings.Contains(err.Error(), "version") {
		t.Errorf("another version passed: %v", err)
	}
	other, err := encodeICO([]int{16, 24})
	if err != nil {
		t.Fatal(err)
	}
	other[len(other)-200] ^= 0xff
	if err := checkExe(exe, other, "", true); err == nil {
		t.Error("another icon passed")
	}
}
