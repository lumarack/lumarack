package importexport

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"slices"
	"strings"
	"testing"
	"unicode/utf16"
)

const puttyFile = "Windows Registry Editor Version 5.00\r\n\r\n" +
	`[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\Default%20Settings]` + "\r\n\"HostName\"=\"\"\r\n\r\n" +
	`[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\web%201]` + "\r\n" +
	"\"HostName\"=\"root@10.0.0.1\"\r\n\"PortNumber\"=dword:000008ae\r\n\"Protocol\"=\"ssh\"\r\n" +
	"\"ProxyPassword\"=\"MARKER-secret\"\r\n\r\n" +
	`[HKEY_CURRENT_USER\Software\SimonTatham\PuTTY\Sessions\console]` + "\r\n\"HostName\"=\"COM1\"\r\n\"Protocol\"=\"serial\"\r\n"

const mobaFile = "[Bookmarks]\r\nSubRep=\r\nImgNum=42\r\n" +
	"db=#109#0%10.0.0.2%22%admin%%-1%-1%%%#MobaFont%10#0# #-1\r\n" +
	"desk=#91#4%10.0.0.3%3389%x%#MobaFont#0\r\n" +
	"[Bookmarks_1]\r\nSubRep=DC1\\Rack A\r\nImgNum=41\r\n" +
	"db=#109#0%10.0.0.4%2222%[stored]%%#f#0\r\n" +
	"[Passwords]\r\nssh:admin@10.0.0.2=MARKER-secret\r\n"

func utf16le(s string) string {
	b := []byte{0xff, 0xfe}
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return string(b)
}

func TestReadForeign(t *testing.T) {
	t.Parallel()
	for name, file := range map[string]string{"putty": puttyFile, "putty utf-16": utf16le(puttyFile)} {
		d, err := ReadPuTTY(strings.NewReader(file), DefaultLimits)
		if err != nil || d.ErrorCount != 0 || len(d.Hosts) != 1 {
			t.Fatalf("%s: %+v %v", name, d, err)
		}
		h := d.Hosts[0]
		if h.Name != "web 1" || h.Settings.SSHUser != "root" || h.Endpoints[0].Address != "10.0.0.1" || h.Endpoints[0].Port != 2222 {
			t.Fatalf("%s: %+v", name, h)
		}
		checkOmitted(t, name, d, 1)
	}
	d, err := ReadMobaXterm(strings.NewReader(mobaFile), DefaultLimits)
	if err != nil || d.ErrorCount != 0 || len(d.Hosts) != 2 {
		t.Fatalf("moba: %+v %v", d, err)
	}
	a, b := d.Hosts[0], d.Hosts[1]
	if a.Name != "db" || a.Settings.SSHUser != "admin" || b.Name != "db (copy)" || b.Settings.SSHUser != "" ||
		!slices.Equal(b.Folder, []string{"DC1", "Rack A"}) || b.Endpoints[0].Port != 2222 {
		t.Fatalf("moba hosts: %+v %+v", a, b)
	}
	checkOmitted(t, "moba", d, 1)

	for name, file := range map[string]string{"empty": "", "other": "[section]\nx=1\n"} {
		if _, err := ReadMobaXterm(strings.NewReader(file), DefaultLimits); !errors.Is(err, ErrFormat) {
			t.Errorf("moba %s: %v", name, err)
		}
		if _, err := ReadPuTTY(strings.NewReader(file), DefaultLimits); !errors.Is(err, ErrFormat) {
			t.Errorf("putty %s: %v", name, err)
		}
	}
	if _, err := ReadPuTTY(strings.NewReader("REGEDIT4\n"+strings.Repeat("a", maxForeignLine+1)), DefaultLimits); !errors.Is(err, ErrTooLarge) {
		t.Errorf("long line: %v", err)
	}
}

// fuzzForeign: whatever the file, a reader either refuses it or gives hosts
// that pass the checks every import passes.
func fuzzForeign(t *testing.T, read func(io.Reader, Limits) (Doc, error), data []byte) {
	d, err := read(bytes.NewReader(data), DefaultLimits)
	if err != nil {
		return
	}
	for _, h := range d.Hosts {
		var check Doc
		c := h
		checkHost(&c, &check)
		if check.ErrorCount != 0 {
			t.Fatalf("invalid host %+v: %+v", h, check.Errors)
		}
	}
}

// checkOmitted: passwords are reported as left out, and none is anywhere in
// the result.
func checkOmitted(t *testing.T, name string, d Doc, want int) {
	t.Helper()
	n := 0
	for _, w := range d.Warnings {
		if w.Code == CodePasswordOmitted {
			n++
		}
		if strings.Contains(w.Ref, "MARKER") {
			t.Errorf("%s: warning holds a value", name)
		}
	}
	for _, h := range d.Hosts {
		if strings.Contains(h.Notes+h.Name+h.Settings.SSHUser, "MARKER") {
			t.Errorf("%s: a password reached a host", name)
		}
	}
	if n != want {
		t.Errorf("%s: %d password warnings in %+v", name, n, d.Warnings)
	}
}

func FuzzReadPuTTY(f *testing.F) {
	f.Add([]byte(puttyFile))
	f.Add([]byte(utf16le(puttyFile)))
	f.Fuzz(func(t *testing.T, data []byte) { fuzzForeign(t, ReadPuTTY, data) })
}

func FuzzReadMobaXterm(f *testing.F) {
	f.Add([]byte(mobaFile))
	f.Fuzz(func(t *testing.T, data []byte) { fuzzForeign(t, ReadMobaXterm, data) })
}
