package importexport

import (
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
)

// Sessions exported by other tools (R0.10, T106): PuTTY's registry export
// and MobaXterm's session file. Only files are read, never a registry. Only
// SSH sessions become hosts, with their address, port, user name and folder;
// no password, key or command of the file is ever read into a host.

// Formats of other tools.
const (
	FormatPuTTY     = "putty"
	FormatMobaXterm = "mobaxterm"
)

// Warnings of the two readers.
const (
	CodeSessionSkipped  = "session_skipped"  // not SSH, or no usable address
	CodePasswordOmitted = "password_omitted" // the file holds passwords; none was imported
	CodeUserDropped     = "user_dropped"     // the user name is not one Lumarack accepts
)

// maxForeignLine bounds one line: MobaXterm keeps a session and its whole
// terminal setup on one.
const maxForeignLine = 16 << 10

// foreign collects the sessions of a foreign file.
type foreign struct {
	d      Doc
	lim    Limits
	names  map[string]bool
	copies org.Copies
}

func newForeign(lim Limits) *foreign { return &foreign{lim: lim, names: map[string]bool{}} }

// add turns one session into a host, or warns why not. A name used earlier
// in the file gets a copy name, as these tools allow the same name twice.
func (f *foreign) add(line int, name string, folder []string, address string, port int, user string) error {
	skip := func() { f.d.addWarning(Issue{Line: line, Field: "session", Code: CodeSessionSkipped}) }
	if at := strings.LastIndexByte(address, '@'); at >= 0 {
		if user == "" {
			user = address[:at]
		}
		address = address[at+1:]
	}
	addr, err := inventory.CleanAddress(address)
	if err != nil || port < 0 || port > 65535 {
		skip()
		return nil
	}
	name, err = org.CleanName(name)
	if err != nil {
		if name, err = org.CleanName(addr); err != nil {
			skip()
			return nil
		}
	}
	if f.names[asciiLower(name)] {
		if name, err = f.copies.Name(name, func(n string) (bool, error) { return f.names[asciiLower(n)], nil }); err != nil {
			skip()
			return nil
		}
	}
	path, ok := checkFolderPath(folder)
	if !ok {
		path = nil
	}
	if len(f.d.Hosts) >= min(f.lim.MaxHosts, MaxNewHosts) {
		return fileErr(line, ErrTooLarge)
	}
	h := Host{Line: line, Name: name, Folder: path, Endpoints: []Endpoint{{Kind: "ssh", Address: addr, Port: port}}}
	switch {
	case user == "" || (strings.HasPrefix(user, "[") && strings.HasSuffix(user, "]")):
		// MobaXterm writes a saved credential's name in brackets.
	case org.ValidSSHUser(user):
		h.Settings.SSHUser = user
	default:
		f.d.addWarning(Issue{Line: line, Field: "ssh_user", Code: CodeUserDropped})
	}
	f.names[asciiLower(name)] = true
	f.d.Hosts = append(f.d.Hosts, h)
	return nil
}

// decodeForeign reads the whole file and returns its text: UTF-16 with a
// byte order mark (regedit's export), UTF-8, or else Windows-1252.
func decodeForeign(r io.Reader, lim Limits) (string, error) {
	data, err := readAll(r, lim)
	if err != nil {
		return "", err
	}
	if len(data) >= 2 && data[0] == 0xff && data[1] == 0xfe {
		if len(data)%2 != 0 {
			return "", fileErr(0, ErrMalformed)
		}
		u := make([]uint16, 0, len(data)/2-1)
		for i := 2; i < len(data); i += 2 {
			u = append(u, uint16(data[i])|uint16(data[i+1])<<8)
		}
		return string(utf16.Decode(u)), nil
	}
	data = stripBOM(data)
	if utf8.Valid(data) {
		return string(data), nil
	}
	var b strings.Builder
	b.Grow(len(data))
	for _, c := range data {
		if c >= 0x80 && c < 0xa0 {
			b.WriteRune(windows1252[c-0x80])
		} else {
			b.WriteRune(rune(c))
		}
	}
	return b.String(), nil
}

// windows1252 maps bytes 0x80 to 0x9F; the other bytes are Latin-1.
var windows1252 = [32]rune{
	'€', utf8.RuneError, '‚', 'ƒ', '„', '…', '†', '‡', 'ˆ', '‰', 'Š', '‹', 'Œ', utf8.RuneError, 'Ž', utf8.RuneError,
	utf8.RuneError, '‘', '’', '“', '”', '•', '–', '—', '˜', '™', 'š', '›', 'œ', utf8.RuneError, 'ž', 'Ÿ',
}

// lines yields each line of text with its 1-based number, refusing a longer
// line than maxForeignLine.
func lines(text string, fn func(n int, line string) error) error {
	n := 0
	for line := range strings.SplitSeq(text, "\n") {
		n++
		if len(line) > maxForeignLine {
			return fileErr(n, ErrTooLarge)
		}
		if err := fn(n, strings.TrimSpace(line)); err != nil {
			return err
		}
	}
	return nil
}

// puttyPrefix starts the registry key of one saved session.
const puttyPrefix = `\Software\SimonTatham\PuTTY\Sessions\`

type puttySession struct {
	line   int
	name   string
	values map[string]string
}

// ReadPuTTY reads a .reg export of PuTTY's saved sessions.
func ReadPuTTY(r io.Reader, lim Limits) (Doc, error) {
	text, err := decodeForeign(r, lim)
	if err != nil {
		return Doc{}, err
	}
	header, _, _ := strings.Cut(strings.TrimSpace(text), "\n")
	header = strings.TrimSpace(header)
	if header != "Windows Registry Editor Version 5.00" && header != "REGEDIT4" {
		return Doc{}, fileErr(1, ErrFormat)
	}
	f := newForeign(lim)
	var cur *puttySession
	passwords, found := false, false
	flush := func() error {
		s := cur
		cur = nil
		if s == nil || strings.EqualFold(s.name, "Default Settings") {
			return nil
		}
		found = true
		if p := s.values["protocol"]; (p != "" && p != "ssh") || s.values["hostname"] == "" {
			f.d.addWarning(Issue{Line: s.line, Field: "session", Code: CodeSessionSkipped})
			return nil
		}
		port := 0
		if v := s.values["portnumber"]; v != "" {
			n, err := strconv.ParseUint(v, 16, 32)
			if err != nil || n > 65535 {
				f.d.addWarning(Issue{Line: s.line, Field: "session", Code: CodeSessionSkipped})
				return nil
			}
			port = int(n)
		}
		return f.add(s.line, s.name, nil, s.values["hostname"], port, s.values["username"])
	}
	err = lines(text, func(n int, line string) error {
		if strings.HasPrefix(line, "[") {
			if err := flush(); err != nil {
				return err
			}
			key := strings.TrimSuffix(strings.TrimPrefix(line, "["), "]")
			if i := strings.Index(key, puttyPrefix); i >= 0 {
				cur = &puttySession{line: n, name: percentDecode(key[i+len(puttyPrefix):]), values: map[string]string{}}
			}
			return nil
		}
		if cur == nil {
			return nil
		}
		name, value, ok := regValue(line)
		if !ok {
			return nil
		}
		switch name {
		case "hostname", "portnumber", "username", "protocol":
			cur.values[name] = value
		case "proxypassword":
			passwords = passwords || value != ""
		}
		return nil
	})
	if err == nil {
		err = flush()
	}
	if err != nil {
		return Doc{}, err
	}
	if !found {
		return Doc{}, fileErr(0, ErrFormat)
	}
	if passwords {
		f.d.addWarning(Issue{Field: "password", Code: CodePasswordOmitted})
	}
	return f.d, finish(&f.d, lim)
}

// regValue reads a `"Name"="text"` or `"Name"=dword:0000` line. The name
// comes back lower-cased.
func regValue(line string) (name, value string, ok bool) {
	rest, ok := strings.CutPrefix(line, `"`)
	if !ok {
		return "", "", false
	}
	name, rest, ok = strings.Cut(rest, `"=`)
	if !ok {
		return "", "", false
	}
	name = strings.ToLower(name)
	if v, isWord := strings.CutPrefix(rest, "dword:"); isWord {
		return name, v, true
	}
	if len(rest) < 2 || rest[0] != '"' || rest[len(rest)-1] != '"' {
		return "", "", false
	}
	return name, strings.NewReplacer(`\\`, `\`, `\"`, `"`).Replace(rest[1 : len(rest)-1]), true
}

// percentDecode undoes PuTTY's %XX escaping of session names; a malformed
// escape stays as it is.
func percentDecode(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			if n, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil {
				b.WriteByte(byte(n))
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	out := b.String()
	if !utf8.ValidString(out) {
		return s
	}
	return out
}

// mobaSSH are MobaXterm's session types that reach a host over SSH: SSH and
// SFTP.
var mobaSSH = []string{"0", "7"}

// ReadMobaXterm reads a MobaXterm session file (.mxtsessions, or the
// bookmarks of MobaXterm.ini).
func ReadMobaXterm(r io.Reader, lim Limits) (Doc, error) {
	text, err := decodeForeign(r, lim)
	if err != nil {
		return Doc{}, err
	}
	f := newForeign(lim)
	bookmarks, inBookmarks, passwords := false, false, false
	var folder []string
	err = lines(text, func(n int, line string) error {
		if strings.HasPrefix(line, "[") && strings.HasSuffix(line, "]") {
			section := strings.ToLower(strings.Trim(line, "[]"))
			inBookmarks = section == "bookmarks" || strings.HasPrefix(section, "bookmarks_")
			bookmarks = bookmarks || inBookmarks
			passwords = passwords || strings.HasPrefix(section, "passwords") || strings.HasPrefix(section, "credentials")
			folder = nil
			return nil
		}
		if !inBookmarks || line == "" {
			return nil
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok {
			return nil
		}
		switch strings.TrimSpace(key) {
		case "SubRep":
			folder = nil
			if v := strings.TrimSpace(value); v != "" {
				folder = strings.Split(v, `\`)
				if len(folder) > org.MaxDepth {
					folder = folder[:org.MaxDepth]
				}
			}
			return nil
		case "ImgNum":
			return nil
		}
		// name=#image#type%host%port%user%…#terminal settings#…
		parts := strings.SplitN(value, "#", 4)
		if len(parts) < 3 {
			f.d.addWarning(Issue{Line: n, Field: "session", Code: CodeSessionSkipped})
			return nil
		}
		fields := strings.SplitN(parts[2], "%", 5)
		if len(fields) < 4 || !slices.Contains(mobaSSH, fields[0]) {
			f.d.addWarning(Issue{Line: n, Field: "session", Code: CodeSessionSkipped})
			return nil
		}
		port := 0
		if fields[2] != "" {
			p, err := strconv.Atoi(fields[2])
			if err != nil {
				f.d.addWarning(Issue{Line: n, Field: "session", Code: CodeSessionSkipped})
				return nil
			}
			port = p
		}
		return f.add(n, strings.TrimSpace(key), slices.Clone(folder), fields[1], port, fields[3])
	})
	if err != nil {
		return Doc{}, err
	}
	if !bookmarks {
		return Doc{}, fileErr(0, ErrFormat)
	}
	if passwords {
		f.d.addWarning(Issue{Field: "password", Code: CodePasswordOmitted})
	}
	return f.d, finish(&f.d, lim)
}
