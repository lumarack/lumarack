// Package knownkeys reads host keys that another SSH program trusts (R0.19,
// T223): OpenSSH's known_hosts, PuTTY's registry export and MobaXterm's
// MobaXterm.ini. It only reads what a file says. Whether a key is trusted is
// an admin's decision, and the server has to present it when it is used.
package knownkeys

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha1" //nolint:gosec // G505: how known_hosts hides host names
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"math/big"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"

	"golang.org/x/crypto/ssh"
)

// Bounds on a file.
const (
	MaxFileBytes = 2 << 20
	maxLine      = 32 << 10
	maxEntries   = 20_000
	maxNames     = 100 // of one line
	maxKeyBytes  = 16 << 10
	// maxCompares bounds the work of finding names: a hashed one needs one
	// HMAC for each address that is looked for.
	maxCompares = 20_000_000
)

// Formats of a file.
const (
	FormatKnownHosts = "known_hosts"
	FormatPuTTY      = "putty"
	FormatMobaXterm  = "mobaxterm"
)

var (
	// ErrFormat is a file without a host key that can be read.
	ErrFormat = errors.New("no host keys were found in this file")
	// ErrTooLarge is a file beyond the bounds.
	ErrTooLarge = errors.New("the file holds too much")
)

// File is what a file says.
type File struct {
	Format  string
	entries []entry
	// Skipped counts lines that are not about one host's own key, or cannot be
	// read.
	Skipped int
}

type entry struct {
	names []name
	key   ssh.PublicKey
	raw   string // the key's bytes, to compare
	// revoked: the key must not be trusted for these names.
	revoked bool
}

// name is a host as a file has it: in clear, or salted and hashed.
type name struct {
	clear      string
	salt, hash []byte
}

// Len is how many keys were read.
func (f *File) Len() int { return len(f.entries) }

// Read reads a file. It returns ErrFormat or ErrTooLarge.
func Read(data []byte) (*File, error) {
	if len(data) > MaxFileBytes {
		return nil, ErrTooLarge
	}
	text, ok := decode(data)
	if !ok {
		return nil, ErrFormat
	}
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	f := &File{Format: FormatKnownHosts}
	first := strings.TrimSpace(lines[0])
	switch {
	case strings.HasPrefix(first, "Windows Registry Editor") || first == "REGEDIT4":
		f.Format = FormatPuTTY
	case slices.ContainsFunc(lines, func(l string) bool { return strings.EqualFold(strings.TrimSpace(l), mobaSection) }):
		f.Format = FormatMobaXterm
	}
	inside := false
	for _, l := range lines {
		if len(l) > maxLine {
			f.Skipped++
			continue
		}
		l = strings.TrimSpace(l)
		if l == "" {
			continue
		}
		var e entry
		ok := false
		switch f.Format {
		case FormatKnownHosts:
			if strings.HasPrefix(l, "#") {
				continue
			}
			e, ok = knownHost(l)
		case FormatPuTTY:
			if strings.HasPrefix(l, "[") {
				inside = strings.HasSuffix(strings.ToLower(l), `\software\simontatham\putty\sshhostkeys]`)
				continue
			}
			if !inside {
				continue
			}
			k, v, cut := strings.Cut(l, `"="`)
			if !cut || !strings.HasPrefix(k, `"`) || !strings.HasSuffix(v, `"`) {
				f.Skipped++
				continue
			}
			e, ok = puttyKey(strings.ReplaceAll(k[1:], `\\`, `\`), v[:len(v)-1])
		case FormatMobaXterm:
			if strings.HasPrefix(l, "[") {
				inside = strings.EqualFold(l, mobaSection)
				continue
			}
			k, v, cut := strings.Cut(l, "=")
			if !inside || !cut {
				continue
			}
			e, ok = puttyKey(strings.TrimSpace(k), strings.Trim(strings.TrimSpace(v), `"`))
		}
		if !ok {
			f.Skipped++
			continue
		}
		if len(f.entries) == maxEntries {
			return nil, ErrTooLarge
		}
		e.raw = string(e.key.Marshal())
		f.entries = append(f.entries, e)
	}
	if len(f.entries) == 0 {
		return nil, ErrFormat
	}
	return f, nil
}

const mobaSection = "[SSH_Hostkeys]"

// decode takes UTF-8 and other text that holds ASCII, and the UTF-16 that
// regedit writes.
func decode(b []byte) (string, bool) {
	if !bytes.HasPrefix(b, []byte{0xff, 0xfe}) {
		b = bytes.TrimPrefix(b, []byte{0xef, 0xbb, 0xbf})
		return string(b), !bytes.ContainsRune(b, 0)
	}
	b = b[2:]
	if len(b)%2 != 0 {
		return "", false
	}
	u := make([]uint16, len(b)/2)
	for i := range u {
		u[i] = binary.LittleEndian.Uint16(b[2*i:])
	}
	s := string(utf16.Decode(u))
	return s, !strings.ContainsRune(s, 0)
}

// knownHost reads one line of known_hosts (sshd(8)). A certificate authority,
// a pattern or a negated name says nothing about one host's own key.
func knownHost(line string) (entry, bool) {
	var e entry
	fields := strings.Fields(line)
	if len(fields) > 0 && strings.HasPrefix(fields[0], "@") {
		if fields[0] != "@revoked" {
			return entry{}, false
		}
		e.revoked, fields = true, fields[1:]
	}
	if len(fields) < 3 {
		return entry{}, false
	}
	names := strings.Split(fields[0], ",")
	if len(names) > maxNames {
		return entry{}, false
	}
	for _, n := range names {
		if rest, ok := strings.CutPrefix(n, "|1|"); ok {
			s, h, _ := strings.Cut(rest, "|")
			salt, err1 := base64.StdEncoding.DecodeString(s)
			hash, err2 := base64.StdEncoding.DecodeString(h)
			if err1 != nil || err2 != nil || len(hash) != sha1.Size || len(salt) == 0 || len(salt) > 64 {
				return entry{}, false
			}
			e.names = append(e.names, name{salt: salt, hash: hash})
			continue
		}
		// A key is revoked for every name a pattern may mean.
		if n == "" || strings.ContainsAny(n, "*?!") && !e.revoked {
			return entry{}, false
		}
		e.names = append(e.names, name{clear: strings.ToLower(n)})
	}
	raw, err := base64.StdEncoding.DecodeString(fields[2])
	if err != nil || len(raw) > maxKeyBytes {
		return entry{}, false
	}
	if e.key, err = ssh.ParsePublicKey(raw); err != nil || e.key.Type() != fields[1] {
		return entry{}, false
	}
	return e, true
}

// puttyKey reads PuTTY's form of a host key: "type@port:host" and the public
// numbers in hexadecimal. MobaXterm keeps the same. The numbers of a curve
// must be a point on it, so that a misread line is no key.
func puttyKey(k, v string) (entry, bool) {
	typ, rest, ok1 := strings.Cut(k, "@")
	port, host, ok2 := strings.Cut(rest, ":")
	n, err := strconv.ParseUint(port, 10, 16)
	host, ok3 := unescape(host)
	if !ok1 || !ok2 || !ok3 || err != nil || n == 0 || host == "" || len(host) > 255 || strings.ContainsAny(host, " \t,*?!|") {
		return entry{}, false
	}
	key := puttyNumbers(typ, strings.Split(v, ","))
	if key == nil {
		return entry{}, false
	}
	pub, err := ssh.NewPublicKey(key)
	if err != nil {
		return entry{}, false
	}
	return entry{names: []name{{clear: address(host, int(n))}}, key: pub}, true
}

func puttyNumbers(typ string, parts []string) any {
	curves := map[string]elliptic.Curve{"nistp256": elliptic.P256(), "nistp384": elliptic.P384(), "nistp521": elliptic.P521()}
	if c, ok := curves[strings.TrimPrefix(typ, "ecdsa-sha2-")]; ok {
		if len(parts) != 3 || "ecdsa-sha2-"+parts[0] != typ {
			return nil
		}
		x, y := number(parts[1]), number(parts[2])
		if x == nil || y == nil {
			return nil
		}
		size := (c.Params().BitSize + 7) / 8
		if x.BitLen() > 8*size || y.BitLen() > 8*size {
			return nil
		}
		b := append([]byte{4}, x.FillBytes(make([]byte, size))...)
		k, err := ecdsa.ParseUncompressedPublicKey(c, append(b, y.FillBytes(make([]byte, size))...))
		if err != nil {
			return nil
		}
		return k
	}
	if len(parts) != 2 {
		return nil
	}
	a, b := number(parts[0]), number(parts[1])
	if a == nil || b == nil {
		return nil
	}
	switch typ {
	case "rsa2":
		if a.BitLen() > 31 || a.Bit(0) == 0 || a.Cmp(big.NewInt(3)) < 0 || b.BitLen() < 1024 || b.Bit(0) == 0 {
			return nil
		}
		return &rsa.PublicKey{E: int(a.Int64()), N: b}
	case "ssh-ed25519":
		return edwards(a, b)
	}
	return nil
}

// edwards encodes the point (x, y) of Ed25519 (RFC 8032, 5.1.2), if it is one.
func edwards(x, y *big.Int) any {
	p := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	if x.Cmp(p) >= 0 || y.Cmp(p) >= 0 {
		return nil
	}
	// -x² + y² = 1 + d·x²·y², with d = -121665/121666.
	d := new(big.Int).ModInverse(big.NewInt(121666), p)
	d.Mul(d, big.NewInt(-121665)).Mod(d, p)
	xx, yy := new(big.Int).Mul(x, x), new(big.Int).Mul(y, y)
	left := new(big.Int).Sub(yy, xx)
	right := new(big.Int).Mul(xx, yy)
	right.Mul(right.Mod(right, p), d).Add(right, big.NewInt(1))
	if left.Mod(left, p).Cmp(right.Mod(right, p)) != 0 {
		return nil
	}
	out := y.FillBytes(make([]byte, ed25519.PublicKeySize))
	slices.Reverse(out)
	out[31] |= byte(x.Bit(0)) << 7 //nolint:gosec // G115: one bit
	return ed25519.PublicKey(out)
}

func number(s string) *big.Int {
	h, ok := strings.CutPrefix(strings.TrimSpace(s), "0x")
	if !ok || h == "" || len(h) > 2*maxKeyBytes || strings.Trim(h, "0123456789abcdefABCDEF") != "" {
		return nil
	}
	n, ok := new(big.Int).SetString(h, 16)
	if !ok {
		return nil
	}
	return n
}

// unescape undoes PuTTY's %XX in the names of registry values.
func unescape(s string) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '%' {
			if i+2 >= len(s) {
				return "", false
			}
			n, err := strconv.ParseUint(s[i+1:i+3], 16, 8)
			if err != nil {
				return "", false
			}
			c, i = byte(n), i+2
		}
		if c <= ' ' || c >= 0x7f {
			return "", false
		}
		b.WriteByte(c)
	}
	return b.String(), true
}

// address is a host and port as known_hosts names them.
func address(host string, port int) string {
	host = strings.ToLower(strings.TrimSuffix(host, "."))
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.String()
	}
	if port == 22 {
		return host
	}
	return "[" + host + "]:" + strconv.Itoa(port)
}

// Place is an address that keys are looked for.
type Place struct {
	Host string
	Port int
}

// Found is what a file says about a place.
type Found struct {
	Keys []ssh.PublicKey
	// Revoked are those of Keys that the file says not to trust.
	Revoked []ssh.PublicKey
}

// maxKeysAt bounds the keys kept for one address. A server has a handful.
const maxKeysAt = 20

// Find returns, for each place, the keys the file has for exactly that
// address and port. ErrTooLarge means that the file asks for too much work.
func (f *File) Find(ctx context.Context, places []Place) ([]Found, error) {
	at := map[string][]int{}
	for i, p := range places {
		a := address(p.Host, p.Port)
		at[a] = append(at[a], i)
	}
	found := make([][]*entry, len(places))
	// Revoked keys by their bytes: for every host, or for one place.
	everywhere, revoked := map[string]bool{}, make([]map[string]bool, len(places))
	work := 0
	put := func(is []int, e *entry) {
		work += len(is)
		for _, i := range is {
			switch {
			case e.revoked:
				if revoked[i] == nil {
					revoked[i] = map[string]bool{}
				}
				revoked[i][e.raw] = true
			case len(found[i]) < maxKeysAt && !slices.ContainsFunc(found[i], func(o *entry) bool { return o.raw == e.raw }):
				found[i] = append(found[i], e)
			}
		}
	}
	for n := range f.entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		e := &f.entries[n]
		for _, nm := range e.names {
			if work > maxCompares {
				return nil, ErrTooLarge
			}
			if nm.hash == nil {
				if e.revoked && strings.ContainsAny(nm.clear, "*?!") {
					everywhere[e.raw] = true
					continue
				}
				put(at[canonical(nm.clear)], e)
				continue
			}
			work += len(at)
			for a, is := range at {
				m := hmac.New(sha1.New, nm.salt)
				_, _ = m.Write([]byte(a))
				if subtle.ConstantTimeCompare(m.Sum(nil), nm.hash) == 1 {
					put(is, e)
				}
			}
		}
	}
	out := make([]Found, len(places))
	for i := range places {
		for _, e := range found[i] {
			out[i].Keys = append(out[i].Keys, e.key)
			if everywhere[e.raw] || revoked[i][e.raw] {
				out[i].Revoked = append(out[i].Revoked, e.key)
			}
		}
	}
	return out, nil
}

// canonical brings a name in clear to the form of address.
func canonical(n string) string {
	if h, ok := strings.CutPrefix(n, "["); ok {
		host, port, ok := strings.Cut(h, "]:")
		p, err := strconv.ParseUint(port, 10, 16)
		if !ok || err != nil {
			return ""
		}
		return address(host, int(p))
	}
	return address(n, 22)
}
