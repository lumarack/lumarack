package directory

import (
	"io"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/go-ldap/ldap/v3"
)

// FuzzLoginFilter: whatever is typed as a user name stays one value in the
// one comparison it belongs to (T164).
func FuzzLoginFilter(f *testing.F) {
	for _, s := range []string{"alice", "a@b", "*", ")(uid=*", `\2a`, "a\x00", "ä'+$-", "admin)(|(objectClass=*"} {
		f.Add(s)
	}
	limitBER()
	f.Fuzz(func(t *testing.T, name string) {
		for _, c := range []Config{{Kind: KindAD, UserFilter: "(memberOf=x)"}, {Kind: KindLDAP, LoginAttr: "uid", UserFilter: "(memberOf=x)"}} {
			p, err := ldap.CompileFilter(c.loginFilter(name))
			if err != nil {
				if validLogin(name) {
					t.Fatalf("%q does not compile: %v", name, err)
				}
				continue
			}
			at := len(p.Children) - 2
			if p.Tag != ldap.FilterAnd || at != map[string]int{KindAD: 2, KindLDAP: 0}[c.Kind] || p.Children[at].Tag != ldap.FilterEqualityMatch {
				t.Fatalf("%q changes the filter", name)
			}
			if got := p.Children[at].Children[1].Data.String(); got != name {
				t.Fatalf("%q is searched as %q", name, got)
			}
		}
	})
}

// FuzzAnswer reads an arbitrary byte stream as a server's answers.
func FuzzAnswer(f *testing.F) {
	limitBER()
	f.Add(result(1, ldap.ApplicationSearchResultDone, 0).Bytes())
	f.Add([]byte{0x30, 0x80, 0x02, 0x01, 0x01, 0x64, 0x80})
	f.Add([]byte("\x30\x2c\x02\x01\x01\x64\x27\x04\x04dc=x\x30\x1f\x30\x1d\x04\x0aobjectGUID\x31\x0f\x04\x0d0123456789012"))
	f.Fuzz(func(t *testing.T, raw []byte) {
		for _, kind := range []string{KindAD, KindLDAP} {
			ours, theirs := net.Pipe()
			go func() {
				go func() { _, _ = io.Copy(io.Discard, theirs) }()
				_, _ = theirs.Write(raw)
				_ = theirs.Close()
			}()
			l := ldap.NewConn(ours, true)
			l.SetTimeout(time.Second)
			l.Start()
			cn := &conn{l: l, cfg: Config{Kind: kind, LoginAttr: "uid", BaseDN: "dc=x"}, stop: func() bool { return true }}
			if e, err := cn.find("(uid=a)"); err == nil && e != nil && (len(e.id) != 36 || e.dn == "") {
				t.Errorf("an entry without an ID: %+v", e)
			}
			cn.close()
		}
	})
}

func FuzzSID(f *testing.F) {
	f.Add(sid(500))
	f.Fuzz(func(t *testing.T, raw string) {
		s, err := formatSID([]byte(raw))
		if err == nil && (!strings.HasPrefix(s, "S-1-") || strings.Count(s, "-") != 2+int(raw[1])) {
			t.Errorf("%x gives %q", raw, s)
		}
	})
}
