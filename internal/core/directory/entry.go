package directory

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-ldap/ldap/v3"
)

// Bounds on what is read of one user (T167).
const (
	maxLoginBytes = 128
	maxDNBytes    = 2048
	maxGroups     = 2000
	maxGroupDepth = 20
	groupBatch    = 40
)

// entry is a user as the directory shows them.
type entry struct {
	dn string
	// id is objectGUID or entryUUID: it stays when the user is renamed and
	// is new when they are created again (T168).
	id string
	// login is the name an account made for them gets, display their name.
	login, display string
	// off says why the directory lets them in nowhere, or is empty.
	off string
}

// Reasons an entry is off.
const (
	offDisabled = "disabled"
	offExpired  = "expired"
)

// validLogin bounds what is searched for (T164). Escaping follows anyway.
func validLogin(name string) bool {
	return name != "" && len(name) <= maxLoginBytes && utf8.ValidString(name) && !strings.ContainsFunc(name, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r) && !strings.ContainsRune("._-@'+$ ", r)
	}) && strings.TrimSpace(name) == name && !strings.Contains(name, " @") && !strings.Contains(name, "@ ")
}

// plain are the letters U+00C0 to U+017F without their accents, "?" where
// there is no single one and the letter is refused.
const plain = "aaaaaa?ceeeeiiiidnooooo?ouuuuyt?aaaaaa?ceeeeiiiidnooooo?ouuuuytyaaaaaaccccccccddddeeeeeeeeeegggggggghhhhiiiiiiiiii??jjkkkllllllllllnnnnnn?nnoooooo??rrrrrrssssssssttttttuuuuuuuuuuuuwwyyyzzzzzz?"

// foldLogin returns the form that every spelling of name a directory may take
// for the same account has in common: Active Directory ignores case and, in
// names, accents. ok is false for other letters, whose variants are not
// known here.
func foldLogin(name string) (folded string, ok bool) {
	var b strings.Builder
	for _, r := range name {
		switch {
		case r < 0x80:
			b.WriteRune(unicode.ToLower(r))
		case r == 'ß':
			b.WriteString("ss")
		case r == 'æ' || r == 'Æ':
			b.WriteString("ae")
		case r == 'œ' || r == 'Œ':
			b.WriteString("oe")
		case r >= 0xC0 && r < 0x180 && plain[r-0xC0] != '?':
			b.WriteByte(plain[r-0xC0])
		default:
			return "", false
		}
	}
	return b.String(), true
}

const (
	attrGUID   = "objectGUID"
	attrUUID   = "entryUUID"
	attrSAM    = "sAMAccountName"
	attrUPN    = "userPrincipalName"
	attrUAC    = "userAccountControl"
	attrExpiry = "accountExpires"
)

func (c Config) userAttrs() []string {
	if c.Kind == KindAD {
		return []string{attrGUID, attrSAM, "displayName", attrUAC, attrExpiry}
	}
	return []string{attrUUID, c.LoginAttr, "cn", "displayName", "pwdAccountLockedTime", "nsAccountLock", "shadowExpire"}
}

// users is the filter of the entries that are users here at all.
func (c Config) users(match string) string {
	kind := ""
	if c.Kind == KindAD {
		kind = "(objectCategory=person)(objectClass=user)"
	}
	return "(&" + kind + match + c.UserFilter + ")"
}

// loginFilter finds the user who types name.
func (c Config) loginFilter(name string) string {
	attr := c.LoginAttr
	if c.Kind == KindAD {
		if attr = attrSAM; strings.Contains(name, "@") {
			attr = attrUPN
		}
	}
	return c.users("(" + attr + "=" + ldap.EscapeFilter(name) + ")")
}

// find returns the one user matching match, or nil when there is none. Two
// are none: which one was meant is not guessed (T164).
func (c *conn) find(match string) (*entry, error) {
	list, err := c.search(c.cfg.BaseDN, ldap.ScopeWholeSubtree, match, 2, c.cfg.userAttrs()...)
	var p *Problem
	if errors.As(err, &p) && p.Code == CodeTooMuch {
		return nil, nil
	}
	if err != nil || len(list) != 1 {
		return nil, err
	}
	return c.cfg.entry(list[0], time.Now())
}

// byID finds the user with a stable ID, wherever the entry moved below the
// base.
func (c *conn) byID(id string) (*entry, error) {
	raw, err := parseUUID(id)
	if err != nil {
		return nil, nil // of another directory
	}
	match := "(" + attrUUID + "=" + ldap.EscapeFilter(id) + ")"
	if c.cfg.Kind == KindAD {
		swapGUID(&raw)
		match = "(" + attrGUID + "="
		for _, b := range raw {
			match += `\` + hex.EncodeToString([]byte{b})
		}
		match += ")"
	}
	return c.find(c.cfg.users(match))
}

// entry reads e. What decides whether the user may sign in must be there:
// an attribute the service account cannot read is an error, not a yes.
func (c Config) entry(e *ldap.Entry, now time.Time) (*entry, error) {
	out := &entry{dn: e.DN, display: display(firstOf(e, "displayName", "cn"))}
	if e.DN == "" || len(e.DN) > maxDNBytes {
		return nil, problem(CodeAnswer)
	}
	if c.Kind != KindAD {
		id, err := parseUUID(e.GetEqualFoldAttributeValue(attrUUID))
		if err != nil {
			return nil, problem(CodeIncomplete)
		}
		out.id, out.login = formatUUID(id), one(e, c.LoginAttr)
		out.off = genericOff(e, now)
		return out, nil
	}
	guid := e.GetEqualFoldRawAttributeValue(attrGUID)
	if len(guid) != 16 {
		return nil, problem(CodeIncomplete)
	}
	id := [16]byte(guid)
	swapGUID(&id)
	out.id, out.login = formatUUID(id), one(e, attrSAM)
	uac, err := strconv.ParseInt(e.GetEqualFoldAttributeValue(attrUAC), 10, 64)
	if err != nil {
		return nil, problem(CodeIncomplete)
	}
	if uac&0x2 != 0 { // ACCOUNTDISABLE
		out.off = offDisabled
	} else if v := e.GetEqualFoldAttributeValue(attrExpiry); v != "" {
		t, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return nil, problem(CodeIncomplete)
		}
		// 100 ns steps since 1601; 0 and the largest value mean never.
		const epoch = 11644473600
		if t > 0 && t != 1<<63-1 && t/1e7-epoch <= now.Unix() {
			out.off = offExpired
		}
	}
	return out, nil
}

// genericOff reads the usual marks of a closed account: OpenLDAP's password
// policy (locked for good), 389 DS and shadow accounts.
func genericOff(e *ldap.Entry, now time.Time) string {
	if e.GetEqualFoldAttributeValue("pwdAccountLockedTime") == "000001010000Z" ||
		strings.EqualFold(e.GetEqualFoldAttributeValue("nsAccountLock"), "true") {
		return offDisabled
	}
	if days, err := strconv.ParseInt(e.GetEqualFoldAttributeValue("shadowExpire"), 10, 32); err == nil && days >= 0 &&
		now.Unix() >= days*86400 {
		return offExpired
	}
	return ""
}

// one is the value of an attribute that has exactly one.
func one(e *ldap.Entry, attr string) string {
	if v := e.GetEqualFoldAttributeValues(attr); len(v) == 1 {
		return v[0]
	}
	return ""
}

func firstOf(e *ldap.Entry, attrs ...string) string {
	for _, a := range attrs {
		if v := e.GetEqualFoldAttributeValue(a); v != "" {
			return v
		}
	}
	return ""
}

// display bounds a name for showing.
func display(v string) string {
	if !utf8.ValidString(v) {
		return ""
	}
	r := []rune(strings.Map(func(r rune) rune {
		if unicode.IsPrint(r) {
			return r
		}
		return -1
	}, v))
	return string(r[:min(len(r), 100)])
}

// groups returns the keys of every group e is in, nested ones included. A
// partial list is an error (T172).
func (c *conn) groups(e *entry) ([]string, error) {
	if c.cfg.Kind == KindAD {
		return c.tokenGroups(e.dn)
	}
	return c.walkGroups(e)
}

// tokenGroups asks Active Directory, which works out nested and primary
// groups itself.
func (c *conn) tokenGroups(dn string) ([]string, error) {
	list, err := c.search(dn, ldap.ScopeBaseObject, "(objectClass=*)", 1, "tokenGroups")
	if err != nil {
		return nil, err
	}
	if len(list) != 1 {
		return nil, problem(CodeIncomplete)
	}
	raw := list[0].GetEqualFoldRawAttributeValues("tokenGroups")
	// Everyone has a primary group: none at all means it cannot be read.
	if len(raw) == 0 {
		return nil, problem(CodeIncomplete)
	}
	if len(raw) > maxGroups {
		return nil, problem(CodeTooMuch)
	}
	out := make([]string, 0, len(raw))
	for _, b := range raw {
		sid, err := formatSID(b)
		if err != nil {
			return nil, problem(CodeAnswer)
		}
		out = append(out, sid)
	}
	return unique(out), nil
}

// walkGroups follows the members upwards, level by level.
func (c *conn) walkGroups(e *entry) ([]string, error) {
	seen := map[string]bool{}
	var keys []string
	match := memberFilter(e.dn)
	if e.login != "" {
		match += "(memberUid=" + ldap.EscapeFilter(e.login) + ")"
	}
	level := []string{match}
	for depth := 0; len(level) > 0; depth++ {
		if depth >= maxGroupDepth {
			return nil, problem(CodeTooMuch)
		}
		var next []string
		for batch := range slices.Chunk(level, groupBatch) {
			list, err := c.search(c.cfg.groupBase(), ldap.ScopeWholeSubtree, "(|"+strings.Join(batch, "")+")", maxGroups, attrUUID)
			if err != nil {
				return nil, err
			}
			for _, g := range list {
				id, err := parseUUID(g.GetEqualFoldAttributeValue(attrUUID))
				if err != nil || g.DN == "" || len(g.DN) > maxDNBytes {
					return nil, problem(CodeIncomplete)
				}
				key := formatUUID(id)
				if seen[key] {
					continue
				}
				if seen[key] = true; len(seen) > maxGroups {
					return nil, problem(CodeTooMuch)
				}
				keys = append(keys, key)
				next = append(next, memberFilter(g.DN))
			}
		}
		level = next
	}
	return unique(keys), nil
}

func memberFilter(dn string) string {
	v := ldap.EscapeFilter(dn)
	return "(member=" + v + ")(uniqueMember=" + v + ")"
}

func unique(v []string) []string {
	slices.Sort(v)
	return slices.Compact(v)
}

// Group is a group to map rights to.
type Group struct {
	// Key is the group's SID or entryUUID: it survives a rename.
	Key  string `json:"key"`
	Name string `json:"name"`
	DN   string `json:"dn"`
}

const maxFoundGroups = 50

// findGroups lists groups whose name contains text.
func (c *conn) findGroups(text string) ([]Group, error) {
	name := "(cn=*" + ldap.EscapeFilter(text) + "*)"
	filter, key := "(&(objectCategory=group)"+name+")", "objectSid"
	if c.cfg.Kind != KindAD {
		filter = "(&(|(objectClass=groupOfNames)(objectClass=groupOfUniqueNames)(objectClass=posixGroup))" + name + ")"
		key = attrUUID
	}
	list, err := c.search(c.cfg.groupBase(), ldap.ScopeWholeSubtree, filter, maxFoundGroups, "cn", key)
	if err != nil {
		return nil, err
	}
	out := make([]Group, 0, len(list))
	for _, e := range list {
		g := Group{Name: display(e.GetEqualFoldAttributeValue("cn")), DN: display(e.DN)}
		if c.cfg.Kind == KindAD {
			g.Key, err = formatSID(e.GetEqualFoldRawAttributeValue(key))
		} else {
			var id [16]byte
			id, err = parseUUID(e.GetEqualFoldAttributeValue(key))
			g.Key = formatUUID(id)
		}
		if err == nil && g.Name != "" {
			out = append(out, g)
		}
	}
	return out, nil
}

// swapGUID turns the byte order of Active Directory's binary objectGUID into
// that of its text form, and back.
func swapGUID(b *[16]byte) {
	slices.Reverse(b[0:4])
	slices.Reverse(b[4:6])
	slices.Reverse(b[6:8])
}

func formatUUID(b [16]byte) string {
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func parseUUID(s string) (b [16]byte, err error) {
	if len(s) != 36 || s[8] != '-' || s[13] != '-' || s[18] != '-' || s[23] != '-' {
		return b, fmt.Errorf("not a UUID")
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(s, "-", ""))
	if err != nil || len(raw) != 16 {
		return b, fmt.Errorf("not a UUID")
	}
	return [16]byte(raw), nil
}

// formatSID reads a binary security identifier.
func formatSID(b []byte) (string, error) {
	if len(b) < 8 || b[0] != 1 || b[1] > 15 || len(b) != 8+4*int(b[1]) {
		return "", fmt.Errorf("not a SID")
	}
	var authority uint64
	for _, v := range b[2:8] {
		authority = authority<<8 | uint64(v)
	}
	out := "S-1-" + strconv.FormatUint(authority, 10)
	for i := 8; i < len(b); i += 4 {
		out += "-" + strconv.FormatUint(uint64(binary.LittleEndian.Uint32(b[i:])), 10)
	}
	return out, nil
}
