// Package update tells a desktop user that a newer Lumarack release exists
// (T8.D6). It is notify only: it reads this repository's GitHub releases,
// compares their versions with the build's, and opens the release page in
// the default browser. It never downloads, verifies or runs anything.
package update

import (
	"errors"
	"strconv"
	"strings"
)

// maxVersionLen bounds a version string before it is parsed.
const maxVersionLen = 64

// ErrInvalidVersion is returned for a string that is not strict SemVer.
var ErrInvalidVersion = errors.New("not a strict SemVer version")

// Version is a SemVer 2.0 version without build metadata.
type Version struct {
	Major, Minor, Patch uint64
	// Pre holds the prerelease identifiers, empty for a release.
	Pre []string
}

// ParseVersion parses MAJOR.MINOR.PATCH with an optional -prerelease, as
// the release build stamps it (no leading v). Build metadata, leading
// zeros and anything over 64 bytes are refused.
func ParseVersion(s string) (Version, error) {
	if s == "" || len(s) > maxVersionLen {
		return Version{}, ErrInvalidVersion
	}
	core, pre, hasPre := strings.Cut(s, "-")
	parts := strings.Split(core, ".")
	if len(parts) != 3 {
		return Version{}, ErrInvalidVersion
	}
	var nums [3]uint64
	for i, p := range parts {
		n, ok := numeric(p)
		if !ok {
			return Version{}, ErrInvalidVersion
		}
		nums[i] = n
	}
	v := Version{Major: nums[0], Minor: nums[1], Patch: nums[2]}
	if hasPre {
		ids := strings.Split(pre, ".")
		for _, id := range ids {
			if !validPre(id) {
				return Version{}, ErrInvalidVersion
			}
		}
		v.Pre = ids
	}
	return v, nil
}

// ParseTag parses a release tag: v followed by a version.
func ParseTag(tag string) (Version, error) {
	rest, ok := strings.CutPrefix(tag, "v")
	if !ok {
		return Version{}, ErrInvalidVersion
	}
	return ParseVersion(rest)
}

// numeric parses a SemVer numeric identifier: digits only, no leading zero.
func numeric(s string) (uint64, bool) {
	if s == "" || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

// validPre reports whether id is a prerelease identifier: [0-9A-Za-z-]+,
// and a numeric one without a leading zero.
func validPre(id string) bool {
	if id == "" {
		return false
	}
	digits := true
	for i := 0; i < len(id); i++ {
		c := id[i]
		switch {
		case c >= '0' && c <= '9':
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c == '-':
			digits = false
		default:
			return false
		}
	}
	if digits {
		_, ok := numeric(id)
		return ok
	}
	return true
}

// Prerelease reports whether v has prerelease identifiers.
func (v Version) Prerelease() bool { return len(v.Pre) > 0 }

// String formats v as MAJOR.MINOR.PATCH[-pre], with no leading v.
func (v Version) String() string {
	s := strconv.FormatUint(v.Major, 10) + "." + strconv.FormatUint(v.Minor, 10) + "." + strconv.FormatUint(v.Patch, 10)
	if v.Prerelease() {
		s += "-" + strings.Join(v.Pre, ".")
	}
	return s
}

// Compare returns -1, 0 or +1 as v is lower than, equal to or higher than
// w in SemVer 2.0 precedence.
func (v Version) Compare(w Version) int {
	for _, d := range [][2]uint64{{v.Major, w.Major}, {v.Minor, w.Minor}, {v.Patch, w.Patch}} {
		if c := cmpUint(d[0], d[1]); c != 0 {
			return c
		}
	}
	switch {
	case !v.Prerelease() && !w.Prerelease():
		return 0
	case !v.Prerelease():
		return 1
	case !w.Prerelease():
		return -1
	}
	for i := 0; i < len(v.Pre) && i < len(w.Pre); i++ {
		if c := comparePre(v.Pre[i], w.Pre[i]); c != 0 {
			return c
		}
	}
	return cmpUint(uint64(len(v.Pre)), uint64(len(w.Pre)))
}

// comparePre compares two valid prerelease identifiers: numeric ones by
// value and below alphanumeric ones, which compare in ASCII order.
func comparePre(a, b string) int {
	an, aNum := numeric(a)
	bn, bNum := numeric(b)
	switch {
	case aNum && bNum:
		return cmpUint(an, bn)
	case aNum:
		return -1
	case bNum:
		return 1
	}
	return strings.Compare(a, b)
}

func cmpUint(a, b uint64) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}
