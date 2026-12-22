package org

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxCopies bounds the search for a free copy name: more than any
// workspace may hold hosts.
const maxCopies = 100_000

// copySuffix is the ending CopyName gives a name.
var copySuffix = regexp.MustCompile(` \(copy(?: [0-9]{1,6})?\)$`)

// CopyName returns the first of "name (copy)", "name (copy 2)", … that
// taken does not report (R0.10): the one rule for import's "keep both",
// "Add as copy" and Duplicate. A name that is a copy already is numbered
// from its original, and a long name is cut so that the result still fits.
// name must be a clean name. It answers ErrInvalidName when no copy is free.
func CopyName(name string, taken func(string) (bool, error)) (string, error) {
	var c Copies
	return c.Name(name, taken)
}

// Copies names many copies, such as those of one import: it goes on from
// the number it last gave a name, so that a name repeated thousands of
// times is not searched from the start each time. The zero value is ready.
type Copies struct{ next map[string]int }

// Name is CopyName.
func (c *Copies) Name(name string, taken func(string) (bool, error)) (string, error) {
	base := copySuffix.ReplaceAllString(name, "")
	if c.next == nil {
		c.next = map[string]int{}
	}
	key := strings.ToLower(base)
	for n := max(c.next[key], 1); n <= maxCopies; n++ {
		suffix := " (copy)"
		if n > 1 {
			suffix = " (copy " + strconv.Itoa(n) + ")"
		}
		b := base
		if len(b)+len(suffix) > maxNameLen {
			b = b[:maxNameLen-len(suffix)]
			for !utf8.ValidString(b) {
				b = b[:len(b)-1]
			}
			b = strings.TrimSpace(b)
		}
		used, err := taken(b + suffix)
		if err != nil {
			return "", err
		}
		if !used {
			c.next[key] = n + 1
			return b + suffix, nil
		}
	}
	return "", ErrInvalidName
}
