// Package csvsafe writes CSV that a spreadsheet never reads as a formula
// (T35, T178). Every export of Lumarack goes through it.
package csvsafe

import (
	"bufio"
	"slices"
	"strings"
	"unicode/utf8"
)

// leads are the first characters a spreadsheet may read as a formula, with
// line breaks and the full-width forms of = + - @ (U+FF1D, U+FF0B, U+FF0D,
// U+FF20), plus the quote that Cell adds, so that a genuine leading quote
// survives a round trip.
var leads = []rune{'=', '+', '-', '@', '\t', '\r', '\n', '\'', 0xff1d, 0xff0b, 0xff0d, 0xff20}

// Leads reports whether s starts like a formula.
func Leads(s string) bool {
	r, _ := utf8.DecodeRuneInString(s)
	return s != "" && slices.Contains(leads, r)
}

// Cell prefixes a value that starts like a formula with "'".
func Cell(s string) string {
	if Leads(s) {
		return "'" + s
	}
	return s
}

// WriteRow writes one record with every field quoted, as it is: the caller
// has put values through Cell. encoding/csv quotes only fields holding a
// comma, quote or line break, but spreadsheets in locales whose list
// separator is ";" split unquoted fields on ";", and the cell after it could
// start a formula. A quoted field stays one cell whatever the separator.
// Errors are kept by w and reported by its Flush.
func WriteRow(w *bufio.Writer, row []string) {
	for i, c := range row {
		if i > 0 {
			_ = w.WriteByte(',')
		}
		_ = w.WriteByte('"')
		_, _ = w.WriteString(strings.ReplaceAll(c, `"`, `""`))
		_ = w.WriteByte('"')
	}
	_ = w.WriteByte('\n')
}

// WriteValues is WriteRow with every value put through Cell.
func WriteValues(w *bufio.Writer, row ...string) {
	out := make([]string, len(row))
	for i, c := range row {
		out[i] = Cell(c)
	}
	WriteRow(w, out)
}
