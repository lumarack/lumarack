package importexport

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/lumarack/lumarack/internal/core/inventory"
)

// csvHeader is the fixed first row of a CSV file. One row is one endpoint;
// a host without endpoints has one row with empty endpoint cells. CSV
// carries no folder settings and no default_tags (JSON does).
var csvHeader = []string{"folder", "host", "notes", "tags", "environment", "ssh_user", "ssh_port",
	"jump_host", "kind", "address", "port", "driver"}

const (
	colFolder = iota
	colHost
	colNotes
	colTags
	colEnvironment
	colSSHUser
	colSSHPort
	colJumpHost
	colKind
	colAddress
	colPort
	colDriver
	csvColumns
)

// injectionLeads are the first characters a spreadsheet may read as a
// formula (T35), with line breaks and the full-width forms of = + - @
// (U+FF1D, U+FF0B, U+FF0D, U+FF20), plus the quote that neutralising adds,
// so that a genuine leading quote survives a round trip.
var injectionLeads = []rune{'=', '+', '-', '@', '\t', '\r', '\n', '\'', 0xff1d, 0xff0b, 0xff0d, 0xff20}

func leadsInjection(s string) bool {
	r, _ := utf8.DecodeRuneInString(s)
	return s != "" && slices.Contains(injectionLeads, r)
}

// neutralise prefixes a cell that starts with an injection lead with "'".
func neutralise(s string) string {
	if leadsInjection(s) {
		return "'" + s
	}
	return s
}

// unneutralise removes exactly one "'" that neutralise added.
func unneutralise(s string) string {
	if len(s) >= 2 && s[0] == '\'' && leadsInjection(s[1:]) {
		return s[1:]
	}
	return s
}

// joinPath writes a folder path as names joined by "/", with "\" and "/"
// inside names escaped by "\".
func joinPath(path []string) string {
	parts := make([]string, len(path))
	for i, n := range path {
		n = strings.ReplaceAll(n, `\`, `\\`)
		parts[i] = strings.ReplaceAll(n, "/", `\/`)
	}
	return strings.Join(parts, "/")
}

// splitPath reverses joinPath. "" is the target folder itself.
func splitPath(s string) ([]string, bool) {
	if s == "" {
		return nil, true
	}
	var path []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '\\':
			if i+1 >= len(s) || (s[i+1] != '\\' && s[i+1] != '/') {
				return nil, false
			}
			i++
			cur.WriteByte(s[i])
		case '/':
			path = append(path, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	return append(path, cur.String()), true
}

// writeRow writes one record with every field quoted. encoding/csv quotes
// only fields holding a comma, quote or line break, but spreadsheets in
// locales whose list separator is ";" split unquoted fields on ";", and the
// cell after it could start a formula (T35). A quoted field stays one cell
// whatever the separator.
func writeRow(w *bufio.Writer, row []string) {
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

// WriteCSV writes d's hosts as CSV with every cell neutralised and quoted
// (T35). Write errors are reported by the final flush.
func WriteCSV(w io.Writer, d Doc) error {
	cw := bufio.NewWriter(w)
	writeRow(cw, csvHeader)
	row := make([]string, csvColumns)
	for _, h := range d.Hosts {
		row[colFolder] = joinPath(h.Folder)
		row[colHost] = h.Name
		row[colNotes] = h.Notes
		row[colTags] = strings.Join(h.Tags, "\n")
		row[colEnvironment] = h.Settings.Environment
		row[colSSHUser] = h.Settings.SSHUser
		row[colSSHPort] = portCell(h.Settings.SSHPort)
		row[colJumpHost] = h.Settings.JumpHost
		eps := h.Endpoints
		if len(eps) == 0 {
			eps = []Endpoint{{}}
		}
		for _, e := range eps {
			row[colKind], row[colAddress], row[colPort], row[colDriver] = e.Kind, e.Address, portCell(e.Port), e.Driver
			if inventory.IsRemoteKind(e.Kind) {
				row[colDriver] = e.Via
			}
			out := make([]string, csvColumns)
			for i, c := range row {
				out[i] = neutralise(c)
			}
			writeRow(cw, out)
		}
	}
	return cw.Flush()
}

// maxCSVFields is the most fields a record may have before encoding/csv
// parses it. Rows of 13 to maxCSVFields fields are reported as
// column_count; a wider row refuses the file, so a row of commas cannot
// make the parser allocate millions of fields (T38).
const maxCSVFields = 2 * csvColumns

// checkColumns counts each record's fields in one linear pass, following
// encoding/csv's quoting: a quote opens a quoted field only at the field's
// start, and "" inside one is a quote.
func checkColumns(data []byte) error {
	fields, line := 1, 1
	quoted, fieldStart := false, true
	for i := 0; i < len(data); i++ {
		c := data[i]
		if quoted {
			switch {
			case c == '"' && i+1 < len(data) && data[i+1] == '"':
				i++
			case c == '"':
				quoted = false
			case c == '\n':
				line++
			}
			continue
		}
		switch c {
		case '"':
			quoted = fieldStart
		case ',':
			if fields++; fields > maxCSVFields {
				return fileErr(line, ErrTooLarge)
			}
			fieldStart = true
			continue
		case '\n':
			fields, fieldStart = 1, true
			line++
			continue
		}
		fieldStart = false
	}
	return nil
}

func portCell(p int) string {
	if p == 0 {
		return ""
	}
	return strconv.Itoa(p)
}

// ReadCSV reads a CSV file written by WriteCSV or edited in a spreadsheet.
// Rows of one host (same name, ignoring ASCII case) must repeat each of the
// host's cells or leave it empty.
func ReadCSV(r io.Reader, lim Limits) (Doc, error) {
	data, err := readAll(r, lim)
	if err != nil {
		return Doc{}, err
	}
	data = stripBOM(data)
	if !utf8.Valid(data) {
		return Doc{}, fileErr(0, ErrMalformed)
	}
	if err := checkColumns(data); err != nil {
		return Doc{}, err
	}
	cr := csv.NewReader(bytes.NewReader(data))
	cr.FieldsPerRecord = -1
	header, err := cr.Read()
	if err != nil {
		return Doc{}, fileErr(1, ErrFormat)
	}
	if len(header) != csvColumns {
		return Doc{}, fileErr(1, ErrFormat)
	}
	for i, h := range header {
		if strings.TrimSpace(h) != csvHeader[i] {
			return Doc{}, fileErr(1, ErrFormat)
		}
	}

	var d Doc
	byName := map[string]int{}  // folded name -> index in d.Hosts
	first := map[int][]string{} // host index -> its first row's host cells
	rows := 0
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			line := 0
			var pe *csv.ParseError
			if errors.As(err, &pe) {
				line = pe.Line
			}
			return Doc{}, fileErr(line, ErrMalformed)
		}
		line, _ := cr.FieldPos(0)
		if rows++; rows > lim.MaxRows {
			return Doc{}, fileErr(line, ErrTooLarge)
		}
		if len(rec) != csvColumns {
			d.addError(line, "", CodeColumnCount)
			continue
		}
		tooLong := false
		for i, c := range rec {
			if len(c) > lim.MaxCell {
				d.addError(line, csvHeader[i], CodeCellTooLong)
				tooLong = true
			}
			rec[i] = unneutralise(c)
		}
		if tooLong {
			continue
		}
		readCSVRow(&d, rec, line, byName, first)
	}
	for i := range d.Hosts {
		checkHost(&d.Hosts[i], &d)
	}
	if err := finish(&d, lim); err != nil {
		return Doc{}, err
	}
	return d, nil
}

func readCSVRow(d *Doc, rec []string, line int, byName map[string]int, first map[int][]string) {
	name := strings.TrimSpace(rec[colHost])
	key := asciiLower(name)
	hostCells := rec[colFolder:colKind]
	idx, seen := byName[key]
	if !seen {
		h, ok := csvHost(d, rec, line)
		if !ok {
			return
		}
		idx = len(d.Hosts)
		d.Hosts = append(d.Hosts, h)
		byName[key] = idx
		first[idx] = append([]string(nil), hostCells...)
	} else if !sameOrEmpty(first[idx], hostCells) {
		d.addError(line, "host", CodeHostConflict)
		return
	}
	kind, addr, port, driver := rec[colKind], rec[colAddress], rec[colPort], rec[colDriver]
	if kind == "" && addr == "" && port == "" && driver == "" {
		return
	}
	if kind == "" || addr == "" {
		d.addError(line, "kind", CodeIncompleteEndpoint)
		return
	}
	p, ok := parsePort(port)
	if !ok {
		d.addError(line, "port", CodeInvalidPort)
		return
	}
	e := Endpoint{Kind: kind, Address: addr, Port: p, Driver: driver}
	if inventory.IsRemoteKind(kind) {
		e.Via, e.Driver = driver, ""
	}
	d.Hosts[idx].Endpoints = append(d.Hosts[idx].Endpoints, e)
}

// csvHost builds a host from its first row. ok is false when the row was
// refused and the host must not be created.
func csvHost(d *Doc, rec []string, line int) (Host, bool) {
	h := Host{Line: line, Name: rec[colHost], Notes: rec[colNotes]}
	path, ok := splitPath(rec[colFolder])
	if !ok {
		d.addError(line, "folder", CodeInvalidFolder)
		return Host{}, false
	}
	h.Folder = path
	if t := strings.ReplaceAll(rec[colTags], "\r\n", "\n"); t != "" {
		for _, tag := range strings.Split(strings.TrimRight(t, "\n"), "\n") {
			h.Tags = append(h.Tags, strings.TrimSpace(tag))
		}
	}
	h.Settings = Settings{Environment: rec[colEnvironment], SSHUser: rec[colSSHUser], JumpHost: rec[colJumpHost]}
	p, ok := parsePort(rec[colSSHPort])
	if !ok {
		d.addError(line, "ssh_port", CodeInvalidPort)
		return Host{}, false
	}
	h.Settings.SSHPort = p
	return h, true
}

// sameOrEmpty reports whether each of a later row's host cells repeats the
// first row's cell or is empty.
func sameOrEmpty(first, cells []string) bool {
	for i, c := range cells {
		if i != colHost && c != "" && c != first[i] {
			return false
		}
	}
	return true
}
