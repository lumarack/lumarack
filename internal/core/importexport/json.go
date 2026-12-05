package importexport

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"
)

// JSON file identity.
const (
	jsonFormat  = "lumarack-inventory"
	jsonVersion = 1
)

type jsonFile struct {
	Format     string       `json:"format"`
	Version    int          `json:"version"`
	ExportedAt string       `json:"exported_at,omitempty"`
	Workspace  string       `json:"workspace,omitempty"`
	Folders    []jsonFolder `json:"folders"`
	Hosts      []jsonHost   `json:"hosts"`
}

type jsonFolder struct {
	Path     []string `json:"path"`
	Settings Settings `json:"settings,omitzero"`
}

type jsonHost struct {
	Name      string     `json:"name"`
	Folder    []string   `json:"folder,omitempty"`
	Notes     string     `json:"notes,omitempty"`
	Tags      []string   `json:"tags,omitempty"`
	Settings  Settings   `json:"settings,omitzero"`
	Endpoints []Endpoint `json:"endpoints,omitempty"`
}

// WriteJSON writes d as a version 1 inventory file. It holds no IDs.
func WriteJSON(w io.Writer, d Doc) error {
	f := jsonFile{Format: jsonFormat, Version: jsonVersion, Workspace: d.Meta.Workspace,
		Folders: make([]jsonFolder, 0, len(d.Folders)), Hosts: make([]jsonHost, 0, len(d.Hosts))}
	if !d.Meta.ExportedAt.IsZero() {
		f.ExportedAt = d.Meta.ExportedAt.UTC().Format(time.RFC3339)
	}
	for _, fo := range d.Folders {
		f.Folders = append(f.Folders, jsonFolder{Path: fo.Path, Settings: fo.Settings})
	}
	for _, h := range d.Hosts {
		f.Hosts = append(f.Hosts, jsonHost{Name: h.Name, Folder: h.Folder, Notes: h.Notes, Tags: h.Tags,
			Settings: h.Settings, Endpoints: h.Endpoints})
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(f)
}

// ReadJSON reads a version 1 inventory file. The file is pre-scanned for
// depth, token count and duplicate keys before it is decoded, and unknown
// fields (credential profiles among them) are refused.
func ReadJSON(r io.Reader, lim Limits) (Doc, error) {
	data, err := readAll(r, lim)
	if err != nil {
		return Doc{}, err
	}
	data = stripBOM(data)
	if !utf8.Valid(data) {
		return Doc{}, fileErr(0, ErrMalformed)
	}
	lines, err := prescan(data, lim)
	if err != nil {
		return Doc{}, err
	}
	var f jsonFile
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&f); err != nil {
		line := 0
		var se *json.SyntaxError
		var te *json.UnmarshalTypeError
		switch {
		case errors.As(err, &se):
			line = lineOf(data, se.Offset)
		case errors.As(err, &te):
			line = lineOf(data, te.Offset)
		}
		return Doc{}, fileErr(line, ErrMalformed)
	}
	if f.Format != jsonFormat || f.Version != jsonVersion {
		return Doc{}, fileErr(0, ErrFormat)
	}
	if len(f.Hosts) > lim.MaxHosts || len(f.Folders) > lim.MaxFolders {
		return Doc{}, fileErr(0, ErrTooLarge)
	}

	d := Doc{Meta: Meta{Workspace: cleanRef(f.Workspace)}}
	if t, err := time.Parse(time.RFC3339, f.ExportedAt); err == nil {
		d.Meta.ExportedAt = t
	}
	for i, jf := range f.Folders {
		fo := Folder{Line: lines.at(lines.folders, i), Settings: jf.Settings}
		path, ok := checkFolderPath(jf.Path)
		if !ok || len(path) == 0 {
			d.addError(fo.Line, "path", CodeInvalidFolder)
		}
		fo.Path = path
		checkSettings(&fo.Settings, &d, fo.Line)
		d.Folders = append(d.Folders, fo)
	}
	for i, jh := range f.Hosts {
		h := Host{Line: lines.at(lines.hosts, i), Name: jh.Name, Folder: nilIfEmpty(jh.Folder), Notes: jh.Notes,
			Tags: nilIfEmpty(jh.Tags), Settings: jh.Settings, Endpoints: jh.Endpoints}
		if len(h.Endpoints) == 0 {
			h.Endpoints = nil
		}
		checkHost(&h, &d)
		d.Hosts = append(d.Hosts, h)
	}
	if err := finish(&d, lim); err != nil {
		return Doc{}, err
	}
	return d, nil
}

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8.RuneSelf {
			return false
		}
	}
	return true
}

func nilIfEmpty(s []string) []string {
	if len(s) == 0 {
		return nil
	}
	return s
}

// jsonLines are the lines where each folder and host object starts.
type jsonLines struct{ folders, hosts []int }

func (jsonLines) at(lines []int, i int) int {
	if i < len(lines) {
		return lines[i]
	}
	return 0
}

type scanFrame struct {
	object    bool
	expectKey bool
	key       string          // the key this container is the value of
	keys      map[string]bool // keys seen, folded like encoding/json matches them
	lastKey   string
}

// prescan walks data's tokens within lim.MaxTokens and lim.MaxDepth,
// refuses duplicate keys (compared as encoding/json matches field names,
// ignoring case) and anything after the top-level value, and records where
// each element of the top-level "folders" and "hosts" arrays starts.
func prescan(data []byte, lim Limits) (jsonLines, error) {
	var out jsonLines
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	var stack []scanFrame
	tokens, line := 0, 1
	var lineOff int64
	lineAt := func(off int64) int {
		if off > int64(len(data)) {
			off = int64(len(data))
		}
		line += bytes.Count(data[lineOff:off], []byte{'\n'})
		lineOff = off
		return line
	}
	malformed := func() error { return fileErr(lineAt(dec.InputOffset()), ErrMalformed) }
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].expectKey = true
		}
	}
	done := false
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil || done {
			return jsonLines{}, malformed()
		}
		if tokens++; tokens > lim.MaxTokens {
			return jsonLines{}, fileErr(lineAt(dec.InputOffset()), ErrTooLarge)
		}
		switch v := tok.(type) {
		case json.Delim:
			if v == '{' || v == '[' {
				if len(stack) >= lim.MaxDepth {
					return jsonLines{}, fileErr(lineAt(dec.InputOffset()), ErrTooLarge)
				}
				f := scanFrame{object: v == '{', expectKey: true}
				if n := len(stack); n > 0 {
					parent := stack[n-1]
					if parent.object {
						f.key = parent.lastKey
					} else if n == 2 && v == '{' {
						// An element of a top-level array.
						switch parent.key {
						case "folders":
							out.folders = append(out.folders, lineAt(dec.InputOffset()))
							if len(out.folders) > lim.MaxFolders {
								return jsonLines{}, fileErr(line, ErrTooLarge)
							}
						case "hosts":
							out.hosts = append(out.hosts, lineAt(dec.InputOffset()))
							if len(out.hosts) > lim.MaxHosts {
								return jsonLines{}, fileErr(line, ErrTooLarge)
							}
						}
					}
				}
				if f.object {
					f.keys = map[string]bool{}
				}
				stack = append(stack, f)
				continue
			}
			stack = stack[:len(stack)-1]
			valueDone()
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].expectKey {
				top := &stack[n-1]
				if !isASCII(v) {
					// encoding/json folds keys with Unicode rules, so a
					// non-ASCII key could match a field under another
					// spelling; every key of the format is ASCII.
					return jsonLines{}, malformed()
				}
				folded := strings.ToLower(v)
				if top.keys[folded] {
					return jsonLines{}, malformed()
				}
				top.keys[folded] = true
				top.lastKey, top.expectKey = folded, false
				continue
			}
			valueDone()
		default:
			valueDone()
		}
		done = len(stack) == 0
	}
	if !done {
		return jsonLines{}, malformed()
	}
	return out, nil
}
