package audit

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

// exportAll encodes every event as the exporter would.
func exportAll(t *testing.T, l *Log) [][]byte {
	t.Helper()
	recs, err := l.Records(t.Context(), 0, MaxRecords)
	if err != nil {
		t.Fatalf("records: %v", err)
	}
	var lines [][]byte
	for _, r := range recs {
		line, err := r.JSONLine()
		if err != nil {
			t.Fatalf("line: %v", err)
		}
		lines = append(lines, line)
	}
	return lines
}

func verifyLines(t *testing.T, lines [][]byte, anchors ...Head) Report {
	t.Helper()
	rep, err := VerifyExport(bytes.NewReader(bytes.Join(lines, nil)), anchors...)
	if err != nil {
		t.Fatalf("verify export: %v", err)
	}
	return rep
}

func TestRecordsPaging(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	appendN(t, l, 7)
	recs, err := l.Records(t.Context(), 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	if len(recs) != 3 || recs[0].Seq != 3 || recs[2].Seq != 5 {
		t.Fatalf("records after 2, limit 3: %+v", recs)
	}
	for _, r := range recs {
		if !r.HashOK() {
			t.Errorf("seq %d: hash does not recompute", r.Seq)
		}
	}
	if recs, _ := l.Records(t.Context(), 7, 10); len(recs) != 0 {
		t.Fatalf("records after the head: %d", len(recs))
	}
}

// TestExportLineIsVerifiable (T7.1 Decision 9): the exported line has the
// fixed keys only, keeps details byte for byte (HTML characters, line
// separators, non-ASCII), and the hash recomputes from the parsed line.
func TestExportLineIsVerifiable(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	if err := l.Append(t.Context(), Event{UserID: "u<1>", WorkspaceID: "w&1", Target: "host: x", Action: "host.create",
		Result: "success", Details: map[string]any{"name": "<b>ü& </b>", "n": 1.5, "nested": map[string]any{"a": []int{1}}}}); err != nil {
		t.Fatal(err)
	}
	appendN(t, l, 2)
	lines := exportAll(t, l)
	var keys map[string]json.RawMessage
	if err := json.Unmarshal(lines[0], &keys); err != nil {
		t.Fatal(err)
	}
	var got []string
	for k := range keys {
		got = append(got, k)
	}
	slices.Sort(got)
	want := []string{"action", "details", "hash", "hash_version", "id", "prev_hash", "result", "seq", "target", "ts",
		"user_id", "workspace_id"}
	if !slices.Equal(got, want) {
		t.Fatalf("keys = %v, want %v", got, want)
	}
	recs, _ := l.Records(t.Context(), 0, 1)
	if !bytes.Contains(lines[0], []byte(`"details":`+recs[0].Details)) {
		t.Fatalf("details not embedded byte for byte: %s vs %s", lines[0], recs[0].Details)
	}
	for _, line := range lines {
		r, err := ParseLine(line)
		if err != nil || !r.HashOK() {
			t.Fatalf("parsed line does not verify: %v %s", err, line)
		}
	}
	if rep := verifyLines(t, lines); !rep.OK() || rep.Events != 3 {
		t.Fatalf("report %+v", rep)
	}
}

func TestVerifyExport(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	appendN(t, l, 6)
	lines := exportAll(t, l)
	head, _ := l.Head(t.Context())

	// At-least-once delivery: a repeated batch is fine; an export that
	// starts later (a new destination with history cut) verifies from its
	// first line.
	dup := append(append([][]byte{}, lines[:4]...), lines[2:]...)
	if rep := verifyLines(t, dup, head); !rep.OK() || rep.Events != 6 {
		t.Fatalf("duplicates: %+v", rep)
	}
	if rep := verifyLines(t, lines[3:]); !rep.OK() || rep.Events != 3 {
		t.Fatalf("suffix: %+v", rep)
	}

	edited := slices.Clone(lines)
	edited[2] = bytes.Replace(edited[2], []byte(`"result":"success"`), []byte(`"result":"failure"`), 1)
	swapped := slices.Clone(lines)
	swapped[2], swapped[3] = swapped[3], swapped[2]
	twin := slices.Clone(lines)
	twin = append(twin, bytes.Replace(lines[1], []byte(`"i":1`), []byte(`"i":9`), 1))
	cases := map[string]struct {
		lines   [][]byte
		anchors []Head
		at      int64
	}{
		"edited":             {edited, nil, 3},
		"missing":            {slices.Delete(slices.Clone(lines), 2, 3), nil, 3},
		"reordered":          {swapped, nil, 3},
		"twin edited":        {twin, nil, 2},
		"anchor rewritten":   {lines, []Head{{Seq: 4, Hash: strings.Repeat("0", 64)}}, 4},
		"anchor truncated":   {lines[:3], []Head{head}, head.Seq},
		"garbage":            {append(slices.Clone(lines[:2]), []byte("{not json}\n")), nil, 3},
		"unknown field":      {[][]byte{bytes.Replace(lines[0], []byte(`{"seq"`), []byte(`{"x":1,"seq"`), 1)}, nil, 1},
		"first prev_hash":    {[][]byte{bytes.Replace(lines[0], []byte(`"prev_hash":""`), []byte(`"prev_hash":"a"`), 1)}, nil, 1},
		"wrong hash version": {[][]byte{bytes.Replace(lines[0], []byte(hashVersion), []byte("v0"), 1)}, nil, 1},
	}
	for name, tc := range cases {
		rep := verifyLines(t, tc.lines, tc.anchors...)
		if rep.OK() || rep.BrokenAt != tc.at {
			t.Errorf("%s: report %+v, want broken at %d", name, rep, tc.at)
		}
	}
}

func TestExportCursor(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	ctx := t.Context()
	const key = "audit_export_cursor.file.0123456789abcdef"
	if seq, err := l.ExportCursor(ctx, key); err != nil || seq != 0 {
		t.Fatalf("fresh cursor = %d, %v", seq, err)
	}
	for _, s := range []int64{5, 3, 9} {
		if err := l.SetExportCursor(ctx, key, s); err != nil {
			t.Fatal(err)
		}
	}
	if seq, _ := l.ExportCursor(ctx, key); seq != 9 {
		t.Fatalf("cursor = %d, want 9 (never moves back)", seq)
	}
	for _, bad := range []string{"audit_username_hmac_key", "setup_complete", "audit_export_cursor.file.x"} {
		if _, err := l.ExportCursor(ctx, bad); err == nil {
			t.Errorf("key %q accepted", bad)
		}
		if err := l.SetExportCursor(ctx, bad, 1); err == nil {
			t.Errorf("key %q written", bad)
		}
	}
}

// TestRecordSettings (T7.1 Decision 10): a change writes one event and
// stores the copy; an unchanged start writes none.
func TestRecordSettings(t *testing.T) {
	t.Parallel()
	l, _ := newLog(t)
	ctx := t.Context()
	a := map[string]any{"metrics": false, "audit_export_file": ""}
	b := map[string]any{"metrics": true, "audit_export_file": "/var/log/lumarack-audit.jsonl"}
	steps := []struct {
		details map[string]any
		changed bool
	}{{a, true}, {a, false}, {b, true}, {b, false}, {a, true}}
	for i, s := range steps {
		changed, err := l.RecordSettings(ctx, "ops_config", "server.ops_config", s.details)
		if err != nil || changed != s.changed {
			t.Fatalf("step %d: changed %v, %v; want %v", i, changed, err, s.changed)
		}
	}
	recs, _ := l.Records(ctx, 0, MaxRecords)
	if len(recs) != 3 {
		t.Fatalf("%d events, want 3", len(recs))
	}
	if recs[1].Action != "server.ops_config" || recs[1].Target != "instance" ||
		!strings.Contains(recs[1].Details, "lumarack-audit.jsonl") {
		t.Fatalf("event %+v", recs[1])
	}
	verifyOK(t, l)
	if _, err := l.RecordSettings(ctx, "Bad Key", "server.ops_config", a); err == nil {
		t.Fatal("bad key accepted")
	}
}

// TestMalformedRowIsFlagged: a row whose stored details were corrupted by
// a database writer is still exported, as a line that fails verification,
// so one bad row cannot stop the export of every later event (T17).
func TestMalformedRowIsFlagged(t *testing.T) {
	t.Parallel()
	r := Record{Seq: 1, ID: "x", TS: "2026-01-01T00:00:00.000000000Z", Target: "t", Action: "a", Result: "success",
		Details: "not json"}
	r.Hash = r.row().hash()
	line, err := r.JSONLine()
	if err != nil {
		t.Fatalf("JSONLine: %v", err)
	}
	rep, err := VerifyExport(bytes.NewReader(line))
	if err != nil || rep.OK() || rep.BrokenAt != 1 {
		t.Fatalf("report %+v %v, want broken at 1", rep, err)
	}
}
