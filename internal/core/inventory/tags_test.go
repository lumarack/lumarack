package inventory

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/org"
)

func (e env) tags(t *testing.T, ws string) map[string]int {
	t.Helper()
	list, err := e.s.Tags(t.Context(), e.all(t, ws))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, g := range list {
		out[g.Key+":"+g.Value] = g.Hosts
	}
	return out
}

// TestHostTags: tags set on a host appear in Tags with host counts, and
// removing the last use deletes the tag.
func TestHostTags(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	h1, h2 := e.host(t, ws, "", "h1"), e.host(t, ws, "", "h2")

	own, err := e.s.SetHostTags(t.Context(), "u", ws, h1.ID, []string{"role:db", "env-x:a:b", "rack:R 1"})
	if err != nil || !slices.Equal(own, []string{"env-x:a:b", "rack:R 1", "role:db"}) {
		t.Fatalf("set %v %v", own, err)
	}
	ev := e.wantEvent(t, ActionHostTags, "success")
	if fmt.Sprint(ev.details["added"]) != "[env-x:a:b rack:R 1 role:db]" || fmt.Sprint(ev.details["removed"]) != "[]" {
		t.Fatalf("event %+v", ev.details)
	}
	if _, err := e.s.SetHostTags(t.Context(), "u", ws, h2.ID, []string{"role:db"}); err != nil {
		t.Fatal(err)
	}
	if got := e.tags(t, ws); len(got) != 3 || got["role:db"] != 2 || got["rack:R 1"] != 1 {
		t.Fatalf("tags %v", got)
	}

	if _, err := e.s.SetHostTags(t.Context(), "u", ws, h1.ID, []string{"role:db", "new:1"}); err != nil {
		t.Fatal(err)
	}
	ev = e.wantEvent(t, ActionHostTags, "success")
	if fmt.Sprint(ev.details["added"]) != "[new:1]" || fmt.Sprint(ev.details["removed"]) != "[env-x:a:b rack:R 1]" {
		t.Fatalf("event %+v", ev.details)
	}
	if got := e.tags(t, ws); len(got) != 2 || got["role:db"] != 2 || got["new:1"] != 1 {
		t.Fatalf("tags %v", got)
	}

	// Deleting a host deletes the tags no other host carries; the
	// workspace can then be deleted.
	if err := e.s.DeleteHost(t.Context(), "u", ws, h1.ID); err != nil {
		t.Fatal(err)
	}
	if ev := e.wantEvent(t, ActionHostDelete, "success"); ev.details["tags_deleted"] != float64(1) {
		t.Fatalf("event %+v", ev.details)
	}
	if _, err := e.s.SetHostTags(t.Context(), "u", ws, h2.ID, []string{}); err != nil {
		t.Fatal(err)
	}
	if got := e.tags(t, ws); len(got) != 0 {
		t.Fatalf("tags %v", got)
	}
	if err := e.s.DeleteHost(t.Context(), "u", ws, h2.ID); err != nil {
		t.Fatal(err)
	}
	if err := e.org.DeleteWorkspace(t.Context(), "actor", ws, nil); err != nil {
		t.Fatalf("delete workspace: %v", err)
	}
}

func TestHostTagsValidation(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	h := e.host(t, ws, "", "h")
	many := make([]string, MaxHostTags+1)
	for i := range many {
		many[i] = fmt.Sprintf("k:%d", i)
	}
	for name, tags := range map[string][]string{
		"too many":      many,
		"duplicate":     {"a:b", "a:b"},
		"no colon":      {"ab"},
		"empty key":     {":b"},
		"empty value":   {"a:"},
		"space in key":  {"a b:c"},
		"padded value":  {"a: b"},
		"control":       {"a:b\nc"},
		"format char":   {"a:b\u202ec"},
		"long value":    {"a:" + strings.Repeat("v", 129)},
		"long key":      {strings.Repeat("k", 65) + ":v"},
		"invalid utf-8": {"a:\xff"},
	} {
		if _, err := e.s.SetHostTags(t.Context(), "u", ws, h.ID, tags); !errors.Is(err, ErrInvalidTags) {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if ev := e.wantEvent(t, ActionHostTags, "failure"); ev.details["error"] != ErrInvalidTags.Error() {
			t.Errorf("%s: event %+v", name, ev.details)
		}
	}
	if _, err := e.s.SetHostTags(t.Context(), "u", ws, h.ID, many[:MaxHostTags]); err != nil {
		t.Fatalf("64 tags: %v", err)
	}
	if _, err := e.s.SetHostTags(t.Context(), "u", ws, "nope", []string{"a:b"}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unknown host: %v", err)
	}
	e.wantEvent(t, ActionHostTags, "failure")
}

func TestTooManyTags(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	h := e.host(t, ws, "", "h")
	e.exec(t, `WITH RECURSIVE n (i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < ?2)
		INSERT INTO tags (id, workspace_id, key, value) SELECT 'tag-' || i, ?1, 'k', 'v' || i FROM n`, ws, MaxTags)
	if _, err := e.s.SetHostTags(t.Context(), "u", ws, h.ID, []string{"k:new"}); !errors.Is(err, ErrTooManyTags) {
		t.Fatalf("new tag at the bound: %v", err)
	}
	e.wantEvent(t, ActionHostTags, "failure")
	// An existing tag is not a new one; unused tags then go.
	if _, err := e.s.SetHostTags(t.Context(), "u", ws, h.ID, []string{"k:v1"}); err != nil {
		t.Fatalf("existing tag: %v", err)
	}
	if got := e.tags(t, ws); len(got) != 1 || got["k:v1"] != 1 {
		t.Fatalf("tags %d", len(got))
	}
}

// TestEffectiveTags: Host and Hosts return own tags and the nearest
// default_tags apart, with their source.
func TestEffectiveTags(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	fra := e.folder(t, ws, "", "Frankfurt", org.Settings{Environment: ptr("prod"), DefaultTags: &[]string{"site:fra"}})
	dc1 := e.folder(t, ws, fra, "DC1", org.Settings{DefaultTags: &[]string{"rack:a", "pdu:1"}})
	dc2 := e.folder(t, ws, fra, "DC2", org.Settings{})
	h1 := e.host(t, ws, dc1, "h1")
	h2 := e.host(t, ws, dc2, "h2")
	h3 := e.host(t, ws, dc2, "h3")
	h4 := e.host(t, ws, "", "h4")
	if _, err := e.s.SetHostTags(t.Context(), "u", ws, h1.ID, []string{"role:db"}); err != nil {
		t.Fatal(err)
	}
	if err := e.s.SetHostSettings(t.Context(), "u", ws, h3.ID,
		org.Settings{Environment: ptr("lab"), DefaultTags: &[]string{}}); err != nil {
		t.Fatal(err)
	}

	v, _, err := e.s.Host(t.Context(), ws, h1.ID)
	if err != nil || !slices.Equal(v.Tags.Own, []string{"role:db"}) ||
		!slices.Equal(*v.Tags.Inherited.Value, []string{"rack:a", "pdu:1"}) ||
		v.Tags.Inherited.Source.FolderID != dc1 || !slices.Equal(v.Tags.Inherited.Source.Path, []string{"Frankfurt", "DC1"}) ||
		*v.Environment.Value != "prod" || v.Environment.Source.FolderID != fra {
		t.Fatalf("host %+v %v", v, err)
	}

	type want struct {
		own, inherited []string
		tagsSrc        org.Source
		env            string
		envSrc         org.Source
	}
	wants := map[string]want{
		h1.ID: {[]string{"role:db"}, []string{"rack:a", "pdu:1"}, org.Source{Kind: org.SourceFolder, FolderID: dc1},
			"prod", org.Source{Kind: org.SourceFolder, FolderID: fra}},
		h2.ID: {[]string{}, []string{"site:fra"}, org.Source{Kind: org.SourceFolder, FolderID: fra},
			"prod", org.Source{Kind: org.SourceFolder, FolderID: fra}},
		h3.ID: {[]string{}, []string{}, org.Source{Kind: org.SourceHost}, "lab", org.Source{Kind: org.SourceHost}},
		h4.ID: {[]string{}, nil, org.Source{Kind: org.SourceDefault}, "", org.Source{Kind: org.SourceDefault}},
	}
	page, err := e.s.Hosts(t.Context(), e.all(t, ws), HostQuery{})
	if err != nil || len(page.Hosts) != 4 || page.Next != "" {
		t.Fatalf("list %+v %v", page, err)
	}
	for _, v := range page.Hosts {
		w := wants[v.ID]
		var inherited []string
		if v.Tags.Inherited.Value != nil {
			inherited = *v.Tags.Inherited.Value
		}
		env := ""
		if v.Environment.Value != nil {
			env = *v.Environment.Value
		}
		if !slices.Equal(v.Tags.Own, w.own) || !slices.Equal(inherited, w.inherited) ||
			(w.inherited == nil) != (inherited == nil) || v.Tags.Inherited.Source.Kind != w.tagsSrc.Kind ||
			v.Tags.Inherited.Source.FolderID != w.tagsSrc.FolderID || env != w.env ||
			v.Environment.Source.Kind != w.envSrc.Kind || v.Environment.Source.FolderID != w.envSrc.FolderID {
			t.Errorf("%s: %+v", v.Name, v)
		}
	}
}

func TestHostListPages(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	f := e.folder(t, ws, "", "F", org.Settings{})
	for _, name := range []string{"b", "10.0.0.10", "A", "2001:db8::1", "c", "10.0.0.2", "D", "e"} {
		e.host(t, ws, "", name)
	}
	e.host(t, ws, f, "in-f")
	var names []string
	q := HostQuery{Limit: 2}
	for i := 0; ; i++ {
		page, err := e.s.Hosts(t.Context(), e.all(t, ws), q)
		if err != nil || len(page.Hosts) > 2 || i > 5 {
			t.Fatalf("page %d: %+v %v", i, page, err)
		}
		for _, v := range page.Hosts {
			names = append(names, v.Name)
		}
		if page.Next == "" {
			break
		}
		q.Cursor = page.Next
	}
	if strings.Join(names, ",") != "A,b,c,D,e,in-f,10.0.0.2,10.0.0.10,2001:db8::1" {
		t.Fatalf("names %v", names)
	}
	if page, err := e.s.Hosts(t.Context(), e.all(t, ws), HostQuery{FolderID: f}); err != nil || len(page.Hosts) != 1 || page.Hosts[0].Name != "in-f" {
		t.Fatalf("folder %+v %v", page, err)
	}
	if page, err := e.s.Hosts(t.Context(), e.all(t, ws), HostQuery{Unfiled: true}); err != nil || len(page.Hosts) != 8 || slices.ContainsFunc(page.Hosts, func(v HostView) bool { return v.FolderID != "" }) {
		t.Fatalf("unfiled %+v %v", page, err)
	}
	for _, q := range []HostQuery{{Cursor: "%%"}, {Cursor: "e30"}, {Cursor: strings.Repeat("A", 600)}, {Limit: -1}, {Limit: MaxPage + 1}, {FolderID: f, Unfiled: true}} {
		if _, err := e.s.Hosts(t.Context(), e.all(t, ws), q); !errors.Is(err, ErrInvalidPage) {
			t.Errorf("%+v: %v", q, err)
		}
	}
}

// TestHostListCorrupt: corrupt stored values are an error, not a wrong
// environment or tags.
func TestHostListCorrupt(t *testing.T) {
	t.Parallel()
	for name, settings := range map[string]string{
		"environment": `{"environment":"moon"}`,
		"env type":    `{"environment":1}`,
		"tags":        `{"default_tags":["bad"]}`,
		"tags type":   `{"default_tags":"[\"a:b\"]"}`,
	} {
		e := newEnv(t)
		ws := e.workspace(t, "A")
		f := e.folder(t, ws, "", "F", org.Settings{})
		e.host(t, ws, f, "h")
		e.exec(t, `UPDATE folders SET settings = ? WHERE id = ?`, settings, f)
		if _, err := e.s.Hosts(t.Context(), e.all(t, ws), HostQuery{}); !errors.Is(err, org.ErrCorruptSettings) {
			t.Errorf("%s: %v", name, err)
		}
	}
	e := newEnv(t)
	ws := e.workspace(t, "A")
	f := e.folder(t, ws, "", "F", org.Settings{})
	g := e.folder(t, ws, f, "G", org.Settings{})
	e.host(t, ws, g, "h")
	e.exec(t, `UPDATE folders SET parent_id = ? WHERE id = ?`, g, f) // a cycle
	if _, err := e.s.Hosts(t.Context(), e.all(t, ws), HostQuery{}); !errors.Is(err, org.ErrCorrupt) {
		t.Fatalf("cycle: %v", err)
	}
}

// TestTagsWorkspaceScoped (T12): tags and hosts of one workspace never show
// or change in another.
func TestTagsWorkspaceScoped(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	a, b := e.workspace(t, "A"), e.workspace(t, "B")
	fb := e.folder(t, b, "", "FB", org.Settings{Environment: ptr("prod"), DefaultTags: &[]string{"site:b"}})
	ha, hb := e.host(t, a, "", "ha"), e.host(t, b, fb, "hb")
	if _, err := e.s.SetHostTags(t.Context(), "u", a, ha.ID, []string{"x:1"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.SetHostTags(t.Context(), "u", b, hb.ID, []string{"x:1", "y:2"}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.SetHostTags(t.Context(), "u", a, hb.ID, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("A sets B's host tags: %v", err)
	}
	if got := e.tags(t, a); len(got) != 1 || got["x:1"] != 1 {
		t.Fatalf("A's tags %v", got)
	}
	// Removing A's last use leaves B's tag of the same name.
	if _, err := e.s.SetHostTags(t.Context(), "u", a, ha.ID, nil); err != nil {
		t.Fatal(err)
	}
	if got := e.tags(t, b); len(got) != 2 || got["x:1"] != 1 {
		t.Fatalf("B's tags %v", got)
	}
	page, err := e.s.Hosts(t.Context(), e.all(t, a), HostQuery{})
	if err != nil || len(page.Hosts) != 1 || page.Hosts[0].ID != ha.ID {
		t.Fatalf("A lists %+v %v", page, err)
	}
	if page, err := e.s.Hosts(t.Context(), e.all(t, a), HostQuery{FolderID: fb}); err != nil || len(page.Hosts) != 0 {
		t.Fatalf("A lists B's folder %+v %v", page, err)
	}
	if _, _, err := e.s.Host(t.Context(), a, hb.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("A reads B's host: %v", err)
	}
}

// TestLargeTagChangesAudited: setting and clearing 64 tags of maximum
// length, whose JSON escapes grow, succeeds with a bounded event.
func TestLargeTagChangesAudited(t *testing.T) {
	t.Parallel()
	e := newEnv(t)
	ws := e.workspace(t, "A")
	h := e.host(t, ws, "", "h")
	big := make([]string, MaxHostTags)
	for i := range big {
		big[i] = fmt.Sprintf("%s%02d:%s", strings.Repeat("k", 62), i, strings.Repeat("<", 128))
	}
	for _, tags := range [][]string{big, {}} {
		if _, err := e.s.SetHostTags(t.Context(), "u", ws, h.ID, tags); err != nil {
			t.Fatalf("set %d tags: %v", len(tags), err)
		}
		ev := e.wantEvent(t, ActionHostTags, "success")
		if ev.details["truncated"] != true || ev.details["added_count"] != float64(len(tags)) {
			t.Fatalf("event %+v", ev.details)
		}
	}
	if ev := e.lastEvent(t); ev.details["removed_count"] != float64(MaxHostTags) {
		t.Fatalf("event %+v", ev.details)
	}
}
