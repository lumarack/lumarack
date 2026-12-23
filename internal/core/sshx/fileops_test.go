package sshx

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestFileOps(t *testing.T) {
	t.Parallel()
	e, seed := filesEnv(t)
	f := e.files(t, e.oper)
	ctx := t.Context()
	if err := f.Mkdir(ctx, filesHome, "d"); err != nil {
		t.Fatal(err)
	}
	if err := f.Mkdir(ctx, filesHome, "d"); !errors.Is(err, ErrExists) {
		t.Errorf("mkdir again: %v", err)
	}
	writeFile(t, seed, filesHome+"/d/a.txt", "one two three")
	writeFile(t, seed, filesHome+"/b", "b")
	if err := seed.Symlink("/etc", filesHome+"/d/link"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, seed, "/etc/keep", "keep")

	text, err := f.ReadText(ctx, filesHome+"/d", "a.txt")
	if err != nil || string(text.Content) != "one two three" {
		t.Fatalf("%q %v", text.Content, err)
	}
	hash, err := f.WriteText(ctx, filesHome+"/d", "a.txt", []byte("short"), text.Hash)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := f.ReadText(ctx, filesHome+"/d", "a.txt"); err != nil || string(got.Content) != "short" || got.Hash != hash {
		t.Fatalf("after save: %q %v", got.Content, err)
	}
	if _, err := f.WriteText(ctx, filesHome+"/d", "a.txt", []byte("x"), text.Hash); !errors.Is(err, ErrChangedMeanwhile) {
		t.Errorf("stale save: %v", err)
	}
	writeFile(t, seed, filesHome+"/bin", "a\x00b")
	if _, err := f.ReadText(ctx, filesHome, "bin"); !errors.Is(err, ErrNotText) {
		t.Errorf("binary: %v", err)
	}

	if err := f.Rename(ctx, filesHome, "b", "d"); !errors.Is(err, ErrExists) {
		t.Errorf("rename over: %v", err)
	}
	if err := f.Rename(ctx, filesHome, "b", "c"); err != nil {
		t.Fatal(err)
	}
	if err := f.Chmod(ctx, filesHome, "c", 0o640); err != nil {
		t.Errorf("chmod: %v", err)
	}
	if err := f.Chmod(ctx, filesHome+"/d", "link", 0o640); !errors.Is(err, ErrNotRegular) {
		t.Errorf("chmod of a link: %v", err)
	}
	for _, bad := range []string{"..", "a/b", ""} {
		if err := f.Delete(ctx, filesHome, bad, true); !errors.Is(err, ErrBadPath) {
			t.Errorf("delete %q: %v", bad, err)
		}
	}
	if err := f.Delete(ctx, filesHome, "d", false); !errors.Is(err, ErrNotEmpty) {
		t.Errorf("delete a full folder: %v", err)
	}
	if err := f.Delete(ctx, filesHome, "d", true); err != nil {
		t.Fatal(err)
	}
	if _, err := seed.Lstat(filesHome + "/d"); err == nil {
		t.Error("the folder stayed")
	}
	// The link was removed, not followed.
	if fh, err := seed.Open("/etc/keep"); err != nil {
		t.Error("the link's target was deleted: ", err)
	} else if b, _ := io.ReadAll(fh); string(b) != "keep" {
		t.Errorf("target %q", b)
	}
	var deletes []event
	for _, ev := range e.eventsAfter(t, 0) {
		if ev.action == ActionDelete {
			deletes = append(deletes, ev)
		}
	}
	if len(deletes) != 5 || deletes[len(deletes)-1].result != "success" {
		t.Errorf("audit %+v", deletes)
	}
}

func TestFilesReplace(t *testing.T) {
	t.Parallel()
	e, seed := filesEnv(t)
	f := e.files(t, e.oper)
	writeFile(t, seed, filesHome+"/a", "old")
	replace := func(content string, size int) error {
		_, err := f.ReplaceUpload(t.Context(), filesHome, "a", int64(size), strings.NewReader(content))
		return err
	}
	if err := replace("short", 9); err == nil {
		t.Error("a short copy replaced the file")
	}
	if got, err := f.ReadText(t.Context(), filesHome, "a"); err != nil || string(got.Content) != "old" {
		t.Fatalf("after a failed copy: %q %v", got.Content, err)
	}
	if err := replace("new", 3); err != nil {
		t.Fatal(err)
	}
	if got, err := f.ReadText(t.Context(), filesHome, "a"); err != nil || string(got.Content) != "new" {
		t.Fatalf("%q %v", got.Content, err)
	}
	if _, err := f.ReplaceUpload(t.Context(), filesHome, "fresh", 1, strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}
	// Nothing temporary stays.
	l, err := f.List(t.Context(), filesHome)
	if err != nil || len(l.Entries) != 2 {
		t.Fatalf("%+v %v", l.Entries, err)
	}
}
