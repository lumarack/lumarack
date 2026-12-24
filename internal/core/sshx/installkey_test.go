package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

const keyPath = filesHome + "/.ssh/authorized_keys"

// attrs overlays permission bits and owners on the in-memory file system,
// which has neither.
type attrs struct {
	sftp.FileLister
	mu    sync.Mutex
	modes map[string]os.FileMode
	uids  map[string]uint32
}

type attrInfo struct {
	os.FileInfo
	mode os.FileMode
	uid  uint32
}

func (i attrInfo) Mode() os.FileMode { return i.mode }
func (i attrInfo) Sys() any          { return nil }
func (i attrInfo) Uid() uint32       { return i.uid } //nolint:revive // sftp.FileInfoUidGid
func (i attrInfo) Gid() uint32       { return i.uid } //nolint:revive // sftp.FileInfoUidGid

type oneInfo struct{ os.FileInfo }

func (o oneInfo) ListAt(out []os.FileInfo, off int64) (int, error) {
	if off > 0 || len(out) == 0 {
		return 0, io.EOF
	}
	out[0] = o.FileInfo
	return 1, io.EOF
}

func (a *attrs) overlay(p string, l sftp.ListerAt, err error) (sftp.ListerAt, error) {
	if err != nil {
		return nil, err
	}
	got := make([]os.FileInfo, 1)
	if n, _ := l.ListAt(got, 0); n != 1 {
		return l, nil
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	i := attrInfo{FileInfo: got[0], mode: got[0].Mode(), uid: 1000}
	if m, ok := a.modes[p]; ok {
		i.mode = i.mode.Type() | m
	}
	if u, ok := a.uids[p]; ok {
		i.uid = u
	}
	return oneInfo{i}, nil
}

func (a *attrs) Filelist(r *sftp.Request) (sftp.ListerAt, error) {
	l, err := a.FileLister.Filelist(r)
	if r.Method != "Stat" {
		return l, err
	}
	return a.overlay(r.Filepath, l, err)
}

func (a *attrs) Lstat(r *sftp.Request) (sftp.ListerAt, error) {
	l, err := a.FileLister.(sftp.LstatFileLister).Lstat(r)
	return a.overlay(r.Filepath, l, err)
}

// brokenWrite fails every write after half of it, as a full disk does.
type brokenWrite struct {
	sftp.FileWriter
	on *bool
}

func (b brokenWrite) Filewrite(r *sftp.Request) (io.WriterAt, error) {
	w, err := b.FileWriter.Filewrite(r)
	if err != nil || !*b.on {
		return w, err
	}
	return halfWriter{w}, nil
}

type halfWriter struct{ io.WriterAt }

func (h halfWriter) WriteAt(p []byte, off int64) (int, error) {
	n, _ := h.WriterAt.WriteAt(p[:len(p)/2], off)
	return n, errors.New("no space left on device")
}

// setMode keeps the permission bits a client sets, and records them.
type setMode struct {
	*chmods
	attrs *attrs
}

func (m setMode) Filecmd(r *sftp.Request) error {
	if r.Method != "Setstat" || !r.AttrFlags().Permissions {
		return m.chmods.Filecmd(r)
	}
	perm := r.Attributes().FileMode().Perm()
	m.attrs.mu.Lock()
	m.attrs.modes[r.Filepath] = perm
	m.attrs.mu.Unlock()
	m.mu.Lock()
	m.list = append(m.list, fmt.Sprintf("%s:%04o", r.Filepath, perm))
	m.mu.Unlock()
	return nil
}

type keyEnv struct {
	*env
	d       *device
	fs      *sftp.Client
	attrs   *attrs
	chmods  *chmods
	full    bool
	profile string
	pub     ssh.PublicKey
	pem     []byte
}

func newKeyEnv(t *testing.T) *keyEnv {
	t.Helper()
	k := &keyEnv{}
	k.pub, k.pem = ed25519PEM(t)
	h := sftp.InMemHandler()
	k.attrs = &attrs{FileLister: h.FileList, modes: map[string]os.FileMode{}, uids: map[string]uint32{}}
	k.chmods = &chmods{FileCmder: h.FileCmd}
	h.FileList, h.FileCmd, h.FilePut = k.attrs, setMode{k.chmods, k.attrs}, brokenWrite{h.FilePut, &k.full}
	k.env, k.d = terminalEnv(t, &device{files: &h, home: filesHome})
	k.fs = direct(t, h)
	for _, p := range []string{"/home", filesHome} {
		if err := k.fs.Mkdir(p); err != nil {
			t.Fatal(err)
		}
	}
	k.profile = k.env.profile(t, "root key", "root", credential.SecretPrivateKey, bytes.Clone(k.pem))
	return k
}

func (k *keyEnv) install(t *testing.T, in KeyInstall) (KeyInstalled, error) {
	t.Helper()
	return k.s.InstallKey(t.Context(), k.admin, k.ws, k.host.ID, k.ep.ID, in)
}

func (k *keyEnv) line() string { return string(keyLine(k.pub)) }

// seed makes the .ssh directory with an authorized_keys file.
func (k *keyEnv) seed(t *testing.T, content string) {
	t.Helper()
	if err := k.fs.Mkdir(filesHome + "/.ssh"); err != nil {
		t.Fatal(err)
	}
	writeFile(t, k.fs, keyPath, content)
}

// TestInstallKey: the key is added to the login user's file, tried, and never
// added twice; the host keeps its login (T180, T181).
func TestInstallKey(t *testing.T) {
	t.Parallel()
	k := newKeyEnv(t)
	k.d.authKey = k.pub
	in := KeyInstall{ProfileID: k.profile, Username: "root"}

	p, err := k.s.PlanKeyInstall(t.Context(), k.admin, k.ws, k.host.ID, k.ep.ID)
	if err != nil || p.Username != "root" || p.Prod || p.AnyUser || p.Address != epAddr || k.d.authTries() != 0 {
		t.Fatalf("plan: %+v %v, %d tries", p, err, k.d.authTries())
	}
	got, err := k.install(t, in)
	if err != nil || got.State != KeyAdded || got.Test != nil || got.Fingerprint != ssh.FingerprintSHA256(k.pub) {
		t.Fatalf("install: %+v %v", got, err)
	}
	if s := readRemote(t, k.fs, keyPath); s != k.line() {
		t.Fatalf("file %q", s)
	}
	if m := strings.Join(k.chmods.get(), " "); m != filesHome+"/.ssh:0700 "+keyPath+":0600" {
		t.Fatalf("modes %s", m)
	}
	k.wantEvent(t, ActionLoginTest, "success") // the last one
	evs := k.eventsAfter(t, 0)
	ev := evs[len(evs)-2]
	if ev.action != ActionKeyInstall || ev.result != "success" || ev.details["username"] != "root" || ev.details["state"] != KeyAdded || ev.details["fingerprint"] != got.Fingerprint ||
		strings.Contains(ev.raw, "PRIVATE") {
		t.Fatalf("event %s", ev.raw)
	}
	if got, err = k.install(t, in); err != nil || got.State != KeyPresent || got.Test != nil {
		t.Fatalf("again: %+v %v", got, err)
	}
	if s := readRemote(t, k.fs, keyPath); s != k.line() {
		t.Fatalf("file %q", s)
	}
	if cmds, _ := k.d.ran(); len(cmds) != 0 {
		t.Fatalf("commands ran: %q", cmds)
	}
	_, r, err := k.inv.HostSettings(t.Context(), k.ws, k.host.ID)
	if err != nil || r.SSHCredentialProfile.Value == nil || *r.SSHCredentialProfile.Value == k.profile {
		t.Fatalf("the host's login changed: %v", err)
	}
	// A host that refuses the key still has its old login.
	k.d.authKey = nil
	if got, err = k.install(t, in); err != nil || !errors.Is(got.Test, ErrAuthFailed) {
		t.Fatalf("refused key: %+v %v", got, err)
	}
}

// TestInstallKeyKeepsEntries: whatever is in the file stays byte for byte
// (T180).
func TestInstallKeyKeepsEntries(t *testing.T) {
	t.Parallel()
	other := string(ssh.MarshalAuthorizedKey(edKey(t).PublicKey()))
	base := newKeyEnv(t)
	plain := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(base.pub)))
	for name, tc := range map[string]struct{ file, want, state string }{
		"empty":              {"", base.line(), KeyAdded},
		"others":             {"# admins\n" + other, "# admins\n" + other + base.line(), KeyAdded},
		"no newline at end":  {strings.TrimSpace(other), other + base.line(), KeyAdded},
		"unreadable lines":   {"not a key\r\n\x00\xff\n", "not a key\r\n\x00\xff\n" + base.line(), KeyAdded},
		"commented out":      {"#" + plain + "\n", "#" + plain + "\n" + base.line(), KeyAdded},
		"there with comment": {plain + " me@laptop\n", plain + " me@laptop\n", KeyPresent},
		"there, restricted":  {`from="10.0.0.1" ` + plain + "\n", `from="10.0.0.1" ` + plain + "\n", KeyRestricted},
	} {
		if err := base.fs.RemoveAll(filesHome + "/.ssh"); err != nil && !errors.Is(err, os.ErrNotExist) {
			t.Fatal(err)
		}
		base.seed(t, tc.file)
		got, err := base.install(t, KeyInstall{ProfileID: base.profile, Username: "root"})
		if err != nil || got.State != tc.state {
			t.Errorf("%s: %+v %v", name, got, err)
		}
		if s := readRemote(t, base.fs, keyPath); s != tc.want {
			t.Errorf("%s: file %q", name, s)
		}
	}
}

// TestInstallKeyRefusesFiles: links, other owners, files others can write,
// too large ones and homes that are none stop it, with nothing written and
// no login tried with the key (T180).
func TestInstallKeyRefusesFiles(t *testing.T) {
	t.Parallel()
	const dir = filesHome + "/.ssh"
	for name, tc := range map[string]struct {
		prepare func(t *testing.T, k *keyEnv)
		want    error
	}{
		"file is a link": {func(t *testing.T, k *keyEnv) {
			if err := errors.Join(k.fs.Remove(keyPath), k.fs.Symlink("/home/other", keyPath)); err != nil {
				t.Fatal(err)
			}
			writeFile(t, k.fs, "/home/other", "old\n")
		}, ErrKeyUnsafe},
		"directory is a link": {func(t *testing.T, k *keyEnv) {
			if err := errors.Join(k.fs.Rename(dir, "/home/elsewhere"), k.fs.Symlink("/home/elsewhere", dir)); err != nil {
				t.Fatal(err)
			}
		}, ErrKeyUnsafe},
		"directory of another user": {func(_ *testing.T, k *keyEnv) { k.attrs.uids[dir] = 1001 }, ErrKeyUnsafe},
		"file of another user":      {func(_ *testing.T, k *keyEnv) { k.attrs.uids[keyPath] = 0 }, ErrKeyUnsafe},
		"group can write the file":  {func(_ *testing.T, k *keyEnv) { k.attrs.modes[keyPath] = 0o660 }, ErrKeyUnsafe},
		"all can write the dir":     {func(_ *testing.T, k *keyEnv) { k.attrs.modes[dir] = 0o777 }, ErrKeyUnsafe},
		"file too large": {func(t *testing.T, k *keyEnv) {
			f, err := k.fs.OpenFile(keyPath, os.O_WRONLY)
			if err != nil {
				t.Fatal(err)
			}
			if err := errors.Join(f.Truncate(maxKeyFileBytes+1), f.Close()); err != nil {
				t.Fatal(err)
			}
		}, ErrKeyFileTooLarge},
		"group can write the home": {func(_ *testing.T, k *keyEnv) { k.attrs.modes[filesHome] = 0o775 }, ErrKeyUnsafe},
		"no home":                  {func(_ *testing.T, k *keyEnv) { k.d.home = "/" }, ErrKeyHome},
		"Windows home":             {func(_ *testing.T, k *keyEnv) { k.d.home = "/C:/Users/root" }, ErrKeyHome},
		"no SFTP":                  {func(_ *testing.T, k *keyEnv) { k.d.files = nil }, ErrSFTPRefused},
		"disk full":                {func(_ *testing.T, k *keyEnv) { k.full = true }, ErrKeyWrite},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			k := newKeyEnv(t)
			k.seed(t, "old\n")
			tc.prepare(t, k)
			_, err := k.install(t, KeyInstall{ProfileID: k.profile, Username: "root"})
			if !errors.Is(err, tc.want) {
				t.Fatalf("got %v", err)
			}
			if k.d.authTries() != 1 {
				t.Fatalf("%d logins", k.d.authTries())
			}
			k.wantEvent(t, ActionKeyInstall, "failure")
			if errors.Is(tc.want, ErrKeyFileTooLarge) {
				return
			}
			p := keyPath
			if name == "directory is a link" {
				p = "/home/elsewhere/authorized_keys"
			}
			if s := readRemote(t, k.fs, p); s != "old\n" {
				t.Fatalf("file %q", s)
			}
		})
	}
}

// TestInstallKeyRefusals: who may, prod without a confirmation, another key
// or another user than the preview showed. Nothing is sent to the host (T181).
func TestInstallKeyRefusals(t *testing.T) {
	t.Parallel()
	k := newKeyEnv(t)
	in := KeyInstall{ProfileID: k.profile, Username: "root"}
	call := func(actor, ws string, in KeyInstall) error {
		_, err := k.s.InstallKey(t.Context(), actor, ws, k.host.ID, k.ep.ID, in)
		return err
	}
	if err := call(k.oper, k.ws, in); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("operator: %v", err)
	}
	if _, err := k.s.PlanKeyInstall(t.Context(), k.oper, k.ws, k.host.ID, k.ep.ID); !errors.Is(err, rbac.ErrForbidden) {
		t.Errorf("operator's preview: %v", err)
	}
	if err := call(k.admin, k.workspace(t, "other"), in); !errors.Is(err, rbac.ErrNotMember) && !errors.Is(err, ErrNotFound) {
		t.Errorf("another workspace: %v", err)
	}
	pw := k.env.profile(t, "password", "root", credential.SecretPassword, []byte("right"))
	other := k.env.profile(t, "deploy key", "deploy", credential.SecretPrivateKey, bytes.Clone(k.pem))
	for name, id := range map[string]string{"password": pw, "another user's": other, "unknown": "nope"} {
		if err := call(k.admin, k.ws, KeyInstall{ProfileID: id, Username: "root"}); !errors.Is(err, ErrKeyProfile) {
			t.Errorf("%s: %v", name, err)
		}
	}
	cur, _, err := k.inv.HostSettings(t.Context(), k.ws, k.host.ID)
	if err != nil {
		t.Fatal(err)
	}
	prod := envProd
	cur.Environment = &prod
	k.override(t, k.host.ID, cur)
	if err := call(k.admin, k.ws, in); !errors.Is(err, ErrKeyProd) {
		t.Errorf("prod: %v", err)
	}
	if k.d.authTries() != 0 {
		t.Fatalf("%d logins were tried", k.d.authTries())
	}
	in.ProdConfirmed = true
	if err := call(k.admin, k.ws, in); err != nil {
		t.Errorf("confirmed prod: %v", err)
	}
	// The host's own SSH user replaces the profile's, and a user that
	// changed since the preview stops it before the file is read.
	user := "root"
	cur.SSHUser = &user
	k.override(t, k.host.ID, cur)
	if err := call(k.admin, k.ws, KeyInstall{ProfileID: other, Username: "root", ProdConfirmed: true}); err != nil {
		t.Errorf("host with its own user: %v", err)
	}
	if err := call(k.admin, k.ws, KeyInstall{ProfileID: other, Username: "deploy", ProdConfirmed: true}); !errors.Is(err, ErrKeyLoginChanged) {
		t.Errorf("changed user: %v", err)
	}
	k.vault.Seal()
	if err := call(k.admin, k.ws, in); !errors.Is(err, ErrSealed) {
		t.Errorf("sealed: %v", err)
	}
}

// TestInstallKeyHostKey: an unconfirmed host key stops it before a login is
// sent (G7).
func TestInstallKeyHostKey(t *testing.T) {
	t.Parallel()
	k := newKeyEnv(t)
	d2 := k.at(epAddr+":22", &device{key: edKey(t), user: "root", password: "right"})
	_, err := k.install(t, KeyInstall{ProfileID: k.profile, Username: "root"})
	if !errors.Is(err, ErrHostKeyChanged) || d2.authTries() != 0 {
		t.Fatalf("%v, %d tries", err, d2.authTries())
	}
}

// TestInstallKeyNewFileFails: a new file that could not be finished is taken
// away again (T180).
func TestInstallKeyNewFileFails(t *testing.T) {
	t.Parallel()
	k := newKeyEnv(t)
	k.full = true
	if _, err := k.install(t, KeyInstall{ProfileID: k.profile, Username: "root"}); !errors.Is(err, ErrKeyWrite) {
		t.Fatalf("got %v", err)
	}
	if _, err := k.fs.Lstat(keyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("a part of the file is left: %v", err)
	}
	k.full = false
	if got, err := k.install(t, KeyInstall{ProfileID: k.profile, Username: "root"}); err != nil || got.State != KeyAdded {
		t.Fatalf("again: %+v %v", got, err)
	}
}

// TestInstallKeyDeadline: no change starts when the request could not wait for
// its end (T180).
func TestInstallKeyDeadline(t *testing.T) {
	t.Parallel()
	k := newKeyEnv(t)
	ctx, cancel := context.WithTimeout(t.Context(), keyAnswerTime+keyWriteMinimum-time.Second)
	defer cancel()
	_, err := k.s.InstallKey(ctx, k.admin, k.ws, k.host.ID, k.ep.ID, KeyInstall{ProfileID: k.profile, Username: "root"})
	if !errors.Is(err, ErrKeyTooSlow) {
		t.Fatalf("got %v", err)
	}
	if _, err := k.fs.Lstat(filesHome + "/.ssh"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the host was changed: %v", err)
	}
}

// TestPublicKeyOutlivesClear: the public key is right after the parsed private
// key was cleared.
func TestPublicKeyOutlivesClear(t *testing.T) {
	t.Parallel()
	want, pem := ed25519PEM(t)
	got, err := publicKey(pem)
	if err != nil || !bytes.Equal(got.Marshal(), want.Marshal()) {
		t.Fatalf("%v", err)
	}
}
