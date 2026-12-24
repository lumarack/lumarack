package sshx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/rbac"
)

// ActionKeyInstall is the audit action of adding a public key to the
// authorized_keys file of a host's login user.
const ActionKeyInstall = "ssh.key.install"

const (
	keyDir  = ".ssh"
	keyFile = "authorized_keys"
	// maxKeyFileBytes is the largest authorized_keys file that is read.
	maxKeyFileBytes = 1 << 20
	// keySFTPBytes bounds what the device may send during an install: the
	// file is read twice.
	keySFTPBytes = 4 * maxKeyFileBytes
	// keyWriteTimeout bounds the change itself, which a cancelled request
	// no longer stops halfway.
	keyWriteTimeout = 20 * time.Second
	envProd         = "prod"
)

// Refusals of a key installation. None of them changed the host, except
// ErrKeyUnverified, after which nobody knows.
var (
	ErrKeyProd         = errors.New("a prod host needs the confirmation")
	ErrKeyLoginChanged = errors.New("the host's login changed since the preview")
	ErrKeyProfile      = errors.New("the profile is not an SSH private key for the host's login user")
	ErrKeyHome         = errors.New("the login has no usable Unix home directory")
	ErrKeyUnsafe       = errors.New("the .ssh directory or the authorized_keys file is a link, has another owner or can be written by others")
	ErrKeyFileTooLarge = errors.New("the authorized_keys file is too large")
	ErrKeyWrite        = errors.New("the host did not let the login change the authorized_keys file")
	ErrKeyUnverified   = errors.New("the authorized_keys file could not be checked after the change")
)

// KeyPlan is what installing a key on an endpoint would do.
type KeyPlan struct {
	// Username is the login user whose file is changed, and Profile the
	// stored login that is used to do it.
	Username string
	Profile  credential.Profile
	HostName string
	Address  string
	Port     int
	Jumps    int
	Prod     bool
	// AnyUser: the host sets its own SSH user, so a key profile is used with
	// that name whatever its own is.
	AnyUser bool
}

// KeyInstall asks for the key of a stored profile to be installed.
type KeyInstall struct {
	ProfileID string
	// Username is the login user the preview showed.
	Username      string
	ProdConfirmed bool
}

// What an installation did to the file.
const (
	KeyAdded = "added"
	// KeyPresent: the key was already there, so nothing was written.
	KeyPresent = "present"
	// KeyRestricted: the key is there with options such as from= or command=.
	// OpenSSH uses the first entry of a key, so another one would not help.
	KeyRestricted = "restricted"
)

// KeyInstalled is the outcome of an installation.
type KeyInstalled struct {
	State       string
	Fingerprint string
	// Test is TestLogin's answer for the key, nil when the host accepts it.
	Test error
}

// PlanKeyInstall says which login user of the host would get a key. It needs
// connect on the host and manage_credentials, opens no connection and writes
// nothing.
func (s *Service) PlanKeyInstall(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (KeyPlan, error) {
	if err := s.authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID); err != nil {
		return KeyPlan{}, err
	}
	ev := newEvent(ActionKeyInstall, actorID, workspaceID, endpointID) // for plan's details, never written
	hops, err := s.plan(ctx, actorID, workspaceID, hostID, hostID, endpointID, &ev, false)
	if err != nil {
		return KeyPlan{}, err
	}
	prod, fixed, err := s.keySettings(ctx, workspaceID, hostID)
	if err != nil {
		return KeyPlan{}, err
	}
	h := hops[len(hops)-1]
	return KeyPlan{Username: h.user, Profile: h.profile, HostName: h.host.Name, Address: h.ep.Address, Port: h.ep.Port,
		Jumps: len(hops) - 1, Prod: prod, AnyUser: fixed}, nil
}

// keySettings says whether the host is in prod, and whether it sets its own
// SSH user, which then replaces the one of any profile (as in hop).
func (s *Service) keySettings(ctx context.Context, workspaceID, hostID string) (prod, fixedUser bool, err error) {
	_, r, err := s.inv.HostSettings(ctx, workspaceID, hostID)
	if err != nil {
		return false, false, fmt.Errorf("resolving settings: %w", err)
	}
	env, user := r.Environment.Value, r.SSHUser.Value
	return env != nil && *env == envProd, user != nil && *user != "", nil
}

// InstallKey adds the public key of a stored SSH key profile to
// ~/.ssh/authorized_keys of the host's own login user, and then tries the key
// (R0.14, T180, T181). It logs in with the host's current login, exactly as
// Connect does, so the pinned host key, the jump hosts and the audit event of
// a connection apply (G7). It works over SFTP only and runs no command. The
// file is only ever added to: no entry is changed or removed, and a link, an
// unexpected owner or a file others can write stops it. The host's login in
// Lumarack is not touched, so a refused key locks nobody out.
//
// It needs connect on the host and manage_credentials: the profile is one a
// request named, which only a holder of manage_credentials could also assign
// to the host.
func (s *Service) InstallKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string, in KeyInstall) (KeyInstalled, error) {
	ev := newEvent(ActionKeyInstall, actorID, workspaceID, endpointID)
	ev.Details["host"], ev.Details["profile"] = auditID(hostID), auditID(in.ProfileID)
	ev.Details["username"] = auditID(in.Username)
	key, out, err := s.installKey(ctx, actorID, workspaceID, hostID, endpointID, in, &ev)
	defer key.Clear()
	if err != nil {
		return KeyInstalled{}, s.auditFailure(ctx, ev, err)
	}
	wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), failureAuditTimeout)
	defer cancel()
	if err := s.audit.Append(wctx, ev); err != nil {
		return out, fmt.Errorf("%w: writing audit event: %w", ErrNotAudited, err)
	}
	// A new connection that offers only the key.
	out.Test = s.TestLogin(ctx, actorID, workspaceID, hostID, endpointID, key)
	return out, nil
}

// installKey does InstallKey's work up to the test. The caller clears the
// returned key.
func (s *Service) installKey(ctx context.Context, actorID, workspaceID, hostID, endpointID string, in KeyInstall,
	ev *auditEvent) (credential.Credential, KeyInstalled, error) {
	var none credential.Credential
	if err := s.authorize(ctx, actorID, rbac.PermManageCredentials, workspaceID); err != nil {
		return none, KeyInstalled{}, err
	}
	if err := s.authorizeOpen(ctx, actorID, workspaceID, hostID); err != nil {
		return none, KeyInstalled{}, err
	}
	if err := s.unsealed(ctx); err != nil {
		return none, KeyInstalled{}, err
	}
	// The endpoint is checked to be of the host before the host's
	// environment is read.
	if _, err := s.target(ctx, workspaceID, hostID, endpointID); err != nil {
		return none, KeyInstalled{}, err
	}
	prod, fixed, err := s.keySettings(ctx, workspaceID, hostID)
	if err != nil {
		return none, KeyInstalled{}, err
	}
	ev.Details["prod"] = prod
	if prod && !in.ProdConfirmed {
		return none, KeyInstalled{}, ErrKeyProd
	}
	key, err := s.creds.UseForHost(ctx, actorID, workspaceID, hostID, in.ProfileID, credential.KindSSH)
	switch {
	case errors.Is(err, credential.ErrNotFound), errors.Is(err, credential.ErrWrongKind), errors.Is(err, credential.ErrUnreadable):
		return none, KeyInstalled{}, ErrKeyProfile
	case err != nil:
		return none, KeyInstalled{}, fmt.Errorf("using credential: %w", err)
	}
	fail := func(err error) (credential.Credential, KeyInstalled, error) {
		key.Clear()
		return none, KeyInstalled{}, err
	}
	if key.SecretType != credential.SecretPrivateKey || !fixed && key.Username != in.Username {
		return fail(ErrKeyProfile)
	}
	// The user the host would log in as with this profile; Connect's user is
	// compared with it below.
	key.Username = in.Username
	pub, err := publicKey(key.Secret)
	if err != nil {
		return fail(ErrKeyProfile)
	}
	out := KeyInstalled{Fingerprint: ssh.FingerprintSHA256(pub)}
	ev.Details["fingerprint"] = out.Fingerprint

	cctx, cancel := context.WithTimeout(ctx, connectBudget)
	defer cancel()
	c, err := s.Connect(cctx, actorID, workspaceID, hostID, endpointID)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = c.Close() }()
	ev.Details["connection"] = c.ID
	if c.user != in.Username {
		return fail(ErrKeyLoginChanged)
	}
	// From here on a page that was closed no longer stops the change halfway.
	kctx, kcancel := context.WithTimeout(context.WithoutCancel(ctx), keyWriteTimeout)
	defer kcancel()
	f := &Files{client: c}
	sc, release, err := f.open(kctx, keySFTPBytes)
	if err != nil {
		return fail(ErrSFTPRefused)
	}
	defer release()
	out.State, err = addKey(sc, pub)
	if err != nil {
		return fail(err)
	}
	ev.Details["state"] = out.State
	return key, out, nil
}

// publicKey is the public half of a stored private key. The parse error is
// dropped: it may quote the key.
func publicKey(pem []byte) (ssh.PublicKey, error) {
	sg, err := ssh.ParsePrivateKey(pem)
	if err != nil {
		return nil, ErrKeyProfile
	}
	return sg.PublicKey(), nil
}

// addKey adds pub to the authorized_keys file of the session's user.
func addKey(sc *sftp.Client, pub ssh.PublicKey) (string, error) {
	home, err := sc.Getwd()
	if err != nil {
		return "", ErrKeyHome
	}
	// Windows servers answer "/C:/Users/x"; "/" is a missing home or a
	// restricted SFTP account.
	if ValidPath(home) != nil || !path.IsAbs(home) || path.Clean(home) == "/" || strings.Contains(home, ":") {
		return "", ErrKeyHome
	}
	hst, err := sc.Lstat(home)
	if err != nil || !hst.IsDir() {
		return "", ErrKeyHome
	}
	uid, ok := ownerOf(hst)
	if !ok {
		return "", ErrKeyHome
	}
	dir := path.Join(home, keyDir)
	if err := ensureKeyDir(sc, dir, uid); err != nil {
		return "", err
	}
	name := path.Join(dir, keyFile)
	st, err := sc.Lstat(name)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return createKeyFile(sc, name, uid, pub)
	case err != nil:
		return "", ErrKeyWrite
	case !st.Mode().IsRegular() || !ownedOnly(st, uid):
		return "", ErrKeyUnsafe
	}
	old, err := readKeyFile(sc, name)
	if err != nil {
		return "", err
	}
	if state := findKey(old, pub); state != "" {
		return state, nil
	}
	return appendKey(sc, name, old, uid, pub)
}

// ensureKeyDir accepts dir as a real directory of uid that nobody else can
// write, or makes it.
func ensureKeyDir(sc *sftp.Client, dir string, uid uint32) error {
	st, err := sc.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if sc.Mkdir(dir) != nil || sc.Chmod(dir, 0o700) != nil {
			return ErrKeyWrite
		}
		st, err = sc.Lstat(dir)
	}
	if err != nil {
		return ErrKeyWrite
	}
	if !st.IsDir() || !ownedOnly(st, uid) {
		return ErrKeyUnsafe
	}
	return nil
}

func createKeyFile(sc *sftp.Client, name string, uid uint32, pub ssh.PublicKey) (string, error) {
	line := keyLine(pub)
	// O_EXCL: a file or link that appeared meanwhile is not followed.
	if err := writeNew(sc, name, line); err != nil {
		return "", ErrKeyWrite
	}
	return checkKeyFile(sc, name, nil, uid, pub)
}

func appendKey(sc *sftp.Client, name string, old []byte, uid uint32, pub ssh.PublicKey) (string, error) {
	line := keyLine(pub)
	if len(old) > 0 && old[len(old)-1] != '\n' {
		line = append([]byte{'\n'}, line...)
	}
	if len(old)+len(line) > maxKeyFileBytes {
		return "", ErrKeyFileTooLarge
	}
	fh, err := sc.OpenFile(name, os.O_WRONLY|os.O_APPEND)
	if err != nil {
		return "", ErrKeyWrite
	}
	defer func() { _ = fh.Close() }()
	// What was opened is what was read: a file that changed meanwhile is
	// left alone.
	st, err := fh.Stat()
	if err != nil || !st.Mode().IsRegular() || !ownedOnly(st, uid) || st.Size() != int64(len(old)) {
		return "", ErrKeyUnsafe
	}
	// Servers that ignore O_APPEND write at the offset instead.
	if _, err := fh.Seek(int64(len(old)), io.SeekStart); err != nil {
		return "", ErrKeyWrite
	}
	if _, err := fh.Write(line); err != nil {
		return "", undoAppend(sc, fh, name, old, line)
	}
	if err := fh.Close(); err != nil {
		return "", ErrKeyUnverified
	}
	return checkKeyFile(sc, name, old, uid, pub)
}

// undoAppend takes back a line that was written in part, such as on a full
// disk, but only when the file is exactly what was there and a part of line.
func undoAppend(sc *sftp.Client, fh *sftp.File, name string, old, line []byte) error {
	now, err := readKeyFile(sc, name)
	if err != nil {
		return ErrKeyUnverified
	}
	if bytes.Equal(now, old) {
		return ErrKeyWrite
	}
	rest, ok := bytes.CutPrefix(now, old)
	if !ok || !bytes.HasPrefix(line, rest) || fh.Truncate(int64(len(old))) != nil {
		return ErrKeyUnverified
	}
	return ErrKeyWrite
}

// checkKeyFile reads the file again: what was there must still be there,
// followed by the key.
func checkKeyFile(sc *sftp.Client, name string, old []byte, uid uint32, pub ssh.PublicKey) (string, error) {
	st, err := sc.Lstat(name)
	if err != nil || !st.Mode().IsRegular() || !ownedOnly(st, uid) {
		return "", ErrKeyUnverified
	}
	now, err := readKeyFile(sc, name)
	if err != nil || !bytes.HasPrefix(now, old) || findKey(now, pub) != KeyPresent {
		return "", ErrKeyUnverified
	}
	return KeyAdded, nil
}

func readKeyFile(sc *sftp.Client, name string) ([]byte, error) {
	fh, err := sc.Open(name)
	if err != nil {
		return nil, ErrKeyWrite
	}
	defer func() { _ = fh.Close() }()
	b, err := io.ReadAll(io.LimitReader(fh, maxKeyFileBytes+1))
	if err != nil {
		return nil, ErrKeyWrite
	}
	if len(b) > maxKeyFileBytes {
		return nil, ErrKeyFileTooLarge
	}
	return b, nil
}

// findKey says how the first entry of pub in an authorized_keys file stands:
// KeyPresent, KeyRestricted, or "" when there is none.
func findKey(file []byte, pub ssh.PublicKey) string {
	want := pub.Marshal()
	for line := range bytes.Lines(file) {
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}
		k, _, options, _, err := ssh.ParseAuthorizedKey(line)
		if err != nil || !bytes.Equal(k.Marshal(), want) {
			continue
		}
		if len(options) > 0 {
			return KeyRestricted
		}
		return KeyPresent
	}
	return ""
}

// keyLine is pub's line. Its comment is constant: nothing a user typed goes
// into the file.
func keyLine(pub ssh.PublicKey) []byte {
	b := bytes.TrimSuffix(ssh.MarshalAuthorizedKey(pub), []byte("\n"))
	return append(b, " lumarack\n"...)
}

func ownerOf(st os.FileInfo) (uint32, bool) {
	a, ok := st.Sys().(*sftp.FileStat)
	if !ok {
		return 0, false
	}
	return a.UID, true
}

// ownedOnly says that st belongs to uid and that neither its group nor
// others can write it, which sshd asks of these files too.
func ownedOnly(st os.FileInfo, uid uint32) bool {
	got, ok := ownerOf(st)
	return ok && got == uid && st.Mode().Perm()&0o022 == 0
}
