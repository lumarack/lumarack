package sshx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/rbac"
)

// Bounds of a file CopyFile sends (T10.2 Decision 4).
const (
	// MaxCopyBytes is the largest file one copy step sends.
	MaxCopyBytes = 1 << 20
	// copyCleanup bounds removing a temporary file after a failed copy.
	copyCleanup = 10 * time.Second
)

// Errors of CopyFile. Their texts are constant; the device's never reaches
// them.
var (
	// ErrInvalidCopy: the destination, mode, size, time bound or client is
	// not valid for CopyFile.
	ErrInvalidCopy = errors.New("the file copy is not valid")
	// ErrCopyFailed: the install step on the device did not succeed (no
	// passwordless sudo, an unwritable directory).
	ErrCopyFailed = errors.New("the device could not install the file")
)

// ShellQuote returns s as one single-quoted POSIX shell word: every single
// quote is closed, escaped and reopened, so the word is one argument whatever
// s holds (T75). internal/core/runbook.Quote is the same function.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// parseCopyMode returns the permission bits of mode, four octal digits
// 0000 to 0777: no setuid, setgid or sticky bit.
func parseCopyMode(mode string) (os.FileMode, bool) {
	if len(mode) != 4 || mode[0] != '0' {
		return 0, false
	}
	var m os.FileMode
	for _, c := range []byte(mode[1:]) {
		if c < '0' || c > '7' {
			return 0, false
		}
		m = m<<3 | os.FileMode(c-'0')
	}
	return m, true
}

// tempName is a fresh name for a file that is renamed or installed at once:
// 128 random bits, so that it is never guessed or reused.
func tempName() string {
	var b [16]byte
	_, _ = rand.Read(b[:]) // never fails; see crypto/rand
	return ".lumarack-" + hex.EncodeToString(b[:]) + ".tmp"
}

// CopyFile sends size bytes from r to dest on c, a connection that Connect
// opened for actorID in workspaceID (T10.2 Decisions 4 and 7, T75). It
// checks run_fleet itself through rbac.Authorize, then connect, the seal and
// every hop's pin again, as RunCommand does. dest is an absolute path that
// ValidPath accepts, never cleaned; mode is "0000" to "0777".
//
// Without sudo the bytes go over SFTP, on the same connection, to a new
// file next to dest (exclusive create, mode 0600 at once), which gets mode
// and is renamed over dest with posix-rename: a symlink at dest is
// replaced, never written through. With sudo the bytes go to a new
// file in the user's home directory (0600), then one fixed command moves it:
// sudo -n install -T -m MODE -- TMP DEST, with every argument quoted, after
// which TMP is removed whatever the outcome. sudo -n never asks for a
// password. A temporary file left by a failed copy is removed. The
// whole copy takes at most timeout. Only internal/core/fleet may call it,
// and it audits each call as fleet.run.host (TestSessionCallers). The
// device's text is never returned.
func (s *Service) CopyFile(ctx context.Context, actorID, workspaceID string, c *Client, dest, mode string, sudo bool,
	size int64, r io.Reader, timeout time.Duration) error {
	perm, modeOK := parseCopyMode(mode)
	if c == nil || c.client == nil || r == nil || !modeOK || size < 0 || size > MaxCopyBytes ||
		timeout < MinRunTimeout || timeout > MaxRunTimeout {
		return ErrInvalidCopy
	}
	if c.actorID != actorID || c.workspaceID != workspaceID {
		return ErrInvalidCopy
	}
	if dest == "/" || ValidPath(dest) != nil {
		return ErrBadPath
	}
	if err := s.authorizeHost(ctx, actorID, rbac.PermRunFleet, workspaceID, c.forHostID); err != nil {
		return err
	}
	if err := s.recheck(ctx, actorID, workspaceID, c); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	f := &Files{client: c, s: s}
	sc, release, err := f.open(ctx, 0)
	if err != nil {
		return err
	}
	defer release()
	dir := path.Dir(dest)
	if sudo {
		home, err := sc.Getwd()
		if err != nil || ValidPath(home) != nil || home == "/" {
			return ErrBadPath
		}
		dir = home
	}
	tmp := join(dir, tempName())
	fh, err := sc.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL)
	if err != nil {
		return fileError(err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			s.removeTemp(ctx, c, tmp)
		}
	}()
	// Owner only before any byte arrives: the umask of the SFTP server may
	// leave a new file readable by others.
	if err := fh.Chmod(0o600); err != nil {
		_ = fh.Close()
		return fileError(err)
	}
	n, err := fh.ReadFromWithConcurrency(abortable(ctx, io.LimitReader(r, size)), uploadConcurrency)
	// The final mode goes on the open handle: a path-based chmod after the
	// close could follow a symlink swapped in for the temporary file.
	if err == nil && n >= size && !sudo {
		err = fh.Chmod(perm)
	}
	if cerr := fh.Close(); err == nil {
		err = cerr
	}
	if err == nil && n < size {
		err = ErrShortUpload
	}
	if err != nil {
		if ctx.Err() != nil {
			return ErrExecTimeout
		}
		return fileError(err)
	}
	if !sudo {
		if err := sc.PosixRename(tmp, dest); err != nil {
			return fileError(err)
		}
		cleanup = false
		return nil
	}
	// One fixed command; the paths are ours or validated, and quoted all
	// the same. rm runs whether install did or not.
	installCommand := "sudo -n install -T -m " + ShellQuote(mode) + " -- " + ShellQuote(tmp) + " " + ShellQuote(dest) +
		"; rc=$?; rm -f -- " + ShellQuote(tmp) + "; exit $rc"
	res, err := exec(ctx, c, installCommand, execLimits{Timeout: timeout, Output: 4 << 10}, nil)
	if err != nil {
		return err
	}
	if res.Exit != 0 {
		return ErrCopyFailed
	}
	cleanup = false
	return nil
}

// removeTemp deletes a temporary file a failed copy left, in a session of its
// own since the copy's may have closed with its context. It is best effort: a
// closed connection acts on the device no further.
func (s *Service) removeTemp(ctx context.Context, c *Client, p string) {
	rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), copyCleanup)
	defer cancel()
	f := &Files{client: c, s: s}
	sc, release, err := f.open(rctx, 0)
	if err != nil {
		return
	}
	defer release()
	if st, err := sc.Lstat(p); err == nil && st.Mode().IsRegular() {
		_ = sc.Remove(p)
	}
}
