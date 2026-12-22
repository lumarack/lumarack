package main

import (
	"context"
	"crypto/subtle"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"

	"golang.org/x/term"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/auth"
	"github.com/lumarack/lumarack/internal/core/vault"
	"github.com/lumarack/lumarack/internal/store"
)

const adminUsage = `usage: lumarack admin setup [--data-dir DIR]
       lumarack admin reset-password [--data-dir DIR] <username>
       lumarack admin reset-totp [--data-dir DIR] <username>
       lumarack admin backup [--data-dir DIR] [--out FILE]
       lumarack admin backup --encrypted [--data-dir DIR] [--key-file F] [--out FILE]
       lumarack admin restore --data-dir NEWDIR [--keep-unseal | --key-file F] FILE

setup           completes first-run setup from the server's shell: creates
                the first admin and sets the vault unseal passphrase.
reset-password  gives <username> a one-time password, printed once, and ends
                their sessions; they must choose a new password after login.
reset-totp      removes <username>'s two-factor login and recovery codes and
                ends their sessions; their password stays.
backup          writes a copy of the database to FILE, which must not exist,
                or to DIR/backups. It holds only wrapped keys: restoring it
                needs the same unseal passphrase or key file. With
                --encrypted it writes a .lrbk file sealed under an export
                passphrase (typed twice) that restores without the unseal
                secret; it asks for the unseal passphrase, or uses
                --key-file, to unseal the vault.
restore         decrypts the encrypted backup FILE (.lrbk) with its export
                passphrase into NEWDIR, which must be new or empty; it never
                touches another database. It sets a new unseal passphrase
                (typed twice), adds a key slot for --key-file (the
                passphrase may then be left empty), or keeps the backup's
                own slots with --keep-unseal. Then start the server on NEWDIR.

All work directly on the database in DIR (default: LUMARACK_DATA_DIR, then
data_dir in the file LUMARACK_CONFIG names, then ./data). Run them as the
server's user. See docs/RECOVERY.md. Exit status: 0 done, 1 refused or
failed, 2 usage error, 130 interrupted at a prompt.
`

// exitFailed: an admin command was refused or failed.
const exitFailed = 1

// maxUsernameInput bounds a typed username; valid ones are much shorter.
const maxUsernameInput = 256

// console is the operator's terminal.
type console interface {
	// IsTerminal reports whether input comes from a terminal.
	IsTerminal() bool
	// ReadLine shows prompt and reads one line with echo.
	ReadLine(prompt string) (string, error)
	// ReadSecret shows prompt and reads one line without echo.
	ReadSecret(prompt string) ([]byte, error)
}

// adminIO is where an admin command reads and writes. Prompts and errors go
// to stderr; stdout carries only the result.
type adminIO struct {
	console console
	stdout  io.Writer
	stderr  io.Writer
	// stdoutTTY reports whether stdout is a terminal; if not, a printed
	// one-time password may end up in a file or journal.
	stdoutTTY bool
	// getenv reads the environment (os.LookupEnv); nil reads nothing.
	getenv func(string) (string, bool)
}

// adminCommand runs `lumarack admin <args>` and returns the exit code. It
// never writes to a log.
func adminCommand(ctx context.Context, args []string, aio adminIO) int {
	if len(args) == 0 {
		_, _ = io.WriteString(aio.stderr, adminUsage)
		return exitUsage
	}
	switch args[0] {
	case "setup":
		return adminSetup(ctx, args[1:], aio)
	case "reset-password":
		return adminResetPassword(ctx, args[1:], aio)
	case "reset-totp":
		return adminResetTOTP(ctx, args[1:], aio)
	case "backup":
		return adminBackup(ctx, args[1:], aio)
	case "restore":
		return adminRestore(ctx, args[1:], aio)
	case "help", "-h", "-help", "--help":
		_, _ = io.WriteString(aio.stdout, adminUsage)
		return exitOK
	}
	_, _ = io.WriteString(aio.stderr, adminUsage)
	return exitUsage
}

// parseAdminArgs parses --data-dir and the flags extra adds, also after
// positional arguments, and returns the positional ones. ok is false with
// the exit code to return. Without --data-dir the data directory is the
// server's (adminDataDir).
func parseAdminArgs(name string, args []string, aio adminIO, extra ...func(*flag.FlagSet)) (dataDir string, rest []string, code int, ok bool) {
	stderr := aio.stderr
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = io.WriteString(stderr, adminUsage) }
	fs.StringVar(&dataDir, "data-dir", defaultDataDir, "directory holding the database")
	for _, add := range extra {
		add(fs)
	}
	for {
		if err := fs.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return "", nil, exitOK, false
			}
			return "", nil, exitUsage, false
		}
		if fs.NArg() == 0 {
			break
		}
		rest = append(rest, fs.Arg(0))
		args = fs.Args()[1:]
	}
	given := false
	fs.Visit(func(f *flag.Flag) { given = given || f.Name == "data-dir" })
	if !given {
		dir, err := adminDataDir(aio.getenv)
		if err != nil {
			return "", nil, failf(stderr, "%v", err), false
		}
		dataDir = dir
	}
	return dataDir, rest, exitOK, true
}

// adminDataDir is the data directory the server would use without
// --data-dir (T1.7a follow-up): LUMARACK_DATA_DIR, then data_dir in the
// config file LUMARACK_CONFIG names, then ./data. A config file inside the
// data directory cannot set data_dir, so it is not read here.
func adminDataDir(getenv func(string) (string, bool)) (string, error) {
	env := func(name string) (string, bool) {
		if getenv == nil {
			return "", false
		}
		v, ok := getenv(name)
		v = strings.TrimSpace(v)
		return v, ok && v != ""
	}
	// A relative directory would resolve against this shell's working
	// directory, not the server's, so only absolute ones are taken.
	absolute := func(dir, source string) (string, error) {
		if !filepath.IsAbs(dir) {
			return "", fmt.Errorf("%s is a relative path (%s); set an absolute path or pass --data-dir", source, dir)
		}
		return dir, nil
	}
	if dir, ok := env(envPrefix + "DATA_DIR"); ok {
		return absolute(dir, envPrefix+"DATA_DIR")
	}
	if path, ok := env(envPrefix + "CONFIG"); ok {
		fc, _, err := readConfigFile(path, true)
		if err != nil {
			return "", err
		}
		if dir := strings.TrimSpace(fc.DataDir); dir != "" {
			return absolute(dir, "data_dir in "+path)
		}
	}
	return defaultDataDir, nil
}

// failf prints a refusal or failure to stderr and returns exitFailed.
func failf(w io.Writer, format string, a ...any) int {
	_, _ = fmt.Fprintf(w, "lumarack admin: "+format+"\n", a...)
	return exitFailed
}

// adminSetup runs `lumarack admin setup`: auth.Service.Setup without a
// setup token, for an operator on the server's shell (boundary B6).
func adminSetup(ctx context.Context, args []string, aio adminIO) int {
	dataDir, rest, code, ok := parseAdminArgs("lumarack admin setup", args, aio)
	if !ok {
		return code
	}
	if len(rest) > 0 {
		_, _ = fmt.Fprintf(aio.stderr, "unexpected arguments: %v\n", rest)
		return exitUsage
	}
	if !aio.console.IsTerminal() {
		return failf(aio.stderr, "setup reads passwords from a terminal only; run it in an interactive shell (with Docker: docker exec -it)")
	}
	if err := refuseWidePermissions(dataDir); err != nil {
		return failf(aio.stderr, "%v", err)
	}
	db, pm, err := openStoreReport(ctx, dataDir, "cli")
	if err != nil {
		return failf(aio.stderr, "%s", storeError(err))
	}
	defer func() { _ = db.Close() }()
	printPreMigration(aio, pm)
	if err := refuseWidePermissions(dataDir); err != nil {
		return failf(aio.stderr, "%v", err)
	}

	vlt := vault.New(db.DB)
	defer vlt.Seal()
	users := auth.New(db.DB, vlt.SetupWithPassphrase, audit.New(db.DB))
	if done, err := users.SetupComplete(ctx); err != nil {
		return failf(aio.stderr, "%s", storeError(err))
	} else if done {
		return failf(aio.stderr, "setup of %s is already complete; to regain access use `lumarack admin reset-password <username>`",
			dbPath(dataDir))
	}
	_, _ = fmt.Fprintf(aio.stderr, "Database: %s\n", dbPath(dataDir))

	_, _ = fmt.Fprintln(aio.stderr, "Lumarack first-run setup: create the first admin and the vault unseal passphrase.")
	username, err := aio.console.ReadLine("Admin username: ")
	if err != nil {
		return failf(aio.stderr, "reading username: %v", err)
	}
	password, err := readNewSecret(aio.console, "Admin password")
	if err != nil {
		return failf(aio.stderr, "%v", err)
	}
	defer clear(password)
	_, _ = fmt.Fprintf(aio.stderr, "The vault passphrase unseals stored credentials after every restart. "+
		"It cannot be recovered: keep it safe.\n")
	passphrase, err := readNewSecret(aio.console, "Vault unseal passphrase")
	if err != nil {
		return failf(aio.stderr, "%v", err)
	}
	defer clear(passphrase)

	user, err := users.Setup(ctx, auth.SetupInput{Username: username, Password: password, VaultPassphrase: passphrase})
	if err != nil {
		return failf(aio.stderr, "%s", setupError(err))
	}
	_, _ = fmt.Fprintf(aio.stdout, "Setup complete: admin %q created in %s.\n"+
		"Start the server (or reload the web UI if it is running), unseal the vault with the passphrase and log in.\n",
		user.Username, dbPath(dataDir))
	return exitOK
}

// dbPath is the database in dataDir, absolute if it can be resolved, so the
// operator sees which install a command changed.
func dbPath(dataDir string) string {
	path := filepath.Join(dataDir, dbFileName)
	if abs, err := filepath.Abs(path); err == nil {
		return abs
	}
	return path
}

// readNewSecret reads a secret twice and returns it if both entries match.
func readNewSecret(c console, label string) ([]byte, error) {
	first, err := c.ReadSecret(label + ": ")
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", strings.ToLower(label), err)
	}
	second, err := c.ReadSecret(label + " (again): ")
	if err != nil {
		clear(first)
		return nil, fmt.Errorf("reading %s: %w", strings.ToLower(label), err)
	}
	defer clear(second)
	if subtle.ConstantTimeCompare(first, second) != 1 {
		clear(first)
		return nil, fmt.Errorf("the two %s entries do not match; nothing was changed", strings.ToLower(label))
	}
	return first, nil
}

// setupError turns a setup error into a message for the operator. None of
// the errors carries a secret.
func setupError(err error) string {
	switch {
	case errors.Is(err, auth.ErrSetupDone):
		return "setup is already complete (it was completed meanwhile, possibly in the web UI)"
	case errors.Is(err, auth.ErrWeakPassword), errors.Is(err, auth.ErrPasswordTooLong):
		return fmt.Sprintf("the admin password must be %d to %d bytes; nothing was changed",
			auth.MinPasswordLen, auth.MaxPasswordLen)
	case errors.Is(err, vault.ErrWeakPassphrase), errors.Is(err, vault.ErrPassphraseTooLong),
		errors.Is(err, vault.ErrEmptyPassphrase):
		return fmt.Sprintf("the vault passphrase must be %d to %d bytes; nothing was changed",
			vault.MinPassphraseLen, vault.MaxPassphraseLen)
	case errors.Is(err, vault.ErrUnsealFailed):
		return "the vault was initialized by an earlier, unfinished setup with a different passphrase; run setup again with that passphrase"
	case errors.Is(err, auth.ErrInvalidUsername):
		return err.Error()
	}
	return "setup failed: " + storeError(err)
}

// adminResetPassword runs `lumarack admin reset-password`: it opens the
// existing database directly, so it needs no running server and works
// while the vault is sealed.
func adminResetPassword(ctx context.Context, args []string, aio adminIO) int {
	dataDir, rest, code, ok := parseAdminArgs("lumarack admin reset-password", args, aio)
	if !ok {
		return code
	}
	if len(rest) != 1 {
		_, _ = io.WriteString(aio.stderr, adminUsage)
		return exitUsage
	}
	db := openForReset(ctx, dataDir, aio)
	if db == nil {
		return exitFailed
	}
	defer func() { _ = db.Close() }()
	users := auth.New(db.DB, noVaultSetup, audit.New(db.DB))
	otp, user, err := users.ResetPassword(ctx, rest[0])
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return failf(aio.stderr, "no user named %q; nothing was changed", rest[0])
	case errors.Is(err, auth.ErrInvalidUsername):
		return failf(aio.stderr, "%v; nothing was changed", auth.ErrInvalidUsername)
	case err != nil:
		return failf(aio.stderr, "resetting password: %s", storeError(err))
	}
	if !aio.stdoutTTY {
		_, _ = fmt.Fprintln(aio.stderr, "warning: standard output is not a terminal, so the one-time password "+
			"is stored wherever it is redirected; delete that copy once the password has been changed")
	}
	_, _ = fmt.Fprintf(aio.stdout, resetBanner, user.Username, otp)
	return exitOK
}

// adminResetTOTP runs `lumarack admin reset-totp`, the way back in for the
// last admin who lost their device and recovery codes (T1.8).
func adminResetTOTP(ctx context.Context, args []string, aio adminIO) int {
	dataDir, rest, code, ok := parseAdminArgs("lumarack admin reset-totp", args, aio)
	if !ok {
		return code
	}
	if len(rest) != 1 {
		_, _ = io.WriteString(aio.stderr, adminUsage)
		return exitUsage
	}
	db := openForReset(ctx, dataDir, aio)
	if db == nil {
		return exitFailed
	}
	defer func() { _ = db.Close() }()
	user, err := auth.New(db.DB, noVaultSetup, audit.New(db.DB)).ResetTOTP(ctx, rest[0])
	switch {
	case errors.Is(err, auth.ErrNotFound):
		return failf(aio.stderr, "no user named %q; nothing was changed", rest[0])
	case errors.Is(err, auth.ErrInvalidUsername):
		return failf(aio.stderr, "%v; nothing was changed", auth.ErrInvalidUsername)
	case errors.Is(err, auth.ErrTOTPNotEnabled):
		return failf(aio.stderr, "%q has no two-factor login; nothing was changed", rest[0])
	case err != nil:
		return failf(aio.stderr, "resetting two-factor login: %s", storeError(err))
	}
	_, _ = fmt.Fprintf(aio.stdout, "Two-factor login of %q removed. All of their sessions have ended; "+
		"they sign in with their password.\n", user.Username)
	return exitOK
}

// openForReset opens the existing database in dataDir for a reset command,
// without a running server or an unsealed vault. It returns nil after
// reporting why not.
func openForReset(ctx context.Context, dataDir string, aio adminIO) *store.DB {
	if err := refuseWidePermissions(dataDir); err != nil {
		failf(aio.stderr, "%v", err)
		return nil
	}
	path := filepath.Join(dataDir, dbFileName)
	if _, err := os.Stat(path); err != nil {
		failf(aio.stderr, "no database at %s: %v", path, err)
		return nil
	}
	db, err := store.Open(ctx, path)
	if err != nil {
		failf(aio.stderr, "%s", storeError(err))
		return nil
	}
	pm, err := migrateStore(ctx, db, "cli")
	if err != nil {
		_ = db.Close()
		failf(aio.stderr, "%s", storeError(err))
		return nil
	}
	printPreMigration(aio, pm)

	_, _ = fmt.Fprintf(aio.stderr, "Database: %s\n", dbPath(dataDir))
	return db
}

// resetBanner carries the one-time password on stdout, the only place it
// is ever written.
const resetBanner = `Password of %q reset. All of their sessions have ended.
One-time password (shown only now):

    %s

Log in with it; Lumarack then asks for a new password before anything else.
`

// noVaultSetup stands in for the vault when a command never runs setup.
func noVaultSetup(context.Context, []byte) error {
	return errors.New("vault setup is not available in this command")
}

// storeError describes a database error, with a hint for a busy database.
func storeError(err error) string {
	if store.IsBusy(err) {
		return "the database is busy (another process holds a write lock); try again: " + err.Error()
	}
	return err.Error()
}

// refuseWidePermissions fails when other local users can access the data
// directory or the database, which the server only warns about.
func refuseWidePermissions(dataDir string) error {
	wide := widePermissions(dataDir)
	if len(wide) == 0 {
		return nil
	}
	return fmt.Errorf("%s is accessible to other users (mode %04o); restrict it to the server's user (chmod go-rwx) and try again",
		wide[0].path, wide[0].perm)
}

// ttyConsole reads from the process's standard input.
type ttyConsole struct {
	in     *os.File
	prompt io.Writer
}

func (c ttyConsole) fd() int {
	return int(c.in.Fd()) // #nosec G115 -- a file descriptor fits in int
}

func (c ttyConsole) IsTerminal() bool { return term.IsTerminal(c.fd()) }

func (c ttyConsole) ReadLine(prompt string) (string, error) {
	_, _ = io.WriteString(c.prompt, prompt)
	var line []byte
	buf := make([]byte, 1)
	for len(line) <= maxUsernameInput {
		n, err := c.in.Read(buf)
		if n == 1 {
			if buf[0] == '\n' {
				return strings.TrimSpace(string(line)), nil
			}
			line = append(line, buf[0])
			continue
		}
		if err != nil {
			return "", err
		}
	}
	return "", errors.New("input is too long")
}

// ReadSecret reads without echo. A Ctrl+C or stop at the prompt restores
// the terminal before the process exits, so echo is not left off on shells
// that do not reset it (T1.6b follow-up).
func (c ttyConsole) ReadSecret(prompt string) ([]byte, error) {
	_, _ = io.WriteString(c.prompt, prompt)
	fd := c.fd()
	state, err := term.GetState(fd)
	if err != nil {
		return nil, fmt.Errorf("reading terminal state: %w", err)
	}
	sigs := make(chan os.Signal, 1)
	signal.Notify(sigs, promptSignals()...)
	defer signal.Stop(sigs)
	b, err := readRestoring(sigs, func() ([]byte, error) { return term.ReadPassword(fd) },
		func() { _ = term.Restore(fd, state) }, os.Exit)
	_, _ = io.WriteString(c.prompt, "\n")
	return b, err
}

// exitInterrupted is the exit status after a signal at a prompt (128 +
// SIGINT, as shells report it).
const exitInterrupted = 130

// readRestoring runs read; a signal on sigs while it runs restores the
// terminal and exits with exitInterrupted.
func readRestoring(sigs <-chan os.Signal, read func() ([]byte, error), restore func(), exit func(int)) ([]byte, error) {
	done, finished := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(finished)
		select {
		case <-sigs:
			restore()
			exit(exitInterrupted)
		case <-done:
		}
	}()
	b, err := read()
	close(done)
	// After this, a late signal finds nobody restoring a terminal that
	// ReadPassword restored itself.
	<-finished
	return b, err
}
