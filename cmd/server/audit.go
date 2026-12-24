package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/store"
)

// auditHeadInterval is how often the server checks the audit head and logs
// it if it changed (T17).
const auditHeadInterval = time.Hour

// headPublisher logs the latest audit chain head, so that a copy exists
// outside the database. The log line feeds `lumarack audit verify --anchor`.
type headPublisher struct {
	log    *audit.Log
	logger *slog.Logger
	last   audit.Head
	logged bool
}

// publish logs the head the first time and whenever it changed since.
func (p *headPublisher) publish(ctx context.Context) {
	h, err := p.log.Head(ctx)
	if err != nil {
		if ctx.Err() == nil {
			p.logger.Warn("reading audit chain head", "err", err)
		}
		return
	}
	if p.logged && h == p.last {
		return
	}
	p.logger.Info("audit chain head", "seq", h.Seq, "hash", h.Hash, "anchor", h.String())
	p.last, p.logged = h, true
}

// publishAuditHead publishes the head now and then every interval until ctx
// is cancelled.
func publishAuditHead(ctx context.Context, p *headPublisher, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		p.publish(ctx)
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

const auditUsage = `usage: lumarack audit verify [--data-dir DIR] [--anchor SEQ:HASH]...
       lumarack audit verify-export [--partial] [--anchor SEQ:HASH]... FILE

Checks the audit log's hash chain. --anchor takes an "audit chain head"
anchor from an earlier server log line and checks it is still in the chain,
which detects truncation below it. verify-export checks a JSON-lines audit
export (audit_export.file) the same way, from its first line on; repeated
lines from at-least-once delivery must be identical. --partial is for a file
downloaded from the audit page, which holds one workspace or a filter's
events: it checks each event and counts the ones left out in between.

Exit status: 0 intact, 1 broken, 2 usage error or the database or file
could not be read.
`

// Exit codes of `lumarack audit verify`.
const (
	exitOK     = 0
	exitBroken = 1
	exitUsage  = 2
)

// auditCommand runs `lumarack audit <args>` and returns the exit code.
func auditCommand(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 && args[0] == "verify-export" {
		return verifyExportCommand(args[1:], stdout, stderr)
	}
	if len(args) == 0 || args[0] != "verify" {
		_, _ = io.WriteString(stderr, auditUsage)
		return exitUsage
	}
	fs := flag.NewFlagSet("lumarack audit verify", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = io.WriteString(stderr, auditUsage) }
	dataDir := fs.String("data-dir", "./data", "directory holding the database")
	var anchors anchorList
	fs.Var(&anchors, "anchor", "SEQ:HASH from an earlier \"audit chain head\" log line (repeatable)")
	if err := fs.Parse(args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() > 0 {
		_, _ = fmt.Fprintf(stderr, "unexpected arguments: %v\n", fs.Args())
		return exitUsage
	}

	path := filepath.Join(*dataDir, dbFileName)
	if _, err := os.Stat(path); err != nil {
		_, _ = fmt.Fprintf(stderr, "no database at %s: %v\n", path, err)
		return exitUsage
	}
	db, err := store.Open(ctx, path)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return exitUsage
	}
	defer func() { _ = db.Close() }()

	rep, err := audit.New(db.DB).Verify(ctx, anchors...)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return exitUsage
	}
	if !rep.OK() {
		_, _ = fmt.Fprintf(stdout, "audit chain BROKEN at seq %d: %s\nlast intact event: %s (%d events checked)\n",
			rep.BrokenAt, rep.Reason, rep.Head, rep.Events)
		return exitBroken
	}
	_, _ = fmt.Fprintf(stdout, "audit chain ok: %d events, head %s\n", rep.Events, rep.Head)
	return exitOK
}

var hashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

// anchorList collects --anchor values.
type anchorList []audit.Head

func (a *anchorList) String() string {
	parts := make([]string, len(*a))
	for i, h := range *a {
		parts[i] = h.String()
	}
	return strings.Join(parts, ",")
}

func (a *anchorList) Set(v string) error {
	seqText, hash, ok := strings.Cut(v, ":")
	seq, err := strconv.ParseInt(seqText, 10, 64)
	if !ok || err != nil || seq < 1 || !hashPattern.MatchString(hash) {
		return fmt.Errorf("want SEQ:HASH with SEQ >= 1 and a 64-character lowercase hex hash")
	}
	for _, h := range *a {
		if h.Seq == seq && h.Hash != hash {
			return fmt.Errorf("seq %d is already anchored to a different hash", seq)
		}
	}
	*a = append(*a, audit.Head{Seq: seq, Hash: hash})
	return nil
}

// verifyExportCommand runs `lumarack audit verify-export [--anchor]... FILE`.
func verifyExportCommand(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("lumarack audit verify-export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { _, _ = io.WriteString(stderr, auditUsage) }
	var anchors anchorList
	fs.Var(&anchors, "anchor", "SEQ:HASH from an earlier \"audit chain head\" log line (repeatable)")
	partial := fs.Bool("partial", false, "the file leaves events out, as one from the audit page does")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if fs.NArg() != 1 {
		_, _ = io.WriteString(stderr, auditUsage)
		return exitUsage
	}
	f, err := os.Open(fs.Arg(0)) // #nosec G304 -- the operator names the file
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return exitUsage
	}
	defer func() { _ = f.Close() }()
	verify := audit.VerifyExport
	if *partial {
		verify = audit.VerifyPartialExport
	}
	rep, err := verify(f, anchors...)
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return exitUsage
	}
	if !rep.OK() {
		_, _ = fmt.Fprintf(stdout, "audit export BROKEN at seq %d: %s\nlast intact event: %s (%d events checked)\n",
			rep.BrokenAt, rep.Reason, rep.Head, rep.Events)
		return exitBroken
	}
	_, _ = fmt.Fprintf(stdout, "audit export ok: %d events, head %s\n", rep.Events, rep.Head)
	if *partial {
		_, _ = fmt.Fprintf(stdout, "events between them that are not in the file: %d\n", rep.Missing)
		for _, a := range rep.Unseen {
			_, _ = fmt.Fprintf(stdout, "anchor not checked, its event is not in the file: %s\n", a)
		}
	}
	return exitOK
}
