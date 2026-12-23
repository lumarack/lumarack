package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"

	"github.com/lumarack/lumarack/internal/capture"
)

const captureUsage = `usage: lumarack capture RECORDING.har RESULT.txt

Turns a browser's recording of a management controller's panel into a text
that says how the panel works, without the values of the recording:
passwords, tokens, cookies, addresses and serial numbers. It runs on this
computer only and sends nothing. The recording is not changed, and RESULT
must be a new file. docs/CAPTURE.md has the steps.

It can miss something. Read RESULT before you give it to anybody, and never
share the recording itself.

Exit status: 0 done, 2 usage error or a file could not be read or written.
`

// captureCommand runs `lumarack capture <args>` and returns the exit code
// (R0.13, T174).
func captureCommand(args []string, stdout, stderr io.Writer) int {
	if len(args) != 2 || args[0] == "" || args[1] == "" || args[0][0] == '-' || args[1][0] == '-' {
		_, _ = fmt.Fprint(stderr, captureUsage)
		return exitUsage
	}
	fail := func(what string, err error) int {
		_, _ = fmt.Fprintf(stderr, "%s: %v\n", what, err)
		return exitUsage
	}
	in, err := readRecording(args[0])
	if err != nil {
		return fail("reading the recording", err)
	}
	out, rep, err := capture.Scrub(in)
	clear(in)
	if err != nil {
		return fail("reading the recording", err)
	}
	if err := writeNew(args[1], out); err != nil {
		return fail("writing the result", err)
	}
	_, _ = fmt.Fprintf(stdout, "Wrote %s from %d requests.\n\nLeft out or replaced by their kind:\n", args[1], rep.Requests)
	kinds := make([]string, 0, len(rep.Removed))
	for k := range rep.Removed {
		kinds = append(kinds, k)
	}
	slices.Sort(kinds)
	for _, k := range kinds {
		_, _ = fmt.Fprintf(stdout, "  %6d  %s\n", rep.Removed[k], k)
	}
	_, _ = fmt.Fprintf(stdout, "  %6d  addresses of devices\n", rep.Hosts)
	if rep.Caught > 0 {
		_, _ = fmt.Fprintf(stdout, "\n%d more values were found only in a last look at the result and removed. Look at it closely.\n", rep.Caught)
	}
	_, _ = fmt.Fprint(stdout, "\nThis can miss something, such as a name that looks like a part of the panel.\n"+
		"Read the whole result before you share it. Then delete the recording: it still\nholds everything.\n")
	return exitOK
}

func readRecording(path string) ([]byte, error) {
	f, err := os.Open(path) // #nosec G304 G703 -- the user names the file
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	if fi, err := f.Stat(); err != nil {
		return nil, err
	} else if !fi.Mode().IsRegular() {
		return nil, errors.New("not a file")
	}
	b, err := io.ReadAll(io.LimitReader(f, capture.MaxFile+1))
	if err == nil && len(b) > capture.MaxFile {
		err = capture.ErrTooLarge
	}
	return b, err
}

// writeNew writes b to a file that does not exist yet.
func writeNew(path string, b []byte) error {
	f, err := os.OpenFile(filepath.Clean(path), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G703 -- the user names the file
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	return errors.Join(err, f.Close())
}
