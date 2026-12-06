package auditexport

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"

	"github.com/lumarack/lumarack/internal/core/audit"
)

// encodeLines encodes the batch as JSON lines.
func encodeLines(recs []audit.Record) ([]byte, error) {
	var b bytes.Buffer
	for _, r := range recs {
		line, err := r.JSONLine()
		if err != nil {
			return nil, err
		}
		b.Write(line)
	}
	return b.Bytes(), nil
}

// FileSink appends JSON lines to a file. Each batch opens, appends, syncs
// and closes the file, so a rotation that moves the file away and expects
// a new one needs no signal (T7.1 Decision 8).
type FileSink struct {
	path string
}

// NewFileSink returns a sink appending to path.
func NewFileSink(path string) *FileSink { return &FileSink{path: path} }

// Kind implements Sink.
func (*FileSink) Kind() string { return "file" }

// Destination implements Sink.
func (f *FileSink) Destination() string { return f.path }

// Close implements Sink.
func (*FileSink) Close() error { return nil }

// ErrUnsafeFile means the export file is not a regular file, or other
// users can write it.
var ErrUnsafeFile = errors.New("unsafe audit export file")

// Write implements Sink. A failed write truncates the file back to its
// size before the batch, so no half line stays behind.
func (f *FileSink) Write(_ context.Context, recs []audit.Record) error {
	data, err := encodeLines(recs)
	if err != nil {
		return err
	}
	fh, err := os.OpenFile(f.path, openFlags, 0o600) // #nosec G304 -- the operator configures the path
	if err != nil {
		return fmt.Errorf("opening audit export file: %w", err)
	}
	defer func() { _ = fh.Close() }()
	info, err := fh.Stat()
	if err != nil {
		return fmt.Errorf("reading audit export file: %w", err)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnsafeFile, f.path)
	}
	if perm := info.Mode().Perm(); runtime.GOOS != "windows" && perm&0o022 != 0 {
		return fmt.Errorf("%w: %s is writable by other users (mode %04o); restrict it with: chmod go-w %s",
			ErrUnsafeFile, f.path, perm, f.path)
	}
	if err := checkPlace(f.path, info); err != nil {
		return err
	}
	size := info.Size()
	if _, err := fh.Write(data); err != nil {
		_ = fh.Truncate(size)
		return fmt.Errorf("writing audit export file: %w", err)
	}
	if err := fh.Sync(); err != nil {
		_ = fh.Truncate(size)
		return fmt.Errorf("syncing audit export file: %w", err)
	}
	if err := fh.Close(); err != nil {
		return fmt.Errorf("closing audit export file: %w", err)
	}
	return nil
}

// StreamSink writes JSON lines to a stream such as stdout.
type StreamSink struct {
	mu sync.Mutex
	w  io.Writer
}

// NewStreamSink returns a sink writing to w.
func NewStreamSink(w io.Writer) *StreamSink { return &StreamSink{w: w} }

// Kind implements Sink.
func (*StreamSink) Kind() string { return "stdout" }

// Destination implements Sink.
func (*StreamSink) Destination() string { return "-" }

// Close implements Sink.
func (*StreamSink) Close() error { return nil }

// Write implements Sink.
func (s *StreamSink) Write(_ context.Context, recs []audit.Record) error {
	data, err := encodeLines(recs)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.w.Write(data); err != nil {
		return fmt.Errorf("writing audit export stream: %w", err)
	}
	return nil
}
