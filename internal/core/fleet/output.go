package fleet

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// cutMarker ends output that reached its bound (T9.3 Decision 5).
const cutMarker = "\n[lumarack: output cut here; the limit was reached]\n"

// frameSize is how much output is sealed as one frame.
const frameSize = 64 << 10

// Encryption of a run's data at rest (T9.3 Decision 6). No two streams
// share a key: each host's output is a T8.D3 STREAM under its own random
// key, a vault secret bound to the workspace, run and host (DEK-wrapped);
// its associated data names the same owner. The command and each host's
// head are vault secrets themselves (one-shot AES-GCM under the DEK with a
// random nonce), bound likewise. No primitive is added.

func commandBinding(workspaceID, runID string) []byte {
	return []byte("fleet-command\x00" + workspaceID + "\x00" + runID)
}

func outputKeyBinding(workspaceID, runID, hostID string) []byte {
	return []byte("fleet-output-key\x00" + workspaceID + "\x00" + runID + "\x00" + hostID)
}

func headBinding(workspaceID, runID, hostID string) []byte {
	return []byte("fleet-head\x00" + workspaceID + "\x00" + runID + "\x00" + hostID)
}

func outputAAD(workspaceID, runID, hostID string) []byte {
	return []byte("lumarack/fleet/output/v1\x00" + workspaceID + "\x00" + runID + "\x00" + hostID)
}

// runDir is a run's output directory; IDs are checked by validID.
func (s *Service) runDir(runID string) string { return filepath.Join(s.cfg.Dir, runID) }

// outputPath is one host's output file, by its position in the run.
func (s *Service) outputPath(runID string, seq int) string {
	return filepath.Join(s.runDir(runID), strconv.Itoa(seq)+fileSuffix)
}

// sink keeps one host's output: stdout and stderr interleaved as they
// arrive, at most the host bound and what is left of the run bound, then
// the cut marker. It seals frames to the host's file as it goes, so at most
// one frame of plaintext is in memory. Writes never fail, so the command
// is not ended by a full sink; writes after close are dropped.
type sink struct {
	mu        sync.Mutex
	file      *os.File
	stream    *vault.SealedStream
	pending   []byte
	head      []byte
	hash      hash.Hash
	kept      int64
	hostMax   int64
	runTotal  *atomic.Int64
	runMax    int64
	cut       bool
	closed    bool
	err       error
	headLimit int
}

// newSink creates the host's output file. With full set, nothing is kept
// but the cut marker (the disk is too full).
func newSink(path string, key, aad []byte, hostMax int64, runTotal *atomic.Int64, runMax int64, full bool) (*sink, error) {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- our own IDs under our directory
	if err != nil {
		return nil, fmt.Errorf("creating output file: %w", err)
	}
	st, err := vault.NewSealedStream(f, key, aad)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}
	k := &sink{file: f, stream: st, hash: sha256.New(), hostMax: hostMax, runTotal: runTotal, runMax: runMax,
		headLimit: HeadBytes}
	if full {
		k.cut = true
		k.add([]byte(cutMarker))
	}
	return k, nil
}

// Write keeps what fits of p and reports all of p written.
func (k *sink) Write(p []byte) (int, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed || k.cut || k.err != nil || len(p) == 0 {
		return len(p), nil
	}
	n := int64(len(p))
	if room := k.hostMax - k.kept; n > room {
		n = room
	}
	// Reserve from the run's bound; give back what does not fit.
	if after := k.runTotal.Add(n); after > k.runMax {
		over := min(after-k.runMax, n)
		k.runTotal.Add(-over)
		n -= over
	}
	k.add(p[:n])
	if n < int64(len(p)) {
		k.cut = true
		k.add([]byte(cutMarker))
	}
	return len(p), nil
}

// add appends b to the output; k.mu is held.
func (k *sink) add(b []byte) {
	if len(b) == 0 {
		return
	}
	k.kept += int64(len(b))
	k.hash.Write(b)
	if room := k.headLimit - len(k.head); room > 0 {
		k.head = append(k.head, b[:min(room, len(b))]...)
	}
	k.pending = append(k.pending, b...)
	if len(k.pending) >= frameSize {
		if err := k.stream.Write(k.pending); err != nil {
			k.err = err
		}
		clear(k.pending)
		k.pending = k.pending[:0]
	}
}

// sinkResult is what a closed sink kept.
type sinkResult struct {
	size      int64
	sha256    string
	truncated bool
	head      []byte
}

// close seals the final frame and closes the file. The head is returned
// for sealing into the row; the caller clears it.
func (k *sink) close() (sinkResult, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.closed {
		return sinkResult{}, errors.New("output closed twice")
	}
	k.closed = true
	err := k.err
	if err == nil {
		err = k.stream.Finish(k.pending)
	}
	clear(k.pending)
	k.pending = nil
	if serr := k.file.Sync(); err == nil {
		err = serr
	}
	if cerr := k.file.Close(); err == nil {
		err = cerr
	}
	res := sinkResult{size: k.kept, sha256: hex.EncodeToString(k.hash.Sum(nil)), truncated: k.cut, head: k.head}
	k.head = nil
	if err != nil {
		return res, fmt.Errorf("writing output: %w", err)
	}
	return res, nil
}
