package vault

import (
	"bufio"
	"context"
	"crypto/cipher"
	"crypto/rand"
	"database/sql"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// Sealed stream (T8.D3 Decision 4), for data written while it is produced,
// such as a terminal recording:
//
//	magic   "LUMARACK-STREAM1"                                    16 bytes
//	frames  len uint32 big-endian ‖ GCM(key, nonce = 11-byte counter ‖
//	        final flag, aad)
//
// It is the encrypted backup's STREAM construction (AES-256-GCM, counter
// nonce, final-chunk flag) with length-prefixed frames, because a live
// stream flushes chunks of any size. The key is fresh and random per
// stream (NewBoundKeyTx), so a counter nonce never repeats under it. aad
// names the stream's owner, so frames of another stream, reordered or
// dropped frames, and a missing end all fail to open. No primitive is
// added: the frames use newGCM and chunkNonce.

const (
	streamMagic = "LUMARACK-STREAM1"
	// MaxStreamFrame is the largest plaintext of one frame.
	MaxStreamFrame = 1 << 20
	streamTagSize  = 16
	streamLenSize  = 4
)

// Stream errors. Their texts are constant and carry no detail.
var (
	// ErrStreamUnreadable is any authentication or format failure.
	ErrStreamUnreadable = errors.New("sealed stream failed its integrity check")
	// ErrStreamTooLarge means the plaintext exceeds the caller's bound.
	ErrStreamTooLarge = errors.New("sealed stream is larger than allowed")
	// ErrStreamClosed means a frame was written after Finish.
	ErrStreamClosed = errors.New("sealed stream is finished")
)

// NewBoundKeyTx makes a random 256-bit key, stores it inside tx as a
// secret bound to binding (see PutBoundSecretTx), and returns its ID and
// the key. The caller clears the key after use and reads it back with
// BoundSecret. It needs the vault unsealed.
func (s *Service) NewBoundKeyTx(ctx context.Context, tx *sql.Tx, binding []byte) (string, []byte, error) {
	key := make([]byte, keySize)
	_, _ = rand.Read(key) // never fails; see crypto/rand
	id, err := s.PutBoundSecretTx(ctx, tx, binding, key)
	if err != nil {
		zero(key)
		return "", nil, err
	}
	return id, key, nil
}

// SealedStream writes a sealed stream. It is not safe for concurrent use.
type SealedStream struct {
	w       io.Writer
	gcm     cipher.AEAD
	aad     []byte
	counter uint64
	done    bool
	out     []byte
}

// NewSealedStream writes the stream's magic to w and returns a writer of
// frames under key (32 bytes) with associated data aad. The caller may
// clear key once it returns.
func NewSealedStream(w io.Writer, key, aad []byte) (*SealedStream, error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, err
	}
	if _, err := io.WriteString(w, streamMagic); err != nil {
		return nil, fmt.Errorf("writing sealed stream: %w", err)
	}
	return &SealedStream{w: w, gcm: gcm, aad: append([]byte(nil), aad...)}, nil
}

// Write seals p as one frame that is not the last. An empty p writes
// nothing.
func (s *SealedStream) Write(p []byte) error {
	if len(p) == 0 {
		return nil
	}
	return s.frame(p, false)
}

// Finish seals p, which may be empty, as the final frame. Nothing can be
// written after it.
func (s *SealedStream) Finish(p []byte) error { return s.frame(p, true) }

func (s *SealedStream) frame(p []byte, last bool) error {
	switch {
	case s.done:
		return ErrStreamClosed
	case len(p) > MaxStreamFrame:
		return ErrStreamTooLarge
	}
	s.out = binary.BigEndian.AppendUint32(s.out[:0], uint32(len(p)+streamTagSize)) // #nosec G115 -- at most MaxStreamFrame+16
	s.out = s.gcm.Seal(s.out, chunkNonce(s.counter, last), p, s.aad)
	if _, err := s.w.Write(s.out); err != nil {
		return fmt.Errorf("writing sealed stream: %w", err)
	}
	s.counter++
	s.done = last
	return nil
}

// OpenStream reads a sealed stream from r, authenticates every frame under
// key and aad, and returns the plaintext. finished reports whether the
// final frame was there: a stream cut short (a crash, or truncation)
// returns the frames before the cut with finished false, and a partial
// frame at the end is ignored; callers that need the whole stream refuse
// that. Anything else that fails is ErrStreamUnreadable, and a plaintext
// over maxPlain is ErrStreamTooLarge.
func OpenStream(r io.Reader, key, aad []byte, maxPlain int) (plain []byte, finished bool, err error) {
	gcm, err := newGCM(key)
	if err != nil {
		return nil, false, err
	}
	src := bufio.NewReaderSize(r, 64<<10)
	magic := make([]byte, len(streamMagic))
	if _, err := io.ReadFull(src, magic); err != nil || string(magic) != streamMagic {
		return nil, false, ErrStreamUnreadable
	}
	lenBuf := make([]byte, streamLenSize)
	frame := make([]byte, 0, 64<<10)
	for counter := uint64(0); ; counter++ {
		if _, err := io.ReadFull(src, lenBuf); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return plain, false, nil
			}
			return nil, false, fmt.Errorf("reading sealed stream: %w", err)
		}
		n := binary.BigEndian.Uint32(lenBuf)
		if n < streamTagSize || n > MaxStreamFrame+streamTagSize {
			return nil, false, ErrStreamUnreadable
		}
		if cap(frame) < int(n) {
			frame = make([]byte, n)
		}
		frame = frame[:n]
		if _, err := io.ReadFull(src, frame); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return plain, false, nil // a frame cut short
			}
			return nil, false, fmt.Errorf("reading sealed stream: %w", err)
		}
		if len(plain)+int(n)-streamTagSize > maxPlain {
			return nil, false, ErrStreamTooLarge
		}
		last := false
		out, err := gcm.Open(plain, chunkNonce(counter, false), frame, aad)
		if err != nil {
			if out, err = gcm.Open(plain, chunkNonce(counter, true), frame, aad); err != nil {
				return nil, false, ErrStreamUnreadable
			}
			last = true
		}
		plain = out
		if last {
			if _, err := src.Peek(1); !errors.Is(err, io.EOF) {
				return nil, false, ErrStreamUnreadable // bytes after the end
			}
			return plain, true, nil
		}
	}
}
