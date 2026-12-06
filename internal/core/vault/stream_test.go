package vault

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"
)

var streamKey = bytes.Repeat([]byte{7}, keySize)

// sealFrames writes frames, the last one through Finish unless unfinished.
func sealFrames(t *testing.T, key, aad []byte, unfinished bool, frames ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	s, err := NewSealedStream(&buf, key, aad)
	if err != nil {
		t.Fatal(err)
	}
	for i, f := range frames {
		if i == len(frames)-1 && !unfinished {
			if err := s.Finish([]byte(f)); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err := s.Write([]byte(f)); err != nil {
			t.Fatal(err)
		}
	}
	return buf.Bytes()
}

// frameOffsets returns where each frame starts.
func frameOffsets(b []byte) []int {
	var out []int
	for at := len(streamMagic); at+streamLenSize <= len(b); {
		out = append(out, at)
		at += streamLenSize + int(binary.BigEndian.Uint32(b[at:]))
	}
	return out
}

// TestSealedStream: a sealed stream round-trips, hides its plaintext, and
// refuses every change: an edited byte, another aad or key, reordered
// frames, a frame from another stream, bytes after the end, and frames
// beyond the bound. A stream cut short opens as unfinished (T8.D3).
func TestSealedStream(t *testing.T) {
	t.Parallel()
	aad := []byte("recording/ws/a")
	whole := sealFrames(t, streamKey, aad, false, "MARKER-one ", "two ", "three")
	plain, finished, err := OpenStream(bytes.NewReader(whole), streamKey, aad, 1<<20)
	if err != nil || !finished || string(plain) != "MARKER-one two three" {
		t.Fatalf("OpenStream = %q, %v, %v", plain, finished, err)
	}
	if bytes.Contains(whole, []byte("MARKER")) {
		t.Error("the plaintext is visible in the sealed stream")
	}

	// An empty Finish closes a stream; Write after it is refused.
	var buf bytes.Buffer
	s, err := NewSealedStream(&buf, streamKey, aad)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Write(nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if err := s.Finish(nil); err != nil {
		t.Fatal(err)
	}
	if err := s.Write([]byte("y")); !errors.Is(err, ErrStreamClosed) {
		t.Errorf("Write after Finish = %v, want ErrStreamClosed", err)
	}
	if plain, finished, err := OpenStream(bytes.NewReader(buf.Bytes()), streamKey, aad, 10); err != nil || !finished || string(plain) != "x" {
		t.Errorf("empty final frame = %q, %v, %v", plain, finished, err)
	}
	s2, err := NewSealedStream(&bytes.Buffer{}, streamKey, aad)
	if err != nil {
		t.Fatal(err)
	}
	if err := s2.Write(make([]byte, MaxStreamFrame+1)); !errors.Is(err, ErrStreamTooLarge) {
		t.Errorf("oversized frame = %v, want ErrStreamTooLarge", err)
	}

	offs := frameOffsets(whole)
	if len(offs) != 3 {
		t.Fatalf("frames = %d, want 3", len(offs))
	}
	other := sealFrames(t, streamKey, []byte("recording/ws/b"), false, "MARKER-one ", "two ", "three")
	swapped := append(append(append([]byte{}, whole[:offs[1]]...), whole[offs[2]:]...), whole[offs[1]:offs[2]]...)
	foreign := append(append(append([]byte{}, whole[:offs[1]]...), other[offs[1]:offs[2]]...), whole[offs[2]:]...)
	edited := append([]byte{}, whole...)
	edited[offs[1]+streamLenSize+2] ^= 1
	badLen := append([]byte{}, whole...)
	binary.BigEndian.PutUint32(badLen[offs[0]:], MaxStreamFrame+streamTagSize+1)
	for name, c := range map[string]struct {
		b   []byte
		key []byte
		aad []byte
	}{
		"edited byte":     {edited, streamKey, aad},
		"other aad":       {whole, streamKey, []byte("recording/ws/b")},
		"other key":       {whole, bytes.Repeat([]byte{8}, keySize), aad},
		"reordered":       {swapped, streamKey, aad},
		"foreign frame":   {foreign, streamKey, aad},
		"after the end":   {append(append([]byte{}, whole...), 0, 0, 0, 0), streamKey, aad},
		"oversized frame": {badLen, streamKey, aad},
		"no magic":        {whole[1:], streamKey, aad},
	} {
		if _, _, err := OpenStream(bytes.NewReader(c.b), c.key, c.aad, 1<<20); !errors.Is(err, ErrStreamUnreadable) {
			t.Errorf("%s = %v, want ErrStreamUnreadable", name, err)
		}
	}
	if _, _, err := OpenStream(bytes.NewReader(whole), streamKey, aad, 5); !errors.Is(err, ErrStreamTooLarge) {
		t.Errorf("over the bound = %v, want ErrStreamTooLarge", err)
	}

	// Cut short: at a frame boundary, inside a frame, or never finished.
	for name, b := range map[string][]byte{
		"cut at frame":     whole[:offs[2]],
		"cut inside frame": whole[:offs[2]+7],
		"never finished":   sealFrames(t, streamKey, aad, true, "MARKER-one ", "two "),
	} {
		plain, finished, err := OpenStream(bytes.NewReader(b), streamKey, aad, 1<<20)
		if err != nil || finished || string(plain) != "MARKER-one two " {
			t.Errorf("%s = %q, %v, %v, want the first two frames unfinished", name, plain, finished, err)
		}
	}
	// A cut before the final frame cannot pass as finished by dropping
	// the frames after the cut.
	if _, finished, _ := OpenStream(bytes.NewReader(whole[:offs[1]]), streamKey, aad, 1<<20); finished {
		t.Error("a truncated stream opened as finished")
	}
}

// TestNewBoundKeyTx: the key is random, stored bound, and opens only with
// its binding.
func TestNewBoundKeyTx(t *testing.T) {
	t.Parallel()
	ctx := t.Context()
	s, db := newTestVault(t)
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.NewBoundKeyTx(ctx, tx, []byte("b")); !errors.Is(err, ErrSealed) {
		t.Errorf("sealed = %v, want ErrSealed", err)
	}
	_ = tx.Rollback()
	if err := s.Initialize(ctx, InitOptions{Key: key}); err != nil {
		t.Fatal(err)
	}
	tx, err = db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	id1, k1, err := s.NewBoundKeyTx(ctx, tx, []byte("recording/a"))
	if err != nil {
		t.Fatal(err)
	}
	_, k2, err := s.NewBoundKeyTx(ctx, tx, []byte("recording/b"))
	if err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(); err != nil {
		t.Fatal(err)
	}
	if len(k1) != keySize || bytes.Equal(k1, k2) {
		t.Fatalf("keys are not random 32-byte keys")
	}
	if got, err := s.BoundSecret(ctx, db, id1, []byte("recording/a")); err != nil || !bytes.Equal(got, k1) {
		t.Errorf("BoundSecret = %v, want the key", err)
	}
	if _, err := s.BoundSecret(ctx, db, id1, []byte("recording/b")); !errors.Is(err, ErrCorrupt) {
		t.Errorf("other binding = %v, want ErrCorrupt", err)
	}
}

// TestSealedStreamLargeFrames: frames above the reader's starting buffer
// and at the bound open (security review, T8.D3).
func TestSealedStreamLargeFrames(t *testing.T) {
	t.Parallel()
	aad := []byte("a")
	big := bytes.Repeat([]byte{0x1b, 'x'}, (64<<10+1)/2+1)
	most := bytes.Repeat([]byte{'y'}, MaxStreamFrame)
	b := sealFrames(t, streamKey, aad, false, string(big), "small", string(most))
	plain, finished, err := OpenStream(bytes.NewReader(b), streamKey, aad, 4<<20)
	if err != nil || !finished || len(plain) != len(big)+5+len(most) {
		t.Fatalf("OpenStream = %d bytes, %v, %v", len(plain), finished, err)
	}
}
