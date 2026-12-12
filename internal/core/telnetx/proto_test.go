package telnetx

import (
	"bytes"
	"errors"
	"io"
	"sync"
	"testing"
)

// script is a fake device connection: reads return the chunks in order,
// then EOF; writes are recorded.
type script struct {
	mu     sync.Mutex
	chunks [][]byte
	wrote  bytes.Buffer
	closed bool
}

func (s *script) Read(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.chunks) == 0 {
		return 0, io.EOF
	}
	n := copy(p, s.chunks[0])
	if n < len(s.chunks[0]) {
		s.chunks[0] = s.chunks[0][n:]
	} else {
		s.chunks = s.chunks[1:]
	}
	return n, nil
}

func (s *script) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return 0, io.ErrClosedPipe
	}
	return s.wrote.Write(p)
}

func (s *script) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	return nil
}

// sent returns what was written since the last call.
func (s *script) sent() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	b := bytes.Clone(s.wrote.Bytes())
	s.wrote.Reset()
	return b
}

var offer = []byte{cmdIAC, cmdDO, optSGA, cmdIAC, cmdDO, optECHO, cmdIAC, cmdWILL, optNAWS, cmdIAC, cmdWILL, optTTYPE}

func newScript(t *testing.T, size Size, chunks ...[]byte) (*Conn, *script) {
	t.Helper()
	s := &script{chunks: chunks}
	c, err := NewConn(s, size)
	if err != nil {
		t.Fatal(err)
	}
	if got := s.sent(); !bytes.Equal(got, offer) {
		t.Fatalf("offer % x", got)
	}
	return c, s
}

// readAll reads until EOF with a small buffer, to cross chunk edges.
func readAll(t *testing.T, c *Conn, bufSize int) []byte {
	t.Helper()
	var out []byte
	buf := make([]byte, bufSize)
	for {
		n, err := c.Read(buf)
		out = append(out, buf[:n]...)
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
	}
}

func cat(parts ...[]byte) []byte { return bytes.Join(parts, nil) }

func TestProtocol(t *testing.T) {
	t.Parallel()
	nawsSize := []byte{cmdIAC, cmdSB, optNAWS, 0, 80, 0, 24, cmdIAC, cmdSE}
	ttypeIs := cat([]byte{cmdIAC, cmdSB, optTTYPE, ttypeIS}, []byte(TerminalType), []byte{cmdIAC, cmdSE})
	for _, tc := range []struct {
		name    string
		in      [][]byte
		out     string
		replies []byte
	}{
		{"plain text", [][]byte{[]byte("login: ")}, "login: ", nil},
		{"escaped IAC", [][]byte{{'a', cmdIAC, cmdIAC, 'b'}}, "a\xffb", nil},
		{"IAC split across reads", [][]byte{{'a', cmdIAC}, {cmdIAC, 'b'}}, "a\xffb", nil},
		{"CR NUL becomes CR", [][]byte{{'a', '\r', 0, 'b'}}, "a\rb", nil},
		{"CR NUL split", [][]byte{{'a', '\r'}, {0, 'b'}}, "a\rb", nil},
		{"CR LF kept", [][]byte{[]byte("a\r\nb")}, "a\r\nb", nil},
		{"CR CR NUL", [][]byte{{'\r', '\r', 0}}, "\r\r", nil},
		{"NUL outside CR kept", [][]byte{{'a', 0, 'b'}}, "a\x00b", nil},
		{"commands ignored", [][]byte{{'a', cmdIAC, 241, cmdIAC, 249, cmdIAC, 246, 'b'}}, "ab", nil},
		{"accepted offers need no answer", [][]byte{{cmdIAC, cmdWILL, optECHO, cmdIAC, cmdWILL, optSGA}}, "", nil},
		{"NAWS accepted sends size", [][]byte{{cmdIAC, cmdDO, optNAWS}}, "", nawsSize},
		{"verb split across reads", [][]byte{{cmdIAC}, {cmdDO}, {optNAWS, 'x'}}, "x", nawsSize},
		{"repeated request ignored", [][]byte{{cmdIAC, cmdDO, optNAWS, cmdIAC, cmdDO, optNAWS}}, "", nawsSize},
		{"other option refused once", [][]byte{{cmdIAC, cmdWILL, 0, cmdIAC, cmdWILL, 0, cmdIAC, cmdDO, 39, cmdIAC, cmdDO, 39}},
			"", []byte{cmdIAC, cmdDONT, 0, cmdIAC, cmdWONT, 39}},
		{"no local echo", [][]byte{{cmdIAC, cmdDO, optECHO}}, "", []byte{cmdIAC, cmdWONT, optECHO}},
		{"device echo accepted after a refusal", [][]byte{{cmdIAC, cmdWONT, optECHO, cmdIAC, cmdWILL, optECHO}}, "",
			[]byte{cmdIAC, cmdDO, optECHO}},
		{"no environment, authentication or encryption", [][]byte{{cmdIAC, cmdDO, 39, cmdIAC, cmdDO, 37, cmdIAC, cmdWILL, 38}},
			"", []byte{cmdIAC, cmdWONT, 39, cmdIAC, cmdWONT, 37, cmdIAC, cmdDONT, 38}},
		{"terminal type sent", [][]byte{{cmdIAC, cmdDO, optTTYPE, cmdIAC, cmdSB, optTTYPE, ttypeSEND, cmdIAC, cmdSE}}, "", ttypeIs},
		{"terminal type not sent before agreement", [][]byte{{cmdIAC, cmdDONT, optTTYPE, cmdIAC, cmdSB, optTTYPE, ttypeSEND, cmdIAC, cmdSE, 'z'}},
			"z", nil},
		{"unknown subnegotiation dropped", [][]byte{{'a', cmdIAC, cmdSB, 39, 1, 2, cmdIAC, cmdIAC, cmdIAC, cmdSE, 'b'}}, "ab", nil},
		{"oversized subnegotiation dropped", [][]byte{cat([]byte{cmdIAC, cmdSB, optTTYPE}, bytes.Repeat([]byte{ttypeSEND}, 1000),
			[]byte{cmdIAC, cmdSE, 'b'})}, "b", nil},
		{"command ends unfinished subnegotiation", [][]byte{{cmdIAC, cmdSB, 39, 1, cmdIAC, cmdDO, optECHO, 'b'}}, "b",
			[]byte{cmdIAC, cmdWONT, optECHO}},
		{"subnegotiation split", [][]byte{{cmdIAC, cmdDO, optTTYPE, cmdIAC, cmdSB}, {optTTYPE, ttypeSEND, cmdIAC}, {cmdSE}}, "", ttypeIs},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			for _, bufSize := range []int{1, 3, 4096} {
				in := make([][]byte, len(tc.in))
				for i, c := range tc.in {
					in[i] = bytes.Clone(c)
				}
				c, s := newScript(t, Size{Cols: 80, Rows: 24}, in...)
				out := readAll(t, c, bufSize)
				if string(out) != tc.out {
					t.Errorf("buf %d: out %q, want %q", bufSize, out, tc.out)
				}
				if got := s.sent(); !bytes.Equal(got, tc.replies) {
					t.Errorf("buf %d: replies % x, want % x", bufSize, got, tc.replies)
				}
			}
		})
	}
}

// A device that flips options forever, or asks for the terminal type
// forever, gets a bounded number of answers.
func TestNegotiationStormBounded(t *testing.T) {
	t.Parallel()
	var storm []byte
	for range 10000 {
		storm = append(storm, cmdIAC, cmdWILL, optSGA, cmdIAC, cmdWONT, optSGA, cmdIAC, cmdDO, optNAWS,
			cmdIAC, cmdDONT, optNAWS, cmdIAC, cmdWILL, 99, cmdIAC, cmdDO, optTTYPE,
			cmdIAC, cmdSB, optTTYPE, ttypeSEND, cmdIAC, cmdSE)
	}
	c, s := newScript(t, Size{Cols: 80, Rows: 24}, storm)
	if out := readAll(t, c, ChunkSize); len(out) != 0 {
		t.Fatalf("output %d bytes", len(out))
	}
	if n := len(s.sent()); n > 200 {
		t.Fatalf("answered a storm with %d bytes", n)
	}
}

// Typed input doubles IAC and sends a lone CR as CR NUL; NAWS goes out on
// resize only once the device accepted it, with 255 escaped and sizes
// clamped.
func TestWriteAndResize(t *testing.T) {
	t.Parallel()
	c, s := newScript(t, Size{Cols: 80, Rows: 24})
	if err := c.Resize(Size{Cols: 100, Rows: 30}); err != nil || len(s.sent()) != 0 {
		t.Fatalf("resize before NAWS: %v", err)
	}
	if n, err := c.Write([]byte{'a', cmdIAC, '\r', '\r', '\n', 'b', '\r'}); n != 7 || err != nil {
		t.Fatalf("write %d, %v", n, err)
	}
	if got, want := s.sent(), []byte{'a', cmdIAC, cmdIAC, '\r', 0, '\r', '\n', 'b', '\r', 0}; !bytes.Equal(got, want) {
		t.Fatalf("sent % x, want % x", got, want)
	}
	s.chunks = [][]byte{{cmdIAC, cmdDO, optNAWS}}
	readAll(t, c, 16)
	if got, want := s.sent(), []byte{cmdIAC, cmdSB, optNAWS, 0, 100, 0, 30, cmdIAC, cmdSE}; !bytes.Equal(got, want) {
		t.Fatalf("naws % x", got)
	}
	if err := c.Resize(Size{Cols: 255, Rows: 99999}); err != nil {
		t.Fatal(err)
	}
	if got, want := s.sent(), []byte{cmdIAC, cmdSB, optNAWS, 0, 255, 255, 3, 232, cmdIAC, cmdSE}; !bytes.Equal(got, want) {
		t.Fatalf("naws % x, want % x", got, want)
	}
	if err := c.Resize(Size{Cols: -5, Rows: 0}); err != nil {
		t.Fatal(err)
	}
	if got, want := s.sent(), []byte{cmdIAC, cmdSB, optNAWS, 0, 1, 0, 1, cmdIAC, cmdSE}; !bytes.Equal(got, want) {
		t.Fatalf("naws % x", got)
	}
	if in, _ := c.Counts(); in != 7 {
		t.Fatalf("in %d", in)
	}
	_ = c.Close()
	if _, err := c.Write([]byte("x")); !errors.Is(err, ErrClosed) {
		t.Fatalf("write after close: %v", err)
	}
}

// FuzzConn feeds arbitrary device bytes, split at arbitrary points: it
// must not panic, must return no more data than it read, must keep its
// subnegotiation buffer bounded, and must answer with a bounded number of
// bytes however long the input (T9.7 Decision 5).
func FuzzConn(f *testing.F) {
	f.Add([]byte{cmdIAC, cmdDO, optNAWS, cmdIAC, cmdSB, optTTYPE, ttypeSEND, cmdIAC, cmdSE}, uint8(3))
	f.Add([]byte{cmdIAC, cmdIAC, '\r', 0, '\r', '\n'}, uint8(1))
	f.Add(cat([]byte{cmdIAC, cmdSB}, bytes.Repeat([]byte{cmdIAC, cmdIAC}, 300)), uint8(7))
	f.Add([]byte{cmdIAC, cmdSB, 1, cmdIAC, cmdWILL, 1, cmdIAC, cmdWONT, 1, cmdIAC, cmdWILL, 1}, uint8(2))
	f.Fuzz(func(t *testing.T, data []byte, split uint8) {
		step := int(split)%64 + 1
		var chunks [][]byte
		for i := 0; i < len(data); i += step {
			chunks = append(chunks, bytes.Clone(data[i:min(i+step, len(data))]))
		}
		s := &script{chunks: chunks}
		c, err := NewConn(s, Size{Cols: 80, Rows: 24})
		if err != nil {
			t.Fatal(err)
		}
		s.sent()
		var out []byte
		buf := make([]byte, 1+int(split)%17)
		for {
			n, err := c.Read(buf)
			out = append(out, buf[:n]...)
			if cap(c.sb) > 2*MaxSubneg+16 {
				t.Fatalf("subnegotiation buffer grew to %d", cap(c.sb))
			}
			if err != nil {
				break
			}
		}
		if len(out) > len(data) {
			t.Fatalf("returned %d bytes from %d", len(out), len(data))
		}
		// Each option side answers at most 1 refusal and maxToggles changes,
		// NAWS adds a size per change, and the terminal type is bounded.
		const bound = 256*2*(1+maxToggles)*3 + maxToggles*14 + maxTTYPEReplies*(6+len(TerminalType))
		if n := len(s.sent()); n > bound {
			t.Fatalf("answered with %d bytes", n)
		}
	})
}
