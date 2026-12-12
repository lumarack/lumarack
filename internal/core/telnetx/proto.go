package telnetx

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// Telnet bytes (RFC 854) and the options Lumarack speaks.
const (
	cmdSE   = 240
	cmdSB   = 250
	cmdWILL = 251
	cmdWONT = 252
	cmdDO   = 253
	cmdDONT = 254
	cmdIAC  = 255

	optECHO  = 1  // RFC 857
	optSGA   = 3  // RFC 858
	optTTYPE = 24 // RFC 1091
	optNAWS  = 31 // RFC 1073

	ttypeIS   = 0
	ttypeSEND = 1
)

// Bounds on the protocol (T9.7 Decision 5).
const (
	// ChunkSize is the most raw bytes read from the device at once, and so
	// the largest output chunk.
	ChunkSize = 32 << 10
	// MaxSubneg is the longest subnegotiation kept; a longer one is
	// dropped whole.
	MaxSubneg = 256
	// maxToggles is how often one option may change state on each side;
	// after that, the device's requests for it are ignored, so that no
	// device can keep a negotiation going.
	maxToggles = 4
	// maxTTYPEReplies is how often the terminal type is sent.
	maxTTYPEReplies = 4
	// MaxDimension bounds a window size sent with NAWS.
	MaxDimension = 1000
)

// TerminalType is the only terminal type sent.
const TerminalType = "XTERM-256COLOR"

// ErrClosed is returned by Write and Resize after Close.
var ErrClosed = errors.New("the Telnet connection is closed")

// optState is one side of one option, after RFC 1143 without the queue
// bits: Lumarack never changes its mind while a request is pending.
type optState uint8

const (
	stNo optState = iota
	stYes
	stWantYes
)

type side struct {
	state   optState
	toggles uint8
	refused bool // a refusal was sent once
}

// parser states.
const (
	psData = iota
	psIAC
	psVerb   // after IAC WILL/WONT/DO/DONT
	psSB     // inside a subnegotiation
	psSBIAC  // IAC inside a subnegotiation
	psCR     // after a CR in data
	psSBDrop // inside an oversized subnegotiation
	psSBDropIAC
)

// Conn is the client side of a Telnet connection: Read returns the
// device's output with the protocol removed, Write sends typed input with
// IAC and CR escaped, and Resize reports the window size when the device
// accepted NAWS. It answers only ECHO and SUPPRESS-GO-AHEAD from the device
// and NAWS, TERMINAL-TYPE and SUPPRESS-GO-AHEAD for itself, and refuses
// every other option once. It never echoes and never sends anything the
// user did not type, other than negotiation. Read must be called from one
// goroutine; Write and Resize may be called from any.
type Conn struct {
	rw   io.ReadWriteCloser
	wmu  sync.Mutex // serializes writes: negotiation, input, resizes
	raw  []byte
	sb   []byte
	ps   int
	verb byte
	// him is the device's side of each option (WILL/WONT, answered with
	// DO/DONT); us is Lumarack's (DO/DONT, answered with WILL/WONT).
	him, us    [256]side
	ttypeSent  int
	cols, rows atomic.Uint32
	// nawsYes mirrors us[optNAWS] for Resize, which runs beside Read.
	nawsYes atomic.Bool
	closed  atomic.Bool

	// activity is the Unix nanosecond time of the last byte either way.
	activity atomic.Int64
	// In and Out count typed bytes sent and output bytes returned, before
	// escaping and after the protocol is removed.
	in, out atomic.Int64
	now     func() time.Time
}

// Size is a terminal size in characters.
type Size struct{ Cols, Rows int }

// NewConn starts the Telnet protocol on rw with the pane's size. It offers
// what Lumarack supports right away: DO SUPPRESS-GO-AHEAD, DO ECHO, WILL
// NAWS and WILL TERMINAL-TYPE. The returned Conn owns rw.
func NewConn(rw io.ReadWriteCloser, size Size) (*Conn, error) {
	c := &Conn{rw: rw, raw: make([]byte, ChunkSize), now: time.Now}
	c.setSize(size)
	c.touch()
	c.him[optSGA].state, c.him[optECHO].state = stWantYes, stWantYes
	c.us[optNAWS].state, c.us[optTTYPE].state = stWantYes, stWantYes
	offer := []byte{cmdIAC, cmdDO, optSGA, cmdIAC, cmdDO, optECHO, cmdIAC, cmdWILL, optNAWS, cmdIAC, cmdWILL, optTTYPE}
	if err := c.send(offer); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *Conn) touch() { c.activity.Store(c.now().UnixNano()) }

// LastActivity is when a byte last went either way.
func (c *Conn) LastActivity() time.Time { return time.Unix(0, c.activity.Load()) }

// Counts returns the typed bytes sent and the output bytes returned.
func (c *Conn) Counts() (in, out int64) { return c.in.Load(), c.out.Load() }

func clampDim(v int) uint32 {
	return uint32(min(max(v, 1), MaxDimension)) //nolint:gosec // bounded to 1..MaxDimension
}

func (c *Conn) setSize(s Size) {
	c.cols.Store(clampDim(s.Cols))
	c.rows.Store(clampDim(s.Rows))
}

// send writes b whole under the write lock.
func (c *Conn) send(b []byte) error {
	if c.closed.Load() {
		return ErrClosed
	}
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_, err := c.rw.Write(b)
	if err == nil {
		c.touch()
	}
	return err
}

// Read returns the device's output, with negotiation answered and
// removed. A CR NUL from the device becomes CR. It reads at most ChunkSize
// raw bytes at a time; a read that held only negotiation reads again.
func (c *Conn) Read(p []byte) (int, error) {
	for {
		lim := min(len(p), len(c.raw))
		if lim == 0 {
			return 0, nil
		}
		m, err := c.rw.Read(c.raw[:lim])
		if m > 0 {
			c.touch()
			n, replies := c.parse(c.raw[:m], p)
			if len(replies) > 0 {
				if werr := c.send(replies); werr != nil && n == 0 {
					return 0, werr
				}
			}
			if n > 0 {
				c.out.Add(int64(n))
				return n, nil
			}
		}
		if err != nil {
			return 0, err
		}
	}
}

// parse runs the protocol over in, writing data to out, which is at least
// as long as in, and returns how much data it wrote and the replies to
// send.
func (c *Conn) parse(in, out []byte) (int, []byte) {
	n := 0
	var replies []byte
	for _, b := range in {
		switch c.ps {
		case psCR:
			c.ps = psData
			if b == 0 {
				continue // CR NUL is a bare CR, already written
			}
			fallthrough
		case psData:
			switch b {
			case cmdIAC:
				c.ps = psIAC
			case '\r':
				out[n] = b
				n++
				c.ps = psCR
			default:
				out[n] = b
				n++
			}
		case psIAC:
			c.ps = psData
			switch b {
			case cmdIAC:
				out[n] = cmdIAC
				n++
			case cmdWILL, cmdWONT, cmdDO, cmdDONT:
				c.verb, c.ps = b, psVerb
			case cmdSB:
				c.sb, c.ps = c.sb[:0], psSB
			}
			// NOP, DM, BRK, IP, AO, AYT, EC, EL, GA and a stray SE are
			// ignored.
		case psVerb:
			c.ps = psData
			replies = c.negotiate(replies, c.verb, b)
		case psSB:
			if b == cmdIAC {
				c.ps = psSBIAC
			} else if !c.sbAppend(b) {
				c.ps = psSBDrop
			}
		case psSBIAC:
			switch b {
			case cmdIAC:
				c.ps = psSB
				if !c.sbAppend(cmdIAC) {
					c.ps = psSBDrop
				}
			case cmdSE:
				c.ps = psData
				replies = c.subnegotiation(replies)
			default:
				// A command inside a subnegotiation ends it unfinished;
				// the command is read as if outside.
				c.ps = psIAC
				var m int
				m, replies = c.parseMore([]byte{b}, out[n:], replies)
				n += m
			}
		case psSBDrop:
			if b == cmdIAC {
				c.ps = psSBDropIAC
			}
		case psSBDropIAC:
			switch b {
			case cmdSE:
				c.ps = psData
			case cmdIAC:
				c.ps = psSBDrop
			default:
				c.ps = psIAC
				var m int
				m, replies = c.parseMore([]byte{b}, out[n:], replies)
				n += m
			}
		}
	}
	return n, replies
}

// parseMore parses in after the current state and appends its replies.
func (c *Conn) parseMore(in, out, replies []byte) (int, []byte) {
	n, r := c.parse(in, out)
	return n, append(replies, r...)
}

func (c *Conn) sbAppend(b byte) bool {
	if len(c.sb) >= MaxSubneg {
		c.sb = c.sb[:0]
		return false
	}
	c.sb = append(c.sb, b)
	return true
}

// accepted reports which options Lumarack agrees to: the device's ECHO and
// SGA, and its own NAWS, TTYPE and SGA.
func accepted(remote bool, opt byte) bool {
	if remote {
		return opt == optECHO || opt == optSGA
	}
	return opt == optNAWS || opt == optTTYPE || opt == optSGA
}

// negotiate answers one WILL, WONT, DO or DONT. It answers only a request
// that changes an option's state, refuses an option at most once, and
// lets each option change state at most maxToggles times, so a device
// cannot start a loop.
func (c *Conn) negotiate(replies []byte, verb, opt byte) []byte {
	remote := verb == cmdWILL || verb == cmdWONT
	s := &c.us[opt]
	yes, no := byte(cmdWILL), byte(cmdWONT)
	if remote {
		s, yes, no = &c.him[opt], cmdDO, cmdDONT
	}
	if s.toggles >= maxToggles {
		return replies
	}
	enable := verb == cmdWILL || verb == cmdDO
	switch {
	case enable && s.state == stYes:
	case enable && s.state == stWantYes:
		s.state = stYes
		s.toggles++
		replies = c.enabled(replies, remote, opt)
	case enable && accepted(remote, opt):
		s.state = stYes
		s.toggles++
		replies = append(replies, cmdIAC, yes, opt)
		replies = c.enabled(replies, remote, opt)
	case enable:
		if !s.refused {
			s.refused = true
			replies = append(replies, cmdIAC, no, opt)
		}
	case s.state == stYes:
		s.state = stNo
		s.toggles++
		replies = append(replies, cmdIAC, no, opt)
	case s.state == stWantYes:
		s.state = stNo
	}
	if !remote && opt == optNAWS {
		c.nawsYes.Store(s.state == stYes)
	}
	return replies
}

// enabled sends what an option needs once it is on: the window size for
// NAWS.
func (c *Conn) enabled(replies []byte, remote bool, opt byte) []byte {
	if !remote && opt == optNAWS {
		replies = append(replies, c.naws()...)
	}
	return replies
}

// naws is the NAWS subnegotiation for the current size.
func (c *Conn) naws() []byte {
	b := []byte{cmdIAC, cmdSB, optNAWS}
	for _, v := range []uint32{c.cols.Load(), c.rows.Load()} {
		for _, x := range []byte{byte(v >> 8), byte(v & 0xff)} { //nolint:gosec // v is 1..MaxDimension
			b = append(b, x)
			if x == cmdIAC {
				b = append(b, cmdIAC)
			}
		}
	}
	return append(b, cmdIAC, cmdSE)
}

// subnegotiation answers a finished subnegotiation: only TERMINAL-TYPE
// SEND, while Lumarack's TTYPE is on, and at most maxTTYPEReplies times.
func (c *Conn) subnegotiation(replies []byte) []byte {
	sb := c.sb
	c.sb = c.sb[:0]
	if len(sb) == 2 && sb[0] == optTTYPE && sb[1] == ttypeSEND && c.us[optTTYPE].state == stYes &&
		c.ttypeSent < maxTTYPEReplies {
		c.ttypeSent++
		replies = append(replies, cmdIAC, cmdSB, optTTYPE, ttypeIS)
		replies = append(replies, TerminalType...)
		replies = append(replies, cmdIAC, cmdSE)
	}
	return replies
}

// Write sends typed input: IAC is doubled, and a CR not followed by LF is
// sent as CR NUL (RFC 854). It returns len(p) on success.
func (c *Conn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	b := make([]byte, 0, len(p)+8)
	for i, x := range p {
		switch {
		case x == cmdIAC:
			b = append(b, cmdIAC, cmdIAC)
		case x == '\r' && (i+1 == len(p) || p[i+1] != '\n'):
			b = append(b, '\r', 0)
		default:
			b = append(b, x)
		}
	}
	if err := c.send(b); err != nil {
		return 0, err
	}
	c.in.Add(int64(len(p)))
	return len(p), nil
}

// Resize records the pane's size and, when the device accepted NAWS,
// sends it.
func (c *Conn) Resize(s Size) error {
	c.setSize(s)
	if c.nawsYes.Load() {
		return c.send(c.naws())
	}
	return nil
}

// Close closes the connection; Read returns an error afterwards.
func (c *Conn) Close() error {
	if c.closed.Swap(true) {
		return nil
	}
	return c.rw.Close()
}
