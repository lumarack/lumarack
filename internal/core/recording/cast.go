package recording

import (
	"encoding/json"
	"strconv"
	"time"
	"unicode/utf8"
)

// castTerm is the TERM the header announces, the PTY's (sshx).
const castTerm = "xterm-256color"

// castHeader is the first line of an asciinema v2 file. It names no host,
// user or title: those stay in the database row and the audit log.
type castHeader struct {
	Version   int               `json:"version"`
	Width     int               `json:"width"`
	Height    int               `json:"height"`
	Timestamp int64             `json:"timestamp"`
	Env       map[string]string `json:"env"`
}

func headerLine(size Size, start time.Time) []byte {
	b, _ := json.Marshal(castHeader{Version: 2, Width: size.Cols, Height: size.Rows, Timestamp: start.Unix(),
		Env: map[string]string{"TERM": castTerm}})
	return append(b, '\n')
}

// eventLine is one event, [time, kind, data], as asciinema v2 writes it.
// data is valid UTF-8 or becomes so: json.Marshal replaces invalid bytes
// with U+FFFD.
func eventLine(at time.Duration, kind, data string) []byte {
	d, _ := json.Marshal(data)
	b := make([]byte, 0, len(d)+24)
	b = append(b, '[')
	b = strconv.AppendFloat(b, at.Seconds(), 'f', 6, 64)
	b = append(b, ", \""...)
	b = append(b, kind...)
	b = append(b, "\", "...)
	b = append(b, d...)
	return append(b, "]\n"...)
}

// splitUTF8 returns b without an incomplete UTF-8 sequence at its end, and
// that sequence (at most 3 bytes), which the next output completes.
func splitUTF8(b []byte) (complete, rest []byte) {
	for i := 1; i <= utf8.UTFMax-1 && i <= len(b); i++ {
		if c := b[len(b)-i]; utf8.RuneStart(c) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i], b[len(b)-i:]
			}
			break
		}
	}
	return b, nil
}
