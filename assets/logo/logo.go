// Package logo holds the application icon for the builds that need it in
// Go. lumarack.ico is drawn from favicon.svg by `go run ./tools/winres icon`.
package logo

import (
	"bytes"
	_ "embed"
	"encoding/binary"
)

// ICO is the icon at 16 to 256 px.
//
//go:embed lumarack.ico
var ICO []byte

// PNG is the icon's largest image, which is stored as PNG, or nil.
func PNG() []byte {
	le := binary.LittleEndian
	if len(ICO) < 6 {
		return nil
	}
	for i := range int(le.Uint16(ICO[4:])) {
		e := ICO[6+16*i:]
		size, at := le.Uint32(e[8:]), le.Uint32(e[12:])
		data := ICO[at : at+size]
		if bytes.HasPrefix(data, []byte("\x89PNG")) {
			return data
		}
	}
	return nil
}
