package recording

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	"github.com/lumarack/lumarack/internal/termtext"
)

// Text returns the output of a recording's checked .cast data as plain text
// with its escape sequences removed. termtext bounds its size.
func Text(ctx context.Context, cast []byte) ([]byte, error) {
	var out bytes.Buffer
	w := termtext.NewWriter(&out)
	first := true
	for line := range bytes.Lines(cast) {
		if first { // the header
			first = false
			continue
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var ev []json.RawMessage
		var kind, data string
		if err := json.Unmarshal(line, &ev); err != nil || len(ev) != 3 || json.Unmarshal(ev[1], &kind) != nil {
			return nil, fmt.Errorf("reading recorded output: %w", ErrTampered)
		}
		if kind != "o" {
			continue
		}
		if err := json.Unmarshal(ev[2], &data); err != nil {
			return nil, fmt.Errorf("reading recorded output: %w", ErrTampered)
		}
		w.Output(data)
	}
	if err := w.Close(); err != nil {
		return nil, fmt.Errorf("writing text: %w", err)
	}
	return out.Bytes(), nil
}
