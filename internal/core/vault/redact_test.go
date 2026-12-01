package vault

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

func TestInitOptionsRedact(t *testing.T) {
	t.Parallel()
	opts := InitOptions{Passphrase: []byte("secret-passphrase"), Key: []byte("secret-key-bytes")}
	var out []string
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
		out = append(out, fmt.Sprintf(f, opts), fmt.Sprintf(f, &opts))
	}
	if b, err := json.Marshal(opts); err != nil {
		t.Fatalf("marshal: %v", err)
	} else {
		out = append(out, string(b))
	}
	var text, js bytes.Buffer
	slog.New(slog.NewTextHandler(&text, nil)).Info("init", "opts", opts)
	slog.New(slog.NewJSONHandler(&js, nil)).Info("init", "opts", opts)
	out = append(out, text.String(), js.String())

	for _, o := range out {
		if strings.Contains(o, "secret-") || !strings.Contains(o, "REDACTED") {
			t.Errorf("not redacted: %s", o)
		}
	}
	if got := fmt.Sprint(InitOptions{Key: []byte("k")}); !strings.Contains(got, "Passphrase:[EMPTY]") {
		t.Errorf("unset passphrase formats as %q", got)
	}
}
