package auth

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// assertRedacted formats v every way a secret could leak and fails if any
// of secrets shows up.
func assertRedacted(t *testing.T, v any, secrets ...string) {
	t.Helper()
	var out []string
	for _, f := range []string{"%v", "%+v", "%#v", "%s", "%d", "%x", "%q"} {
		out = append(out, fmt.Sprintf(f, v))
	}
	if b, err := json.Marshal(v); err != nil {
		t.Fatalf("marshal: %v", err)
	} else {
		out = append(out, string(b))
	}
	for _, h := range []func(*bytes.Buffer) slog.Handler{
		func(b *bytes.Buffer) slog.Handler { return slog.NewTextHandler(b, nil) },
		func(b *bytes.Buffer) slog.Handler { return slog.NewJSONHandler(b, nil) },
	} {
		var buf bytes.Buffer
		slog.New(h(&buf)).Info("msg", "value", v)
		out = append(out, buf.String())
	}
	for _, o := range out {
		for _, s := range secrets {
			if strings.Contains(o, s) {
				t.Errorf("%T output contains a secret: %s", v, o)
			}
		}
		if !strings.Contains(o, "REDACTED") {
			t.Errorf("%T output is not marked redacted: %s", v, o)
		}
	}
}

func TestSecretTypesRedact(t *testing.T) {
	t.Parallel()
	in := SetupInput{Username: "admin", Password: []byte("secret-password"), VaultPassphrase: []byte("secret-passphrase")}
	assertRedacted(t, in, "secret-password", "secret-passphrase")
	assertRedacted(t, &in, "secret-password", "secret-passphrase")
	req := SetupRequest{Token: "secret-token", SetupInput: in, IP: "127.0.0.1"}
	assertRedacted(t, req, "secret-token", "secret-password", "secret-passphrase")
	assertRedacted(t, NewUser{Username: "admin", Password: []byte("secret-password")}, "secret-password")
}
