package auth

import (
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
)

// Types that carry passwords, passphrases or tokens format and log as a
// redacted form, so a stray %v, %#v or slog attribute cannot leak them (T10).
// Only non-secret fields are shown.

const redacted = "[REDACTED]"

func (in SetupInput) String() string {
	return fmt.Sprintf("auth.SetupInput{Username:%q Password:%s VaultPassphrase:%s}", in.Username, redacted, redacted)
}

// GoString implements fmt.GoStringer for %#v.
func (in SetupInput) GoString() string { return in.String() }

// LogValue implements slog.LogValuer.
func (in SetupInput) LogValue() slog.Value {
	return slog.GroupValue(slog.String("username", in.Username),
		slog.String("password", redacted), slog.String("vault_passphrase", redacted))
}

// Format writes the redacted form for every verb (%d, %x and the rest).
func (in SetupInput) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, in.String()) }

// MarshalJSON encodes the redacted form.
func (in SetupInput) MarshalJSON() ([]byte, error) { return json.Marshal(in.String()) }

func (r SetupRequest) String() string {
	return fmt.Sprintf("auth.SetupRequest{Token:%s Username:%q Password:%s VaultPassphrase:%s IP:%q}",
		redacted, r.Username, redacted, redacted, r.IP)
}

// GoString implements fmt.GoStringer for %#v.
func (r SetupRequest) GoString() string { return r.String() }

// LogValue implements slog.LogValuer.
func (r SetupRequest) LogValue() slog.Value {
	return slog.GroupValue(slog.String("token", redacted), slog.String("username", r.Username),
		slog.String("password", redacted), slog.String("vault_passphrase", redacted), slog.String("ip", r.IP))
}

// Format writes the redacted form for every verb (%d, %x and the rest).
func (r SetupRequest) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, r.String()) }

// MarshalJSON encodes the redacted form.
func (r SetupRequest) MarshalJSON() ([]byte, error) { return json.Marshal(r.String()) }

func (u NewUser) String() string {
	return fmt.Sprintf("auth.NewUser{Username:%q Password:%s InstanceAdmin:%t}", u.Username, redacted, u.InstanceAdmin)
}

// GoString implements fmt.GoStringer for %#v.
func (u NewUser) GoString() string { return u.String() }

// LogValue implements slog.LogValuer.
func (u NewUser) LogValue() slog.Value {
	return slog.GroupValue(slog.String("username", u.Username),
		slog.String("password", redacted), slog.Bool("instance_admin", u.InstanceAdmin))
}

// Format writes the redacted form for every verb (%d, %x and the rest).
func (u NewUser) Format(f fmt.State, _ rune) { _, _ = io.WriteString(f, u.String()) }

// MarshalJSON encodes the redacted form.
func (u NewUser) MarshalJSON() ([]byte, error) { return json.Marshal(u.String()) }
