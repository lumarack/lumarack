package main

import (
	"io"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestParseConfig(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		args    []string
		want    config
		wantErr bool
	}{
		{
			name: "defaults",
			want: config{listen: "127.0.0.1:8443", dataDir: "./data", logFormat: "text",
				allowedHosts: []string{"localhost:8443", "127.0.0.1:8443"}},
		},
		{
			name: "all flags",
			args: []string{"--listen", "127.0.0.1:9000", "--data-dir", "/var/lib/lumarack", "--log-format", "json"},
			want: config{listen: "127.0.0.1:9000", dataDir: "/var/lib/lumarack", logFormat: "json",
				allowedHosts: []string{"localhost:9000", "127.0.0.1:9000"}},
		},
		{name: "invalid log format", args: []string{"--log-format", "xml"}, wantErr: true},
		{name: "unknown flag", args: []string{"--nope"}, wantErr: true},
		{name: "extra argument", args: []string{"serve"}, wantErr: true},
		{
			name: "explicit allowed hosts",
			args: []string{"--listen", "0.0.0.0:8443", "--allowed-hosts", "Lumarack.Example.com, lumarack.example.com:8443"},
			want: config{listen: "0.0.0.0:8443", dataDir: "./data", logFormat: "text",
				allowedHosts: []string{"lumarack.example.com", "lumarack.example.com:8443"}},
		},
		{name: "network listen needs allowed hosts", args: []string{"--listen", "0.0.0.0:8443"}, wantErr: true},
		{name: "lan listen needs allowed hosts", args: []string{"--listen", "10.0.0.5:8443"}, wantErr: true},
		{name: "bad allowed host", args: []string{"--allowed-hosts", "https://evil/"}, wantErr: true},
		{
			name: "ipv6 loopback",
			args: []string{"--listen", "[::1]:8443"},
			want: config{listen: "[::1]:8443", dataDir: "./data", logFormat: "text",
				allowedHosts: []string{"localhost:8443", "[::1]:8443"}},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseConfig(tc.args, io.Discard)
			if tc.wantErr {
				if err == nil {
					t.Fatal("expected an error, got nil")
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("config = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestOpenStoreCreatesAndMigrates(t *testing.T) {
	t.Parallel()
	dataDir := filepath.Join(t.TempDir(), "data")

	// The second open must find the schema already applied.
	applied := -1
	for range 2 {
		db, err := openStore(t.Context(), dataDir)
		if err != nil {
			t.Fatalf("openStore: %v", err)
		}
		var n int
		if err := db.QueryRowContext(t.Context(), "SELECT count(*) FROM schema_migrations").Scan(&n); err != nil {
			t.Fatalf("count migrations: %v", err)
		}
		if n < 1 || (applied >= 0 && n != applied) {
			t.Fatalf("applied migrations = %d (previous open: %d)", n, applied)
		}
		applied = n
		if err := db.Close(); err != nil {
			t.Fatalf("close: %v", err)
		}
	}
	if _, err := os.Stat(filepath.Join(dataDir, dbFileName)); err != nil {
		t.Fatalf("database file: %v", err)
	}
}
