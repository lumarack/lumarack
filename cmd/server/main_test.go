package main

import (
	"io"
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
			want: config{listen: "127.0.0.1:8443", dataDir: "./data", logFormat: "text"},
		},
		{
			name: "all flags",
			args: []string{"--listen", "127.0.0.1:9000", "--data-dir", "/var/lib/lumarack", "--log-format", "json"},
			want: config{listen: "127.0.0.1:9000", dataDir: "/var/lib/lumarack", logFormat: "json"},
		},
		{name: "invalid log format", args: []string{"--log-format", "xml"}, wantErr: true},
		{name: "unknown flag", args: []string{"--nope"}, wantErr: true},
		{name: "extra argument", args: []string{"serve"}, wantErr: true},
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
			if got != tc.want {
				t.Fatalf("config = %+v, want %+v", got, tc.want)
			}
		})
	}
}
