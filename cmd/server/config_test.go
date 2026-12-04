package main

import (
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"
)

// envMap is a fake environment for parseConfig.
func envMap(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) {
		v, ok := m[k]
		return v, ok
	}
}

func writeConfig(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, configFileName)
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}
	return path
}

// withoutSources drops the source list so configs compare by value.
func withoutSources(c config) config {
	c.sources = nil
	return c
}

func TestParseConfigFlags(t *testing.T) {
	t.Parallel()
	dir := t.TempDir() // no config file inside

	tests := []struct {
		name    string
		args    []string
		want    config
		wantErr string
	}{
		{
			name: "defaults",
			args: []string{"--data-dir", dir},
			want: config{listen: "127.0.0.1:8443", dataDir: dir, redfishInterval: 5 * time.Minute, logFormat: "text",
				allowedHosts: []string{"localhost:8443", "127.0.0.1:8443"}},
		},
		{
			name: "all flags",
			args: []string{"--listen", "127.0.0.1:9000", "--data-dir", dir, "--log-format", "json",
				"--tls-cert-file", "c.pem", "--tls-key-file", "k.pem", "--vault-key-file", "v.key"},
			want: config{listen: "127.0.0.1:9000", dataDir: dir, redfishInterval: 5 * time.Minute, logFormat: "json",
				allowedHosts: []string{"localhost:9000", "127.0.0.1:9000"},
				tlsCertFile:  "c.pem", tlsKeyFile: "k.pem", vaultKeyFile: "v.key"},
		},
		{
			name: "explicit allowed hosts",
			args: []string{"--data-dir", dir, "--listen", "0.0.0.0:8443", "--allowed-hosts", "Lumarack.Example.com, lumarack.example.com:8443"},
			want: config{listen: "0.0.0.0:8443", dataDir: dir, redfishInterval: 5 * time.Minute, logFormat: "text",
				allowedHosts: []string{"lumarack.example.com", "lumarack.example.com:8443"}},
		},
		{
			name: "ipv6 loopback",
			args: []string{"--data-dir", dir, "--listen", "[::1]:8443"},
			want: config{listen: "[::1]:8443", dataDir: dir, redfishInterval: 5 * time.Minute, logFormat: "text",
				allowedHosts: []string{"localhost:8443", "[::1]:8443"}},
		},
		{
			name: "trusted proxies",
			args: []string{"--data-dir", dir, "--listen", "0.0.0.0:8080", "--allowed-hosts", "lumarack.example.com",
				"--trusted-proxies", "10.0.0.0/8, 192.0.2.7,2001:db8::/32,::ffff:198.51.100.0/120,10.1.2.3/8"},
			want: config{listen: "0.0.0.0:8080", dataDir: dir, redfishInterval: 5 * time.Minute, logFormat: "text",
				allowedHosts: []string{"lumarack.example.com"},
				trustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.7/32"),
					netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix("198.51.100.0/24"), netip.MustParsePrefix("10.0.0.0/8")}},
		},
		{
			name: "redfish off",
			args: []string{"--data-dir", dir, "--redfish-interval", "0"},
			want: config{listen: "127.0.0.1:8443", dataDir: dir, logFormat: "text",
				allowedHosts: []string{"localhost:8443", "127.0.0.1:8443"}},
		},
		{
			name: "redfish interval",
			args: []string{"--data-dir", dir, "--redfish-interval", "1h30m"},
			want: config{listen: "127.0.0.1:8443", dataDir: dir, redfishInterval: 90 * time.Minute, logFormat: "text",
				allowedHosts: []string{"localhost:8443", "127.0.0.1:8443"}},
		},
		{name: "redfish interval too short", args: []string{"--data-dir", dir, "--redfish-interval", "59s"}, wantErr: "redfish.interval"},
		{name: "redfish interval too long", args: []string{"--data-dir", dir, "--redfish-interval", "25h"}, wantErr: "redfish.interval"},
		{name: "redfish interval negative", args: []string{"--data-dir", dir, "--redfish-interval", "-5m"}, wantErr: "redfish.interval"},
		{name: "redfish interval no unit", args: []string{"--data-dir", dir, "--redfish-interval", "300"}, wantErr: "redfish.interval"},
		{name: "trusted proxy not an address", args: []string{"--data-dir", dir, "--trusted-proxies", "proxy.example"}, wantErr: "trusted_proxies"},
		{name: "trusted proxy bad cidr", args: []string{"--data-dir", dir, "--trusted-proxies", "10.0.0.0/33"}, wantErr: "trusted_proxies"},
		{name: "trusted proxy with zone", args: []string{"--data-dir", dir, "--trusted-proxies", "fe80::1%eth0"}, wantErr: "trusted_proxies"},
		{name: "trusted proxy everything v4", args: []string{"--data-dir", dir, "--trusted-proxies", "0.0.0.0/0"}, wantErr: "every address"},
		{name: "trusted proxy everything v6", args: []string{"--data-dir", dir, "--trusted-proxies", "::/0"}, wantErr: "every address"},
		{name: "trusted proxy mapped v6 range", args: []string{"--data-dir", dir, "--trusted-proxies", "::ffff:0:0/80"}, wantErr: "IPv4"},
		{name: "allowed host empty port", args: []string{"--data-dir", dir, "--allowed-hosts", "lumarack.example.com:"}, wantErr: "allowed_hosts"},
		{name: "allowed host bad port", args: []string{"--data-dir", dir, "--allowed-hosts", "lumarack.example.com:99999"}, wantErr: "allowed_hosts"},
		{name: "allowed host open bracket", args: []string{"--data-dir", dir, "--allowed-hosts", "[::1"}, wantErr: "allowed_hosts"},
		{name: "allowed host bare ipv6", args: []string{"--data-dir", dir, "--allowed-hosts", "::1"}, wantErr: "allowed_hosts"},
		{name: "invalid log format", args: []string{"--data-dir", dir, "--log-format", "xml"}, wantErr: "log_format"},
		{name: "unknown flag", args: []string{"--nope"}, wantErr: "not defined"},
		{name: "extra argument", args: []string{"--data-dir", dir, "serve"}, wantErr: "unexpected arguments"},
		{name: "network listen needs allowed hosts", args: []string{"--data-dir", dir, "--listen", "0.0.0.0:8443"}, wantErr: "allowed_hosts"},
		{name: "lan listen needs allowed hosts", args: []string{"--data-dir", dir, "--listen", "10.0.0.5:8443"}, wantErr: "allowed_hosts"},
		{name: "bad allowed host", args: []string{"--data-dir", dir, "--allowed-hosts", "https://evil/"}, wantErr: "allowed_hosts"},
		{name: "bad listen", args: []string{"--data-dir", dir, "--listen", "nonsense", "--allowed-hosts", "x"}, wantErr: "listen"},
		{name: "cert without key", args: []string{"--data-dir", dir, "--tls-cert-file", "c.pem"}, wantErr: "together"},
		{name: "key without cert", args: []string{"--data-dir", dir, "--tls-key-file", "k.pem"}, wantErr: "together"},
		{name: "missing explicit config", args: []string{"--config", filepath.Join(dir, "nope.yaml")}, wantErr: "opening config file"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := parseConfig(tc.args, envMap(nil), io.Discard)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got := withoutSources(got); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("config = %+v, want %+v", got, tc.want)
			}
		})
	}
}

// Flags beat the environment, which beats the file, which beats defaults,
// and every non-default records where it came from.
func TestParseConfigPrecedence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	writeConfig(t, dir, `
listen: 127.0.0.1:1001
log_format: json
allowed_hosts: [file.example:1001, other.example:1001]
tls:
  cert_file: file-cert.pem
  key_file: file-key.pem
`)
	env := map[string]string{
		"LUMARACK_LISTEN":        "127.0.0.1:1002",
		"LUMARACK_TLS_CERT_FILE": "env-cert.pem",
		"LUMARACK_LOG_FORMAT":    "  ", // blank counts as unset
	}
	args := []string{"--data-dir", dir, "--tls-cert-file", "flag-cert.pem"}

	got, err := parseConfig(args, envMap(env), io.Discard)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	want := config{listen: "127.0.0.1:1002", dataDir: dir, redfishInterval: 5 * time.Minute, logFormat: "json",
		allowedHosts: []string{"file.example:1001", "other.example:1001"},
		tlsCertFile:  "flag-cert.pem", tlsKeyFile: "file-key.pem"}
	if !reflect.DeepEqual(withoutSources(got), want) {
		t.Fatalf("config = %+v, want %+v", withoutSources(got), want)
	}
	file := "file " + filepath.Join(dir, configFileName)
	wantSources := []settingSource{
		{key: "listen", source: "env", value: "127.0.0.1:1002"},
		{key: "data_dir", source: "flag", value: dir},
		{key: "log_format", source: file, value: "json"},
		{key: "allowed_hosts", source: file, value: "file.example:1001,other.example:1001"},
		{key: "tls.cert_file", source: "flag", value: "flag-cert.pem"},
		{key: "tls.key_file", source: file, value: "file-key.pem"},
	}
	if !reflect.DeepEqual(got.sources, wantSources) {
		t.Fatalf("sources = %+v, want %+v", got.sources, wantSources)
	}

	// The data directory from the environment locates the default file.
	got, err = parseConfig(nil, envMap(map[string]string{"LUMARACK_DATA_DIR": dir}), io.Discard)
	if err != nil {
		t.Fatalf("parse with env data dir: %v", err)
	}
	if got.listen != "127.0.0.1:1001" || got.dataDir != dir {
		t.Fatalf("config = %+v, want the file's listen and the env data dir", got)
	}

	// Lists from the environment are comma-separated.
	got, err = parseConfig([]string{"--data-dir", dir},
		envMap(map[string]string{"LUMARACK_ALLOWED_HOSTS": "a.example:1001, b.example:1001"}), io.Discard)
	if err != nil {
		t.Fatalf("parse with env hosts: %v", err)
	}
	if !reflect.DeepEqual(got.allowedHosts, []string{"a.example:1001", "b.example:1001"}) {
		t.Fatalf("allowed hosts = %v", got.allowedHosts)
	}

	// trusted_proxies comes from the file as a list, and the environment
	// beats it.
	pdir := t.TempDir()
	writeConfig(t, pdir, "trusted_proxies: [10.0.0.1, 10.0.1.0/24]")
	got, err = parseConfig([]string{"--data-dir", pdir}, envMap(nil), io.Discard)
	if err != nil {
		t.Fatalf("parse with file proxies: %v", err)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32"), netip.MustParsePrefix("10.0.1.0/24")}; !reflect.DeepEqual(got.trustedProxies, want) {
		t.Fatalf("trusted proxies = %v, want %v", got.trustedProxies, want)
	}
	got, err = parseConfig([]string{"--data-dir", pdir}, envMap(map[string]string{"LUMARACK_TRUSTED_PROXIES": "192.0.2.1"}), io.Discard)
	if err != nil {
		t.Fatalf("parse with env proxies: %v", err)
	}
	if want := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}; !reflect.DeepEqual(got.trustedProxies, want) {
		t.Fatalf("trusted proxies = %v, want %v", got.trustedProxies, want)
	}
	got, err = parseConfig([]string{"--data-dir", pdir}, envMap(map[string]string{"LUMARACK_REDFISH_INTERVAL": "0"}), io.Discard)
	if err != nil || got.redfishInterval != 0 {
		t.Fatalf("env redfish interval = %v, err %v", got.redfishInterval, err)
	}
}

func TestParseConfigFile(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		body     string
		explicit bool // pass the file with --config instead of the data dir
		wantErr  string
		check    func(t *testing.T, c config)
	}{
		{name: "empty file", body: "", check: func(t *testing.T, c config) {
			if c.listen != "127.0.0.1:8443" {
				t.Fatalf("listen = %q", c.listen)
			}
		}},
		{name: "vault key file", body: "vault:\n  key_file: /etc/lumarack/unseal.key\n", check: func(t *testing.T, c config) {
			if c.vaultKeyFile != "/etc/lumarack/unseal.key" {
				t.Fatalf("vault key file = %q", c.vaultKeyFile)
			}
		}},
		{name: "redfish interval", body: "redfish:\n  interval: 10m\n", check: func(t *testing.T, c config) {
			if c.redfishInterval != 10*time.Minute {
				t.Fatalf("redfish interval = %v", c.redfishInterval)
			}
		}},
		{name: "redfish interval invalid", body: "redfish:\n  interval: 1s\n", wantErr: "redfish.interval"},
		{name: "unknown key", body: "listen: 127.0.0.1:1\nlisten_addr: x\n", wantErr: "listen_addr"},
		{name: "unknown nested key", body: "tls:\n  cert: x\n", wantErr: "cert"},
		{name: "wrong type", body: "allowed_hosts: {a: b}\n", wantErr: "config file"},
		{name: "two documents", body: "listen: 127.0.0.1:1\n---\nlisten: 127.0.0.1:2\n", wantErr: "exactly one YAML document"},
		{name: "not yaml", body: "listen: [\n", wantErr: "config file"},
		{name: "invalid value", body: "log_format: xml\n", wantErr: "log_format"},
		{name: "data dir in default file", body: "data_dir: /elsewhere\n", wantErr: "data_dir cannot be set"},
		{name: "data dir in explicit file", body: "data_dir: /elsewhere\n", explicit: true, check: func(t *testing.T, c config) {
			if c.dataDir != "/elsewhere" {
				t.Fatalf("data dir = %q", c.dataDir)
			}
		}},
		{name: "too large", body: "# " + strings.Repeat("x", maxConfigBytes) + "\n", wantErr: "larger than"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			path := writeConfig(t, dir, tc.body)
			args := []string{"--data-dir", dir}
			if tc.explicit {
				args = []string{"--config", path}
			}
			got, err := parseConfig(args, envMap(nil), io.Discard)
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("err = %v, want one containing %q", err, tc.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			tc.check(t, got)
		})
	}
}

// LUMARACK_CONFIG names the file like --config; a missing one is an error,
// and a directory is not a config file.
func TestParseConfigEnvFile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "custom.yaml")
	if err := os.WriteFile(path, []byte("listen: 127.0.0.1:7000\n"), 0o600); err != nil {
		t.Fatalf("write: %v", err)
	}
	got, err := parseConfig(nil, envMap(map[string]string{"LUMARACK_CONFIG": path}), io.Discard)
	if err != nil || got.listen != "127.0.0.1:7000" {
		t.Fatalf("parse = %+v, %v", got, err)
	}
	if _, err := parseConfig(nil, envMap(map[string]string{"LUMARACK_CONFIG": path + ".missing"}), io.Discard); err == nil {
		t.Fatal("missing LUMARACK_CONFIG file accepted")
	}
	if _, err := parseConfig([]string{"--config", dir}, envMap(nil), io.Discard); err == nil {
		t.Fatal("directory accepted as config file")
	}
}

// A config file that other users can write is refused (Unix).
func TestParseConfigRefusesWritableFile(t *testing.T) {
	t.Parallel()
	if runtime.GOOS == "windows" {
		t.Skip("file modes do not apply on Windows")
	}
	dir := t.TempDir()
	path := writeConfig(t, dir, "listen: 127.0.0.1:1\n")
	if err := os.Chmod(path, 0o664); err != nil { // #nosec G302 -- the test needs a writable file
		t.Fatalf("chmod: %v", err)
	}
	if _, err := parseConfig([]string{"--data-dir", dir}, envMap(nil), io.Discard); err == nil ||
		!strings.Contains(err.Error(), "chmod go-w") {
		t.Fatalf("err = %v", err)
	}
}

func TestValidAllowedHost(t *testing.T) {
	t.Parallel()
	for h, want := range map[string]bool{
		"lumarack.example.com": true, "lumarack.example.com:8443": true, "192.0.2.1:443": true,
		"[::1]:8443": true, "[2001:db8::1]": true, "localhost": true,
		"lumarack.example.com:": false, "host:0": false, "host:65536": false, "host:+80": false, "host:http": false,
		"[::1": false, "::1": false, "[host]:80": false, "[[::1]]:80": false, "": false, "a b": false,
	} {
		if got := validAllowedHost(h); got != want {
			t.Errorf("validAllowedHost(%q) = %v, want %v", h, got, want)
		}
	}
}

func TestWideProxies(t *testing.T) {
	t.Parallel()
	got := wideProxies([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("::/8"), netip.MustParsePrefix("2001:db8::/32")})
	if !reflect.DeepEqual(got, []string{"0.0.0.0/1", "::/8"}) {
		t.Fatalf("wide = %v", got)
	}
}
