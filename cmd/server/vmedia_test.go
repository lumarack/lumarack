package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/api"
	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/metrics"
)

// TestVMediaConfig (T9.9a Decisions 1 and 4): off by default; on, it
// needs directories, a public host and HTTPS, or an explicit allow_http.
func TestVMediaConfig(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	img := filepath.Join(dir, "images")
	img2 := filepath.Join(dir, "more")
	base := []string{"--data-dir", dir}
	on := []string{"--virtual-media-listen", "10.0.0.2:8444", "--virtual-media-dirs", img + "," + img2,
		"--virtual-media-public-host", "lumarack-vm.example.net"}
	ok := []struct {
		name  string
		args  []string
		check func(config) bool
	}{
		{"off by default", nil, func(c config) bool { return c.vmListen == "" && !c.vmAllowHTTP }},
		{"https", append(append([]string{}, on...), "--virtual-media-tls-cert-file", "c.pem", "--virtual-media-tls-key-file", "k.pem"),
			func(c config) bool {
				return c.vmScheme() == "https" && len(c.vmDirs) == 2 && c.vmDirs[1] == img2 &&
					c.vmPublicHost == "lumarack-vm.example.net"
			}},
		{"http opt-in", append(append([]string{}, on...), "--virtual-media-allow-http=true"),
			func(c config) bool { return c.vmScheme() == "http" && c.vmAllowHTTP }},
		{"IP public host", []string{"--virtual-media-listen", ":8444", "--virtual-media-dirs", img,
			"--virtual-media-public-host", "10.0.0.2", "--virtual-media-allow-http", "true"},
			func(c config) bool { return c.vmPublicHost == "10.0.0.2" }},
	}
	for _, tc := range ok {
		c, err := parseConfig(append(append([]string{}, base...), tc.args...), envMap(nil), io.Discard)
		if err != nil || !tc.check(c) {
			t.Errorf("%s: %+v, %v", tc.name, c, err)
		}
	}
	with := func(extra ...string) []string { return append(append([]string{}, on...), extra...) }
	bad := []struct {
		name, want string
		args       []string
	}{
		{"neither certificate nor allow_http", "allow_http", on},
		{"certificate and allow_http", "cannot be set", with("--virtual-media-tls-cert-file", "c.pem",
			"--virtual-media-tls-key-file", "k.pem", "--virtual-media-allow-http", "true")},
		{"certificate without key", "together", with("--virtual-media-tls-cert-file", "c.pem")},
		{"bad allow_http", "allow_http", with("--virtual-media-allow-http", "maybe")},
		{"dirs without listen", "need virtual_media.listen", []string{"--virtual-media-dirs", img}},
		{"allow_http without listen", "need virtual_media.listen", []string{"--virtual-media-allow-http", "true"}},
		{"no dirs", "virtual_media.dirs", []string{"--virtual-media-listen", ":8444", "--virtual-media-public-host", "vm.example.net",
			"--virtual-media-allow-http", "true"}},
		{"relative dir", "absolute", []string{"--virtual-media-listen", ":8444", "--virtual-media-dirs", "images",
			"--virtual-media-public-host", "vm.example.net", "--virtual-media-allow-http", "true"}},
		{"duplicate dir", "twice", []string{"--virtual-media-listen", ":8444", "--virtual-media-dirs", img + "," + img,
			"--virtual-media-public-host", "vm.example.net", "--virtual-media-allow-http", "true"}},
		{"no public host", "public_host", []string{"--virtual-media-listen", ":8444", "--virtual-media-dirs", img,
			"--virtual-media-allow-http", "true"}},
		{"loopback public host", "public_host", []string{"--virtual-media-listen", ":8444", "--virtual-media-dirs", img,
			"--virtual-media-public-host", "127.0.0.1", "--virtual-media-allow-http", "true"}},
		{"URL public host", "public_host", []string{"--virtual-media-listen", ":8444", "--virtual-media-dirs", img,
			"--virtual-media-public-host", "http://vm.example.net", "--virtual-media-allow-http", "true"}},
		{"on the app listener", "differ", []string{"--virtual-media-listen", "127.0.0.1:8443", "--virtual-media-dirs", img,
			"--virtual-media-public-host", "vm.example.net", "--virtual-media-allow-http", "true"}},
		{"on the metrics listener", "differ", []string{"--metrics-listen", "127.0.0.1:9464", "--virtual-media-listen",
			"127.0.0.1:9464", "--virtual-media-dirs", img, "--virtual-media-public-host", "vm.example.net",
			"--virtual-media-allow-http", "true"}},
		{"port 0", "port", []string{"--virtual-media-listen", ":0", "--virtual-media-dirs", img,
			"--virtual-media-public-host", "vm.example.net", "--virtual-media-allow-http", "true"}},
	}
	for _, tc := range bad {
		_, err := parseConfig(append(append([]string{}, base...), tc.args...), envMap(nil), io.Discard)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: err = %v, want one containing %q", tc.name, err, tc.want)
		}
	}
	// The file holds a list and a YAML boolean.
	fdir := t.TempDir()
	path := writeConfig(t, fdir, "virtual_media:\n  listen: \":8444\"\n  dirs:\n    - "+filepath.ToSlash(img)+"\n    - "+
		filepath.ToSlash(img2)+"\n  public_host: vm.example.net\n  allow_http: true\n")
	c, err := parseConfig([]string{"--config", path}, envMap(nil), io.Discard)
	if err != nil || len(c.vmDirs) != 2 || !c.vmAllowHTTP {
		t.Errorf("file: %+v %v", c, err)
	}
}

func TestHelpListsVMediaSettings(t *testing.T) {
	t.Parallel()
	var out bytes.Buffer
	_, _ = parseConfig([]string{"--help"}, envMap(nil), &out)
	for _, f := range []string{"-virtual-media-listen", "-virtual-media-dirs", "-virtual-media-public-host",
		"-virtual-media-tls-cert-file", "-virtual-media-tls-key-file", "-virtual-media-allow-http",
		"LUMARACK_VIRTUAL_MEDIA_ALLOW_HTTP"} {
		if !strings.Contains(out.String(), f) {
			t.Errorf("--help lacks %s", f)
		}
	}
}

// Image directories are checked like the T9 files.
func TestCheckImageDirs(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := filepath.Join(dir, "a.iso")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := checkImageDirs([]string{dir}); err != nil {
		t.Fatalf("private directory: %v", err)
	}
	for name, d := range map[string]string{"a file": file, "missing": filepath.Join(dir, "nope")} {
		if err := checkImageDirs([]string{d}); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if runtime.GOOS == "windows" {
		return // ACLs decide on Windows
	}
	open := filepath.Join(dir, "open")
	if err := os.Mkdir(open, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(open, 0o770); err != nil { // #nosec G302 -- the group-writable directory under test
		t.Fatal(err)
	}
	if err := checkImageDirs([]string{open}); err == nil || !strings.Contains(err.Error(), "writable by other users") {
		t.Fatalf("group-writable directory: %v", err)
	}
}

// freePort returns a loopback address with a port that was free.
func freePort(t *testing.T) string {
	t.Helper()
	var lc net.ListenConfig
	ln, err := lc.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// TestStartVMedia: the listener starts over HTTPS or, opted in, plain
// HTTP, answers strangers with the constant 404, exports its refusals and
// records its settings as server.ops_config.
func TestStartVMedia(t *testing.T) {
	t.Parallel()
	for _, scheme := range []string{"https", "http"} {
		t.Run(scheme, func(t *testing.T) {
			t.Parallel()
			dir := t.TempDir()
			db, err := openStore(t.Context(), t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = db.Close() })
			log := audit.New(db.DB)
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			cfg := config{vmListen: freePort(t), vmDirs: []string{dir}, vmPublicHost: "vm.example.net"}
			client := http.DefaultClient
			if scheme == "https" {
				cfg.vmCertFile, cfg.vmKeyFile = writeCertPair(t, t.TempDir())
				pemData, err := os.ReadFile(cfg.vmCertFile)
				if err != nil {
					t.Fatal(err)
				}
				pool := x509.NewCertPool()
				pool.AppendCertsFromPEM(pemData)
				client = &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool,
					ServerName: "localhost", MinVersion: tls.VersionTLS12}}}
			} else {
				cfg.vmAllowHTTP = true
			}
			svc, stop, err := startVMedia(t.Context(), cfg, db.DB, log, inventory.New(db.DB, log, nil), logger)
			if err != nil {
				t.Fatal(err)
			}
			defer stop()
			if svc.Scheme() != scheme {
				t.Fatalf("scheme %s", svc.Scheme())
			}
			req, _ := http.NewRequestWithContext(t.Context(), http.MethodGet,
				scheme+"://"+cfg.vmListen+"/vm/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA/a.iso", nil)
			resp, err := client.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound || len(body) != 0 {
				t.Fatalf("stranger: %d %q", resp.StatusCode, body)
			}
			warned := strings.Contains(logs.String(), "plain HTTP")
			if warned != (scheme == "http") {
				t.Fatalf("plain HTTP warning %v for %s: %s", warned, scheme, logs.String())
			}

			out := string(metrics.Write(t.Context(), opsMetrics{vault: errlessVault{}, requests: &api.RequestCounts{}, vmedia: svc}.families()))
			if !strings.Contains(out, `lumarack_vmedia_refused_total{reason="source"} 1`) {
				t.Fatalf("metrics:\n%s", out)
			}

			if err := recordOpsConfig(t.Context(), cfg, log, logger); err != nil {
				t.Fatal(err)
			}
			recs, _ := log.Records(t.Context(), 0, 100)
			last := recs[len(recs)-1]
			if last.Action != "server.ops_config" || !strings.Contains(last.Details, `"virtual_media_scheme":"`+scheme+`"`) ||
				!strings.Contains(last.Details, `"virtual_media_public_host":"vm.example.net"`) {
				t.Fatalf("ops_config %s", last.Details)
			}
			if scheme == "https" && !strings.Contains(last.Details, "virtual_media_cert_sha256") {
				t.Fatalf("no certificate hash: %s", last.Details)
			}
		})
	}
}

// A group-writable image directory stops the listener from starting.
func TestStartVMediaRefusesBadDir(t *testing.T) {
	t.Parallel()
	db, err := openStore(t.Context(), t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	log := audit.New(db.DB)
	cfg := config{vmListen: freePort(t), vmDirs: []string{filepath.Join(t.TempDir(), "missing")}, vmPublicHost: "vm.example.net",
		vmAllowHTTP: true}
	if _, _, err := startVMedia(t.Context(), cfg, db.DB, log, inventory.New(db.DB, log, nil),
		slog.New(slog.DiscardHandler)); err == nil {
		t.Fatal("started with a missing directory")
	}
}
