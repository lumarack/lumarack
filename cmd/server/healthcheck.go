package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"time"
)

// healthcheckTimeout bounds `lumarack healthcheck`.
const healthcheckTimeout = 5 * time.Second

// healthcheckCommand runs `lumarack healthcheck [server flags]`: it reads
// the server's own config (flags, environment, file), sends GET /healthz to
// its listener and exits 0 only on 200 with "status":"ok" (T7.1
// Decision 4). It is for the distroless image, which has no HTTP client.
func healthcheckCommand(ctx context.Context, args []string, getenv func(string) (string, bool), stderr io.Writer) int {
	cfg, err := parseConfig(args, getenv, stderr)
	if errors.Is(err, flag.ErrHelp) {
		return 0
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, err)
		return 2
	}
	if err := probeHealth(ctx, cfg); err != nil {
		_, _ = fmt.Fprintln(stderr, "unhealthy:", err)
		return 1
	}
	return 0
}

// probeHealth checks /healthz on the listener in cfg. A wildcard listen
// address is dialled on loopback. The request carries the first allowed
// host as Host and SNI, and over TLS the server's certificate is verified
// against the configured certificate chain, so no verification is skipped.
func probeHealth(ctx context.Context, cfg config) error {
	host, port, err := net.SplitHostPort(cfg.listen)
	if err != nil {
		return fmt.Errorf("listen: %w", err)
	}
	if ip := net.ParseIP(host); host == "" || (ip != nil && ip.IsUnspecified()) {
		host = "127.0.0.1"
		if ip != nil && ip.To4() == nil {
			host = "::1"
		}
	}
	dialAddr := net.JoinHostPort(host, port)
	if len(cfg.allowedHosts) == 0 {
		return errors.New("no allowed host to send")
	}
	name := cfg.allowedHosts[0]
	tr := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, dialAddr)
		},
		DisableKeepAlives:     true,
		ResponseHeaderTimeout: healthcheckTimeout,
	}
	scheme := "http"
	if cfg.tlsEnabled() {
		scheme = "https"
		pem, err := readFile(cfg.tlsCertFile, maxPEMBytes, false)
		if err != nil {
			return fmt.Errorf("tls.cert_file: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return fmt.Errorf("tls.cert_file %s holds no PEM certificate", cfg.tlsCertFile)
		}
		sni := name
		if h, _, err := net.SplitHostPort(name); err == nil {
			sni = h
		}
		tr.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots,
			ServerName: strings.Trim(sni, "[]")}
	}
	client := &http.Client{Transport: tr, Timeout: healthcheckTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(ctx, healthcheckTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+"://"+name+"/healthz", nil)
	if err != nil {
		return fmt.Errorf("allowed host %q: %w", name, err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	var body struct {
		Status string `json:"status"`
		Vault  string `json:"vault"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4096)).Decode(&body); err != nil {
		return fmt.Errorf("status %d with an unreadable body", resp.StatusCode)
	}
	if resp.StatusCode != http.StatusOK || body.Status != "ok" {
		return fmt.Errorf("status %d, %q", resp.StatusCode, body.Status)
	}
	return nil
}
