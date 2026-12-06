// Package metrics serves a small Prometheus text exposition (format
// 0.0.4) on its own listener (T7.1b). It is hand-written instead of a
// client library: about ten series, no dependency.
//
// Label values must come from fixed sets: the writer drops any sample
// whose label value is not a short lower-case word, so a host name, IP
// address, user name, workspace or endpoint ID can never become a label
// and cardinality stays bounded (T55).
package metrics

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"math"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Type is a metric family's type.
type Type string

// Family types.
const (
	Gauge   Type = "gauge"
	Counter Type = "counter"
)

// Label is one label pair.
type Label struct{ Name, Value string }

// Sample is one series of a family.
type Sample struct {
	Labels []Label
	Value  float64
}

// Family is one metric with its samples, read at scrape time.
type Family struct {
	Name, Help string
	Type       Type
	// Samples returns the current samples; nil or empty skips the family.
	Samples func(ctx context.Context) []Sample
}

var (
	namePattern  = regexp.MustCompile(`^[a-z_][a-z0-9_]*$`)
	valuePattern = regexp.MustCompile(`^[a-z0-9_]{1,32}$`)
)

// SafeLabelValue reports whether v may be a label value: 1 to 32
// characters of a-z, 0-9 and underscore.
func SafeLabelValue(v string) bool { return valuePattern.MatchString(v) }

// Write renders the families as text exposition. Families with an invalid
// name, and samples with an invalid label name or value, are dropped.
func Write(ctx context.Context, families []Family) []byte {
	var b bytes.Buffer
	for _, f := range families {
		if !namePattern.MatchString(f.Name) || (f.Type != Gauge && f.Type != Counter) {
			continue
		}
		samples := f.Samples(ctx)
		var lines []string
		for _, s := range samples {
			line, ok := sampleLine(f.Name, s)
			if ok {
				lines = append(lines, line)
			}
		}
		if len(lines) == 0 {
			continue
		}
		fmt.Fprintf(&b, "# HELP %s %s\n# TYPE %s %s\n", f.Name, escapeHelp(f.Help), f.Name, f.Type)
		for _, l := range lines {
			b.WriteString(l)
		}
	}
	return b.Bytes()
}

func sampleLine(name string, s Sample) (string, bool) {
	var b strings.Builder
	b.WriteString(name)
	if len(s.Labels) > 0 {
		b.WriteByte('{')
		for i, l := range s.Labels {
			if !namePattern.MatchString(l.Name) || !SafeLabelValue(l.Value) {
				return "", false
			}
			if i > 0 {
				b.WriteByte(',')
			}
			// Safe values need no escaping.
			b.WriteString(l.Name + `="` + l.Value + `"`)
		}
		b.WriteByte('}')
	}
	b.WriteByte(' ')
	b.WriteString(formatValue(s.Value))
	b.WriteByte('\n')
	return b.String(), true
}

func formatValue(v float64) string {
	switch {
	case math.IsNaN(v):
		return "NaN"
	case math.IsInf(v, 1):
		return "+Inf"
	case math.IsInf(v, -1):
		return "-Inf"
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}

func escapeHelp(s string) string {
	return strings.NewReplacer(`\`, `\\`, "\n", `\n`).Replace(s)
}

// HandlerConfig configures Handler.
type HandlerConfig struct {
	Families []Family
	// Token, when set, is the bearer token every scrape must send.
	Token []byte
	// Timeout bounds collecting one scrape.
	Timeout time.Duration
}

// Path is the only path the handler serves.
const Path = "/metrics"

// maxConcurrent bounds scrapes in progress.
const maxConcurrent = 4

// Handler serves GET /metrics. It refuses browser requests (Origin or
// Sec-Fetch-* headers: Prometheus sends neither), so a web page cannot
// read it through DNS rebinding; without a token it also requires a
// loopback Host. With a token, the bearer token is compared in constant
// time.
func Handler(cfg HandlerConfig) http.Handler {
	if cfg.Timeout == 0 {
		cfg.Timeout = 10 * time.Second
	}
	var want [sha256.Size]byte
	if len(cfg.Token) > 0 {
		want = sha256.Sum256(cfg.Token)
	}
	slots := make(chan struct{}, maxConcurrent)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		h.Set("X-Content-Type-Options", "nosniff")
		if r.URL.Path != Path {
			http.Error(w, "not found", http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if browserRequest(r) {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		if len(cfg.Token) == 0 {
			if !loopbackHost(r.Host) {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
		} else {
			got, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
			sum := sha256.Sum256([]byte(got))
			if subtle.ConstantTimeCompare(sum[:], want[:]) != 1 || !ok {
				h.Set("WWW-Authenticate", `Bearer realm="metrics"`)
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			http.Error(w, "too many scrapes", http.StatusServiceUnavailable)
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), cfg.Timeout)
		defer cancel()
		body := Write(ctx, cfg.Families)
		h.Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		h.Set("Content-Length", strconv.Itoa(len(body)))
		w.WriteHeader(http.StatusOK)
		if r.Method == http.MethodGet {
			_, _ = w.Write(body)
		}
	})
}

// browserRequest reports whether a browser sent r.
func browserRequest(r *http.Request) bool {
	if r.Header.Get("Origin") != "" {
		return true
	}
	for k := range r.Header {
		if strings.HasPrefix(http.CanonicalHeaderKey(k), "Sec-Fetch-") {
			return true
		}
	}
	return false
}

// loopbackHost reports whether host (with an optional port) is a loopback
// address literal or "localhost", which DNS rebinding cannot produce.
func loopbackHost(host string) bool {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// Server timeouts for the metrics listener.
const (
	readHeaderTimeout = 5 * time.Second
	writeTimeout      = 20 * time.Second
	idleTimeout       = 60 * time.Second
	maxHeaderBytes    = 16 << 10
)

// NewServer returns the metrics listener's server for h.
func NewServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readHeaderTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		MaxHeaderBytes:    maxHeaderBytes,
	}
}
