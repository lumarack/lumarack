package auditexport

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lumarack/lumarack/internal/core/audit"
	"github.com/lumarack/lumarack/internal/store"
	"github.com/lumarack/lumarack/internal/store/storetest"
)

func newLog(t *testing.T) *audit.Log {
	t.Helper()
	db, err := store.Open(t.Context(), storetest.Seeded(t, filepath.Join(t.TempDir(), "test.db")))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	if err := db.Migrate(t.Context()); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	return audit.New(db.DB)
}

func appendN(t *testing.T, l *audit.Log, from, n int) {
	t.Helper()
	for i := from; i < from+n; i++ {
		result := "success"
		if i%3 == 0 {
			result = "failure"
		}
		if err := l.Append(context.Background(), audit.Event{UserID: "u1", Target: "host:h1", Action: "ssh.connect",
			Result: result, Details: map[string]any{"i": i}}); err != nil {
			t.Fatalf("append: %v", err)
		}
	}
}

func discard() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fast makes the loop poll and back off in milliseconds.
func fast(e *Exporter) *Exporter {
	e.poll, e.minBO = 5*time.Millisecond, 5*time.Millisecond
	return e
}

// run starts e and returns the function that stops it and waits.
func run(t *testing.T, e *Exporter) func() {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		e.Run(ctx)
	}()
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		cancel()
		select {
		case <-done:
		case <-time.After(15 * time.Second):
			t.Fatal("exporter did not stop")
		}
	}
	t.Cleanup(stop)
	return stop
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	// A bound for a failure, not a pace: a loaded machine is slow, not wrong.
	deadline := time.Now().Add(time.Minute)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func verifyFile(t *testing.T, path string, wantEvents int64) {
	t.Helper()
	f, err := os.Open(path) // #nosec G304 -- a test file
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	rep, err := audit.VerifyExport(f)
	if err != nil || !rep.OK() || rep.Events != wantEvents {
		t.Fatalf("export of %s: %+v, %v; want %d intact events", path, rep, err, wantEvents)
	}
}

func lineCount(t *testing.T, path string) int {
	t.Helper()
	data, err := os.ReadFile(path) // #nosec G304 -- a test file
	if err != nil {
		return 0
	}
	return bytes.Count(data, []byte("\n"))
}

// TestFileExportResumes: every event arrives in order, a restart resumes
// from the stored cursor without duplicates, events written while it was
// down arrive after it, and a rotated-away file is created again.
func TestFileExportResumes(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	appendN(t, l, 0, 1200) // more than two batches
	stop := run(t, fast(New(l, discard(), NewFileSink(path))))
	waitFor(t, "first export", func() bool { return lineCount(t, path) == 1200 })
	appendN(t, l, 1200, 5)
	waitFor(t, "new events", func() bool { return lineCount(t, path) == 1205 })
	stop()
	verifyFile(t, path, 1205)
	if runtime.GOOS != "windows" {
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Errorf("mode %v, want 0600", info.Mode().Perm())
		}
	}

	appendN(t, l, 1205, 3) // while the exporter is down
	rotated := path + ".1"
	if err := os.Rename(path, rotated); err != nil {
		t.Fatal(err)
	}
	e := fast(New(l, discard(), NewFileSink(path)))
	stop = run(t, e)
	waitFor(t, "resume", func() bool { return lineCount(t, path) == 3 })
	stop()
	if lineCount(t, rotated) != 1205 {
		t.Fatalf("rotated file changed: %d lines", lineCount(t, rotated))
	}
	f, _ := os.ReadFile(path) // #nosec G304 -- a test file
	rep, err := audit.VerifyExport(bytes.NewReader(f))
	if err != nil || !rep.OK() || rep.Head.Seq != 1208 {
		t.Fatalf("resumed export %+v %v", rep, err)
	}
	if st := e.Stats(); len(st) != 1 || st[0].Kind != "file" || st[0].Seq != 1208 || st[0].LastSuccess.IsZero() {
		t.Fatalf("stats %+v", st)
	}
}

// TestNewDestinationGetsHistory: the cursor is per destination.
func TestNewDestinationGetsHistory(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	dir := t.TempDir()
	appendN(t, l, 0, 4)
	a, b := filepath.Join(dir, "a.jsonl"), filepath.Join(dir, "b.jsonl")
	stop := run(t, fast(New(l, discard(), NewFileSink(a))))
	waitFor(t, "a", func() bool { return lineCount(t, a) == 4 })
	stop()
	stop = run(t, fast(New(l, discard(), NewFileSink(b))))
	waitFor(t, "b", func() bool { return lineCount(t, b) == 4 })
	stop()
	verifyFile(t, b, 4)
	if CursorKey(NewFileSink(a)) == CursorKey(NewFileSink(b)) {
		t.Fatal("two destinations share a cursor")
	}
}

// TestFinalPassAtShutdown: events written just before the stop go out.
func TestFinalPassAtShutdown(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	e := New(l, discard(), NewFileSink(path))
	e.poll = time.Hour // only the final pass can pick up the second batch
	appendN(t, l, 0, 2)
	stop := run(t, e)
	waitFor(t, "first pass", func() bool { return lineCount(t, path) == 2 })
	appendN(t, l, 2, 3)
	stop()
	verifyFile(t, path, 5)
}

// flakySink fails its first writes, then records, or blocks when told to.
type flakySink struct {
	failures atomic.Int32
	block    chan struct{}
	entered  chan struct{} // if set, closed when Write first blocks
	once     sync.Once
	mu       sync.Mutex
	got      []int64
}

func (*flakySink) Kind() string        { return "stdout" }
func (*flakySink) Destination() string { return "flaky" }
func (*flakySink) Close() error        { return nil }
func (f *flakySink) Write(ctx context.Context, recs []audit.Record) error {
	if f.block != nil {
		if f.entered != nil {
			f.once.Do(func() { close(f.entered) })
		}
		select {
		case <-f.block:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	if f.failures.Add(-1) >= 0 {
		return errors.New("receiver down")
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, r := range recs {
		f.got = append(f.got, r.Seq)
	}
	return nil
}

func (f *flakySink) seqs() []int64 {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]int64(nil), f.got...)
}

// TestRetryAfterErrors: a failing receiver gets the same batch again, in
// order, and the errors are counted.
func TestRetryAfterErrors(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	appendN(t, l, 0, 10)
	s := &flakySink{}
	s.failures.Store(3)
	e := fast(New(l, discard(), s))
	run(t, e)
	waitFor(t, "delivery", func() bool { return len(s.seqs()) == 10 })
	for i, seq := range s.seqs() {
		if seq != int64(i+1) {
			t.Fatalf("delivered %v", s.seqs())
		}
	}
	if e.Stats()[0].Errors != 3 {
		t.Fatalf("errors = %d, want 3", e.Stats()[0].Errors)
	}
}

// TestDeadReceiverNeverBlocksAudit (G4, T56): with a receiver that never
// answers, audit writes still complete. The appends run while the sink is
// provably stuck in Write, and nothing is delivered until it is released,
// so an append that waited on the exporter would never return. The
// deadline only turns such a hang into a failure; it is no speed budget.
func TestDeadReceiverNeverBlocksAudit(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	s := &flakySink{block: make(chan struct{}), entered: make(chan struct{})}
	run(t, fast(New(l, discard(), s)))
	appendN(t, l, 0, 1)
	select {
	case <-s.entered: // the sink is now stuck in Write
	case <-time.After(30 * time.Second):
		t.Fatal("the exporter never called Write")
	}

	done := make(chan error, 1)
	go func() {
		for i := 1; i <= 200; i++ {
			if err := l.Append(context.Background(), audit.Event{UserID: "u1", Target: "host:h1",
				Action: "ssh.connect", Result: "success", Details: map[string]any{"i": i}}); err != nil {
				done <- err
				return
			}
		}
		done <- nil
	}()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("append: %v", err)
		}
	case <-time.After(60 * time.Second):
		close(s.block) // let the test end
		t.Fatal("audit appends blocked on a stuck receiver")
	}
	if got := s.seqs(); len(got) != 0 {
		t.Fatalf("the stuck sink delivered %v before it was released", got)
	}

	close(s.block)
	waitFor(t, "catch-up", func() bool { return len(s.seqs()) == 201 })
}

func TestUnsafeFileRefused(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	appendN(t, l, 0, 1)
	recs, _ := l.Records(t.Context(), 0, 10)
	dir := t.TempDir()
	if err := NewFileSink(dir).Write(t.Context(), recs); err == nil {
		t.Error("a directory was accepted")
	}
	if runtime.GOOS == "windows" {
		return
	}
	path := filepath.Join(dir, "shared.jsonl")
	if err := os.WriteFile(path, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, 0o666); err != nil { // #nosec G302 -- the unsafe mode under test
		t.Fatal(err)
	}
	if err := NewFileSink(path).Write(t.Context(), recs); !errors.Is(err, ErrUnsafeFile) {
		t.Errorf("world-writable file: %v", err)
	}
	// A symbolic link is never followed, even to a private regular file.
	target := filepath.Join(dir, "lumarack.db")
	if err := os.WriteFile(target, []byte("db"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.jsonl")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if err := NewFileSink(link).Write(t.Context(), recs); err == nil {
		t.Error("a symbolic link was followed")
	}
	if data, _ := os.ReadFile(target); string(data) != "db" { // #nosec G304 -- a test file
		t.Errorf("link target changed: %q", data)
	}
	// A directory other users can write is refused.
	shared := filepath.Join(t.TempDir(), "shared")
	if err := os.Mkdir(shared, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(shared, 0o777); err != nil { // #nosec G302 -- the unsafe mode under test
		t.Fatal(err)
	}
	if err := NewFileSink(filepath.Join(shared, "a.jsonl")).Write(t.Context(), recs); !errors.Is(err, ErrUnsafeFile) {
		t.Errorf("world-writable directory: %v", err)
	}
}

func TestStreamSink(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	appendN(t, l, 0, 3)
	var buf safeBuffer
	run(t, fast(New(l, discard(), NewStreamSink(&buf))))
	waitFor(t, "stream", func() bool { return strings.Count(buf.String(), "\n") == 3 })
	rep, err := audit.VerifyExport(strings.NewReader(buf.String()))
	if err != nil || !rep.OK() || rep.Events != 3 {
		t.Fatalf("%+v %v", rep, err)
	}
}

type safeBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *safeBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *safeBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// rfc5424 matches the header the sink writes.
var rfc5424 = regexp.MustCompile(`^<(\d+)>1 (\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{6}Z) (\S+) lumarack - audit - (\{.*\})$`)

// checkMessage parses one syslog message and returns its JSON line.
func checkMessage(t *testing.T, msg string) audit.Record {
	t.Helper()
	m := rfc5424.FindStringSubmatch(msg)
	if m == nil {
		t.Fatalf("not RFC 5424: %q", msg)
	}
	r, err := audit.ParseLine([]byte(m[4]))
	if err != nil || !r.HashOK() {
		t.Fatalf("message body does not verify: %v", err)
	}
	pri, _ := strconv.Atoi(m[1])
	want := 10*8 + 6
	if r.Result != "success" {
		want = 10*8 + 5
	}
	if pri != want || m[3] != "test-host" {
		t.Fatalf("PRI %d host %q for result %s", pri, m[3], r.Result)
	}
	return r
}

func selfSigned(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "syslog.test"},
		DNSNames: []string{"syslog.test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

// readFrames reads RFC 5425 octet-counted frames from c until it closes.
func readFrames(c net.Conn, out chan<- string) {
	br := bufio.NewReader(c)
	for {
		n, err := br.ReadString(' ')
		if err != nil {
			return
		}
		size, err := strconv.Atoi(strings.TrimSuffix(n, " "))
		if err != nil || size <= 0 || size > 1<<20 {
			return
		}
		buf := make([]byte, size)
		if _, err := io.ReadFull(br, buf); err != nil {
			return
		}
		out <- string(buf)
	}
}

// TestSyslogTLS: octet-counted RFC 5424 over a verified TLS connection,
// reconnecting after the receiver drops the connection.
func TestSyslogTLS(t *testing.T) {
	t.Parallel()
	cert, pool := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	msgs := make(chan string, 100)
	conns := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			conns <- c
			go readFrames(c, msgs)
		}
	}()
	l := newLog(t)
	appendN(t, l, 0, 3)
	s, err := NewSyslogSink(SyslogConfig{Address: ln.Addr().String(), Transport: TransportTLS, RootCAs: pool,
		ServerName: "syslog.test", Hostname: "test-host"})
	if err != nil {
		t.Fatal(err)
	}
	run(t, fast(New(l, discard(), s)))
	for i := 1; i <= 3; i++ {
		if r := checkMessage(t, <-msgs); r.Seq != int64(i) {
			t.Fatalf("seq %d, want %d", r.Seq, i)
		}
	}
	_ = (<-conns).Close() // the receiver restarts
	// Wait until the sink sees the close, as a real receiver's restart
	// would long before the next event. Until then a batch may go into
	// the dead connection, the window peerClosed documents.
	waitFor(t, "the sink to see the close", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.conn == nil || peerClosed(s.conn)
	})
	appendN(t, l, 3, 2)
	for i := 4; i <= 5; i++ {
		select {
		case m := <-msgs:
			if r := checkMessage(t, m); r.Seq != int64(i) {
				t.Fatalf("seq %d, want %d", r.Seq, i)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("no message after the receiver restarted")
		}
	}
}

// TestSyslogTLSVerifies: a receiver whose certificate does not verify gets
// nothing, and the attempt counts as an error.
func TestSyslogTLSVerifies(t *testing.T) {
	t.Parallel()
	cert, _ := selfSigned(t)
	_, otherPool := selfSigned(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { _, _ = io.Copy(io.Discard, c) }()
		}
	}()
	l := newLog(t)
	appendN(t, l, 0, 1)
	for name, cfg := range map[string]SyslogConfig{
		"wrong CA":   {RootCAs: otherPool, ServerName: "syslog.test"},
		"wrong name": {RootCAs: otherPool, ServerName: "other.test"},
	} {
		cfg.Address, cfg.Transport = ln.Addr().String(), TransportTLS
		s, err := NewSyslogSink(cfg)
		if err != nil {
			t.Fatal(err)
		}
		recs, _ := l.Records(t.Context(), 0, 10)
		if err := s.Write(t.Context(), recs); err == nil {
			t.Errorf("%s: write succeeded", name)
		}
	}
}

func TestSyslogUDP(t *testing.T) {
	t.Parallel()
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pc.Close() })
	l := newLog(t)
	appendN(t, l, 0, 3)
	s, err := NewSyslogSink(SyslogConfig{Address: pc.LocalAddr().String(), Transport: TransportUDP, Hostname: "test-host"})
	if err != nil {
		t.Fatal(err)
	}
	run(t, fast(New(l, discard(), s)))
	buf := make([]byte, 65536)
	for i := 1; i <= 3; i++ {
		_ = pc.SetReadDeadline(time.Now().Add(10 * time.Second))
		n, _, err := pc.ReadFrom(buf)
		if err != nil {
			t.Fatal(err)
		}
		if r := checkMessage(t, string(buf[:n])); r.Seq != int64(i) {
			t.Fatalf("seq %d, want %d", r.Seq, i)
		}
	}
}

func TestSyslogConfigRefusals(t *testing.T) {
	t.Parallel()
	_, pool := selfSigned(t)
	for name, cfg := range map[string]SyslogConfig{
		"no port":       {Address: "syslog.test", Transport: TransportTLS},
		"no host":       {Address: ":6514", Transport: TransportTLS},
		"tcp":           {Address: "syslog.test:514", Transport: "tcp"},
		"udp with CA":   {Address: "syslog.test:514", Transport: TransportUDP, RootCAs: pool},
		"udp with name": {Address: "syslog.test:514", Transport: TransportUDP, ServerName: "x"},
	} {
		if _, err := NewSyslogSink(cfg); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if h := syslogHostname("bad host"); h != "-" {
		t.Errorf("hostname with a space = %q", h)
	}
}
