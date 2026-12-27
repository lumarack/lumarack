package keyfile

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/credential/keyfile/keyfiletest"
)

// TestWithPuTTY logs in to a server of this test with PuTTY's own plink and
// the files that keyfiletest writes. So what the other tests read is what
// PuTTY reads too. It runs only where LUMARACK_PLINK names the program.
func TestWithPuTTY(t *testing.T) {
	plink := os.Getenv("LUMARACK_PLINK")
	if plink == "" {
		t.Skip("LUMARACK_PLINK is not set")
	}
	hostKey, err := ssh.NewSignerFromKey(edKey(t))
	if err != nil {
		t.Fatal(err)
	}
	short := make([]byte, 32)
	copy(short, "a seed that ends in zeros")
	for name, key := range map[string]any{"ed25519": edKey(t), "short": edSeed(short), "rsa": rsaKey(t, 3072)} {
		for _, o := range []keyfiletest.PPK{
			{Version: 2, Comment: "c"}, {Version: 3, Comment: "c"},
			{Version: 2, Comment: "c", Passphrase: pass}, {Version: 3, Comment: "c", Passphrase: pass},
			{Version: 3, Comment: "c", Passphrase: pass, KDF: "Argon2i"},
		} {
			t.Run(fmt.Sprintf("%s v%d locked=%v %s", name, o.Version, o.Passphrase != "", o.KDF), func(t *testing.T) {
				want := publicBytes(t, key)
				cfg := &ssh.ServerConfig{PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
					if !bytes.Equal(k.Marshal(), want) {
						return nil, ErrKeyType
					}
					return nil, nil
				}}
				cfg.AddHostKey(hostKey)
				ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
				if err != nil {
					t.Fatal(err)
				}
				defer func() { _ = ln.Close() }()
				done := make(chan error, 1)
				go func() {
					c, err := ln.Accept()
					if err != nil {
						done <- err
						return
					}
					// Succeeds only once the client signed with the key.
					sc, _, _, err := ssh.NewServerConn(c, cfg)
					if sc != nil {
						_ = sc.Close()
					}
					done <- err
				}()
				file := filepath.Join(t.TempDir(), "key.ppk")
				if err := os.WriteFile(file, keyfiletest.Write(key, o), 0o600); err != nil {
					t.Fatal(err)
				}
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, plink, "-ssh", "-noagent", "-no-antispoof", "-hostkey", ssh.FingerprintSHA256(hostKey.PublicKey()), //nolint:gosec // G204: named by whoever runs the test
					"-i", file, "-P", strconv.Itoa(ln.Addr().(*net.TCPAddr).Port), "tester@127.0.0.1", "true")
				cmd.Stdin = strings.NewReader(pass + "\r\n")
				out, _ := cmd.CombinedOutput()
				select {
				case err := <-done:
					if err != nil {
						t.Fatalf("%v: %s", err, out)
					}
				case <-time.After(time.Second):
					t.Fatalf("no connection: %s", out)
				}
			})
		}
	}
}
