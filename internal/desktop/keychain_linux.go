//go:build linux

package desktop

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

// The freedesktop Secret Service (GNOME Keyring, KWallet) over the user's
// session bus (T10.4 Decision 3). The session uses the "plain" algorithm:
// the secret crosses the user's own session bus, which the bus daemon
// limits to the same uid, unencrypted. The encrypted algorithm needs
// DH-1024 and AES-CBC, a new cryptographic primitive the plan does not
// allow (residual recorded in T92).
const (
	ssBus        = "org.freedesktop.secrets"
	ssPath       = dbus.ObjectPath("/org/freedesktop/secrets")
	ssService    = "org.freedesktop.Secret.Service"
	ssItem       = "org.freedesktop.Secret.Item"
	ssPromptItf  = "org.freedesktop.Secret.Prompt"
	ssCollection = "org.freedesktop.Secret.Collection"
	// ssTimeout bounds each call that needs no user; ssPromptTimeout the
	// wait for an unlock dialog.
	ssTimeout       = 5 * time.Second
	ssPromptTimeout = 90 * time.Second
	// ssMaxSecret bounds a stored secret; the key is 32 bytes.
	ssMaxSecret = 1024
)

// ssSecret is the Secret Service's (oayays) Secret struct.
type ssSecret struct {
	Session     dbus.ObjectPath
	Parameters  []byte
	Value       []byte
	ContentType string
}

type secretService struct{}

// SystemKeychain returns the Secret Service keychain; Available is false
// when no service answers on the session bus, and only the passphrase
// unlock is offered then.
func SystemKeychain() Keychain { return secretService{} }

// attrs are the item's lookup attributes (application=lumarack, target=a
// hash of the keychain target, so the data directory's path is not stored
// in the clear).
func ssAttrs(target string) map[string]string {
	sum := sha256.Sum256([]byte(target))
	return map[string]string{"application": "lumarack", "target": hex.EncodeToString(sum[:16])}
}

// ssClient is one connection and one plain session.
type ssClient struct {
	conn    *dbus.Conn
	svc     dbus.BusObject
	session dbus.ObjectPath
}

func openSS(ctx context.Context) (*ssClient, error) {
	addr, err := sessionBusAddress()
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeychainUnavailable, err)
	}
	conn, err := dbus.Connect(addr, dbus.WithContext(ctx))
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrKeychainUnavailable, err)
	}
	c := &ssClient{conn: conn, svc: conn.Object(ssBus, ssPath)}
	var out dbus.Variant
	if err := c.svc.CallWithContext(ctx, ssService+".OpenSession", 0, "plain", dbus.MakeVariant("")).
		Store(&out, &c.session); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("%w: %w", ErrKeychainUnavailable, err)
	}
	return c, nil
}

func (c *ssClient) close() {
	_ = c.svc.Call(ssService+".Close", 0).Err // best effort; the session ends with the connection anyway
	_ = c.conn.Close()
}

// prompt runs a prompt the service returned ("/" means none) and waits for
// it to complete; a dismissed prompt is an error.
func (c *ssClient) prompt(ctx context.Context, p dbus.ObjectPath) error {
	if p == "/" {
		return nil
	}
	ctx, cancel := context.WithTimeout(ctx, ssPromptTimeout)
	defer cancel()
	sigs := make(chan *dbus.Signal, 4)
	c.conn.Signal(sigs)
	defer c.conn.RemoveSignal(sigs)
	if err := c.conn.AddMatchSignalContext(ctx, dbus.WithMatchObjectPath(p), dbus.WithMatchInterface(ssPromptItf),
		dbus.WithMatchMember("Completed")); err != nil {
		return err
	}
	if err := c.conn.Object(ssBus, p).CallWithContext(ctx, ssPromptItf+".Prompt", 0, "").Err; err != nil {
		return err
	}
	for {
		select {
		case s := <-sigs:
			if s.Path != p || s.Name != ssPromptItf+".Completed" || len(s.Body) < 1 {
				continue
			}
			if dismissed, _ := s.Body[0].(bool); dismissed {
				return errors.New("the keyring prompt was dismissed")
			}
			return nil
		case <-ctx.Done():
			return fmt.Errorf("waiting for the keyring prompt: %w", ctx.Err())
		}
	}
}

// unlock unlocks objs, prompting if needed.
func (c *ssClient) unlock(ctx context.Context, objs []dbus.ObjectPath) error {
	if len(objs) == 0 {
		return nil
	}
	var done []dbus.ObjectPath
	var p dbus.ObjectPath
	if err := c.svc.CallWithContext(ctx, ssService+".Unlock", 0, objs).Store(&done, &p); err != nil {
		return err
	}
	return c.prompt(ctx, p)
}

// find returns the items with the target's attributes, all unlocked.
func (c *ssClient) find(ctx context.Context, target string) ([]dbus.ObjectPath, error) {
	var unlocked, locked []dbus.ObjectPath
	if err := c.svc.CallWithContext(ctx, ssService+".SearchItems", 0, ssAttrs(target)).Store(&unlocked, &locked); err != nil {
		return nil, err
	}
	if err := c.unlock(ctx, locked); err != nil {
		return nil, err
	}
	return append(unlocked, locked...), nil
}

// Available reports whether a Secret Service answers on the session bus.
func (secretService) Available() bool {
	ctx, cancel := context.WithTimeout(context.Background(), ssTimeout)
	defer cancel()
	c, err := openSS(ctx)
	if err != nil {
		return false
	}
	defer c.close()
	var coll dbus.ObjectPath
	return c.svc.CallWithContext(ctx, ssService+".ReadAlias", 0, "default").Store(&coll) == nil && coll != "/"
}

func (secretService) Set(target string, secret []byte) error {
	if len(secret) == 0 || len(secret) > ssMaxSecret {
		return errors.New("keychain secret has an invalid size")
	}
	ctx, cancel := context.WithTimeout(context.Background(), ssPromptTimeout+ssTimeout)
	defer cancel()
	c, err := openSS(ctx)
	if err != nil {
		return err
	}
	defer c.close()
	var coll dbus.ObjectPath
	if err := c.svc.CallWithContext(ctx, ssService+".ReadAlias", 0, "default").Store(&coll); err != nil || coll == "/" {
		return ErrKeychainUnavailable
	}
	if err := c.unlock(ctx, []dbus.ObjectPath{coll}); err != nil {
		return fmt.Errorf("unlocking the keyring: %w", err)
	}
	props := map[string]dbus.Variant{
		ssItem + ".Label":      dbus.MakeVariant("Lumarack vault key"),
		ssItem + ".Attributes": dbus.MakeVariant(ssAttrs(target)),
	}
	s := ssSecret{Session: c.session, Parameters: []byte{}, Value: secret, ContentType: "application/octet-stream"}
	var item, p dbus.ObjectPath
	if err := c.conn.Object(ssBus, coll).CallWithContext(ctx, ssCollection+".CreateItem", 0, props, s, true).
		Store(&item, &p); err != nil {
		return fmt.Errorf("storing the key: %w", err)
	}
	return c.prompt(ctx, p)
}

func (secretService) Get(target string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), ssPromptTimeout+ssTimeout)
	defer cancel()
	c, err := openSS(ctx)
	if err != nil {
		return nil, err
	}
	defer c.close()
	items, err := c.find(ctx, target)
	if err != nil {
		return nil, fmt.Errorf("looking for the key: %w", err)
	}
	if len(items) == 0 {
		return nil, ErrNoKey
	}
	var got map[dbus.ObjectPath]ssSecret
	if err := c.svc.CallWithContext(ctx, ssService+".GetSecrets", 0, items[:1], c.session).Store(&got); err != nil {
		return nil, fmt.Errorf("reading the key: %w", err)
	}
	s, ok := got[items[0]]
	if !ok || len(s.Value) == 0 || len(s.Value) > ssMaxSecret {
		return nil, ErrNoKey
	}
	out := append([]byte(nil), s.Value...)
	for _, v := range got {
		clear(v.Value)
	}
	return out, nil
}

func (secretService) Delete(target string) error {
	ctx, cancel := context.WithTimeout(context.Background(), ssPromptTimeout+ssTimeout)
	defer cancel()
	c, err := openSS(ctx)
	if err != nil {
		return err
	}
	defer c.close()
	items, err := c.find(ctx, target)
	if err != nil {
		return fmt.Errorf("looking for the key: %w", err)
	}
	for _, it := range items {
		var p dbus.ObjectPath
		if err := c.conn.Object(ssBus, it).CallWithContext(ctx, ssItem+".Delete", 0).Store(&p); err != nil {
			return fmt.Errorf("deleting the key: %w", err)
		}
		if err := c.prompt(ctx, p); err != nil {
			return err
		}
	}
	return nil
}

// sessionBusAddress finds the user's session bus without godbus'
// ConnectSessionBus, which can run "dbus-launch" found on PATH and sets
// environment variables (T8.D2 Decision 3). Only a unix socket is used, so
// the key never crosses a network: DBUS_SESSION_BUS_ADDRESS when it starts
// with "unix:", else $XDG_RUNTIME_DIR/bus when that is a socket owned by
// this user.
func sessionBusAddress() (string, error) {
	if a := os.Getenv("DBUS_SESSION_BUS_ADDRESS"); strings.HasPrefix(a, "unix:") {
		return a, nil
	} else if a != "" {
		return "", errors.New("the session bus address is not a unix socket")
	}
	dir := os.Getenv("XDG_RUNTIME_DIR")
	if !filepath.IsAbs(dir) {
		return "", errors.New("no session bus address")
	}
	path := filepath.Join(dir, "bus")
	fi, err := os.Lstat(path) // #nosec G703 -- XDG_RUNTIME_DIR is the user's own; the socket owner is checked
	if err != nil || fi.Mode()&os.ModeSocket == 0 || !ownedByMe(fi) {
		return "", errors.New("no session bus socket")
	}
	return "unix:path=" + path, nil
}
