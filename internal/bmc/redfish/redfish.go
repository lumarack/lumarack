// Package redfish reads BMCs through Redfish over the pinned tlslegacy
// clients (T5.1): the collector's bounded polls, ComputerSystem.Reset, and
// the virtual media actions (T9.9b).
// It implements internal/core/redfish's Reader, which keeps net/http out of
// the core package. Every answer is treated as hostile (X4, T30): bodies,
// depth, tokens, members, requests and time are bounded, and links are
// confined to the BMC's own Redfish paths.
package redfish

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/lumarack/lumarack/internal/bmc/tlslegacy"
	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/inventory"
	"github.com/lumarack/lumarack/internal/core/org"
	rf "github.com/lumarack/lumarack/internal/core/redfish"
)

// Time bounds (T30).
const (
	requestTimeout = 10 * time.Second
	pollTimeout    = 45 * time.Second
	resetTimeout   = 30 * time.Second
	// mediaTimeout bounds one virtual media read or action (T9.9b).
	mediaTimeout = 30 * time.Second
)

// Pins are the pinned clients and the pin check.
type Pins interface {
	CollectorClient(ctx context.Context, workspaceID, hostID, endpointID, fingerprint string, cfg tlslegacy.ClientConfig) (*http.Client, error)
	Client(ctx context.Context, actorID, workspaceID, hostID, endpointID string, cfg tlslegacy.ClientConfig) (*http.Client, error)
	Ready(ctx context.Context, actorID, workspaceID, hostID, endpointID string) (tlslegacy.Ready, error)
	PinState(ctx context.Context, workspaceID, hostID, endpointID string) (string, error)
}

// Inventory resolves an endpoint and its host's BMC profile.
type Inventory interface {
	Host(ctx context.Context, workspaceID, hostID string) (inventory.HostView, []inventory.Endpoint, error)
	HostSettings(ctx context.Context, workspaceID, hostID string) (org.Settings, org.ResolvedSettings, error)
}

// Credentials reads BMC credentials.
type Credentials interface {
	UseForHost(ctx context.Context, actorID, workspaceID, hostID, profileID string, k credential.Kind, to credential.Address) (credential.Credential, error)
	UseUnattended(ctx context.Context, workspaceID, profileID string, k credential.Kind, to credential.Address) (credential.Credential, error)
}

// Reader implements rf.Reader.
type Reader struct {
	pins  Pins
	inv   Inventory
	creds Credentials
	// request, poll, reset and media bound each request, a Collect, a
	// Reset and a virtual media call; tests shorten them.
	request, poll, reset, media time.Duration
}

var (
	_ rf.Reader    = (*Reader)(nil)
	_ rf.PinReader = (*Reader)(nil)

	_ rf.LoginTester = (*Reader)(nil)
)

// PinState returns the fingerprint of the endpoint's confirmed pin, for
// the collector: rf.ErrPinUnconfirmed, rf.ErrPinChanged or rf.ErrNotBMC
// otherwise. It reads only.
func (r *Reader) PinState(ctx context.Context, workspaceID, hostID, endpointID string) (string, error) {
	fp, err := r.pins.PinState(ctx, workspaceID, hostID, endpointID)
	switch {
	case err == nil:
		return fp, nil
	case errors.Is(err, tlslegacy.ErrPinUnconfirmed):
		return "", rf.ErrPinUnconfirmed
	case errors.Is(err, tlslegacy.ErrPinChanged):
		return "", rf.ErrPinChanged
	case errors.Is(err, tlslegacy.ErrNotFound):
		return "", rf.ErrNotBMC
	}
	return "", err
}

// New returns a Reader.
func New(pins Pins, inv Inventory, creds Credentials) *Reader {
	return &Reader{pins: pins, inv: inv, creds: creds, request: requestTimeout, poll: pollTimeout, reset: resetTimeout,
		media: mediaTimeout}
}

// config bounds each response to 1 MiB and each request in time.
func (r *Reader) config() tlslegacy.ClientConfig {
	return tlslegacy.ClientConfig{MaxBodyBytes: maxBodyBytes, RequestTimeout: r.request}
}

// endpoint returns the BMC endpoint's base URL and the host's resolved
// BMC profile, read fresh: the profile is never one a caller chose.
func (r *Reader) endpoint(ctx context.Context, t rf.Target) (url.URL, string, error) {
	base, err := r.base(ctx, t)
	if err != nil {
		return url.URL{}, "", err
	}
	_, res, err := r.inv.HostSettings(ctx, t.WorkspaceID, t.HostID)
	if err != nil {
		return url.URL{}, "", err
	}
	if res.BMCCredentialProfile.Value == nil {
		return url.URL{}, "", rf.ErrNoProfile
	}
	return base, *res.BMCCredentialProfile.Value, nil
}

// base returns the BMC endpoint's base URL.
func (r *Reader) base(ctx context.Context, t rf.Target) (url.URL, error) {
	_, eps, err := r.inv.Host(ctx, t.WorkspaceID, t.HostID)
	if errors.Is(err, inventory.ErrNotFound) {
		return url.URL{}, rf.ErrNotBMC
	}
	if err != nil {
		return url.URL{}, err
	}
	for _, e := range eps {
		if e.ID == t.EndpointID && e.Kind == "bmc" {
			return url.URL{Scheme: "https", Host: hostPort(e.Address, e.Port)}, nil
		}
	}
	return url.URL{}, rf.ErrNotBMC
}

// bound is config for a client that carries a password: it goes only to the
// certificate the password was checked for (T211).
func (r *Reader) bound(fingerprint string) tlslegacy.ClientConfig {
	c := r.config()
	c.Fingerprint = fingerprint
	return c
}

func hostPort(addr string, port int) string { return net.JoinHostPort(addr, strconv.Itoa(port)) }

// password checks the credential is a password, clearing it if not.
// bmcAddress is where a BMC's password goes (T211).
func bmcAddress(base url.URL, fingerprint, endpointID string) credential.Address {
	port, _ := strconv.Atoi(base.Port())
	return credential.Address{Host: base.Hostname(), Port: port, Key: fingerprint, Endpoint: endpointID}
}

func password(c *credential.Credential, err error) error {
	if errors.Is(err, credential.ErrNewAddress) {
		return rf.ErrNewAddress
	}
	if err != nil {
		if errors.Is(err, credential.ErrNotFound) || errors.Is(err, credential.ErrWrongKind) ||
			errors.Is(err, credential.ErrUnreadable) {
			return rf.ErrCredential
		}
		return mapErr(err)
	}
	if c.SecretType != credential.SecretPassword {
		c.Clear()
		return rf.ErrCredential
	}
	return nil
}

// Collect polls t with no user present (T49): over CollectorClient, bound
// to t.Fingerprint, with the host's own resolved credential, which must
// still be t.ProfileID. It reads at most 32 resources in 45 s.
func (r *Reader) Collect(ctx context.Context, t rf.Target) (rf.Snapshot, error) {
	ctx, cancel := context.WithTimeout(ctx, r.poll)
	defer cancel()
	base, profile, err := r.endpoint(ctx, t)
	if err != nil {
		return rf.Snapshot{}, err
	}
	if profile != t.ProfileID {
		return rf.Snapshot{}, rf.ErrNoProfile
	}
	c, err := r.pins.CollectorClient(ctx, t.WorkspaceID, t.HostID, t.EndpointID, t.Fingerprint, r.config())
	if err != nil {
		return rf.Snapshot{}, mapErr(err)
	}
	defer c.CloseIdleConnections()
	cred, err := r.creds.UseUnattended(ctx, t.WorkspaceID, profile, credential.KindBMC, bmcAddress(base, t.Fingerprint, t.EndpointID))
	if err := password(&cred, err); err != nil {
		return rf.Snapshot{}, err
	}
	defer cred.Clear()
	cn := &conn{c: c, base: base, cred: &cred, left: maxRequests, timeout: r.request}
	return cn.collect(ctx)
}

// root reads the service root's Systems and Chassis links.
func (c *conn) root(ctx context.Context) (systems, chassis string, err error) {
	var root struct {
		Systems *link `json:"Systems"`
		Chassis *link `json:"Chassis"`
	}
	switch err := c.get(ctx, rootPath+"/", &root); {
	case errors.Is(err, errNotFound), errors.Is(err, rf.ErrInvalid):
		// A 404 or a non-Redfish answer at the root.
		return "", "", rf.ErrNoRedfish
	case err != nil:
		return "", "", err
	}
	if root.Systems != nil {
		systems, _ = confine(rootPath, root.Systems.ID, 1)
	}
	if root.Chassis != nil {
		chassis, _ = confine(rootPath, root.Chassis.ID, 1)
	}
	return systems, chassis, nil
}

// fatal reports errors that end a poll: the BMC refused the credential,
// the pin no longer holds, the vault sealed, or time ran out.
func fatal(err error) bool {
	return err != nil && !errors.Is(err, errNotFound) && !errors.Is(err, rf.ErrInvalid) &&
		!errors.Is(err, rf.ErrBMC) && !errors.Is(err, errBudget)
}

// collect walks the root, Systems and Chassis.
func (c *conn) collect(ctx context.Context) (rf.Snapshot, error) {
	snap := rf.Snapshot{Systems: []rf.System{}, Chassis: []rf.Chassis{}}
	sysPath, chPath, err := c.root(ctx)
	if err != nil {
		return rf.Snapshot{}, err
	}
	for _, p := range c.list(ctx, sysPath, maxSystems, &snap) {
		var s system
		if err := c.get(ctx, p, &s); err != nil {
			if fatal(err) {
				return rf.Snapshot{}, err
			}
			snap.Dropped++
			continue
		}
		snap.Systems = append(snap.Systems, s.snapshot(p, &snap.Dropped))
	}
	for _, p := range c.list(ctx, chPath, maxChassis, &snap) {
		ch, err := c.chassis(ctx, p, &snap)
		if fatal(err) {
			return rf.Snapshot{}, err
		}
		if err != nil {
			snap.Dropped++
			continue
		}
		snap.Chassis = append(snap.Chassis, ch)
	}
	if err := ctx.Err(); err != nil {
		return rf.Snapshot{}, mapErr(err)
	}
	return snap, nil
}

// list reads a collection's member paths; a failed read leaves it empty.
func (c *conn) list(ctx context.Context, path string, limit int, snap *rf.Snapshot) []string {
	if path == "" {
		return nil
	}
	var col collection
	if err := c.get(ctx, path, &col); err != nil {
		snap.Dropped++
		return nil
	}
	return members(path, col, limit, &snap.Dropped, &snap.Skipped)
}

func (s system) snapshot(path string, dropped *int) rf.System {
	id := lastSegment(path)
	if !ValidSystemID(id) {
		id = ""
	}
	return rf.System{ID: id, PowerState: powerState(s.PowerState), Health: health(s.Status.Health),
		HealthRollup: health(s.Status.HealthRollup), Conditions: conditions(s.Status.Conditions, dropped),
		ResetTypes: resetTypes(s.Actions.Reset)}
}

// chassis reads one Chassis and its thermal readings: Thermal, or else
// ThermalSubsystem's ThermalMetrics and Fans.
func (c *conn) chassis(ctx context.Context, path string, snap *rf.Snapshot) (rf.Chassis, error) {
	var x chassis
	if err := c.get(ctx, path, &x); err != nil {
		return rf.Chassis{}, err
	}
	ch := rf.Chassis{ID: clean(lastSegment(path), maxName), Health: health(x.Status.Health),
		HealthRollup: health(x.Status.HealthRollup), Conditions: conditions(x.Status.Conditions, &snap.Dropped),
		Temperatures: []rf.Reading{}, Fans: []rf.Reading{}}
	follow := func(l *link, depth int, v any) (bool, error) {
		if l == nil {
			return false, nil
		}
		p, ok := confine(path, l.ID, depth)
		if !ok {
			snap.Skipped++
			return false, nil
		}
		if err := c.get(ctx, p, v); err != nil {
			if fatal(err) {
				return false, err
			}
			snap.Dropped++
			return false, nil
		}
		return true, nil
	}
	var th thermal
	ok, err := follow(x.Thermal, 0, &th)
	if err != nil || ok {
		th.into(&ch, &snap.Dropped)
		return ch, err
	}
	var sub thermalSubsystem
	if ok, err := follow(x.ThermalSubsystem, 0, &sub); err != nil || !ok {
		return ch, err
	}
	path = mustConfine(path, x.ThermalSubsystem.ID)
	var m thermalMetrics
	if ok, err := follow(sub.ThermalMetrics, 0, &m); err != nil {
		return ch, err
	} else if ok {
		m.into(&ch, &snap.Dropped)
	}
	var fans collection
	if ok, err := follow(sub.Fans, 0, &fans); err != nil || !ok {
		return ch, err
	}
	fansPath := mustConfine(path, sub.Fans.ID)
	for _, p := range members(fansPath, fans, maxFanMembers, &snap.Dropped, &snap.Skipped) {
		var f fan
		if err := c.get(ctx, p, &f); err != nil {
			if fatal(err) {
				return ch, err
			}
			snap.Dropped++
			continue
		}
		if !absent(f.Status) {
			ch.Fans = append(ch.Fans, f.reading())
		}
	}
	return ch, nil
}

// mustConfine is confine for a link already confined.
func mustConfine(parent, ref string) string {
	p, _ := confine(parent, ref, 0)
	return p
}

// Reset sends ComputerSystem.Reset with resetType to the System whose
// short ID is system, as actorID: over the actor's own pinned client and
// credential, so connect, the seal and the pin are checked (T14, G7). It
// re-reads the System first and refuses a value the BMC does not allow
// without posting (T5.1 Decision 6). The caller checks power. It returns
// the host's resolved BMC profile once read, on success or failure.
func (r *Reader) Reset(ctx context.Context, actorID string, t rf.Target, system, resetType string) (string, error) {
	if !rf.ValidResetType(resetType) || !ValidSystemID(system) {
		return "", rf.ErrNotAllowed
	}
	ctx, cancel := context.WithTimeout(ctx, r.reset)
	defer cancel()
	base, profile, err := r.endpoint(ctx, t)
	if err != nil {
		return "", err
	}
	ready, err := r.pins.Ready(ctx, actorID, t.WorkspaceID, t.HostID, t.EndpointID)
	if err != nil {
		return profile, mapErr(err)
	}
	c, err := r.pins.Client(ctx, actorID, t.WorkspaceID, t.HostID, t.EndpointID, r.bound(ready.Fingerprint))
	if err != nil {
		return profile, mapErr(err)
	}
	defer c.CloseIdleConnections()
	cred, err := r.creds.UseForHost(ctx, actorID, t.WorkspaceID, t.HostID, profile, credential.KindBMC, bmcAddress(base, ready.Fingerprint, t.EndpointID))
	if err := password(&cred, err); err != nil {
		return profile, err
	}
	defer cred.Clear()
	cn := &conn{c: c, base: base, cred: &cred, left: maxRequests, timeout: r.request}
	return profile, cn.reset(ctx, system, resetType)
}

// TestLogin tries login on the BMC over actorID's own pinned client, which
// checks connect, the seal and the pin before anything is sent (G7, T157).
// The service root may answer anyone, so the systems collection decides. A
// refusal ends it at once: a wrong password is sent once.
func (r *Reader) TestLogin(ctx context.Context, actorID string, t rf.Target, login credential.Credential) error {
	ctx, cancel := context.WithTimeout(ctx, r.reset)
	defer cancel()
	base, err := r.base(ctx, t)
	if err != nil {
		return err
	}
	if _, err := r.pins.Ready(ctx, actorID, t.WorkspaceID, t.HostID, t.EndpointID); err != nil {
		return mapErr(err)
	}
	c, err := r.pins.Client(ctx, actorID, t.WorkspaceID, t.HostID, t.EndpointID, r.config())
	if err != nil {
		return mapErr(err)
	}
	defer c.CloseIdleConnections()
	cn := &conn{c: c, base: base, left: 3, timeout: r.request}
	// The root is read without the login: a BMC may check it there, refuse
	// it only at the next path, and count two failures. A BMC that hides its
	// root from strangers has its systems at the usual path.
	sysPath, _, err := cn.root(ctx)
	switch {
	case errors.Is(err, rf.ErrAuth):
		sysPath = rootPath + "/Systems"
	case err != nil:
		return err
	case sysPath == "":
		return rf.ErrNoRedfish
	}
	// One that shows its systems to strangers says nothing about a login.
	var col collection
	switch err := cn.get(ctx, sysPath, &col); {
	case err == nil:
		return rf.ErrUnasked
	case errors.Is(err, errNotFound):
		return rf.ErrNoRedfish
	case !errors.Is(err, rf.ErrAuth):
		return err
	}
	// On a connection of its own: Go sends a GET again when a kept one turns
	// out to be dead, which would be a second attempt.
	c.CloseIdleConnections()
	cn.cred = &login
	if err := cn.get(ctx, sysPath, &col); err != nil {
		if errors.Is(err, errNotFound) {
			return rf.ErrNoRedfish
		}
		if !errors.Is(err, rf.ErrAuth) {
			return fmt.Errorf("%w: %w", rf.ErrTestUnclear, err)
		}
		return err
	}
	return nil
}

func (c *conn) reset(ctx context.Context, systemID, resetType string) error {
	sysPath, _, err := c.root(ctx)
	if err != nil {
		return err
	}
	if sysPath == "" {
		return rf.ErrNotAllowed
	}
	var col collection
	if err := c.get(ctx, sysPath, &col); err != nil {
		return resetErr(err)
	}
	var dropped, skipped int
	path := ""
	for _, p := range members(sysPath, col, maxMembers, &dropped, &skipped) {
		if lastSegment(p) == systemID {
			path = p
			break
		}
	}
	if path == "" {
		return rf.ErrNotAllowed
	}
	var s system
	if err := c.get(ctx, path, &s); err != nil {
		return resetErr(err)
	}
	a := s.Actions.Reset
	if a == nil {
		return rf.ErrNotAllowed
	}
	target, ok := confine(path+"/Actions", a.Target, 0)
	allowed := false
	for _, v := range resetTypes(a) {
		allowed = allowed || v == resetType
	}
	if !ok || !allowed {
		return rf.ErrNotAllowed
	}
	body, _ := json.Marshal(map[string]string{"ResetType": resetType})
	if _, err := c.do(ctx, http.MethodPost, target, body); err != nil {
		if errors.Is(err, errNotFound) || errors.Is(err, rf.ErrBMC) || errors.Is(err, rf.ErrInvalid) {
			return rf.ErrResetRefused
		}
		return err
	}
	return nil
}

// resetErr maps a failed read before the reset.
func resetErr(err error) error {
	if errors.Is(err, errNotFound) {
		return rf.ErrNotAllowed
	}
	if errors.Is(err, errBudget) {
		return rf.ErrInvalid
	}
	return err
}
