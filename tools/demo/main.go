// Command demo fills an empty Lumarack with invented hosts, for the pictures of
// the README (docs/SCREENSHOTS.md) and for measuring.
//
//	go run ./tools/demo build -o bin/lumarack-demo
//	go run ./tools/demo hosts -password demo-pw
//	go run ./tools/demo seed -token <setup token> -save bin/demo.json
//
// The server of demo build is Lumarack with another dialler: every SSH
// and BMC connection goes to demo hosts or nowhere. Other functions, such as
// discovery or webhooks, are not changed: do not set them up in it. The seed talks only to a server on this computer and refuses one
// that is in use. Every name is made up and every address is one of the
// ranges kept for documentation (RFC 5737).
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "demo:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		return errors.New("use: demo build|hosts|seed [flags]")
	}
	fs := flag.NewFlagSet("demo "+args[0], flag.ContinueOnError)
	switch args[0] {
	case "build":
		hosts := fs.String("hosts", "127.0.0.1:2222", "where demo hosts will listen")
		out := fs.String("o", "bin/lumarack-demo", "the server to write")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return build(context.Background(), *hosts, *out)
	case "hosts":
		listen := fs.String("listen", "127.0.0.1:2222", "loopback address, as given to demo build")
		password := fs.String("password", "", "what every host takes as login and for sudo")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return serveHosts(context.Background(), *listen, *password)
	case "seed":
		o := seedOptions{}
		fs.StringVar(&o.url, "url", "http://127.0.0.1:8443", "address of the new server, on this computer")
		fs.StringVar(&o.token, "token", "", "setup token from the server's output")
		fs.StringVar(&o.save, "save", "bin/demo.json", "file for the new admin's login")
		fs.IntVar(&o.hosts, "hosts", 0, "add this many more hosts, for measuring")
		fs.StringVar(&o.ssh, "ssh", "", "user:password that the invented hosts take, to confirm their keys")
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		return seed(context.Background(), o)
	}
	return fmt.Errorf("unknown command %q", args[0])
}

// login is what seed saves for the scripts beside this file.
type login struct {
	URL       string `json:"url"`
	Username  string `json:"username"`
	Password  string `json:"password"`
	Workspace string `json:"workspace"`
	// Passphrase unseals the vault after a restart.
	Passphrase string `json:"passphrase"`
}

// client is a session on the server.
type client struct {
	base, cookie, csrf string
	http               http.Client
}

// local refuses any server that is not on this computer.
func local(raw string) (string, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%q is not an address of a server", raw)
	}
	if ip := net.ParseIP(u.Hostname()); u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return "", errors.New("only a server on this computer is filled with example data")
	}
	return u.Scheme + "://" + u.Host, nil
}

func (c *client) call(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		data, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Origin", c.base)
	req.Header.Set("Content-Type", "application/json")
	if c.cookie != "" {
		req.Header.Set("Cookie", c.cookie)
		req.Header.Set("X-CSRF-Token", c.csrf)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = res.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(res.Body, 32<<20))
	if err != nil {
		return err
	}
	if res.StatusCode >= 300 {
		return fmt.Errorf("%s %s: %s: %.300s", method, path, res.Status, data)
	}
	// Sent by hand: a cookie jar keeps a Secure cookie from a plain loopback address.
	for _, k := range res.Cookies() {
		c.cookie = k.Name + "=" + k.Value
	}
	if out == nil {
		return nil
	}
	return json.Unmarshal(data, out)
}

type seedOptions struct {
	url, token, save, ssh string
	hosts                 int
}

type id struct {
	ID string `json:"id"`
}

type endpoint struct {
	ID      string `json:"id,omitempty"`
	Kind    string `json:"kind"`
	Address string `json:"address"`
	Port    int    `json:"port"`
}

type host struct {
	name, folder, env string
	ssh, bmc          int // the last number of the address; 0 for none
	tags              []string
}

// The example data center: small, and like a real one.
var (
	folders = []string{"Berlin", "Berlin/Rack 1", "Berlin/Rack 2", "Vienna", "Vienna/Rack 1", "Lab"}
	example = []host{
		{"web-01", "Berlin/Rack 1", "prod", 10, 110, []string{"role:web", "os:ubuntu"}},
		{"web-02", "Berlin/Rack 1", "prod", 11, 111, []string{"role:web", "os:ubuntu"}},
		{"db-01", "Berlin/Rack 1", "prod", 12, 112, []string{"role:database"}},
		{"db-02", "Berlin/Rack 2", "prod", 13, 113, []string{"role:database"}},
		{"cache-01", "Berlin/Rack 2", "prod", 14, 114, []string{"role:cache"}},
		{"mail-01", "Berlin/Rack 2", "prod", 15, 115, []string{"role:mail"}},
		{"backup-01", "Vienna/Rack 1", "prod", 20, 120, []string{"role:backup"}},
		{"monitor-01", "Vienna/Rack 1", "prod", 21, 0, []string{"role:monitoring"}},
		{"web-staging-01", "Vienna/Rack 1", "staging", 30, 0, []string{"role:web"}},
		{"db-staging-01", "Vienna/Rack 1", "staging", 31, 0, []string{"role:database"}},
		{"build-01", "Lab", "lab", 40, 0, []string{"role:ci"}},
		{"build-02", "Lab", "lab", 41, 0, []string{"role:ci"}},
		{"test-vm-01", "Lab", "lab", 42, 0, nil},
	}
)

func secret() string { return "demo-" + rand.Text() }

func seed(ctx context.Context, o seedOptions) error {
	base, err := local(o.url)
	if err != nil {
		return err
	}
	user, password, ok := strings.Cut(o.ssh, ":")
	if !ok {
		return errors.New("give -ssh user:password, as the invented hosts take it")
	}
	c := &client{base: base}
	l := login{URL: base, Username: "demo", Password: secret(), Passphrase: secret()}
	if err := c.call(ctx, "POST", "/api/setup", map[string]string{"token": o.token, "username": l.Username, "password": l.Password, "vaultPassphrase": l.Passphrase}, nil); err != nil {
		return fmt.Errorf("setting up: %w", err)
	}
	var s struct {
		CSRF string `json:"csrfToken"`
	}
	if err := c.call(ctx, "GET", "/api/session", nil, &s); err != nil {
		return err
	}
	c.csrf = s.CSRF
	var ws id
	if err := c.call(ctx, "POST", "/api/admin/workspaces", map[string]string{"name": "Example GmbH"}, &ws); err != nil {
		return err
	}
	if err := c.call(ctx, "PUT", "/api/admin/workspaces/"+ws.ID+"/members/"+l.Username, map[string]string{"role": "admin"}, nil); err != nil {
		return err
	}
	l.Workspace = ws.ID
	data, err := json.Marshal(l) //nolint:gosec // the login of a throwaway server, for the scripts beside this file
	if err != nil {
		return err
	}
	if err := os.WriteFile(o.save, data, 0o600); err != nil {
		return err
	}
	at := "/api/workspaces/" + ws.ID
	ids := map[string]string{}
	mkdir := func(path string) error {
		parent, name := "", path
		if i := strings.LastIndex(path, "/"); i > 0 {
			parent, name = path[:i], path[i+1:]
		}
		in := map[string]any{"name": name}
		if parent != "" {
			in["parentId"] = ids[parent]
		}
		var f id
		err := c.call(ctx, "POST", at+"/folders", in, &f)
		ids[path] = f.ID
		return err
	}
	for _, f := range folders {
		if err := mkdir(f); err != nil {
			return err
		}
	}
	all := example
	for i := range o.hosts {
		// 50 hosts in a rack, 10 racks in a room.
		room, rack := fmt.Sprintf("Room %02d", i/500+1), ""
		rack = fmt.Sprintf("%s/Rack %02d", room, i/50+1)
		for _, f := range []string{room, rack} {
			if ids[f] == "" {
				if err := mkdir(f); err != nil {
					return err
				}
			}
		}
		env := []string{"prod", "prod", "staging", "lab"}[i%4]
		all = append(all, host{fmt.Sprintf("node-%04d", i+1), rack, env, i%60 + 1, 0, []string{"role:" + []string{"web", "db", "worker"}[i%3], fmt.Sprintf("batch:%d", i/100)}})
	}
	var profile id
	if err := c.call(ctx, "POST", at+"/credential-profiles", map[string]string{"name": "Linux admin", "kind": "ssh", "secretType": "password", "username": user, "secret": password}, &profile); err != nil {
		return err
	}
	if err := c.call(ctx, "PUT", at+"/server-tools-policy", map[string]string{"mode": "change"}, nil); err != nil {
		return err
	}
	start := time.Now()
	for i, h := range all {
		eps := []endpoint{{Kind: "ssh", Address: fmt.Sprintf("192.0.2.%d", h.ssh), Port: 22}}
		if h.bmc > 0 {
			eps = append(eps, endpoint{Kind: "bmc", Address: fmt.Sprintf("198.51.100.%d", h.bmc), Port: 443})
		}
		in := map[string]any{"name": h.name, "folderId": ids[h.folder], "endpoints": eps,
			"settings": map[string]any{"environment": h.env, "ssh_credential_profile": profile.ID}}
		if h.tags != nil {
			in["tags"] = h.tags
		}
		// Many hosts are for measuring: a few of them with keys are enough.
		if _, err := add(ctx, c, at, in, i < len(example) && (o.hosts == 0 || i < 9)); err != nil {
			return err
		}
	}
	if err := allowLogins(ctx, c, at, l.Password); err != nil {
		return err
	}
	if o.hosts == 0 {
		// Checks of the hosts in two of the folders, so that there is a state to see.
		if err := c.call(ctx, "POST", at+"/alerts/targets", map[string]any{"hosts": []string{}, "folders": []string{ids["Berlin"], ids["Vienna"]}, "add": true}, nil); err != nil {
			return err
		}
		var a map[string]any
		if err := c.call(ctx, "GET", at+"/alerts", nil, &a); err != nil {
			return err
		}
		on := map[string]any{"enabled": true}
		for _, k := range []string{"rules", "quietFrom", "quietTo", "zone"} {
			on[k] = a[k]
		}
		if err := c.call(ctx, "PUT", at+"/alerts", on, nil); err != nil {
			return err
		}
	}
	fmt.Printf("%d hosts in %s. The login is in %s.\n", len(all), time.Since(start).Round(time.Millisecond), o.save)
	return nil
}

// add makes a host and, with key, confirms the key of its SSH endpoint.
func add(ctx context.Context, c *client, at string, in map[string]any, key bool) (string, error) {
	var made struct {
		id
		Endpoints []endpoint `json:"endpoints"`
	}
	if err := c.call(ctx, "POST", at+"/hosts", in, &made); err != nil {
		return "", fmt.Errorf("adding %s: %w", in["name"], err)
	}
	for _, e := range made.Endpoints {
		if key && e.Kind == "ssh" {
			if err := trust(ctx, c, at, made.ID, e.ID); err != nil {
				return "", fmt.Errorf("the key of %s: %w", in["name"], err)
			}
		}
	}
	return made.ID, nil
}

// allowLogins confirms that the saved login may go to the addresses made so far.
func allowLogins(ctx context.Context, c *client, at, password string) error {
	for {
		var waiting struct {
			Addresses []json.RawMessage `json:"addresses"`
			More      bool              `json:"more"`
		}
		if err := c.call(ctx, "GET", at+"/login-addresses", nil, &waiting); err != nil || len(waiting.Addresses) == 0 {
			return err
		}
		if err := c.call(ctx, "POST", at+"/login-addresses/confirm", map[string]any{"addresses": waiting.Addresses, "proof": map[string]string{"password": password}}, nil); err != nil {
			return err
		}
		if !waiting.More {
			return nil
		}
	}
}

// trust fetches a host's key and confirms it.
func trust(ctx context.Context, c *client, at, hostID, endpointID string) error {
	path := at + "/hosts/" + hostID + "/endpoints/" + endpointID + "/host-key"
	// Lumarack fetches 10 keys a minute.
	for {
		err := c.call(ctx, "POST", path+"/scan", nil, nil)
		if err == nil {
			break
		}
		if !strings.Contains(err.Error(), "429") {
			return err
		}
		time.Sleep(5 * time.Second)
	}
	var k struct {
		Pending *struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"pending"`
	}
	if err := c.call(ctx, "GET", path, nil, &k); err != nil {
		return err
	}
	if k.Pending == nil {
		return errors.New("no key to confirm")
	}
	return c.call(ctx, "POST", path+"/confirm", map[string]string{"fingerprint": k.Pending.Fingerprint}, nil)
}
