package api

import (
	"context"
	"net/http"
	"strings"
	"testing"

	"github.com/lumarack/lumarack/internal/core/credential"
	"github.com/lumarack/lumarack/internal/core/loginaddress"
)

type fakeAddresses struct {
	list  []loginaddress.Use
	seen  []loginaddress.Use
	proof credential.Confirmation
}

func (f *fakeAddresses) Waiting(context.Context, string, string, []string) ([]loginaddress.Use, error) {
	return f.list, nil
}

func (f *fakeAddresses) Confirm(_ context.Context, _, _ string, seen []loginaddress.Use, proof credential.Confirmation) (int, error) {
	if proof == "" {
		return 0, credential.ErrUnconfirmed
	}
	f.seen, f.proof = seen, proof
	return len(seen), nil
}

// TestLoginAddressRoutes: confirming asks who it is, as showing a password
// does, and shares the five minutes with it (T211).
func TestLoginAddressRoutes(t *testing.T) {
	t.Parallel()
	f := &fakeAddresses{list: []loginaddress.Use{{HostID: "h1", HostName: "web", EndpointID: "e1", Kind: "ssh", ProfileID: "p1", Address: "10.0.0.1", Port: 22, Key: "SHA256:x"}}}
	h, reveal, _ := revealHarness(t, func(cfg *Config) { cfg.LoginAddresses = f })
	root, base := h.session(t, "root"), "/api/workspaces/"+h.ws+"/login-addresses"
	rec := h.do(t, req{method: "GET", path: base, cookie: root})
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), `"address":"10.0.0.1"`) {
		t.Fatalf("list: %d %s", rec.Code, rec.Body)
	}
	const one = `"addresses":[{"hostId":"h1","endpointId":"e1","kind":"ssh","profileId":"p1","address":"10.0.0.1","port":22,"key":"SHA256:x"}]`
	post := func(proof string) (int, string) {
		rec := h.do(t, req{method: "POST", path: base + "/confirm", cookie: root, body: "{" + one + proof + "}"})
		return rec.Code, rec.Body.String()
	}
	if code, body := post(""); code != http.StatusForbidden || !strings.Contains(body, codeConfirmRequired) || f.seen != nil {
		t.Fatalf("without a proof: %d %s", code, body)
	}
	if code, body := post(`,"proof":{"password":"wrong password"}`); code != http.StatusForbidden || !strings.Contains(body, codeWrongPassword) || f.seen != nil {
		t.Fatalf("a wrong password: %d %s", code, body)
	}
	if code, body := post(`,"proof":{"password":"` + totpPassword + `"}`); code != http.StatusOK || f.proof != credential.ConfirmedPassword || len(f.seen) != 1 || f.seen[0].Key != "SHA256:x" {
		t.Fatalf("confirmed: %d %s, %+v", code, body, f)
	}
	if code, _ := post(""); code != http.StatusOK || f.proof != credential.ConfirmedEarlier {
		t.Errorf("within five minutes: %d", code)
	}
	if rec := h.do(t, req{method: "POST", path: reveal, cookie: root, body: `{}`}); rec.Code != http.StatusOK {
		t.Errorf("a reveal right after: %d", rec.Code)
	}
}
