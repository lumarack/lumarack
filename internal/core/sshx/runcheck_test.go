package sshx

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestRunCheck: against an SSH server, a background check sends the login only
// when it is its turn, runs its constant and nothing else, writes no event and
// marks no login as used (T202), stops at a refused login (T203), and gives a
// changed key nothing (G7).
func TestRunCheck(t *testing.T) {
	t.Parallel()
	d := &device{run: func(cmd string, ch ssh.Channel) (uint32, bool) {
		in, _ := io.ReadAll(ch)
		if cmd != checkState || len(in) != 0 {
			return 1, true
		}
		_, _ = io.WriteString(ch, "a line of the login\n\n@@LRT:begin@@\nos=Linux\n\n@@LRT:end:0@@\n")
		return 0, true
	}}
	e, _ := terminalEnv(t, d)
	var turns []string
	turn := func(_ context.Context, login string) (func(bool, bool), error) {
		turns = append(turns, login)
		return func(accepted, refused bool) {
			turns = append(turns, map[[2]bool]string{{true, false}: "accepted", {false, true}: "refused"}[[2]bool{accepted, refused}])
		}, nil
	}
	plan := func() *CheckPlan {
		t.Helper()
		p, err := e.s.PlanCheck(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	events := func() (n int) {
		t.Helper()
		if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_events`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	before := events()
	p := plan()
	res, err := e.s.RunCheck(t.Context(), p, CheckState, turn)
	if err != nil || strings.TrimSpace(string(res.Output)) != "os=Linux" || res.Refused != -1 || res.Failed != -1 {
		t.Fatalf("%q %+v, %v", res.Output, res, err)
	}
	if len(p.Logins) != 1 || strings.Join(turns, " ") != p.Logins[0]+" accepted" {
		t.Errorf("turns %q for %q", turns, p.Logins)
	}
	var used int
	if err := e.db.QueryRowContext(t.Context(), `SELECT count(*) FROM credential_profiles WHERE last_used_at IS NOT NULL`).Scan(&used); err != nil {
		t.Fatal(err)
	}
	if events() != before || used != 0 {
		t.Error("a check left an event or a mark by itself")
	}
	if _, err := e.s.RunCheck(t.Context(), plan(), "rm -rf", turn); !errors.Is(err, ErrToolInput) {
		t.Errorf("another command: %v", err)
	}

	// Not its turn: the login is not sent.
	tries := d.authTries()
	busy := errors.New("not now")
	if _, err := e.s.RunCheck(t.Context(), plan(), CheckState, func(context.Context, string) (func(bool, bool), error) { return nil, busy }); !errors.Is(err, busy) || d.authTries() != tries {
		t.Errorf("without a turn: %v, %d tries", err, d.authTries()-tries)
	}

	// Refused: said so, once.
	turns = nil
	e.at(epAddr+":22", &device{key: d.key, user: "root", password: "another one"})
	res, err = e.s.RunCheck(t.Context(), plan(), CheckState, turn)
	if !errors.Is(err, ErrAuthFailed) || res.Refused != 0 || res.Failed != 0 || len(turns) != 2 || turns[1] != "refused" {
		t.Errorf("a refused login: %+v, %v, turns %q", res, err, turns)
	}

	// Another key: the login is not sent, and the key not kept.
	other := e.at(epAddr+":22", &device{key: edKey(t), user: "root", password: "right"})
	if _, err = e.s.RunCheck(t.Context(), plan(), CheckState, turn); !errors.Is(err, ErrCheckKey) || other.authTries() != 0 {
		t.Errorf("a changed key: %v, %d tries", err, other.authTries())
	}
	if v, err := e.s.HostKey(t.Context(), e.admin, e.ws, e.host.ID, e.ep.ID); err != nil || v.Pending != nil {
		t.Errorf("the key was kept: %+v, %v", v.Pending, err)
	}
}
