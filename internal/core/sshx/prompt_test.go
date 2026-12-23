package sshx

import (
	"io"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/lumarack/lumarack/internal/core/org"
	"github.com/lumarack/lumarack/internal/shellprompt"
)

// The prompt is set up only where it was chosen and only for a host that
// says it runs bash or zsh; everywhere else the plain shell starts and, where
// it was not chosen, the host is not even asked (T134).
func TestTerminalPrompt(t *testing.T) {
	t.Parallel()
	on, off, prod := true, false, "prod"
	want := Prompt{Style: shellprompt.Powerline, ByDefault: true}
	for name, tc := range map[string]struct {
		setting *bool
		env     *string
		prompt  Prompt
		answer  string
		asked   bool
		started string // "shell", or what the exec command starts with
	}{
		"not wanted":              {setting: &on, prompt: Prompt{}, started: "shell"},
		"turned off on the host":  {setting: &off, prompt: want, started: "shell"},
		"unset without a default": {prompt: Prompt{Style: shellprompt.Plain}, started: "shell"},
		"unset on prod":           {env: &prod, prompt: want, started: "shell"},
		"unset, the default":      {prompt: want, answer: "lumarack-shell:/bin/bash\n", asked: true, started: "exec /bin/bash --rcfile"},
		"on, on prod":             {setting: &on, env: &prod, prompt: Prompt{Style: shellprompt.Plain}, answer: "lumarack-shell:/usr/bin/zsh\n", asked: true, started: "PS1="},
		"a switch":                {setting: &on, prompt: want, answer: "% Invalid input\n", asked: true, started: "shell"},
		"another shell":           {setting: &on, prompt: want, answer: "lumarack-shell:/bin/sh\n", asked: true, started: "shell"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			d := &device{}
			d.run = func(cmd string, ch ssh.Channel) (uint32, bool) {
				if cmd == shellprompt.Probe {
					_, _ = io.WriteString(ch, tc.answer)
				}
				return 0, true
			}
			e, d := terminalEnv(t, d)
			_, have, err := e.inv.HostSettings(t.Context(), e.ws, e.host.ID)
			if err != nil {
				t.Fatal(err)
			}
			own := org.Settings{SSHCredentialProfile: have.SSHCredentialProfile.Value,
				ShellPrompt: tc.setting, Environment: tc.env}
			e.override(t, e.host.ID, own)
			term, err := e.s.OpenTerminal(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID, TerminalSize{80, 24}, tc.prompt)
			if err != nil {
				t.Fatal(err)
			}
			_ = term.Close(EndClientClosed)
			cmds, _ := d.ran()
			d.mu.Lock()
			shells := d.shells
			d.mu.Unlock()
			if got := slices.Contains(cmds, shellprompt.Probe); got != tc.asked {
				t.Errorf("asked: %v, commands %q", got, cmds)
			}
			if tc.started == "shell" {
				if shells == 0 {
					t.Errorf("no plain shell: %q", cmds)
				}
				return
			}
			if shells != 0 || !slices.ContainsFunc(cmds, func(c string) bool { return strings.HasPrefix(c, tc.started) }) {
				t.Errorf("started %d shells, %q", shells, cmds)
			}
		})
	}
}

// A device that drops the connection when asked still gets a plain shell, and
// the audit event says that the host was asked.
func TestTerminalPromptProbeDrops(t *testing.T) {
	t.Parallel()
	d := &device{}
	d.run = func(cmd string, _ ssh.Channel) (uint32, bool) {
		if cmd == shellprompt.Probe {
			d.mu.Lock()
			conn := d.hole.Conn
			d.mu.Unlock()
			_ = conn.Close()
		}
		return 0, true
	}
	e, d := terminalEnv(t, d)
	term, err := e.s.OpenTerminal(t.Context(), e.oper, e.ws, e.host.ID, e.ep.ID, TerminalSize{80, 24},
		Prompt{Style: shellprompt.Plain, ByDefault: true})
	if err != nil {
		t.Fatal(err)
	}
	_ = term.Close(EndClientClosed)
	d.mu.Lock()
	shells := d.shells
	d.mu.Unlock()
	if shells != 1 {
		t.Errorf("%d plain shells", shells)
	}
	var details string
	if err := e.db.QueryRowContext(t.Context(), `SELECT details FROM audit_events WHERE action = ? AND result = 'success'
		ORDER BY rowid LIMIT 1`, ActionSession).Scan(&details); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(details, `"prompt":"not set up"`) || !strings.Contains(details, term.Connection) {
		t.Errorf("details %s", details)
	}
}
