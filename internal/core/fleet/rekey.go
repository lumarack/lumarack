package fleet

import (
	"context"
	"strconv"

	"github.com/lumarack/lumarack/internal/core/vault"
)

// StoredSecrets is a vault.SecretOwner: commands, parameters, and the keys and
// first lines of the outputs of runs.
func StoredSecrets(ctx context.Context, q vault.SecretQuerier) ([]vault.SecretRef, error) {
	step := func(fn func(ws, run, host string, step int) []byte) func(p []string) []byte {
		return func(p []string) []byte {
			n, _ := strconv.Atoi(p[3])
			return fn(p[0], p[1], p[2], n)
		}
	}
	const hosts = ` FROM fleet_run_hosts h JOIN fleet_runs r ON r.id = h.run_id WHERE `
	const steps = ` FROM fleet_runbook_steps s JOIN fleet_runs r ON r.id = s.run_id JOIN fleet_run_hosts h ON h.run_id = s.run_id AND h.seq = s.host_seq WHERE `
	var out []vault.SecretRef
	for _, l := range []struct {
		query string
		parts int
		bind  func(p []string) []byte
	}{
		{`SELECT command_secret, workspace_id, id FROM fleet_runs`, 2, func(p []string) []byte { return commandBinding(p[0], p[1]) }},
		{`SELECT spec_secret, workspace_id, run_id FROM fleet_runbook_runs`, 2, func(p []string) []byte { return runbookBinding(p[0], p[1]) }},
		{`SELECT h.key_secret, r.workspace_id, r.id, h.host_id` + hosts + `h.key_secret IS NOT NULL`, 3, func(p []string) []byte { return outputKeyBinding(p[0], p[1], p[2]) }},
		{`SELECT h.head_secret, r.workspace_id, r.id, h.host_id` + hosts + `h.head_secret IS NOT NULL`, 3, func(p []string) []byte { return headBinding(p[0], p[1], p[2]) }},
		{`SELECT s.key_secret, r.workspace_id, r.id, h.host_id, s.step` + steps + `s.key_secret IS NOT NULL`, 4, step(stepKeyBinding)},
		{`SELECT s.head_secret, r.workspace_id, r.id, h.host_id, s.step` + steps + `s.head_secret IS NOT NULL`, 4, step(stepHeadBinding)},
	} {
		list, err := vault.ListSecrets(ctx, q, l.query, l.parts, l.bind)
		if err != nil {
			return nil, err
		}
		out = append(out, list...)
	}
	return out, nil
}
