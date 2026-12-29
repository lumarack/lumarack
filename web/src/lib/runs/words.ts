// What Run Command shows for the server's constant statuses and reasons.
import type { Status } from '../types';
import type { HostStatus, RunHost, RunStatus } from './api';

export const runStatusText: Record<RunStatus, string> = {
  running: 'Running',
  complete: 'Finished',
  cancelled: 'Cancelled',
  revoked: 'Stopped: a permission, the session or the vault seal was lost',
  interrupted: 'Interrupted by a server restart',
};

export const hostStatusText: Record<HostStatus, string> = {
  pending: 'Waiting',
  connecting: 'Connecting',
  running: 'Running',
  done: 'Finished',
  failed: 'Failed',
  timeout: 'Timed out',
  cancelled: 'Cancelled',
  revoked: 'Stopped',
  interrupted: 'Interrupted',
};

const reasons: Record<string, string> = {
  not_found: 'The host is no longer in this workspace.',
  no_ssh_endpoint: 'The host has no SSH endpoint.',
  several_ssh_endpoints: 'The host has more than one SSH endpoint.',
  host_key_unconfirmed: 'No admin has confirmed the host key yet.',
  host_key_changed: 'The host key changed since it was confirmed.',
  host_key_type: 'The host offered a key of another type than the confirmed one.',
  new_address: 'An admin must confirm first that the saved password may go to this address.',
  no_profile: 'No credential profile applies to the endpoint.',
  key_locked: 'The SSH key is locked, so the host was not asked. Open a terminal on a host that uses it, enter the passphrase, then run again.',
  second_password: 'The host wants a password after the SSH key. Open a terminal on it, enter the password once, then run again.',
  auth_failed: 'The host refused the credential.',
  jump_chain: 'The jump host chain failed.',
  denied_address: 'The address is not allowed.',
  unreachable: 'The host could not be reached.',
  handshake: 'The SSH handshake failed.',
  auth_method: 'The host does not accept this kind of login: it wants a key instead of a password, or the other way round.',
  algorithms: 'The host knows only outdated SSH encryption.',
  endpoint_changed: 'The endpoint changed during the run.',
  chain_changed: 'The jump host chain changed during the run.',
  exec_refused: 'The host refused to run the command.',
  pin_revoked: 'A host key confirmation was revoked.',
  environment_changed: 'The host moved into prod after the run was confirmed.',
  sealed: 'The vault was sealed.',
  forbidden: 'The permission to run commands was lost.',
  storage_error: 'The result could not be stored.',
  timeout: 'The command ran longer than the timeout.',
  cancelled: 'The run was cancelled before this host.',
  revoked: 'The run was stopped before this host.',
  interrupted: 'A server restart interrupted the run.',
  error: 'Something went wrong; the server log has details.',
};

/** A reason in words; an unknown code is named as it is. */
export const reasonText = (code: string) => reasons[code] ?? (code ? `Refused (${code}).` : '');

/** The result filter's buckets. */
export type Result = 'ok' | 'failed' | 'not_run' | 'active';
export const resultText: Record<Result, string> = { ok: 'Succeeded', failed: 'Failed', not_run: 'Did not run', active: 'In progress' };

export function resultOf(h: RunHost): Result {
  switch (h.status) {
    case 'done':
      return h.exitCode === 0 ? 'ok' : 'failed';
    case 'failed':
    case 'timeout':
      return 'failed';
    case 'pending':
    case 'connecting':
    case 'running':
      return 'active';
    default:
      return 'not_run';
  }
}

export const resultBadge: Record<Result, Status> = { ok: 'ok', failed: 'crit', not_run: 'warn', active: 'unknown' };

/** A host that "Re-run failed" picks again: failed, timed out, or never ran. */
export const rerunnable = (h: RunHost) => {
  const r = resultOf(h);
  return r === 'failed' || r === 'not_run';
};

/** How long a host ran, as "4 s" or "3 min 5 s" (the server keeps whole seconds); '' before it ends. */
export function duration(startedAt: string | null, endedAt: string | null): string {
  if (!startedAt || !endedAt) return '';
  const ms = Math.max(0, Date.parse(endedAt) - Date.parse(startedAt));
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  return `${Math.floor(s / 60)} min ${s % 60} s`;
}

export function bytesText(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1 << 20) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1 << 20)).toFixed(1)} MiB`;
}
