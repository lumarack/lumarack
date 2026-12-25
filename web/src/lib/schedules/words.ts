// The server's words about schedules in plain words (R0.17).
import { utc } from '../audit/api';
import type { Status } from '../types';
import type { Entry, Schedule } from './api';

/** One that ran, or was to run, a single time and is over (R0.18). */
export const isOver = (s: Schedule) => s.state === 'paused' && s.reason !== '';

/** The state as a word and a colour. */
export function stateOf(s: Schedule): { label: string; status: Status } {
  if (!isOver(s)) return { active: { label: 'On', status: 'ok' }, paused: { label: 'Paused', status: 'unknown' }, stopped: { label: 'Stopped', status: 'crit' } }[s.state] as { label: string; status: Status };
  if (s.reason === 'done') return { label: 'Done', status: 'unknown' };
  return { label: s.reason === 'missed' ? 'Missed' : 'Did not run', status: 'warn' };
}

const reasons: Record<string, string> = {
  owner_lost: 'the person it belongs to may not run it any more',
  host_not_allowed: 'a workspace admin does not allow schedules on one of its hosts',
  no_time: 'its time does not come any more. Give it a new one',
  restored: 'this Lumarack was restored from a backup, and the first one may still run it. Its owner can turn it on again',
  changed: 'its hosts, their addresses, host keys or logins, or its runbook changed. Its owner must preview and confirm it again',
  missed: 'Lumarack was closed, locked or sealed at that time',
  sealed: 'the vault was sealed',
  still_running: 'its last run was not over yet',
  no_room: 'too many runs were under way',
  error: 'it could not be started',
  no_space: 'there was no room for more output',
};

export const reasonWords = (code: string): string => (Object.hasOwn(reasons, code) ? reasons[code] : `a reason this version does not know (${code})`);

export function resultText(e: Entry): string {
  switch (e.result) {
    case 'running':
      return 'Running';
    case 'ok':
      return 'Succeeded';
    case 'failed':
      return e.hosts > 1 ? `Failed on ${e.bad} of ${e.hosts} hosts` : 'Failed';
    case 'cancelled':
      return 'Ended early';
    default:
      return `Did not run: ${reasonWords(e.result)}`;
  }
}

/** A time as the schedule's own zone shows it, with the zone's name. */
export function inZone(at: string, zone: string): string {
  if (!at) return '—';
  try {
    const f = new Intl.DateTimeFormat('en-GB', { timeZone: zone, year: 'numeric', month: '2-digit', day: '2-digit', hour: '2-digit', minute: '2-digit', weekday: 'short' });
    return `${f.format(new Date(at))} (${zone})`;
  } catch {
    return utc(at);
  }
}
