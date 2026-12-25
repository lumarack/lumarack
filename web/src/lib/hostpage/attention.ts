// What "Needs attention" says about a host (R0.16). Only what was read counts;
// what was not is named by unchecked, so that silence is never good news.
import type { Crontab, Disk, Overview, Updates, Vitals } from '../servertools/api';
import { serverTime } from '../servertools/format';
import type { Section } from './host-pages.svelte';

export interface Finding {
  level: 'crit' | 'warn';
  text: string;
  label: string;
  section: Section;
}

/** From here on a file system counts as nearly full. */
const fullPercent = 85;
export const diskNearlyFull = (d: Disk) => d.percent >= fullPercent;

const some = (n: number, one: string, many: string) => (n === 1 ? one : `${n} ${many}`);

export function findings(v: Vitals | null, u: Updates | null, c: Crontab | null): Finding[] {
  const out: Finding[] = [];
  if (v?.failed.length) {
    const names = v.failed.map((s) => s.name.replace(/\.service$/, ''));
    out.push({
      level: 'crit',
      text: names.length === 1 ? `The service ${names[0]} failed` : `${names.length} services failed: ${names.slice(0, 3).join(', ')}${names.length > 3 ? ' and more' : ''}`,
      label: names.length === 1 ? 'Show service' : 'Show services',
      section: 'services',
    });
  }
  for (const l of c?.lines ?? []) {
    if (l.kind !== 'job' || l.last?.state !== 'failed') continue;
    out.push({ level: 'crit', text: `The cron job "${l.name || l.command}" failed, ${serverTime(l.last.at)}`, label: 'Show job', section: 'cron' });
  }
  for (const d of v?.disks ?? []) {
    if (diskNearlyFull(d)) out.push({ level: d.percent >= 95 ? 'crit' : 'warn', text: `The disk ${d.mount} is ${d.percent}% full`, label: 'Open terminal', section: 'terminal' });
  }
  if (u?.broken) out.push({ level: 'crit', text: 'An earlier installation was interrupted', label: 'Show updates', section: 'updates' });
  if (u?.run.state === 'failed') out.push({ level: 'crit', text: 'The last update from Lumarack failed', label: 'Show updates', section: 'updates' });
  const security = u?.packages.filter((p) => p.security).length ?? 0;
  if (security) out.push({ level: 'warn', text: `${some(security, 'One security update is', 'security updates are')} waiting`, label: 'Show updates', section: 'updates' });
  if (v?.restart === 'yes' || u?.restart === 'yes') out.push({ level: 'warn', text: 'A restart is needed to finish updates', label: 'Show', section: 'updates' });
  return out;
}

/** A package list older than this says little about what is waiting. */
const oldListDays = 7;

export function unchecked(o: Overview, v: Vitals | null, u: Updates | null, c: Crontab | null, now = new Date()): string[] {
  const out: string[] = [];
  if (!v) out.push('CPU, memory, disks and services: the host could not be read');
  else if (!v.failedKnown) out.push('Failed services: the host has no systemd');
  if (!u) out.push('Updates: they could not be read');
  else if (u.supported && u.known === false) out.push('Updates: this host has no readable package list yet');
  else if (!u.supported) out.push(`Updates: ${managerName(u.manager)} is not supported yet`);
  else if (!u.listed) out.push('Updates: nobody knows how old the package list is');
  else if (now.getTime() - Date.parse(u.listed) > oldListDays * 86_400_000) out.push(`Updates since ${serverTime(u.listed)}: the package list was not refreshed`);
  if (u?.supported && u.hasSecurity === false) out.push(`Security updates: ${managerName(u.manager)} does not say which ones they are`);
  if ((v?.restart ?? 'unknown') === 'unknown' && (u?.restart ?? 'unknown') === 'unknown') out.push('Whether a restart is needed: this system does not say');
  if (!o.cron.available) out.push('Cron jobs: the host has no crontab command');
  else if (!c) out.push('Cron jobs: the crontab could not be read');
  else if (c.lines.some((l) => l.kind === 'job' && (!l.last || l.last.state === 'unknown'))) out.push('Whether cron jobs ran: this login cannot see it');
  return out;
}

export const managerName = (m: string) => (m === 'none' || !m ? 'its package manager' : m === 'apt-get' ? 'apt' : m);
