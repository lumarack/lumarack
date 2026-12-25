import { cleanup, fireEvent, render, screen } from '@testing-library/svelte';
import { afterEach, expect, it, vi } from 'vitest';
import type { SecurityReport } from '../servertools/api';
import type { ToolsContext } from '../servertools/context';
import type { HostPage } from './host-pages.svelte';
import { csv, found, questions } from './security';
import Security from './Security.svelte';

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const report: SecurityReport = {
  at: '2026-12-25T10:00:00Z', system: 'Ubuntu', asRoot: false,
  results: [
    { id: 'time_sync', state: 'ok', detail: '', why: '' },
    { id: 'firewall', state: 'unknown', detail: '', why: 'root' },
    { id: 'second_root', state: 'problem', detail: '=cmd|<b>x</b>', why: '' },
  ],
};

it('shows problems first, says why something is not known, and prints text', async () => {
  const api = vi.fn(async () => new Response(JSON.stringify(report), { status: 200, headers: { 'Content-Type': 'application/json' } }));
  const page = { hostName: 'db-01', notes: {}, security: report } as unknown as HostPage;
  const askSudo = vi.fn();
  const ctx = { api, target: { workspace: 'w', hostId: 'h', endpointId: 'e' }, root: { state: 'ask', reason: '' }, askSudo } as unknown as ToolsContext;
  render(Security, { ctx, page });
  expect(screen.getAllByRole('listitem').map((l) => l.textContent?.trim().split(' ')[0])).toEqual(['Problem', 'Could', 'Passed']);
  expect(screen.getByText('These are root under another name: =cmd|<b>x</b>')).toBeTruthy();
  expect(screen.getByText('Only root can read this. Turn on sudo and check again.')).toBeTruthy();
  expect(screen.getByText(questions.second_root.fix, { exact: false })).toBeTruthy();
  await fireEvent.click(screen.getByRole('button', { name: 'Turn on sudo' }));
  expect(askSudo).toHaveBeenCalled();

  let printed = '';
  vi.stubGlobal('print', () => (printed = document.querySelector('.lr-printsheet')!.innerHTML));
  await fireEvent.click(screen.getByRole('button', { name: 'Print' }));
  expect(printed).toContain('&lt;b&gt;');
  window.dispatchEvent(new Event('afterprint'));
  expect(document.querySelector('.lr-printsheet')).toBeNull();
});

it('writes a CSV that a spreadsheet does not run', () => {
  const text = csv('-db"01', report);
  expect(text.split('\r\n')).toHaveLength(5);
  expect(text).toContain(`"'-db""01"`);
  expect(text).toContain(`"These are root under another name: =cmd|<b>x</b>"`);
});

it('has words for every answer', () => {
  expect(Object.keys(questions)).toHaveLength(16);
  expect(found({ id: 'old_system', state: 'problem', detail: 'Debian GNU/Linux 11, x, 2026-08-31', why: '' })).toBe('Debian GNU/Linux 11, x: support ended on 2026-08-31.');
  expect(found({ id: 'ssh_root_login', state: 'problem', detail: 'permitrootlogin yes', why: '' })).toBe('root can log in with a password. (permitrootlogin yes)');
  expect(csv('=x', report)).toContain(`"'=x"`);
  for (const q of Object.values(questions)) expect([q.title, q.means, q.fix].every(Boolean)).toBe(true);
  expect(found({ id: 'security_updates', state: 'unknown', detail: '', why: 'old_list' })).toMatch(/older than a week/);
});
