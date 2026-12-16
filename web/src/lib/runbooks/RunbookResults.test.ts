import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer } from '../fake-server.test-util';
import { runDetailOf, type RunDetail } from '../runs/api';
import { host } from '../runs/fixtures.test-util';
import RunbookResults from './RunbookResults.svelte';
import { hostile } from './fixtures.test-util';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

const runs = '/api/workspaces/w1/runs/r1';

const step = (index: number, over: Record<string, unknown> = {}) => ({
  index,
  status: 'done',
  reason: '',
  exitCode: 0,
  startedAt: '2026-12-16T10:00:00Z',
  endedAt: '2026-12-16T10:00:03Z',
  durationMs: 3000,
  outputBytes: 0,
  outputTruncated: false,
  outputSha256: '',
  fileSha256: '',
  ...over,
});

const runbookInfo = {
  id: 'rb1',
  name: 'install-nginx',
  revision: 2,
  batchSize: 5,
  maxFailPercent: 10,
  steps: [
    { index: 0, name: `Install ${hostile}`, kind: 'run' },
    { index: 1, name: 'Push config‮', kind: 'copy' },
    { index: 2, name: 'Reload', kind: 'run' },
  ],
};

function detail(hosts: unknown[]): RunDetail {
  const d = runDetailOf({
    run: {
      id: 'r1', username: 'oper', hostCount: hosts.length, concurrency: 8, timeoutSeconds: 60, confirmedEnvironment: false,
      confirmedDestructive: false, rerunOf: null, startedAt: '2026-12-16T10:00:00Z', endedAt: null, status: 'running', outputBytes: 0,
    },
    command: 'runbook install-nginx revision 2',
    runbook: runbookInfo,
    hosts,
  });
  if (!d) throw new Error('fixture refused by the parser');
  return d;
}

async function show(hosts: unknown[], routes: Parameters<typeof fakeServer>[0] = {}) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: admin }, ...routes });
  const api = new Api(() => {});
  await api.session();
  const d = detail(hosts);
  const view = render(RunbookResults, { context: apiContext(api), props: { workspace: 'w1', run: 'r1', runbook: d.runbook!, hosts: d.hosts } });
  return { server, ...view };
}

afterEach(() => vi.unstubAllGlobals());

describe('runbook results grid', () => {
  it('shows pending, running, failed and skipped cells and keeps the environment visible', async () => {
    const { container } = await show([
      // Running: only its started steps are listed; the rest are pending.
      host({ hostId: 'h1', hostName: 'web-01', environment: 'prod', status: 'running', exitCode: null, endedAt: null, steps: [step(0, { status: 'running', exitCode: null, endedAt: null })] }),
      // Ended: every step has an entry, skipped ones included.
      host({
        seq: 1, hostId: 'h2', hostName: 'web-02', environment: 'lab', status: 'failed', reason: 'step_failed', exitCode: 1,
        steps: [step(0, { status: 'failed', exitCode: 2, reason: 'exit' }), step(1, { status: 'skipped', exitCode: null, startedAt: null, endedAt: null }), step(2, { status: 'skipped', exitCode: null, startedAt: null, endedAt: null })],
      }),
    ]);
    const table = screen.getByRole('table', { name: 'Results of each step on each host' });
    const r1 = within(within(table).getByRole('row', { name: /web-01/ }));
    expect(r1.getAllByText('Pending')).toHaveLength(2);
    expect(r1.getAllByText('Running')).toHaveLength(2); // the host and its started step
    expect(r1.getByText('prod')).toBeInTheDocument();
    const r2 = within(within(table).getByRole('row', { name: /web-02/ }));
    expect(r2.getAllByText('Failed')[1]).toBeInTheDocument();
    expect(r2.getByText('exit 2')).toBeInTheDocument();
    expect(r2.getAllByText('Skipped')).toHaveLength(2);
    expect(r2.queryByText('Pending')).not.toBeInTheDocument();
    expect(r2.getByText('lab')).toBeInTheDocument();
    // Hostile step names are literal text; the bidi override is an escape.
    expect(container.querySelector('img')).toBeNull();
    expect(screen.getByText(/Install <img src=x onerror=alert\(1\)>/)).toBeInTheDocument();
    expect(table.textContent).toContain('\\u{202e}');
  });

  it('loads heads on demand and shows them as escaped text', async () => {
    const { container, server } = await show(
      [host({ hostId: 'h1', hostName: 'web-01', steps: [step(0, { outputBytes: 20 }), step(1), step(2)] })],
      {
        [`GET ${runs}/hosts/h1/steps`]: {
          status: 200,
          body: { host: host({ hostId: 'h1' }), steps: [step(0, { outputBytes: 20, head: `${hostile}\x1b[31mred‮\n` }), step(1), step(2, { head: '' })] },
        },
      },
    );
    expect(server.calls.some((c) => c.path.endsWith('/steps'))).toBe(false);
    await fireEvent.click(screen.getByRole('button', { name: /Show heads/ }));
    const head = await screen.findByLabelText('Head of step 1 on web-01');
    expect(container.querySelector('img')).toBeNull();
    expect(head.textContent).toContain(hostile);
    expect(head.textContent).toContain('\\x1b');
    expect(head.textContent).toContain('\\u{202e}');
    await fireEvent.click(screen.getByRole('button', { name: /Hide heads/ }));
    expect(screen.queryByLabelText('Head of step 1 on web-01')).not.toBeInTheDocument();
  });

  it('opens one step\'s output as text and offers none for a copy step', async () => {
    const { container } = await show(
      [host({ hostId: 'h1', hostName: 'web-01', steps: [step(0, { outputBytes: 30 }), step(1, { outputBytes: 0 }), step(2)] })],
      { [`GET ${runs}/hosts/h1/steps/0/output`]: { status: 200, text: `${hostile}<script>alert(1)</script>\x1b]0;t\x07\r\nok` } },
    );
    expect(screen.getAllByRole('button', { name: /View output/ })).toHaveLength(1);
    await fireEvent.click(screen.getByRole('button', { name: /View output of step 1/ }));
    const dialog = await screen.findByRole('dialog');
    const out = await within(dialog).findByLabelText(/Output of step 1 of web-01/);
    expect(out.textContent).toContain(`${hostile}<script>alert(1)</script>`);
    expect(out.textContent).toContain('\\x1b');
    expect(container.querySelector('script')).toBeNull();
    expect(container.querySelector('img')).toBeNull();
    expect(within(dialog).getByRole('link', { name: 'Download' })).toHaveAttribute('href', `${runs}/hosts/h1/steps/0/output`);
  });

  it('says so when the host still runs and the output is refused with 409', async () => {
    await show(
      [host({ hostId: 'h1', hostName: 'web-01', status: 'running', steps: [step(0, { status: 'running', outputBytes: 5 })] })],
      { [`GET ${runs}/hosts/h1/steps/0/output`]: { status: 409, body: { code: 'in_progress', error: 'running' } } },
    );
    await fireEvent.click(screen.getByRole('button', { name: /View output of step 1/ }));
    const dialog = await screen.findByRole('dialog');
    await waitFor(() => expect(within(dialog).getByRole('alert')).toHaveTextContent(/still running/));
  });

  it('refuses a malformed step entry instead of drawing it', () => {
    expect(runDetailOf({ run: {}, command: '', hosts: [], runbook: { id: 'x', name: 'n', revision: 1, steps: [{ index: 99, name: 'a', kind: 'run' }] } })).toBeNull();
    expect(
      runDetailOf({
        run: { id: 'r1', username: 'u', hostCount: 1, concurrency: 1, startedAt: '2026-12-16T10:00:00Z', status: 'running', outputBytes: 0 },
        command: '',
        hosts: [host({ steps: [step(0), step(0)] })],
      }),
    ).toBeNull();
  });
});
