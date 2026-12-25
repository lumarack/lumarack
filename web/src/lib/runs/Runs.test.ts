import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, operator, type Reply } from '../fake-server.test-util';
import { handOff } from '../macros/handoff';
import { host, runInfo } from './fixtures.test-util';
import Runs from './Runs.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

const base = '/api/workspaces/w1/runs';
const pid = 'P'.repeat(43);
const hostile = '<img src=x onerror=alert(1)>';

const workspaces = (runFleet: boolean, role = 'operator'): Reply => ({
  status: 200,
  body: { workspaces: [{ id: 'w1', name: 'Client A', role, runFleet }] },
});

const previewBody = (over: Record<string, unknown> = {}) => ({
  previewId: pid,
  expiresAt: '2026-12-12T10:10:00Z',
  hosts: [
    { hostId: 'h1', hostName: 'web-01', environment: 'prod', endpointId: 'e1', address: '10.0.0.1', port: 22 },
    { hostId: 'h2', hostName: 'web-02', environment: 'lab', endpointId: 'e2', address: '10.0.0.2', port: 22 },
  ],
  skipped: [{ hostId: 'h3', hostName: 'db-01', environment: 'staging', reason: 'host_key_unconfirmed' }],
  warnings: ['prod', 'destructive'],
  prod: true,
  destructive: true,
  options: { concurrency: 8, timeoutSeconds: 60, rerunOf: '' },
  ...over,
});

const ended = {
  run: runInfo({ status: 'complete', endedAt: '2026-12-12T10:00:05Z', outputBytes: 40 }),
  command: 'sudo -n reboot',
  hosts: [
    host({ head: `\x1b[31mred\x1b[0m ${hostile}‮evil\nline 2\nline 3\nline 4` }),
    host({ seq: 1, hostId: 'h2', hostName: 'web-02', environment: 'lab', exitCode: 2, head: 'boom\n' }),
    host({ seq: 2, hostId: 'h4', hostName: 'web-04', environment: 'lab', status: 'failed', reason: 'unreachable', exitCode: null, outputBytes: 0, head: '' }),
  ],
};

function routes(extra: Record<string, Reply | Reply[]> = {}, runFleet = true) {
  return fakeServer({
    'GET /api/session': { status: 200, body: operator },
    'GET /api/workspaces': workspaces(runFleet),
    'GET /api/workspaces/w1/hosts?limit=100': { status: 200, body: { hosts: [], next: null } },
    'GET /api/workspaces/w1/folders': { status: 200, body: { folders: [] } },
    'GET /api/workspaces/w1/smart-folders': { status: 200, body: { smartFolders: [] } },
    'GET /api/workspaces/w1/hosts/h1': {
      status: 200,
      body: { host: { id: 'h1', folderId: null, name: 'web-01', environment: { value: 'prod', source: 'host' }, notes: '', tags: { own: [], inherited: { value: [], source: 'default' } } }, endpoints: [] },
    },
    [`GET ${base}`]: { status: 200, body: [] },
    ...extra,
  });
}

async function start() {
  const api = new Api(() => {});
  await api.session();
  return render(Runs, { context: apiContext(api) });
}

const type = (el: HTMLElement, value: string) => fireEvent.input(el, { target: { value } });

beforeEach(() => history.replaceState(null, '', '/runs?w=w1&host=h1'));
afterEach(() => vi.unstubAllGlobals());

describe('run command access', () => {
  it('shows a member without the grant their history only', async () => {
    const server = routes({}, false);
    await start();
    expect(await screen.findByText(/needs the admin role or a grant/)).toBeInTheDocument();
    expect(screen.queryByLabelText('Command')).not.toBeInTheDocument();
    expect(await screen.findByText('No run that you can see in this workspace.')).toBeInTheDocument();
    expect(server.calls.some((c) => c.path.endsWith('/preview'))).toBe(false);
  });
});

describe('run command flow', () => {
  it('previews, confirms prod and destructive, runs and shows hostile output as literal text', async () => {
    const server = routes({
      [`POST ${base}/preview`]: { status: 200, body: previewBody() },
      [`POST ${base}`]: { status: 202, body: { id: 'r1' } },
      [`GET ${base}/r1`]: { status: 200, body: ended },
      [`GET ${base}/r1/hosts/h1/output`]: { status: 200, text: `\x1b]0;title\x07${hostile}<script>alert(1)</script>\r\nok\rgone` },
    });
    const { container } = await start();
    // The host from the URL is picked and named.
    expect(await screen.findByRole('button', { name: 'Remove web-01' })).toBeInTheDocument();
    const editor = screen.getByLabelText('Command');
    await type(editor, 'uptime\nsudo -n reboot');
    expect(screen.getByText(/2 lines, 21 of 8,192 bytes/)).toBeInTheDocument();
    expect(screen.getByText(/never put passwords or other secrets in it/)).toBeInTheDocument();
    expect(screen.getByText(/sudo -n/, { selector: 'code' })).toBeInTheDocument();
    // The destructive line is highlighted.
    expect(container.querySelector('mark')?.textContent).toBe('reboot');

    await fireEvent.click(screen.getByRole('button', { name: 'Preview hosts' }));
    expect(await screen.findByText(/Runs on 2 hosts; 1 cannot run/)).toBeInTheDocument();
    expect(server.bodyOf('POST', `${base}/preview`)).toEqual({
      command: 'uptime\nsudo -n reboot',
      targets: { hostIds: ['h1'] },
      options: { concurrency: 8, timeoutSeconds: 60 },
    });
    expect(screen.getByText('No admin has confirmed the host key yet.')).toBeInTheDocument();

    await fireEvent.click(screen.getByRole('button', { name: 'Run on 2 hosts…' }));
    const dialog = screen.getByRole('dialog');
    const go = within(dialog).getByRole('button', { name: 'Continue' });
    expect(go).toBeDisabled();
    await type(within(dialog).getByLabelText('Type prod to confirm'), 'Prod');
    expect(go).toBeDisabled();
    await type(within(dialog).getByLabelText('Type prod to confirm'), 'prod');
    await fireEvent.click(go);
    // The second, separate step for the destructive command.
    expect(await screen.findByRole('heading', { name: 'This command may destroy data' })).toBeInTheDocument();
    expect(server.writes().filter((c) => c.path === base)).toHaveLength(0);
    await fireEvent.click(screen.getByRole('button', { name: 'Run the destructive command' }));

    await waitFor(() => expect(server.bodyOf('POST', base)).toEqual({ previewId: pid, confirmEnvironment: 'prod', confirmDestructive: true }));
    expect(await screen.findByText(/Finished\. Started/)).toBeInTheDocument();

    // Hostile output is text: no element is made from it, and controls are escapes.
    expect(container.querySelector('img')).toBeNull();
    const head = container.querySelector('pre.head')!;
    expect(head.textContent).toBe(`\\x1b[31mred\\x1b[0m ${hostile}\\u{202e}evil\nline 2\nline 3`);
    expect(screen.getByText('The host could not be reached.')).toBeInTheDocument();
    expect(screen.getByText('1 succeeded, 2 failed, 0 did not run, 0 in progress.')).toBeInTheDocument();

    // Filter by result.
    await fireEvent.change(screen.getByLabelText('Show'), { target: { value: 'failed' } });
    expect(screen.queryByText('web-01', { selector: 'td span' })).not.toBeInTheDocument();
    expect(screen.getByText('web-02', { selector: 'td span' })).toBeInTheDocument();
    await fireEvent.change(screen.getByLabelText('Show'), { target: { value: 'all' } });

    // Download is a same-origin link; the viewer shows escapes, no markup.
    expect(screen.getByRole('link', { name: 'Download output of web-01' })).toHaveAttribute('href', `${base}/r1/hosts/h1/output`);
    await fireEvent.click(screen.getByRole('button', { name: 'View output of web-01' }));
    const out = await screen.findByLabelText('Output of web-01', { selector: 'pre' });
    expect(out.textContent).toBe(`\\x1b]0;title\\x07${hostile}<script>alert(1)</script>\nok\\rgone`);
    expect(document.querySelector('script')).toBeNull();
    expect(document.querySelector('img')).toBeNull();
  });

  it('shows hidden characters of a command as escapes before it runs (review M1)', async () => {
    routes({ [`POST ${base}/preview`]: { status: 200, body: previewBody({ prod: false, destructive: false, warnings: [] }) } });
    await start();
    await screen.findByRole('button', { name: 'Remove web-01' });
    await type(screen.getByLabelText('Command'), 'echo safe\u202e;rm x\u200b');
    expect(screen.getByRole('alert')).toHaveTextContent('\\u{202e} \\u{200b}');
    await fireEvent.click(screen.getByRole('button', { name: 'Preview hosts' }));
    expect((await screen.findByLabelText('Previewed command')).textContent).toBe('echo safe\\u{202e};rm x\\u{200b}');
    await fireEvent.click(screen.getByRole('button', { name: 'Run on 2 hosts…' }));
    const dialog = screen.getByRole('dialog');
    expect(within(dialog).getByLabelText('Command to run').textContent).toBe('echo safe\\u{202e};rm x\\u{200b}');
    expect(within(dialog).getByText(/hidden or control characters/)).toBeInTheDocument();
  });

  it('re-runs the failed hosts as a new preview of the same command', async () => {
    history.replaceState(null, '', '/runs?w=w1&run=r1');
    const server = routes({
      [`GET ${base}`]: { status: 200, body: [ended.run] },
      [`GET ${base}/r1`]: { status: 200, body: ended },
      [`POST ${base}/preview`]: { status: 200, body: previewBody({ prod: false, destructive: false, warnings: [] }) },
    });
    await start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Re-run 2 failed hosts…' }));
    await waitFor(() =>
      expect(server.bodyOf('POST', `${base}/preview`)).toEqual({
        command: 'sudo -n reboot',
        targets: { hostIds: ['h2', 'h4'] },
        options: { concurrency: 8, timeoutSeconds: 60, rerunOf: 'r1' },
      }),
    );
    expect(await screen.findByText(/Re-runs the failed hosts of an earlier run/)).toBeInTheDocument();
  });

  it('drops a used preview when the start is refused, and a stale one when the command changes', async () => {
    routes({
      [`POST ${base}/preview`]: { status: 200, body: previewBody({ prod: false, destructive: false, warnings: [] }) },
      [`POST ${base}`]: { status: 409, body: { error: 'Targets changed.', code: 'targets_changed' } },
    });
    await start();
    await screen.findByRole('button', { name: 'Remove web-01' });
    const editor = screen.getByLabelText('Command');
    await type(editor, 'uptime');
    await fireEvent.click(screen.getByRole('button', { name: 'Preview hosts' }));
    await screen.findByText(/Runs on 2 hosts/);
    // Editing the command drops the preview.
    await type(editor, 'uptime -p');
    await waitFor(() => expect(screen.queryByText(/Runs on 2 hosts/)).not.toBeInTheDocument());

    await fireEvent.click(screen.getByRole('button', { name: 'Preview hosts' }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Run on 2 hosts…' }));
    await fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Run on 2 hosts' }));
    expect(await screen.findByText('The hosts changed since the preview. Preview again to see the new list.')).toBeInTheDocument();
    expect(screen.queryByRole('dialog')).not.toBeInTheDocument();
    expect(screen.queryByText(/Runs on 2 hosts/)).not.toBeInTheDocument();
  });

  it('cancels a running run', async () => {
    history.replaceState(null, '', '/runs?w=w1&run=r1');
    const running = { ...ended, run: runInfo(), hosts: [host({ status: 'running', exitCode: null, endedAt: null, head: '' })] };
    const server = routes({
      [`GET ${base}/r1`]: [
        { status: 200, body: running },
        { status: 200, body: { ...running, run: runInfo({ status: 'cancelled', endedAt: '2026-12-12T10:00:03Z' }) } },
      ],
      [`POST ${base}/r1/cancel`]: { status: 204 },
    });
    sessionStorage.clear();
    await start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Cancel run' }));
    await waitFor(() => expect(server.writes().map((c) => c.path)).toContain(`${base}/r1/cancel`));
    expect(await screen.findByText(/Cancelled\. Started/)).toBeInTheDocument();
  });
});

describe('a runbook run in the history (T10.2c)', () => {
  it('shows the step grid, no whole-host output buttons and no re-run', async () => {
    history.replaceState(null, '', '/runs?w=w1&run=r1');
    sessionStorage.clear();
    const step = { index: 0, status: 'failed', reason: 'exit', exitCode: 1, startedAt: '2026-12-12T10:00:00Z', endedAt: '2026-12-12T10:00:02Z', durationMs: 2000, outputBytes: 4, outputTruncated: false };
    routes({
      [`GET ${base}/r1`]: {
        status: 200,
        body: {
          run: runInfo({ status: 'complete', endedAt: '2026-12-12T10:00:05Z' }),
          command: 'runbook demo revision 3',
          runbook: { id: 'rb1', name: hostile, revision: 3, batchSize: 2, maxFailPercent: 10, steps: [{ index: 0, name: 'install', kind: 'run' }] },
          hosts: [host({ status: 'done', exitCode: 1, steps: [step] })],
        },
      },
    });
    const { container } = await start();
    expect(await screen.findByText(/This run came from the runbook/)).toBeInTheDocument();
    expect(container.querySelector('img')).toBeNull();
    expect(screen.getByRole('table', { name: 'Results of each step on each host' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: /View output of step 1/ })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'View output of web-01' })).not.toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /Re-run/ })).not.toBeInTheDocument();
  });
});

describe('admin', () => {
  it('lists every run an admin can read', async () => {
    fakeServer({
      'GET /api/session': { status: 200, body: admin },
      'GET /api/workspaces': workspaces(true, 'admin'),
      'GET /api/workspaces/w1/folders': { status: 200, body: { folders: [] } },
      'GET /api/workspaces/w1/smart-folders': { status: 200, body: { smartFolders: [] } },
      'GET /api/workspaces/w1/hosts/h1': { status: 404, body: { error: 'No such host.' } },
      [`GET ${base}`]: { status: 200, body: [runInfo({ username: hostile, status: 'interrupted' })] },
    });
    const { container } = await start();
    expect(await screen.findByText(hostile)).toBeInTheDocument();
    expect(screen.getByText('Interrupted by a server restart')).toBeInTheDocument();
    expect(container.querySelector('img')).toBeNull();
  });
});

describe('run command from a macro (T9.5)', () => {
  it('fills in the handed-off text and names the macro only while the text is unchanged', async () => {
    const mid = '0190c0de-0000-7000-8000-000000000001';
    const server = routes({ [`POST ${base}/preview`]: { status: 200, body: previewBody() } });
    handOff({ workspace: 'w1', command: 'systemctl restart nginx', macro: { id: mid, revision: 3 }, name: 'Restart' });
    await start();
    expect(await screen.findByRole('button', { name: 'Remove web-01' })).toBeInTheDocument();
    expect(screen.getByLabelText('Command')).toHaveValue('systemctl restart nginx');
    expect(screen.getByText(/From macro Restart, revision 3/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Preview hosts' }));
    await waitFor(() =>
      expect(server.bodyOf('POST', `${base}/preview`)).toMatchObject({
        command: 'systemctl restart nginx',
        options: { macro: { id: mid, revision: 3 } },
      }),
    );
    // The command is locked until the first preview has arrived.
    await screen.findByRole('button', { name: 'Preview hosts' });
    await type(screen.getByLabelText('Command'), 'systemctl restart sshd');
    expect(screen.getByText(/runs as your own command/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Preview hosts' }));
    await waitFor(() => expect(server.bodyOf('POST', `${base}/preview`)).toMatchObject({ command: 'systemctl restart sshd' }));
    expect((server.bodyOf('POST', `${base}/preview`) as { options: Record<string, unknown> }).options.macro).toBeUndefined();
  });

  it('takes a hand-off once, and only for its workspace', async () => {
    routes();
    handOff({ workspace: 'w2', command: 'id', macro: { id: '0190c0de-0000-7000-8000-000000000001', revision: 1 }, name: 'x' });
    await start();
    expect(await screen.findByRole('button', { name: 'Remove web-01' })).toBeInTheDocument();
    expect(screen.getByLabelText('Command')).toHaveValue('');
  });
});

describe('schedule from a preview (R0.17)', () => {
  it('opens the schedule dialog with the previewed hosts, beside Run', async () => {
    routes({
      [`POST ${base}/preview`]: { status: 200, body: previewBody() },
      'GET /api/workspaces/w1/schedule-hosts': { status: 200, body: { hosts: [{ id: 'h1', name: 'web-01' }] } },
      'POST /api/workspaces/w1/schedules/explain': { status: 200, body: { words: 'Every day at 04:00', next: [] } },
    });
    await start();
    await type(await screen.findByLabelText('Command'), 'reboot');
    await screen.findByRole('button', { name: 'Remove web-01' });
    await fireEvent.click(screen.getByRole('button', { name: 'Preview hosts' }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Schedule…' }));
    const dialog = screen.getByRole('dialog', { name: 'Schedule this' });
    expect(within(dialog).getByRole('list', { name: 'Hosts it runs on' })).toHaveTextContent('web-02');
    // web-02 is not allowed yet, and an operator cannot allow it.
    expect(await within(dialog).findByRole('list', { name: 'Hosts not allowed' })).toHaveTextContent('web-02');
    expect(within(dialog).getByLabelText('Type prod to confirm')).toBeInTheDocument();
    expect(within(dialog).getByLabelText('Run the destructive command at these times')).not.toBeChecked();
    expect(within(dialog).getByRole('button', { name: 'Create schedule' })).toBeDisabled();
  });
});
