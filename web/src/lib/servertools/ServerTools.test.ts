import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import { sessionTabs } from '../terminal/last-session';
import { snapshot } from '../terminal/layouts';
import { TerminalTabs, type Pane } from '../terminal/tabs.svelte';
import ConfirmStep from './ConfirmStep.svelte';
import type { ToolsContext } from './context';
import { unattendedMs } from './attended';
import LogView, { followEveryMs } from './LogView.svelte';
import ServerToolsPane from './ServerToolsPane.svelte';

const host = '/api/workspaces/w1/hosts/h1';
const base = `${host}/endpoints/e1/tools`;
const ok = (body: unknown): Reply => ({ status: 200, body });
const no = (status: number, code: string, error: string): Reply => ({ status, body: { error, code } });

const overview = (over: object = {}) => ({
  policy: 'change',
  mayChange: true,
  linux: true,
  user: 'ops',
  root: 'sudo',
  docker: { state: 'direct', version: '27', podman: false, rootless: false },
  systemd: { available: true, version: '255', journal: 'all' },
  cron: { available: true, installed: true },
  zone: 'Europe/Berlin',
  zoneFixed: false,
  now: '2026-12-24T10:00:00+01:00',
  skewSeconds: 0,
  system: 'Ubuntu 24.04 LTS',
  kernel: '6.8',
  packages: 'apt-get',
  sudo: { seconds: 0, blocked: 'not_needed', waitSeconds: 0, mayAllow: false },
  ...over,
});
const settings = (env: string) => ok({ settings: {}, resolved: { ...resolved, environment: { value: env, source: 'host' } } });
const unset = { value: null, source: 'default' };
const resolved = Object.fromEntries(
  ['ssh_credential_profile', 'bmc_credential_profile', 'jump_host', 'ssh_user', 'ssh_port', 'terminal_font_size', 'host_stats', 'shell_prompt', 'bmc_actions', 'default_tags'].map((k) => [
    k,
    k.endsWith('profile') ? { ...unset, name: null } : unset,
  ]),
);

const detail = { id: 'h1', workspaceId: 'w1', folderId: null, name: 'db-01', notes: '', createdAt: '2026-01-01T00:00:00Z', tags: [], endpoints: [] };

const container = { id: 'a'.repeat(64), name: '<img src=x onerror=alert(1)>', image: 'nginx', state: 'running', status: 'Up 2 days', ports: '80', created: '', project: 'web' };
const sshUnit = { name: 'ssh.service', description: 'OpenSSH', load: 'loaded', active: 'active', sub: 'running', enabled: 'enabled' };
const sshStatus = { ...sshUnit, names: ['ssh.service'], since: '', file: '', result: 'success', pid: 1, tasks: 1, restarts: 0, exit: 0, memory: -1, triggeredBy: '', critical: 'ssh' };

const raw = '30 2 * * 1 /usr/bin/backup';
const job = (over: object = {}) => ({
  index: 0,
  kind: 'job',
  raw,
  text: raw,
  spec: '30 2 * * 1',
  command: '/usr/bin/backup',
  words: 'Every Monday at 02:30',
  runs: [{ at: '2026-12-28T02:30:00+01:00', zone: 'CET' }],
  warnings: [],
  ...over,
});
const crontab = (over: object = {}) => ({
  user: 'ops',
  allowed: true,
  editable: true,
  lines: [job()],
  hash: 'h1',
  previous: null,
  previousHash: '',
  zone: 'Europe/Berlin',
  zoneFixed: false,
  ...over,
});

const pane = (): Pane => ({
  id: 1,
  kind: 'tools',
  generation: 0,
  disconnected: false,
  workspace: 'w1',
  hostId: 'h1',
  hostName: 'db-01',
  environment: 'lab',
  endpointId: 'e1',
  endpoint: '10.0.0.5:22',
});

function open(routes: Record<string, Reply | Reply[]>, env = 'lab') {
  const server = fakeServer({ [`POST ${base}`]: ok(overview()), [`GET ${host}/settings`]: settings(env), [`GET ${host}`]: ok(detail), ...routes });
  const view = render(ServerToolsPane, { props: { pane: pane(), visible: true, onShowHostKey: () => {} }, context: apiContext(new Api(() => {})) });
  return { server, view };
}

const click = (name: string | RegExp, within_: { getByRole: typeof screen.getByRole } = screen) => fireEvent.click(within_.getByRole('button', { name }));
const dialog = () => screen.getByRole('dialog');
const containers = { [`POST ${base}/containers`]: ok({ containers: [container], more: false }) };

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
});

describe('policy', () => {
  const off = no(403, 'tools_off', 'Server tools are off in this workspace.');
  const workspaces = (role: string) => ok({ workspaces: [{ id: 'w1', name: 'A', color: '', role }] });

  it('lets an admin turn the tools on', async () => {
    const { server } = open({
      [`POST ${base}`]: [off, ok(overview({ policy: 'view', mayChange: false }))],
      'GET /api/workspaces': workspaces('admin'),
      'PUT /api/workspaces/w1/server-tools-policy': ok({ mode: 'view' }),
      ...containers,
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Turn on: view only' }));
    await screen.findByText(/set to view only by a workspace admin/);
    expect(server.bodyOf('PUT', '/api/workspaces/w1/server-tools-policy')).toEqual({ mode: 'view' });
  });

  it('tells others to ask an admin', async () => {
    open({ [`POST ${base}`]: off, 'GET /api/workspaces': workspaces('operator') });
    await screen.findByText('Ask a workspace admin to turn them on.');
    expect(screen.queryByRole('button', { name: /Turn on/ })).toBeNull();
  });
});

describe('docker', () => {
  it('shows a hostile name as text, and says why nothing can be changed when view only', async () => {
    open({ [`POST ${base}`]: ok(overview({ policy: 'view', mayChange: false })), ...containers });
    await screen.findByText(container.name);
    expect(document.querySelector('img')).toBeNull();
    const stop = screen.getByRole('button', { name: /^Stop / });
    expect(stop.getAttribute('aria-disabled')).toBe('true');
    expect(stop.title).toContain('view only by a workspace admin');
    expect(screen.getByText(/Start, stop and restart are off/).textContent).toContain('view only by a workspace admin');
    await fireEvent.click(stop);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('needs the host name typed on a prod host, as the server says it is now', async () => {
    const { server } = open({ ...containers, [`POST ${base}/containers/change`]: { status: 204 } }, 'prod');
    await click(`Restart ${container.name}`, { getByRole: (await screen.findByRole('table'), screen.getByRole) });
    const d = await screen.findByRole('dialog');
    const submit = within(d).getByRole('button', { name: 'Restart container' });
    expect(submit).toHaveProperty('disabled', true);
    const name = within(d).getByLabelText('Type db-01 to confirm');
    await fireEvent.input(name, { target: { value: 'prod' } });
    expect(submit).toHaveProperty('disabled', true);
    await fireEvent.input(name, { target: { value: 'db-01' } });
    await fireEvent.click(submit);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.bodyOf('POST', `${base}/containers/change`)).toEqual({
      id: container.id,
      name: container.name,
      action: 'restart',
      confirm: { host: 'db-01', critical: false },
    });
  });

  it('says an unknown result and reads the list again', async () => {
    const { server } = open({ ...containers, [`POST ${base}/containers/change`]: no(504, 'unknown', 'Too long.') });
    await screen.findByRole('table');
    await click(`Stop ${container.name}`);
    await click('Stop container', within(await screen.findByRole('dialog')));
    await screen.findByText(/result is not known/);
    expect(server.calls.filter((c) => c.path === `${base}/containers`)).toHaveLength(2);
  });
});

describe('services', () => {
  const firewall = { ...sshUnit, name: 'ufw.service', description: 'Firewall', active: 'inactive', sub: 'dead', enabled: 'disabled' };

  async function select(status: object, routes: Record<string, Reply | Reply[]> = {}) {
    const made = open({
      ...containers,
      [`POST ${base}/services`]: ok({ services: [firewall] }),
      [`POST ${base}/services/status`]: ok({ ...sshStatus, ...firewall, names: [firewall.name], ...status }),
      ...routes,
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Services' }));
    await fireEvent.click(await screen.findByRole('button', { name: 'ufw.service' }));
    return made;
  }

  it.each(['Start', 'Enable'])('needs the tick to %s a firewall', async (verb) => {
    await select({ critical: 'firewall' });
    await fireEvent.click(await screen.findByRole('button', { name: verb }));
    const d = within(await screen.findByRole('dialog'));
    expect(d.getByRole('checkbox', { name: 'I understand' })).toBeTruthy();
    expect(d.getByRole('button', { name: `${verb} service` })).toHaveProperty('disabled', true);
  });

  it('shows the warning, not an error, when the server asks for the tick', async () => {
    await select({ critical: '' }, { [`POST ${base}/services/change`]: no(409, 'critical', 'This service can carry your connection.') });
    await fireEvent.click(await screen.findByRole('button', { name: 'Start' }));
    await click('Start service', within(await screen.findByRole('dialog')));
    await within(dialog()).findByRole('checkbox', { name: 'I understand' });
    expect(within(dialog()).queryByRole('alert')).toBeNull();
    expect(within(dialog()).getByRole('button', { name: 'Start service' })).toHaveProperty('disabled', true);
  });

  it('warns before stopping what carries the connection and needs the tick', async () => {
    const { server } = open({
      ...containers,
      [`POST ${base}/services`]: ok({ services: [sshUnit] }),
      [`POST ${base}/services/status`]: ok(sshStatus),
      [`POST ${base}/services/change`]: { status: 204 },
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Services' }));
    await fireEvent.click(await screen.findByRole('button', { name: 'ssh.service' }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Stop' }));
    const d = await screen.findByRole('dialog');
    expect(d.textContent).toContain('BMC console');
    expect(d.textContent).toContain('systemctl stop ssh.service, through sudo');
    const submit = within(d).getByRole('button', { name: 'Stop service' });
    expect(submit).toHaveProperty('disabled', true);
    await fireEvent.click(within(d).getByRole('checkbox', { name: 'I understand' }));
    await fireEvent.click(submit);
    await waitFor(() => expect(server.bodyOf('POST', `${base}/services/change`)?.confirm).toEqual({ host: '', critical: true }));
  });
});

async function openCron(routes: Record<string, Reply | Reply[]> = {}) {
  const made = open({
    ...containers,
    [`POST ${base}/cron`]: ok(crontab()),
    [`POST ${base}/cron/check`]: ok(job()),
    ...routes,
  });
  await fireEvent.click(await screen.findByRole('button', { name: 'Cron' }));
  await screen.findByText('Every Monday at 02:30');
  return made;
}

const command = () => within(dialog()).getByLabelText('Command') as HTMLInputElement;
const type = (el: HTMLElement, value: string) => fireEvent.input(el, { target: { value } });
const reviewable = () => waitFor(() => expect(within(dialog()).getByRole('button', { name: 'Review' })).toHaveProperty('disabled', false), { timeout: 2000 });

describe('cron', () => {
  it('shows old and new before saving and keeps the typed text when the crontab changed', async () => {
    const moved = job({ index: 1 });
    const { server } = await openCron({
      [`POST ${base}/cron`]: [ok(crontab()), ok(crontab({ hash: 'h2', lines: [job({ index: 0, kind: 'comment', raw: '# x', text: '# x', runs: [] }), moved] }))],
      [`POST ${base}/cron/edit`]: [no(409, 'changed', 'The crontab changed on the host meanwhile.'), ok(crontab({ hash: 'h3' }))],
    });
    await click(/^Edit job/);
    await screen.findByRole('dialog');
    // The line fits the form.
    expect((within(dialog()).getByLabelText('Run') as HTMLSelectElement).value).toBe('weekly');
    await type(command(), '/usr/bin/backup --all');
    await reviewable();
    await click('Review', within(dialog()));
    expect(dialog().textContent).toContain(raw);
    expect(dialog().textContent).toContain(`${raw} --all`);
    expect(server.calls.some((c) => c.path === `${base}/cron/edit`)).toBe(false);
    await click('Save', within(dialog()));
    await within(dialog()).findByText(/What you typed is still here/);
    expect(command().value).toBe('/usr/bin/backup --all');
    await reviewable();
    await click('Review', within(dialog()));
    await click('Save', within(dialog()));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.bodyOf('POST', `${base}/cron/edit`)).toEqual({
      hash: 'h2',
      op: 'replace',
      index: 1,
      old: raw,
      new: `${raw} --all`,
      name: '',
      confirm: { host: '', critical: false },
    });
  });

  it('says that next runs were left out, not that the job never runs', async () => {
    const skipped = job({ runs: [], warnings: [{ code: 'runs_skipped', level: 'info', text: 'The next runs are shown for the first ones only.' }] });
    await openCron({ [`POST ${base}/cron`]: ok(crontab({ lines: [skipped] })) });
    expect(screen.getByText('The next runs are shown for the first ones only.')).toBeTruthy();
    expect(screen.queryByText(/never runs/)).toBeNull();
  });

  it('builds a new line from the form and from the fields', async () => {
    const { server } = await openCron();
    await click('Add job');
    await screen.findByRole('dialog');
    await type(command(), '/bin/true');
    await fireEvent.change(within(dialog()).getByLabelText('Run'), { target: { value: 'minutes' } });
    await click('Write it myself', within(dialog()));
    const whole = () => within(dialog()).getByLabelText('Whole line') as HTMLInputElement;
    expect(whole().value).toBe('*/5 * * * * /bin/true');
    await type(within(dialog()).getByLabelText(/^Hour/), '8-17');
    expect(whole().value).toBe('*/5 8-17 * * * /bin/true');
    await type(whole(), '0 6 * * * /bin/false');
    expect(command().value).toBe('/bin/false');
    await click('Simple form', within(dialog()));
    expect((within(dialog()).getByLabelText('Run') as HTMLSelectElement).value).toBe('daily');
    await waitFor(() => expect(server.bodyOf('POST', `${base}/cron/check`)).toEqual({ line: '0 6 * * * /bin/false' }), { timeout: 2000 });
  });

  it('takes only the answer to the line that is there', async () => {
    await openCron();
    await click('Add job');
    await screen.findByRole('dialog');
    const real = globalThis.fetch;
    let release: (r: Response) => void = () => {};
    const asked: string[] = [];
    vi.stubGlobal('fetch', async (path: string, init: RequestInit) => {
      if (!path.endsWith('/cron/check')) return real(path, init);
      const { line } = JSON.parse(String(init.body));
      asked.push(line);
      const answer = (words: string) => new Response(JSON.stringify(job({ words })), { status: 200, headers: { 'Content-Type': 'application/json' } });
      if (!line.endsWith('slow')) return answer('The fast answer');
      return new Promise<Response>((r) => (release = () => r(answer('The stale answer'))));
    });
    await type(command(), 'slow');
    await waitFor(() => expect(asked).toHaveLength(1), { timeout: 2000 });
    await type(command(), 'fast');
    await within(dialog()).findByText('The fast answer', {}, { timeout: 2000 });
    release(new Response());
    await new Promise((r) => setTimeout(r, 20));
    expect(within(dialog()).queryByText('The stale answer')).toBeNull();
    expect(within(dialog()).getByText('The fast answer')).toBeTruthy();
  });

  it('escapes % only on request', async () => {
    const { server } = await openCron({
      [`POST ${base}/cron/check`]: ok(job({ warnings: [{ code: 'percent', level: 'warn', text: 'A percent ends the command.' }] })),
    });
    await click('Add job');
    await screen.findByRole('dialog');
    await type(command(), 'date +%F');
    await within(dialog()).findByText('A percent ends the command.', {}, { timeout: 2000 });
    expect(command().value).toBe('date +%F');
    await click('Escape %', within(dialog()));
    expect(command().value).toBe('date +\\%F');
    await waitFor(() => expect(server.bodyOf('POST', `${base}/cron/check`).line).toBe('0 4 * * * date +\\%F'), { timeout: 2000 });
  });

  it('undoes with the difference shown', async () => {
    const { server } = await openCron({
      [`POST ${base}/cron`]: ok(crontab({ previous: '0 1 * * * /old\n', previousHash: 'p1' })),
      [`POST ${base}/cron/undo`]: ok(crontab({ hash: 'h9' })),
    });
    await click('Undo last change');
    await screen.findByRole('dialog');
    const changes = within(dialog()).getByLabelText('Changes').textContent;
    expect(changes).toContain('+ 0 1 * * * /old');
    expect(changes).toContain(`- ${raw}`);
    await click('Undo change', within(dialog()));
    await waitFor(() => expect(server.bodyOf('POST', `${base}/cron/undo`)).toMatchObject({ hash: 'h1', previousHash: 'p1' }));
  });
});

describe('the outcome of a change', () => {
  it.each([
    [{ ok: false, kind: 'error', status: 503, message: 'x' }, 'unknown'],
    [{ ok: false, kind: 'error', status: 502, message: 'x' }, 'unknown'],
    [{ ok: false, kind: 'error', status: 504, message: 'x', code: 'unknown' }, 'unknown'],
    [{ ok: false, kind: 'error', status: 0, message: 'x' }, 'unknown'],
    [{ ok: false, kind: 'error', status: 502, message: 'It failed.', code: 'failed' }, 'shown'],
  ] as const)('of %o is %s', async (res, want) => {
    const onDone = vi.fn();
    render(ConfirmStep, {
      props: { ctx: { hostName: 'h', root: { state: 'ready', reason: '' }, onScreen: true, overview: overview() } as unknown as ToolsContext, object: 'o', command: 'c', prod: false, submit: 'Go', run: async () => ({ ...res }), onDone, onCancel: () => {} },
    });
    await click('Go');
    if (want === 'unknown') await waitFor(() => expect(onDone).toHaveBeenCalledWith(expect.objectContaining({ kind: 'unknown' })));
    else {
      await screen.findByText('It failed.');
      expect(onDone).not.toHaveBeenCalled();
    }
  });
});

describe('following a log', () => {
  it('stops on a page nobody uses, so that the session can end', async () => {
    vi.useFakeTimers();
    const load = vi.fn().mockResolvedValue(answer([], 'c1'));
    render(LogView, { props: { label: 'x', visible: true, load } });
    await vi.advanceTimersByTimeAsync(0);
    await click('Follow');
    await vi.advanceTimersByTimeAsync(unattendedMs / 2);
    await fireEvent.keyDown(window, { key: 'a' });
    await vi.advanceTimersByTimeAsync(unattendedMs - followEveryMs);
    expect(screen.queryByText(/nobody used the page/)).toBeNull();
    await vi.advanceTimersByTimeAsync(followEveryMs * 2);
    expect(screen.getByText(/nobody used the page/)).toBeTruthy();
    const calls = load.mock.calls.length;
    await vi.advanceTimersByTimeAsync(followEveryMs * 5);
    expect(load).toHaveBeenCalledTimes(calls);
  });

  const line = (text: string) => ({ time: '2026-12-24T10:00:00Z', text, priority: 6 });
  const answer = (lines: string[], next: string) => ({ ok: true as const, status: 200, data: { lines: lines.map(line), cut: false, next } });

  it('appends what came after the last line, and stops when hidden or closed', async () => {
    vi.useFakeTimers();
    const load = vi
      .fn()
      .mockResolvedValueOnce(answer(['one'], 'c1'))
      .mockResolvedValueOnce(answer(['two'], 'c2'))
      .mockResolvedValue(answer([], 'c2'));
    const view = render(LogView, { props: { label: 'x', journal: true, visible: true, load } });
    await vi.advanceTimersByTimeAsync(0);
    await click('Follow');
    await vi.advanceTimersByTimeAsync(followEveryMs * 2);
    expect(load.mock.calls.map((c) => c[0].after)).toEqual(['', 'c1', 'c2']);
    expect(screen.getAllByText('one')).toHaveLength(1);
    expect(screen.getAllByText('two')).toHaveLength(1);
    await view.rerender({ visible: false });
    await vi.advanceTimersByTimeAsync(followEveryMs * 3);
    expect(load).toHaveBeenCalledTimes(3);
    expect(screen.getByText(/pane was hidden/)).toBeTruthy();
    await view.rerender({ visible: true });
    await click('Continue');
    await vi.advanceTimersByTimeAsync(followEveryMs);
    expect(load).toHaveBeenCalledTimes(4);
    view.unmount();
    await vi.advanceTimersByTimeAsync(followEveryMs * 3);
    expect(load).toHaveBeenCalledTimes(4);
  });
});

describe('tools panes', () => {
  it('stay out of saved layouts and the last session', () => {
    const tabs = new TerminalTabs();
    const target = { workspace: 'w1', hostId: 'h1', hostName: 'db-01', environment: null, endpointId: 'e1', endpoint: 'a:22' };
    const tab = tabs.open(target);
    tabs.split(tab.focused, 'right', target, 'tools');
    tabs.open(target, 'tools');
    const only = [{ root: { pane: expect.objectContaining({ kind: 'terminal' }) } }];
    expect(snapshot(tabs, 'w1')).toEqual(only);
    expect(sessionTabs(tabs)).toEqual(only);
  });
});
