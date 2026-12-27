import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import type { Reply } from '../fake-server.test-util';
import { FakeSocket, stubSockets } from '../terminal/fake-socket.test-util';
import { hostRow, listed, openUnfiled, press, settle, specs, start, ws } from '../workspace/connect.test-util';

vi.mock('$app/navigation', () => ({ pushState: vi.fn(), replaceState: vi.fn(), goto: vi.fn() }));
vi.mock('../terminal/xterm', () => ({
  webglSupported: () => true,
  createXterm: async () => ({
    write() {},
    onData() {},
    onBinary() {},
    setOptions() {},
    onBell() {},
    selection: () => '',
    search: () => [],
    showMatch() {},
    onLink() {},
    onLineFeed() {},
    onDirectory() {},
    altScreen: () => false,
    mark: () => null,
    onKey() {},
    paste() {},
    onResize() {},
    onLost() {},
    fit() {},
    focus() {},
    setFontSize() {},
    dispose() {},
    setHighlightRules() {},
    setHighlighting() {},
    cols: 80,
    rows: 24,
  }),
}));

const base = `${ws}/hosts/h1/endpoints/e1/tools`;
const ok = (body: unknown): Reply => ({ status: 200, body });
const no = (status: number, code: string, error: string): Reply => ({ status, body: { error, code } });
const password = 'a sudo password';

const overview = (sudo: object = {}, over: object = {}) => ({
  policy: 'change', mayChange: true, linux: true, user: 'ops', root: 'none',
  docker: { state: 'denied', version: '27', podman: false, rootless: false },
  systemd: { available: true, version: '255', journal: 'own' }, cron: { available: true, installed: true },
  zone: 'Europe/Berlin', zoneFixed: false, now: '2026-12-24T10:00:00+01:00', skewSeconds: 0,
  system: 'Ubuntu 24.04 LTS', kernel: '6.8', packages: 'apt-get',
  sudo: { seconds: 0, blocked: '', waitSeconds: 0, mayAllow: false, ...sudo }, ...over,
});
const vitals = {
  cpu: 4, cores: 4, load: '0.12 0.10 0.09', memTotal: 1000, memUsed: 520, swapTotal: 0, swapUsed: 0, uptimeSeconds: 57600, since: '2026-12-24T04:07:00+01:00',
  disks: [{ mount: '/', total: 100, used: 86, percent: 86 }], processes: [{ pid: 1, name: '<b>x</b>', user: 'root', cpu: 1, memory: 2 }],
  failed: [], failedKnown: true, restart: 'yes', restartFor: ['libc6'],
};
const pkg = (name: string, security: boolean) => ({ name, old: '1', new: '2', security, origin: 'x' });
const updates = (run: object = {}) => ({
  supported: true, manager: 'apt-get', packages: [pkg('libc6', true), pkg('curl', false)], new: 0, removed: 0, listed: '2026-12-24T09:00:00Z', restart: 'yes', restartFor: ['libc6'],
  canInstall: true, broken: false, run: { state: '', kind: '', exit: -1, started: '', ended: '', error: '', packages: 0, ...run },
});
const service = { name: 'web.service', description: 'Web', load: 'loaded', active: 'active', sub: 'running', enabled: 'enabled' };
const status = { ...service, names: ['web.service'], since: '', file: '', result: 'success', pid: 1, tasks: 1, restarts: 0, exit: 0, memory: -1, triggeredBy: '', critical: '' };
const crontab = { user: 'ops', allowed: true, editable: true, lines: [], hash: 'h', previous: null, previousHash: '', zone: 'Europe/Berlin', zoneFixed: false };

const routes = (more: Record<string, Reply | Reply[]> = {}): Record<string, Reply | Reply[]> => ({
  [`POST ${base}`]: ok(overview()),
  [`POST ${base}/vitals`]: ok(vitals),
  [`POST ${base}/updates`]: ok(updates()),
  [`POST ${base}/cron`]: ok(crontab),
  [`POST ${base}/services`]: ok({ services: [service] }),
  [`POST ${base}/services/status`]: ok(status),
  [`POST ${base}/sudo`]: ok({ seconds: 300 }),
  [`POST ${base}/sudo/off`]: { status: 204 },
  ...more,
});

async function openPage(more: Record<string, Reply | Reply[]> = {}, role = 'operator') {
  const made = await start({ role, more: routes(more) });
  await openUnfiled();
  await press(hostRow('db-01'), 'F10', { shiftKey: true });
  await fireEvent.click(await screen.findByRole('menuitem', { name: 'Open host page' }));
  await screen.findByRole('heading', { name: 'db-01', level: 1 });
  await screen.findByText('Connected');
  return made;
}
const nav = () => within(screen.getByRole('navigation', { name: 'Sections of db-01' }));
const go = (name: string) => fireEvent.click(nav().getByRole('button', { name: new RegExp(`^${name}`) }));
const dialog = () => within(screen.getByRole('dialog'));
const type = (el: HTMLElement, value: string) => fireEvent.input(el, { target: { value } });
const sudoField = () => dialog().getByLabelText('Sudo password of ops on db-01') as HTMLInputElement;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  stubSockets();
  vi.stubGlobal('ResizeObserver', class { observe() {} disconnect() {} });
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe('the host page', () => {
  it('shows the host at a glance, as text, with what needs attention', async () => {
    await openPage();
    await screen.findByText('86%');
    expect(screen.getByText('ops@10.0.0.1:22')).toBeTruthy();
    expect(screen.getByText('Ubuntu 24.04 LTS')).toBeTruthy();
    expect(screen.getByText('<b>x</b>')).toBeTruthy();
    expect(screen.getByText('One security update is waiting', { exact: false })).toBeTruthy();
    expect(screen.getByText(/no management card/)).toBeTruthy();
    await fireEvent.click(screen.getByRole('button', { name: /^Show updates/ }));
    await screen.findByRole('heading', { name: 'Updates' });
  });

  it('keeps the strip of open hosts at the top of All hosts without any tab', async () => {
    await openPage({ [`POST ${base}`]: ok(overview()) });
    await fireEvent.click(await screen.findByRole('button', { name: 'All hosts' }));
    await settle();
    expect(screen.getByRole('region', { name: 'Tabs' })).toHaveClass('open');
  });

  it('keeps a terminal connected through sections, hosts and views, and forgets sudo on the way out', async () => {
    const { server } = await openPage({ [`POST ${base}`]: ok(overview({ seconds: 200 })) });
    await screen.findByText('Sudo on');
    await go('Terminal');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    const socket = FakeSocket.all[0];
    await go('Services');
    await screen.findByRole('button', { name: 'web.service' });
    await go('Terminal');
    await fireEvent.click(screen.getByRole('button', { name: 'All hosts' }));
    await settle();
    expect(FakeSocket.all).toHaveLength(1);
    expect(socket.closedWith).toBeUndefined();
    expect(server.bodyOf('POST', `${base}/sudo/off`)).toEqual({ left: true });
    // The page is still open, and the terminal is in the workspace's tabs.
    expect(within(screen.getByRole('list', { name: 'Terminals' })).getByRole('button', { name: /^db-01/ })).toBeTruthy();
    await fireEvent.click(within(screen.getByRole('navigation', { name: 'Open host pages' })).getByRole('button', { name: /^db-01/ }));
    await go('Terminal');
    await settle();
    expect(FakeSocket.all).toHaveLength(1);
  });

  it('leaves for another host opened from elsewhere', async () => {
    await openPage();
    await go('Terminal');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    expect(screen.getByRole('main').classList.contains('hosting')).toBe(true);
    await fireEvent.click(hostRow('both-01'));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(screen.getByRole('main').classList.contains('hosting')).toBe(false);
  });
});

describe('sudo', () => {
  it('is asked for in the confirmation, once, and is not kept in the page', async () => {
    const { server } = await openPage({
      [`POST ${base}`]: [ok(overview()), ok(overview()), ok(overview({ seconds: 300 }))],
      [`POST ${base}/sudo`]: [no(403, 'sudo_wrong', 'sudo did not accept the password.'), ok({ seconds: 300 })],
      [`POST ${base}/services/change`]: { status: 204 },
      [`GET ${ws}/hosts/h1/settings`]: ok({ settings: {}, resolved: Object.fromEntries(
        ['environment', 'ssh_credential_profile', 'bmc_credential_profile', 'jump_host', 'ssh_user', 'ssh_port', 'terminal_font_size', 'default_tags', 'host_stats', 'shell_prompt', 'bmc_actions'].map((k) =>
          [k, { value: k === 'environment' ? 'prod' : null, source: 'host', ...(k.endsWith('profile') ? { name: null } : {}) }])) }),
    });
    await go('Services');
    await fireEvent.click(await screen.findByRole('button', { name: 'Restart web.service' }));
    await screen.findByRole('dialog');
    const submit = () => dialog().getByRole('button', { name: 'Restart service' });
    expect(sudoField().type).toBe('password');
    expect(sudoField().autocomplete).toBe('new-password');
    await type(sudoField(), 'wrong');
    expect(submit()).toHaveProperty('disabled', true);
    await type(dialog().getByLabelText('Type db-01 to confirm'), 'db-01');
    await fireEvent.click(submit());
    await dialog().findByText('sudo did not accept the password.');
    // One entry is one try: the field is empty, and nothing was changed.
    expect(sudoField().value).toBe('');
    expect(server.calls.some((c) => c.path.endsWith('/services/change'))).toBe(false);
    await type(sudoField(), password);
    await fireEvent.click(submit());
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.bodyOf('POST', `${base}/services/change`)).toEqual({ name: 'web.service', action: 'restart', confirm: { host: 'db-01', critical: false } });
    const carrying = server.calls.filter((c) => String(c.init.body ?? '').includes(password)).map((c) => c.path);
    expect(carrying).toEqual([`${base}/sudo`]);
    expect(document.body.innerHTML).not.toContain(password);
    await screen.findByText('Sudo on');
  });

  it('says in words why it cannot be used, and shows the actions all the same', async () => {
    await openPage({ [`POST ${base}`]: ok(overview({ blocked: 'not_allowed' })) });
    await go('Services');
    const restart = await screen.findByRole('button', { name: 'Restart web.service' });
    expect(restart.getAttribute('aria-disabled')).toBe('true');
    expect(screen.getAllByText(/A workspace admin has not allowed sudo on this host/).length).toBeGreaterThan(0);
    await fireEvent.click(restart);
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('can be allowed for the host by an admin, and ends with Turn off', async () => {
    const { server } = await openPage(
      { [`POST ${base}`]: [ok(overview({ blocked: 'not_allowed', mayAllow: true })), ok(overview()), ok(overview({ seconds: 300 })), ok(overview())], [`PUT ${ws}/sudo-hosts/h1`]: { status: 204 } },
      'admin',
    );
    await fireEvent.click(await screen.findByRole('button', { name: 'Allow sudo on this host' }));
    await fireEvent.click(await screen.findByRole('button', { name: 'Turn on' }));
    await screen.findByRole('dialog');
    await type(sudoField(), password);
    await fireEvent.click(dialog().getByRole('button', { name: 'Turn on sudo' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await screen.findByText(/^[45]:\d\d$/);
    await fireEvent.click(screen.getByRole('button', { name: 'Turn off' }));
    await screen.findByText('Sudo off');
    expect(server.bodyOf('POST', `${base}/sudo/off`)).toEqual({ left: false });
  });
});

describe('updates', () => {
  it('shows everything that changes and needs a tick for a removal', async () => {
    const plan = { hash: 'p1', conflicts: [], packages: [pkg('libc6', true), { ...pkg('libnew', false), old: '' }, { ...pkg('oldpkg', false), new: '' }] };
    const { server } = await openPage({
      [`POST ${base}`]: ok(overview({ seconds: 300 })),
      [`POST ${base}/updates/plan`]: ok(plan),
      [`POST ${base}/updates/install`]: { status: 204 },
      [`POST ${base}/journal`]: ok({ lines: [], cut: false, next: '' }),
      [`POST ${base}/updates`]: [ok(updates()), ok(updates()), ok(updates({ state: 'running', kind: 'install' }))],
    });
    await screen.findByText('86%');
    await go('Updates');
    await fireEvent.click(await screen.findByRole('button', { name: 'Install 1 update' }));
    await screen.findByRole('dialog');
    expect(server.bodyOf('POST', `${base}/updates/plan`)).toEqual({ packages: [{ name: 'libc6', version: '2' }] });
    for (const text of ['1 package updated', '1 new package installed with them', '1 package removed']) expect(dialog().getByText(text)).toBeTruthy();
    const submit = dialog().getByRole('button', { name: 'Install' });
    expect(submit).toHaveProperty('disabled', true);
    await fireEvent.click(dialog().getByRole('checkbox', { name: 'Remove this package' }));
    await fireEvent.click(submit);
    await screen.findByText('The host is installing updates.');
    expect(server.bodyOf('POST', `${base}/updates/install`)).toEqual({
      packages: [{ name: 'libc6', version: '2' }], hash: 'p1', removals: true, confirm: { host: '', critical: false },
    });
  });

  it('restarts the server only after its own warning', async () => {
    const { server } = await openPage({ [`POST ${base}`]: ok(overview({ seconds: 300 })), [`POST ${base}/restart`]: { status: 204 } });
    await go('Updates');
    await fireEvent.click(await screen.findByRole('button', { name: 'Restart server' }));
    await screen.findByRole('dialog');
    const submit = dialog().getByRole('button', { name: 'Restart server' });
    expect(submit).toHaveProperty('disabled', true);
    await fireEvent.click(dialog().getByRole('checkbox', { name: 'I understand' }));
    await fireEvent.click(submit);
    await screen.findByText(/The server is restarting/);
    expect(server.bodyOf('POST', `${base}/restart`)).toEqual({ confirm: { host: '', critical: true } });
  });
});

describe('a rolling release', () => {
  const rolling = { ...updates(), manager: 'pacman', mode: 'full', rootPlan: true, known: true, hasSecurity: false, configFiles: ['/etc/pam.d/other.pacnew'], packages: [pkg('base', false)] };

  it('offers everything or nothing, and asks for sudo before the plan', async () => {
    const { server } = await openPage({ [`POST ${base}/updates`]: ok(rolling) });
    await go('Updates');
    await screen.findByText('/etc/pam.d/other.pacnew');
    expect(screen.queryByRole('checkbox')).toBeNull();
    expect(screen.queryByRole('button', { name: /^Security \d/ })).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Update everything' }));
    expect(sudoField()).toBeTruthy();
    expect(server.calls.some((c) => c.path.endsWith('/updates/plan'))).toBe(false);
  });

  it('plans and installs without a choice of packages', async () => {
    const { server } = await openPage({
      [`POST ${base}`]: ok(overview({ seconds: 300 })),
      [`POST ${base}/updates`]: ok(rolling),
      [`POST ${base}/updates/plan`]: ok({ packages: [pkg('base', false)], hash: 'p1', conflicts: [] }),
      [`POST ${base}/updates/install`]: { status: 204 },
    });
    await go('Updates');
    await fireEvent.click(await screen.findByRole('button', { name: 'Update everything' }));
    await screen.findByRole('dialog');
    expect(server.bodyOf('POST', `${base}/updates/plan`)).toEqual({ packages: [] });
    await fireEvent.click(dialog().getByRole('button', { name: 'Install' }));
    await settle();
    expect(server.bodyOf('POST', `${base}/updates/install`)).toEqual({ packages: [], hash: 'p1', removals: false, confirm: { host: '', critical: false } });
  });
});

describe('power', () => {
  it('is on every host page and warns before a shutdown that Lumarack cannot undo', async () => {
    const { server } = await openPage({ [`POST ${base}`]: ok(overview({ seconds: 300 }, { packages: 'none' })), [`POST ${base}/shut-down`]: { status: 204 } });
    await fireEvent.click(await screen.findByRole('button', { name: 'Power' }));
    await fireEvent.click(await screen.findByRole('menuitem', { name: 'Shut down…' }));
    await screen.findByRole('dialog');
    const text = document.querySelector('[role="dialog"]')!.textContent;
    expect(text).toMatch(/Lumarack cannot turn it on again|This host has a BMC/);
    const submit = dialog().getByRole('button', { name: 'Shut down server' });
    expect(submit).toHaveProperty('disabled', true);
    await fireEvent.click(dialog().getByRole('checkbox', { name: 'I understand' }));
    await fireEvent.click(submit);
    await screen.findByText('The server is shutting down.');
    expect(server.bodyOf('POST', `${base}/shut-down`)).toEqual({ confirm: { host: '', critical: true } });
  });

  it('says why it cannot be used', async () => {
    await openPage({ [`POST ${base}`]: ok(overview({}, { mayChange: false, policy: 'view' })) });
    const button = await screen.findByRole('button', { name: 'Power' });
    await waitFor(() => expect(button.getAttribute('aria-disabled') ?? String((button as HTMLButtonElement).disabled)).toBe('true'));
  });
});

describe('logs', () => {
  it('lists files, refuses what is no text, and asks for sudo where root is needed', async () => {
    const file = (path: string, more: object = {}) => ({ path: `/var/log/${path}`, size: 10, changed: '2026-12-24T09:00:00Z', readable: true, kind: 'text', ...more });
    const { server } = await openPage({
      [`POST ${base}/files`]: ok({ files: [file('syslog'), file('auth.log', { readable: false }), file('old.gz', { kind: 'compressed' })], hidden: 2, cut: false }),
      [`POST ${base}/files/read`]: ok({ lines: [{ time: '', text: 'one <i>line</i>', priority: -1 }], cut: false, next: '1:2' }),
      [`POST ${base}/journal`]: ok({ lines: [], cut: false, next: '' }),
    });
    await go('Logs');
    await fireEvent.click(await screen.findByRole('button', { name: 'syslog' }));
    await screen.findByText('one <i>line</i>');
    expect(server.bodyOf('POST', `${base}/files/read`)).toEqual({ path: '/var/log/syslog', lines: 200, after: '', search: '' });
    const reads = server.calls.filter((c) => c.path === `${base}/files/read`).length;
    await fireEvent.click(screen.getByRole('button', { name: /^auth.log/ }));
    await screen.findByText('Only root may read this file.');
    await fireEvent.click(screen.getByRole('button', { name: /^old.gz/ }));
    expect(server.calls.filter((c) => c.path === `${base}/files/read`)).toHaveLength(reads);
    await fireEvent.click(screen.getByRole('button', { name: 'Turn on sudo' }));
    expect(sudoField()).toBeTruthy();
  });
});

describe('what is not on screen', () => {
  const withMacro = {
    [`GET ${ws}/macros`]: ok({ macros: [{ id: '00000000-0000-4000-8000-000000000001', scope: 'personal', name: 'Danger', body: 'reboot', params: [], shortcut: 'Ctrl+Alt+X', revision: 1, updatedByName: '', updatedAt: '' }] }),
  };
  const key = (code: string, more: object) => fireEvent.keyDown(window, { code, key: code.replace('Key', ''), bubbles: true, ...more });
  const tabNames = () => within(screen.getByRole('list', { name: 'Terminals' })).queryAllByRole('button', { name: /^(db|both)-01/ }).length;

  it('takes no key: neither a macro nor a tab shortcut reaches another host', async () => {
    await start({ more: routes(withMacro) });
    await openUnfiled();
    // Another host's terminal is the last one used.
    await fireEvent.click(hostRow('both-01'));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    await press(hostRow('db-01'), 'F10', { shiftKey: true });
    await fireEvent.click(await screen.findByRole('menuitem', { name: 'Open host page' }));
    await screen.findByText('Connected');
    const sent = FakeSocket.all[0].sent.length;
    await key('KeyX', { ctrlKey: true, altKey: true });
    // Without a terminal on screen the macro asks where to go, and is not typed anywhere.
    const asked = await screen.findByRole('dialog', { name: /Danger/ });
    expect(asked.textContent).not.toContain('both-01');
    await fireEvent.click(within(asked).getByRole('button', { name: /^Close/ }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    for (const code of ['KeyW', 'KeyD', 'Equal', 'KeyF']) await key(code, { altKey: true, shiftKey: true });
    // The Terminal section without a tab of its own is no different.
    await go('Terminal');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    await key('KeyW', { altKey: true, shiftKey: true });
    await key('KeyW', { altKey: true, shiftKey: true });
    await key('KeyD', { altKey: true, shiftKey: true });
    await settle();
    expect(FakeSocket.all).toHaveLength(2);
    expect(FakeSocket.all[0].closedWith).toBeUndefined();
    expect(FakeSocket.all[0].sent).toHaveLength(sent);
  });

  it('is not closed by "Close other tabs" of the page', async () => {
    await start({ more: routes() });
    await openUnfiled();
    await fireEvent.click(hostRow('both-01'));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    await press(hostRow('db-01'), 'F10', { shiftKey: true });
    await fireEvent.click(await screen.findByRole('menuitem', { name: 'Open host page' }));
    await screen.findByText('Connected');
    await go('Terminal');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    await fireEvent.click(screen.getByRole('button', { name: 'New terminal' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(3));
    expect(tabNames()).toBe(2);
    await fireEvent.contextMenu(within(screen.getByRole('list', { name: 'Terminals' })).getAllByRole('button', { name: /^db-01/ })[0]);
    await fireEvent.click(await screen.findByRole('menuitem', { name: 'Close other tabs' }));
    await settle();
    expect(FakeSocket.all.map((s) => s.closedWith !== undefined)).toEqual([false, false, true]);
  });

  it('keeps no typed password, and no sudo that was being turned on', async () => {
    const { server } = await openPage();
    await go('Services');
    await fireEvent.click(await screen.findByRole('button', { name: 'Restart web.service' }));
    await screen.findByRole('dialog');
    await type(sudoField(), password);
    window.dispatchEvent(new PopStateEvent('popstate'));
    await waitFor(() => expect(document.querySelector('[role="dialog"]')).toBeNull());
    expect(screen.getByRole('main').classList.contains('hosting')).toBe(false);
    // Again, and this time the page is left while the host is asked.
    await fireEvent.click(within(screen.getByRole('navigation', { name: 'Open host pages' })).getByRole('button', { name: /^db-01/ }));
    const real = globalThis.fetch;
    let answer: () => void = () => {};
    vi.stubGlobal('fetch', (path: string, init: RequestInit) => {
      if (!path.endsWith('/tools/sudo')) return real(path, init);
      return new Promise((done) => (answer = () => done(real(path, init))));
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Restart web.service' }));
    await screen.findByRole('dialog');
    await type(sudoField(), password);
    await fireEvent.click(dialog().getByRole('button', { name: 'Restart service' }));
    window.dispatchEvent(new PopStateEvent('popstate'));
    await settle();
    answer();
    await waitFor(() => expect(server.calls.filter((c) => c.path === `${base}/sudo/off`).length).toBeGreaterThanOrEqual(2));
    await settle();
    expect(server.calls.some((c) => c.path.endsWith('/services/change'))).toBe(false);
  });

  it('changes nothing when the page is left while its tools are read again', async () => {
    const { server } = await openPage();
    await go('Services');
    await fireEvent.click(await screen.findByRole('button', { name: 'Restart web.service' }));
    await screen.findByRole('dialog');
    await type(sudoField(), password);
    const real = globalThis.fetch;
    let answer: (() => void) | undefined;
    vi.stubGlobal('fetch', (path: string, init: RequestInit) => {
      if (path !== base) return real(path, init);
      return new Promise((done) => (answer = () => done(real(path, init))));
    });
    await fireEvent.click(dialog().getByRole('button', { name: 'Restart service' }));
    await waitFor(() => expect(answer).toBeTruthy());
    window.dispatchEvent(new PopStateEvent('popstate'));
    await settle();
    answer!();
    await settle();
    expect(server.bodyOf('POST', `${base}/sudo/off`)).toEqual({ left: true });
    expect(server.calls.some((c) => c.path.endsWith('/services/change'))).toBe(false);
  });

  it('forgets sudo on the way out although the last answer failed', async () => {
    const { server } = await openPage({ [`POST ${base}`]: [ok(overview({ seconds: 200 })), no(502, 'refused', 'The connection was lost.')] });
    await screen.findByText('Sudo on');
    await fireEvent.click(screen.getByRole('button', { name: 'Turn off' }));
    await settle();
    await fireEvent.click(screen.getByRole('button', { name: 'All hosts' }));
    expect(server.bodyOf('POST', `${base}/sudo/off`)).toBeTruthy();
  });
});

describe('sorting', () => {
  const header = (name: string) => screen.getByRole('columnheader', { name: new RegExp(name) });
  const sortBy = (name: string) => fireEvent.click(within(header(name)).getByRole('button'));
  const firstCells = () => screen.getAllByRole('row').slice(1).map((r) => within(r).getByRole('rowheader').textContent?.trim());

  it('lists failed services first, and any column by its header', async () => {
    const svc = (name: string, active: string) => ({ ...service, name, active });
    await openPage({ [`POST ${base}/services`]: ok({ services: [svc('a.service', 'active'), svc('b.service', 'failed')] }) });
    await go('Services');
    await screen.findByRole('button', { name: 'a.service' });
    expect(header('State').getAttribute('aria-sort')).toBe('ascending');
    expect(header('Name').getAttribute('aria-sort')).toBeNull();
    expect(firstCells()).toEqual(['b.service', 'a.service']);
    await sortBy('Name');
    expect(header('Name').getAttribute('aria-sort')).toBe('ascending');
    expect(firstCells()).toEqual(['a.service', 'b.service']);
    await sortBy('Name');
    expect(header('Name').getAttribute('aria-sort')).toBe('descending');
    expect(firstCells()).toEqual(['b.service', 'a.service']);
  });

  it('sorts processes by CPU or memory, and updates by name or security', async () => {
    const proc = (pid: number, name: string, cpu: number, mem: number) => ({ pid, name, user: 'root', cpu, memory: mem });
    await openPage({ [`POST ${base}/vitals`]: ok({ ...vitals, processes: [proc(1, 'one', 1, 9), proc(2, 'two', 5, 2)] }) });
    await screen.findByText('two');
    expect(firstCells()).toEqual(['one', 'two']);
    await sortBy('CPU');
    expect(header('CPU').getAttribute('aria-sort')).toBe('descending');
    expect(firstCells()).toEqual(['two', 'one']);
    await sortBy('Memory');
    expect(firstCells()).toEqual(['one', 'two']);

    await go('Updates');
    await fireEvent.click(await screen.findByRole('button', { name: 'All 2' }));
    await sortBy('Package');
    expect(header('Package').getAttribute('aria-sort')).toBe('ascending');
    expect(firstCells()).toEqual(['curl', 'libc6']);
    await sortBy('Why');
    expect(firstCells()).toEqual(['libc6', 'curl']);
  });

  it('sorts the log files by name, size or time', async () => {
    const file = (path: string, size: number, changed: string) => ({ path: `/var/log/${path}`, size, changed, readable: true, kind: 'text' });
    await openPage({
      [`POST ${base}/files`]: ok({ files: [file('b.log', 1, '2026-12-24T09:00:00Z'), file('a.log', 5, '2026-12-23T09:00:00Z')], hidden: 0, cut: false }),
      [`POST ${base}/journal`]: ok({ lines: [], cut: false, next: '' }),
    });
    await go('Logs');
    const select = await screen.findByLabelText('Sort files');
    const names = () => screen.getAllByRole('button', { name: /\.log$/ }).map((b) => b.textContent?.trim());
    expect(names()).toEqual(['b.log', 'a.log']);
    for (const [value, want] of [['name', ['a.log', 'b.log']], ['size', ['a.log', 'b.log']], ['changed', ['b.log', 'a.log']]] as const) {
      await fireEvent.change(select, { target: { value } });
      expect(names()).toEqual(want);
    }
  });
});

describe('two hosts side by side', () => {
  const other = `${ws}/hosts/h3/endpoints/e3/tools`;
  const both = `GET ${ws}/hosts?limit=100`;
  const main = () => screen.getByRole('main');
  const media = (wide: object) => (q: string) => (q.includes('68rem') ? wide : { matches: false, addEventListener: () => {}, removeEventListener: () => {} });
  beforeEach(() => vi.stubGlobal('matchMedia', media({ matches: true })));
  const region = (host: string) => within(screen.getByRole('region', { name: `Services of ${host}` }));

  async function openBoth(more: Record<string, Reply | Reply[]> = {}) {
    const second = Object.fromEntries(Object.entries(routes()).map(([k, v]) => [k.replace(base, other), v]));
    const made = await openPage({ ...second, [both]: ok({ hosts: specs.filter((s) => s.id === 'h1' || s.id === 'h3').map(listed), next: null }), ...more });
    await go('Services');
    await fireEvent.click(screen.getByRole('button', { name: 'Side by side…' }));
    await fireEvent.click(await dialog().findByRole('option', { name: /both-01/ }));
    await screen.findByRole('heading', { name: 'both-01', level: 1 });
    await region('both-01').findByRole('button', { name: 'web.service' });
    return made;
  }

  it('shows the same section of both, each with its own name, and changes it for both', async () => {
    await openBoth();
    expect(main().classList.contains('side')).toBe(true);
    expect(screen.getByRole('heading', { name: 'db-01', level: 1 })).toBeTruthy();
    const sections = within(screen.getByRole('navigation', { name: 'Sections of db-01 and both-01' }));
    await fireEvent.click(sections.getByRole('button', { name: /^Cron/ }));
    expect(await screen.findByRole('region', { name: 'Cron of db-01' })).toBeVisible();
    expect(screen.getByRole('region', { name: 'Cron of both-01' })).toBeVisible();
    await fireEvent.click(screen.getByRole('button', { name: 'Show one host' }));
    expect(main().classList.contains('side')).toBe(false);
    expect(screen.queryByRole('heading', { name: 'both-01', level: 1 })).toBeNull();
    // Both stay open.
    expect(within(screen.getByRole('navigation', { name: 'Open host pages' })).getByRole('button', { name: /^both-01/ })).toBeTruthy();
  });

  it('sends a password and a change to its own host only, and names it in the question', async () => {
    const { server } = await openBoth({
      [`POST ${other}`]: [ok(overview()), ok(overview({ seconds: 300 }))],
      [`POST ${other}/services/change`]: { status: 204 },
      [`POST ${base}/services/change`]: { status: 204 },
    });
    await fireEvent.click(region('both-01').getByRole('button', { name: 'Restart web.service' }));
    await screen.findByRole('dialog');
    const facts = screen.getByRole('dialog').querySelector('dl')!;
    expect(facts.textContent).toContain('both-01');
    expect(facts.textContent).toContain('lab');
    expect(facts.textContent).not.toContain('db-01');
    await type(dialog().getByLabelText('Sudo password of ops on both-01') as HTMLInputElement, password);
    await fireEvent.click(dialog().getByRole('button', { name: 'Restart service' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    const changed = server.calls.filter((c) => c.path.endsWith('/services/change')).map((c) => c.path);
    expect(changed).toEqual([`${other}/services/change`]);
    expect(server.calls.filter((c) => String(c.init.body ?? '').includes(password)).map((c) => c.path)).toEqual([`${other}/sudo`]);
    // Sudo is on for one of them.
    await waitFor(() => expect(screen.getAllByText('Sudo on')).toHaveLength(1));
    expect(screen.getByText('Sudo on').closest('header')!.textContent).toContain('both-01');
  });

  it('drops the question of a slow host when the other one was asked meanwhile', async () => {
    let answer = () => {};
    const slow = new Promise<void>((done) => (answer = done));
    const { server } = await openBoth({ [`POST ${base}/services/status`]: { ...ok(status), after: slow }, [`POST ${other}/services/change`]: { status: 204 } });
    await fireEvent.click(region('db-01').getByRole('button', { name: 'Restart web.service' }));
    await fireEvent.click(region('both-01').getByRole('button', { name: 'Restart web.service' }));
    await screen.findByRole('dialog');
    const field = dialog().getByLabelText('Sudo password of ops on both-01') as HTMLInputElement;
    field.focus();
    answer();
    await settle();
    // One question, that of the last click, and it keeps the keys.
    expect(screen.getAllByRole('dialog')).toHaveLength(1);
    expect(document.activeElement).toBe(field);
    await fireEvent.click(dialog().getByRole('button', { name: 'Cancel' }));
    await settle();
    expect(screen.queryByRole('dialog')).toBeNull();
    expect(server.calls.some((c) => c.path.endsWith('/services/change'))).toBe(false);
  });

  it('changes nothing when the window gets narrow while sudo is being asked', async () => {
    let tell: () => void = () => {};
    const wide = { matches: true, addEventListener: (_: string, f: () => void) => (tell = f), removeEventListener: () => {} };
    vi.stubGlobal('matchMedia', media(wide));
    let answer = () => {};
    const slow = new Promise<void>((done) => (answer = done));
    const { server } = await openBoth({ [`POST ${other}/sudo`]: { ...ok({ seconds: 300 }), after: slow }, [`POST ${other}/restart`]: { status: 204 } });
    const head = within(screen.getByRole('heading', { name: 'both-01', level: 1 }).closest('header')!);
    await fireEvent.click(head.getByRole('button', { name: 'Power' }));
    await fireEvent.click(await screen.findByRole('menuitem', { name: 'Restart…' }));
    await screen.findByRole('dialog');
    await fireEvent.click(dialog().getByRole('checkbox', { name: 'I understand' }));
    await type(dialog().getByLabelText('Sudo password of ops on both-01') as HTMLInputElement, password);
    await fireEvent.click(dialog().getByRole('button', { name: 'Restart server' }));
    wide.matches = false;
    tell();
    await settle();
    expect(screen.queryByRole('dialog')).toBeNull();
    answer();
    await settle();
    expect(server.calls.some((c) => c.path.endsWith('/restart'))).toBe(false);
  });

  it('ends the restart question for good when the connection fails under it', async () => {
    await openBoth({ [`POST ${other}`]: [ok(overview()), no(502, 'unreachable', 'The host did not answer.'), ok(overview())] });
    const head = () => within(screen.getByRole('heading', { name: 'both-01', level: 1 }).closest('header')!);
    await fireEvent.click(head().getByRole('button', { name: 'Power' }));
    await fireEvent.click(await screen.findByRole('menuitem', { name: 'Restart…' }));
    await screen.findByRole('dialog');
    await fireEvent.click(dialog().getByRole('checkbox', { name: 'I understand' }));
    await type(dialog().getByLabelText('Sudo password of ops on both-01') as HTMLInputElement, password);
    // Sudo is accepted, then the host does not answer.
    await fireEvent.click(dialog().getByRole('button', { name: 'Restart server' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    await fireEvent.click(region('both-01').getByRole('button', { name: 'Try again' }));
    await waitFor(() => expect(head().getByText('Connected')).toBeTruthy());
    expect(screen.queryByRole('dialog')).toBeNull();
  });

  it('opens a terminal as prod where the environment cannot be read', async () => {
    const gone = no(500, '', 'x');
    const made = await openBoth();
    const real = window.fetch;
    vi.stubGlobal('fetch', async (path: string, init: RequestInit) => (path === `${ws}/hosts/h3/settings` ? new Response('{}', { status: gone.status }) : real(path, init)));
    expect(made).toBeTruthy();
    await fireEvent.click(within(screen.getByRole('navigation', { name: 'Sections of db-01 and both-01' })).getByRole('button', { name: /^Terminal/ }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(screen.getByRole('region', { name: 'Terminal on both-01' }).textContent).toContain('prod');
    expect(screen.getByRole('region', { name: 'Terminal on db-01' }).textContent).toContain('lab');
  });

  it('forgets the sudo of both on the way out', async () => {
    const { server } = await openBoth({ [`POST ${base}`]: ok(overview({ seconds: 200 })), [`POST ${other}`]: ok(overview({ seconds: 200 })) });
    await waitFor(() => expect(screen.getAllByText('Sudo on')).toHaveLength(2));
    await fireEvent.click(screen.getByRole('button', { name: 'All hosts' }));
    await settle();
    for (const at of [base, other]) expect(server.bodyOf('POST', `${at}/sudo/off`)).toEqual({ left: true });
  });

  it('opens one terminal tab with a pane for each, and closing a host leaves the other', async () => {
    await openBoth();
    const sections = within(screen.getByRole('navigation', { name: 'Sections of db-01 and both-01' }));
    await fireEvent.click(sections.getByRole('button', { name: /^Terminal/ }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    expect(screen.getByRole('list', { name: 'Terminals' }).querySelectorAll('li')).toHaveLength(1);
    await fireEvent.click(screen.getByRole('button', { name: 'Close host page of both-01' }));
    await settle();
    expect(main().classList.contains('side')).toBe(false);
    // The tab holds the other host, too: this page does not show it, and it stays connected.
    expect(screen.getByText('No terminal open')).toBeTruthy();
    expect(FakeSocket.all.every((s) => s.closedWith === undefined)).toBe(true);
  });

  it('shows one host in a narrow window and says why', async () => {
    let tell: () => void = () => {};
    const wide = { matches: true, addEventListener: (_: string, f: () => void) => (tell = f), removeEventListener: () => {} };
    vi.stubGlobal('matchMedia', media(wide));
    await openBoth();
    wide.matches = false;
    tell();
    await settle();
    expect(main().classList.contains('side')).toBe(false);
    expect(screen.getByText('Too narrow for two hosts')).toBeTruthy();
    expect(screen.queryByRole('heading', { name: 'both-01', level: 1 })).toBeNull();
    wide.matches = true;
    tell();
    expect(await screen.findByRole('heading', { name: 'both-01', level: 1 })).toBeTruthy();
  });
});

describe('a host page without open terminals', () => {
  it('shows one message with its button, and no bars of the tabs of other hosts', async () => {
    const { server } = await openPage({ [`GET ${ws}/hosts?limit=100`]: ok({ hosts: specs.slice(0, 3).map(listed), next: null }) });
    expect(server).toBeTruthy();
    await go('Terminal');
    await waitFor(() => expect(FakeSocket.all).toHaveLength(1));
    await fireEvent.click(screen.getByRole('button', { name: 'Open another host' }));
    await fireEvent.click(await dialog().findByRole('option', { name: /both-01/ }));
    await screen.findByRole('heading', { name: 'both-01', level: 1 });
    const sections = within(screen.getByRole('navigation', { name: 'Sections of both-01' }));
    await fireEvent.click(sections.getByRole('button', { name: /^Terminal/ }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(2));
    await fireEvent.click(screen.getByRole('button', { name: 'Close terminal on both-01' }));
    await screen.findByText('No terminal open');
    expect(document.querySelector<HTMLElement>('.tabs-area')!.hidden).toBe(true);
    expect(screen.queryByRole('button', { name: 'New terminal' })).toBeNull();
    await fireEvent.click(screen.getByRole('button', { name: 'Open terminal' }));
    await waitFor(() => expect(FakeSocket.all).toHaveLength(3));
    expect(document.querySelector<HTMLElement>('.tabs-area')!.hidden).toBe(false);
  });
});
