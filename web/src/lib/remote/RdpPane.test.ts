// Remote Desktop in panes (R0.19D), with a stand-in for the viewer: what it
// is given, when, and what the pane does with its end.
import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { changeLoginContext } from '../credentials/change-login';
import { fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext } from '../shell';
import { FakeSocket, stubSockets } from '../terminal/fake-socket.test-util';
import { TerminalTabs } from '../terminal/tabs.svelte';
import Terminals from '../terminal/Terminals.svelte';
import { openRdpSocket } from './rdp-channel';

const viewer = vi.hoisted(() => ({
  options: {} as Record<string, unknown>,
  login: null as unknown,
  inputs: [] as string[],
  locks: [] as boolean[][],
  size: { width: 800, height: 600 },
  connect: null as unknown as { ok: () => void; fail: (e: unknown) => void },
  run: null as unknown as { ok: (reason: string) => void; fail: (e: unknown) => void },
  session: { resize: vi.fn(), shutdown: vi.fn(), releaseAllInputs: vi.fn(), onClipboardPaste: vi.fn(async () => {}) },
}));

vi.mock('@devolutions/iron-remote-desktop-rdp', () => {
  const event =
    (name: string) =>
    (...a: unknown[]) =>
      [name, ...a].join(' ');
  class SessionBuilder {
    constructor() {
      viewer.options = {};
      return new Proxy(this, {
        get: (_, name: string) => {
          if (name !== 'connect') return (...a: unknown[]) => void (viewer.options[name] = name === 'extension' ? [...((viewer.options[name] as unknown[]) ?? []), a[0]] : a[0]);
          return () => {
            const socket = openRdpSocket(viewer.options.proxyAddress as string);
            socket.addEventListener('open', () => socket.send(new Blob([new Uint8Array([0x30, 1])])));
            const ask = (viewer.options.extension as { credentials?: () => unknown }[]).find((x) => x.credentials)!.credentials!;
            viewer.login = ask();
            return new Promise((ok, fail) => {
              viewer.connect = {
                fail,
                ok: () =>
                  ok({
                    ...viewer.session,
                    applyInputs: (t: { list: string[] }) => viewer.inputs.push(t.list.join(', ')),
                    synchronizeLockKeys: (...a: boolean[]) => viewer.locks.push(a),
                    desktopSize: () => viewer.size,
                    run: () => new Promise((done, broke) => (viewer.run = { ok: (r) => done({ reason: () => r }), fail: broke })),
                  }),
              };
            });
          };
        },
      });
    }
  }
  return {
    init: async () => {},
    credentialsCallback: (credentials: () => unknown) => ({ credentials }),
    displayControl: (displayControl: boolean) => ({ displayControl }),
    desktopScaleFactor: (scale: number) => ({ scale }),
    Backend: {
      SessionBuilder,
      DesktopSize: class {},
      InputTransaction: class {
        list: string[] = [];
        addEvent(e: string) {
          this.list.push(e);
        }
      },
      ClipboardData: class {
        text = '';
        addText(_: string, text: string) {
          this.text = text;
        }
      },
      DeviceEvent: {
        keyPressed: event('down'),
        keyReleased: event('up'),
        mouseButtonPressed: event('press'),
        mouseButtonReleased: event('release'),
        mouseMove: event('move'),
        wheelRotations: event('wheel'),
      },
    },
  };
});

const target = { workspace: 'w1', hostId: 'h1', hostName: 'win-01', environment: 'lab' as const, endpointId: 'e7', endpoint: '192.0.2.7:3389' };
const at = 'POST /api/workspaces/w1/hosts/h1/endpoints/e7/';
const cert = (c: string) => ({ fingerprint: c.repeat(64), name: 'WIN-01', notAfter: '2027-05-01T00:00:00Z' });
const known = { ...cert('A'), confirmedAt: '2026-12-01T00:00:00Z' };
const confirmed: Reply = { status: 200, body: { path: 'direct', state: 'confirmed', nla: true, seen: cert('A'), confirmed: known } };

const settings = (env: string): Reply => {
  const unset = { value: null, source: 'default' };
  return {
    status: 200,
    body: {
      settings: {},
      resolved: {
        environment: { value: env, source: 'host' },
        ssh_credential_profile: { ...unset, name: null },
        bmc_credential_profile: { ...unset, name: null },
        jump_host: unset,
        ssh_user: unset,
        ssh_port: unset,
        terminal_font_size: unset,
        default_tags: unset,
        host_stats: unset,
        shell_prompt: unset,
        bmc_actions: unset,
      },
    },
  };
};

const host = (share: object): Reply => ({
  status: 200,
  body: {
    host: { id: 'h1', folderId: null, name: 'win-01', notes: '', tags: { own: [], inherited: { value: [], source: 'default' } } },
    endpoints: [{ id: 'e7', hostId: 'h1', kind: 'rdp', address: '192.0.2.7', port: 3389, via: 'network', username: 'ada', domain: 'EXAMPLE', share }],
  },
});

let tabs: TerminalTabs;
let server: ReturnType<typeof fakeServer>;

async function start({ env = 'lab', check = confirmed, admin = false, share = {}, restored = false, desktop = false, webview = false } = {}) {
  server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    'GET /api/workspaces/w1/hosts/h1/settings': settings(env),
    'GET /api/workspaces/w1/hosts/h1': host(share),
    [`${at}rdp-check`]: check,
    [`${at}rdp-cert`]: { status: 204 },
  });
  const api = new Api(() => {});
  await api.session();
  const context = new Map<symbol, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => false, desktop: () => desktop, webview: () => webview })]);
  if (admin) changeLoginContext({ can: () => true, open: () => {} }).forEach((v, k) => context.set(k, v));
  tabs = new TerminalTabs();
  if (restored) tabs.restore({ pane: { ...target, kind: 'rdp' } }, 'session');
  else tabs.open(target, 'rdp');
  render(Terminals, { props: { tabs, isShortcut: (e: KeyboardEvent) => e.altKey && e.shiftKey && e.code === 'KeyT', onShowHostKey: () => {} }, context });
}

const pane = () => within(screen.getByRole('region', { name: 'Remote Desktop of win-01' }));
const loginForm = () => screen.findByRole('form', { name: 'Remote Desktop login' });

async function login(password = 'hunter2') {
  const form = within(await loginForm());
  await fireEvent.input(form.getByLabelText('Password'), { target: { value: password } });
  await fireEvent.click(form.getByRole('button', { name: 'Connect' }));
  await waitFor(() => expect(FakeSocket.all).toHaveLength(1), { timeout: 5000 });
  return FakeSocket.all[0];
}

async function connect() {
  const s = await login();
  await waitFor(() => expect(s.sent).toHaveLength(1));
  s.receive(JSON.stringify({ type: 'connected', path: 'direct', encrypted: true }));
  viewer.connect.ok();
  await pane().findByText('Connected');
  return s;
}

const canvas = () => screen.getByRole('application', { name: 'Remote screen of win-01' }) as HTMLCanvasElement;

beforeEach(() => {
  stubSockets();
  viewer.inputs.length = 0;
  viewer.locks.length = 0;
  viewer.login = null;
  viewer.size = { width: 800, height: 600 };
  vi.stubGlobal('ResizeObserver', class {
    observe() {}
    disconnect() {}
  });
});
afterEach(() => {
  vi.restoreAllMocks();
  vi.clearAllMocks();
  vi.unstubAllGlobals();
});

describe('a Remote Desktop pane', () => {
  it('asks for no login before the certificate is confirmed', async () => {
    await start({ check: { status: 200, body: { path: 'direct', state: 'new', nla: true, seen: cert('B'), confirmed: null } } });
    expect(await pane().findByText(/Nobody has confirmed/)).toBeInTheDocument();
    expect(pane().getByText(/A workspace admin must compare/)).toBeInTheDocument();
    expect(pane().queryByRole('button', { name: /confirm/ })).not.toBeInTheDocument();
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
    expect(FakeSocket.all).toHaveLength(0);
  });

  it('lets an admin confirm what is shown, and warns of a changed one', async () => {
    await start({ admin: true, check: { status: 200, body: { path: 'direct', state: 'changed', nla: true, seen: cert('B'), confirmed: known } } });
    expect(await pane().findByRole('alert')).toHaveTextContent('another certificate than the confirmed one');
    expect(pane().getByText(/^A{8} /)).toBeInTheDocument();
    await fireEvent.click(pane().getByRole('button', { name: 'It is the same: confirm' }));
    await waitFor(() => expect(server.writes().filter((w) => JSON.stringify(w).includes('B'.repeat(64)))).toHaveLength(1));
  });

  it('gives the typed login to the viewer only', async () => {
    await start();
    const s = await connect();
    expect(s.url).toMatch(/\/endpoints\/e7\/rdp$/);
    expect(viewer.login).toEqual({ username: 'ada', domain: 'EXAMPLE', password: 'hunter2' });
    expect(screen.queryByLabelText('Password')).not.toBeInTheDocument();
    expect(JSON.stringify([server.writes(), s.url, s.protocols, s.sent, viewer.options])).not.toContain('hunter2');
    expect(JSON.stringify({ ...localStorage, ...sessionStorage })).not.toContain('hunter2');
    // Not chosen, so the server is offered no clipboard.
    expect(viewer.options).not.toHaveProperty('remoteClipboardChangedCallback');
    expect(pane().queryByLabelText('Remote clipboard')).not.toBeInTheDocument();
  });

  it('takes DOMAIN\\user and shares clipboard text when chosen', async () => {
    await start({ share: { clipboard: true } });
    await fireEvent.input(within(await loginForm()).getByLabelText('User name'), { target: { value: 'OTHER\\bob' } });
    await connect();
    expect(viewer.login).toMatchObject({ username: 'bob', domain: 'OTHER' });
    const say = (text: string) => (viewer.options.remoteClipboardChangedCallback as (d: unknown) => void)({ items: () => [{ mimeType: () => 'text/plain', value: () => text }] });
    // Closed, the panel takes no room; the button says that something came.
    expect(pane().queryByLabelText('Remote clipboard')).not.toBeInTheDocument();
    say('from there');
    await fireEvent.click(await pane().findByRole('button', { name: 'Clipboard: new' }));
    await waitFor(() => expect(pane().getByLabelText('Remote clipboard')).toHaveValue('from there'));
    say('x'.repeat((64 << 10) + 1));
    expect(await pane().findByText(/over 64 KiB was not taken/)).toBeInTheDocument();
    expect(pane().getByLabelText('Remote clipboard')).toHaveValue('from there');
    await fireEvent.click(pane().getByRole('button', { name: 'Close' }));
    expect(pane().getByRole('button', { name: 'Clipboard' })).toHaveAttribute('aria-expanded', 'false');
    expect(document.activeElement).toBe(canvas());
  });

  it('has the way out of a full screen in its own header', async () => {
    await start();
    await connect();
    await fireEvent.click(pane().getByRole('button', { name: /Maximize pane/ }));
    await fireEvent.click(await pane().findByRole('button', { name: 'Exit full screen' }));
    expect(tabs.maximized).toBeNull();
    expect(pane().queryByRole('button', { name: 'Exit full screen' })).not.toBeInTheDocument();
  });

  it('sends keys by place, lock keys as they stand, and lets go of all on Alt+Shift+Up', async () => {
    await start();
    const s = await connect();
    const c = canvas();
    c.focus();
    await fireEvent.keyDown(c, { code: 'KeyA', key: 'q' });
    await fireEvent.keyUp(c, { code: 'KeyA', key: 'q' });
    await fireEvent.keyDown(c, { code: 'ShiftLeft', key: 'Shift', repeat: true });
    await fireEvent.keyDown(c, { code: 'NumLock', key: 'NumLock' });
    expect(viewer.inputs).toEqual(['down 30', 'up 30']);
    expect(viewer.locks).toHaveLength(2);
    expect(s.controls()).toEqual([{ type: 'active' }]);
    const seen = vi.fn();
    window.addEventListener('keydown', seen);
    await fireEvent.keyDown(c, { code: 'KeyT', key: 'T', altKey: true, shiftKey: true });
    window.removeEventListener('keydown', seen);
    expect(seen).toHaveBeenCalledTimes(1);
    await fireEvent.keyDown(c, { code: 'ArrowUp', key: 'ArrowUp', altKey: true, shiftKey: true });
    expect(document.activeElement?.tagName).toBe('BUTTON');
    expect(viewer.session.releaseAllInputs).toHaveBeenCalled();
    expect(viewer.inputs).toHaveLength(2);
    await fireEvent.click(pane().getByRole('button', { name: 'Ctrl+Alt+Del' }));
    expect(viewer.inputs[2]).toBe(`down 29, down 56, down ${0xe053}, up ${0xe053}, up 56, up 29`);
  });

  it('says why a login was refused and asks again', async () => {
    await start();
    const s = await login('wrong');
    await waitFor(() => expect(s.sent).toHaveLength(1));
    // The server hangs up at once; the viewer still knows more.
    s.end(1000, 'remote_exit');
    viewer.connect.fail({ kind: () => 1 });
    expect(await pane().findByRole('alert')).toHaveTextContent('refused the user name or the password');
    await fireEvent.click(pane().getByRole('button', { name: 'Enter the login again' }));
    expect(within(await loginForm()).getByLabelText('Password')).toHaveValue('');
    expect(within(await loginForm()).getByLabelText('User name')).toHaveValue('ada');
  });

  it('shows Lumarack’s own reason when it stops the connection', async () => {
    await start();
    const s = await login();
    s.receive(JSON.stringify({ type: 'error', code: 'cert_changed', message: 'The server shows another certificate.' }));
    s.end(4000, 'cert_changed');
    viewer.connect.fail({ kind: () => 0 });
    expect(await pane().findByRole('alert')).toHaveTextContent('The server shows another certificate.');
  });

  it('says so when the server takes the login without NLA', async () => {
    await start({ check: { status: 200, body: { path: 'direct', state: 'confirmed', nla: false, seen: cert('A'), confirmed: known } } });
    await loginForm();
    expect(pane().getByRole('note')).toHaveTextContent('without Network Level Authentication');
    expect(pane().getByRole('note')).toHaveTextContent('the memory of the Lumarack server');
    expect((await login()).url).toMatch(/\/rdp\?plain=ok$/);
  });

  it.each([[true, 'the memory of this app'], [false, 'the memory of the Lumarack server']])('names the place it passes through (own app: %s)', async (desktop, text) => {
    await start({ desktop, webview: true, check: { status: 200, body: { path: 'direct', state: 'confirmed', nla: false, seen: cert('A'), confirmed: known } } });
    await loginForm();
    expect(pane().getByRole('note')).toHaveTextContent(text);
  });

  it('refuses a screen larger than it can hold', async () => {
    viewer.size = { width: 32766, height: 32766 };
    await start();
    const s = await login();
    await waitFor(() => expect(s.sent).toHaveLength(1));
    viewer.connect.ok();
    expect(await pane().findByRole('alert')).toHaveTextContent('larger than 8192');
    expect(viewer.session.shutdown).toHaveBeenCalled();
    expect(canvas().width).toBeLessThan(8192);
  });

  it('confirms a prod host first, by its name', async () => {
    await start({ env: 'prod' });
    const dialog = await screen.findByRole('dialog', { name: 'Open Remote Desktop on prod host win-01?' });
    expect(server.writes()).toHaveLength(0);
    await fireEvent.input(within(dialog).getByLabelText('Type the host name to confirm'), { target: { value: 'win-01' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Open Remote Desktop' }));
    expect((await login()).url).toMatch(/\/rdp\?confirm=prod$/);
  });

  it('waits when restored, and closes with the pane', async () => {
    await start({ restored: true });
    expect(await pane().findByText(/From your previous session/)).toBeInTheDocument();
    expect(server.writes()).toHaveLength(0);
    await fireEvent.click(pane().getByRole('button', { name: 'Connect' }));
    const s = await connect();
    tabs.closePane(tabs.panes[0].id);
    await waitFor(() => expect(s.closedWith).toBe(1000));
    expect(viewer.session.shutdown).toHaveBeenCalled();
  });
});
