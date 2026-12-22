import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { createRawSnippet } from 'svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import Users from '../admin/Users.svelte';
import { Api, apiContext } from '../api';
import Account from '../auth/Account.svelte';
import AppShell from '../auth/AppShell.svelte';
import LoginForm from '../auth/LoginForm.svelte';
import { admin, fakeServer, operator, type Reply } from '../fake-server.test-util';
import { shellContext, type Shell } from '../shell';
import Notice from './Notice.svelte';
import RequireSetting from './RequireSetting.svelte';

const navigation = vi.hoisted(() => ({ callbacks: [] as ((n: { type: string; cancel: () => void }) => void)[] }));
vi.mock('$app/navigation', () => ({
  beforeNavigate: (fn: (n: { type: string; cancel: () => void }) => void) => navigation.callbacks.push(fn),
  replaceState: vi.fn(),
}));

const secret = 'GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ';
const uri = `otpauth://totp/Lumarack:oper?secret=${secret}&issuer=Lumarack`;
const codes = ['AAAA-BBBB-CCCC-DDDD', 'EEEE-FFFF-GGGG-HHHH'];
const password = 'correct horse battery';

const challenge = (vaultSealed = false, canUnseal = false): Reply => ({
  status: 202,
  body: { secondFactor: { method: 'totp', vaultSealed, canUnseal } },
});
const status = (over: Record<string, unknown> = {}): Reply => ({
  status: 200,
  body: { enabled: false, available: true, recoveryCodesLeft: 0, requiredBy: [], ...over },
});
const refusal = (code: number, error: string, errorCode?: string, headers?: Record<string, string>): Reply => ({
  status: code,
  body: { error, ...(errorCode ? { code: errorCode } : {}) },
  headers,
});

const type = (label: string | RegExp, value: string) => fireEvent.input(screen.getByLabelText(label), { target: { value } });
const click = (name: string | RegExp) => fireEvent.click(screen.getByRole('button', { name }));
const valueOf = (label: string) => screen.getByLabelText<HTMLInputElement>(label).value;

beforeEach(() => {
  localStorage.clear();
  sessionStorage.clear();
  navigation.callbacks.length = 0;
});

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  history.replaceState(null, '', '/');
});

/** Nothing secret may reach browser storage or an address. */
function expectNothingStored(calls: { path: string }[]) {
  for (const store of [localStorage, sessionStorage]) {
    const all = JSON.stringify({ ...store });
    for (const s of [secret, password, ...codes]) expect(all).not.toContain(s);
  }
  for (const s of [secret, password, ...codes]) {
    for (const c of calls) expect(c.path).not.toContain(s);
    expect(location.href).not.toContain(s);
  }
}

async function loginForm(routes: Record<string, Reply | Reply[]>) {
  const server = fakeServer({ 'GET /api/auth/oidc/providers': { status: 200, body: { providers: [] } }, ...routes });
  const onLogin = vi.fn();
  const api = new Api(() => {});
  render(LoginForm, { context: apiContext(api), props: { onLogin } });
  await type('Username', 'oper');
  await type('Password', password);
  await click('Sign in');
  await screen.findByRole('heading', { name: 'Two-factor login' });
  return { server, onLogin };
}

describe('login: the second step', () => {
  it('asks for the code and signs in with it', async () => {
    const { server, onLogin } = await loginForm({
      'POST /api/login': challenge(),
      'POST /api/login/totp': { status: 200, body: operator },
    });
    expect(onLogin).not.toHaveBeenCalled();
    await waitFor(() => expect(screen.getByLabelText('Code or recovery code')).toHaveFocus());
    await type('Code or recovery code', ' 123456 ');
    await click('Sign in');
    await waitFor(() => expect(onLogin).toHaveBeenCalledOnce());
    expect(server.bodyOf('POST', '/api/login/totp')).toEqual({ code: '123456' });
    expect(onLogin.mock.calls[0][0].user.username).toBe('oper');
    expect(onLogin.mock.calls[0][1]).toBeUndefined();
    expectNothingStored(server.calls);
  });

  it('passes on how many recovery codes are left', async () => {
    const { onLogin } = await loginForm({
      'POST /api/login': challenge(),
      'POST /api/login/totp': { status: 200, body: { ...operator, recoveryCodesLeft: 9 } },
    });
    await type('Code or recovery code', codes[0]);
    await click('Sign in');
    await waitFor(() => expect(onLogin).toHaveBeenCalledWith(expect.anything(), 9));
  });

  it('shows a wrong code and a throttled answer with its wait, clearing the field', async () => {
    const { onLogin } = await loginForm({
      'POST /api/login': challenge(),
      'POST /api/login/totp': [
        refusal(401, 'The code is wrong.'),
        refusal(429, 'Too many attempts.', undefined, { 'Retry-After': '40' }),
      ],
    });
    await type('Code or recovery code', '000000');
    await click('Sign in');
    expect(await screen.findByRole('alert')).toHaveTextContent('The code is wrong.');
    expect(valueOf('Code or recovery code')).toBe('');
    await type('Code or recovery code', '111111');
    await click('Sign in');
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('Too many attempts. You can try again in 40 seconds.'));
    expect(onLogin).not.toHaveBeenCalled();
  });

  it('returns to the password when the pending login has expired', async () => {
    await loginForm({ 'POST /api/login': challenge(), 'POST /api/login/totp': refusal(401, 'Sign in again.', 'login_expired') });
    await type('Code or recovery code', '123456');
    await click('Sign in');
    expect(await screen.findByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('Sign in again');
    expect(valueOf('Password')).toBe('');
  });

  it('offers only a recovery code while the vault is sealed', async () => {
    await loginForm({ 'POST /api/login': challenge(true) });
    expect(screen.getByLabelText('Recovery code')).toBeInTheDocument();
    expect(screen.getByText(/The vault is sealed/)).toHaveTextContent('wait until an instance admin');
    expect(screen.queryByRole('button', { name: 'Unseal vault' })).not.toBeInTheDocument();
  });

  it('notices a seal that happened during the step', async () => {
    await loginForm({ 'POST /api/login': challenge(), 'POST /api/login/totp': refusal(423, 'The vault is sealed.', 'vault_sealed') });
    await type('Code or recovery code', '123456');
    await click('Sign in');
    expect(await screen.findByLabelText('Recovery code')).toBeInTheDocument();
    expect(screen.getByText(/so codes from your authenticator/)).toHaveTextContent('go back and sign in again');
  });

  it('lets an instance admin unseal, then asks for the code', async () => {
    const { server } = await loginForm({
      'POST /api/login': challenge(true, true),
      'POST /api/login/totp/unseal': [refusal(401, 'The passphrase is wrong.'), { status: 204 }],
    });
    await type('Vault passphrase', 'wrong passphrase');
    await click('Unseal vault');
    expect(await screen.findByRole('alert')).toHaveTextContent('passphrase is wrong');
    expect(valueOf('Vault passphrase')).toBe('');
    await type('Vault passphrase', 'vault passphrase!');
    await click('Unseal vault');
    expect(await screen.findByLabelText('Code or recovery code')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Unseal vault' })).not.toBeInTheDocument();
    expect(server.bodyOf('POST', '/api/login/totp/unseal')).toEqual({ passphrase: 'vault passphrase!' });
  });

  it('can be abandoned', async () => {
    await loginForm({ 'POST /api/login': challenge() });
    await click('Back to sign in');
    expect(screen.getByRole('heading', { name: 'Sign in' })).toBeInTheDocument();
  });

  it('refuses a challenge it does not understand', async () => {
    fakeServer({ 'POST /api/login': { status: 202, body: { secondFactor: { method: 'sms' } } } });
    const res = await new Api(() => {}).login('u', 'p');
    expect(res.ok).toBe(false);
  });

  it('says in the shell that a recovery code was used', async () => {
    fakeServer({
      'GET /api/setup': { status: 404 },
      'GET /api/session': refusal(401, 'no session'),
      'GET /api/auth/oidc/providers': { status: 200, body: { providers: [] } },
      'GET /api/vault/status': { status: 200, body: { state: 'unsealed' } },
      'GET /api/workspaces': { status: 200, body: { workspaces: [] } },
      'POST /api/login': challenge(),
      'POST /api/login/totp': { status: 200, body: { ...operator, recoveryCodesLeft: 3 } },
    });
    render(AppShell, { children: createRawSnippet(() => ({ render: () => '<p>Workspace content</p>' })) });
    await screen.findByRole('heading', { name: 'Sign in' });
    await type('Username', 'oper');
    await type('Password', password);
    await click('Sign in');
    await screen.findByRole('heading', { name: 'Two-factor login' });
    await type('Code or recovery code', codes[0]);
    await click('Sign in');
    expect(await screen.findByText('Workspace content')).toBeInTheDocument();
    expect(screen.getByRole('status')).toHaveTextContent('recovery code. 3 left');
  });
});

async function account(routes: Record<string, Reply | Reply[]>, shell: Partial<Shell> = {}) {
  const server = fakeServer({
    'GET /api/session': { status: 200, body: operator },
    'GET /api/auth/oidc/providers': { status: 200, body: { providers: [] } },
    ...routes,
  });
  const api = new Api(() => {});
  await api.session();
  const context = new Map<unknown, unknown>([...apiContext(api), ...shellContext({ logout: () => {}, instanceAdmin: () => false, ...shell })]);
  render(Account, { context });
  return server;
}

async function enrol(extra: Record<string, Reply | Reply[]> = {}, shell: Partial<Shell> = {}) {
  const server = await account(
    {
      'GET /api/totp': [status(), status({ enabled: true, recoveryCodesLeft: 10 })],
      'POST /api/totp/enrol': { status: 200, body: { secret, uri } },
      'POST /api/totp/confirm': { status: 200, body: { recoveryCodes: codes, session: { ...operator, csrfToken: 'csrf-new' } } },
      ...extra,
    },
    shell,
  );
  await fireEvent.click(await screen.findByRole('button', { name: 'Set up two-factor login' }));
  await waitFor(() => expect(screen.getByLabelText('Your Lumarack password')).toHaveFocus());
  await type('Your Lumarack password', password);
  await click('Continue');
  await screen.findByLabelText('Code from the app');
  return server;
}

describe('account: two-factor login', () => {
  it('says to make new codes when the codes did not arrive', async () => {
    await enrol({ 'POST /api/totp/confirm': { status: 200, text: 'garbled' } });
    await type('Code from the app', '123456');
    await click('Turn on two-factor login');
    expect(await screen.findByRole('alert')).toHaveTextContent('Make new recovery codes now');
  });

  it('is still warning when a lost answer turns out to have ended the session', async () => {
    let held = false;
    let heldAtStatus = false;
    const server = await enrol(
      {
        'POST /api/totp/confirm': [],
        'GET /api/totp': [status(), refusal(401, 'Sign in.')],
      },
      {
        holdLeave: () => {
          held = true;
          return () => (held = false);
        },
      },
    );
    const inner = globalThis.fetch;
    vi.stubGlobal('fetch', async (path: string, init?: RequestInit) => {
      if (path === '/api/totp/confirm') throw new TypeError('lost');
      if (path === '/api/totp') heldAtStatus = held;
      return inner(path, init);
    });
    await type('Code from the app', '123456');
    await click('Turn on two-factor login');
    await waitFor(() => expect(server.calls.filter((c) => c.path === '/api/totp')).toHaveLength(2));
    expect(heldAtStatus).toBe(true);
  });

  it('warns before leaving while the codes are on their way', async () => {
    const holdLeave = vi.fn(() => () => {});
    await account(
      {
        'GET /api/totp': status({ enabled: true, recoveryCodesLeft: 1 }),
        'POST /api/totp/recovery-codes': { status: 200, body: { recoveryCodes: codes } },
      },
      { holdLeave },
    );
    await fireEvent.click(await screen.findByRole('button', { name: 'New recovery codes' }));
    await type('Your Lumarack password', password);
    await type('Code or recovery code', '123456');
    expect(holdLeave).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole('button', { name: 'Make new codes' }));
    await waitFor(() => expect(holdLeave).toHaveBeenCalled());
  });

  it('sets it up: QR code, key as text, codes shown once with copy and download', async () => {
    const release = vi.fn();
    const holdLeave = vi.fn(() => release);
    const server = await enrol({}, { holdLeave });
    expect(screen.getByRole('img', { name: 'QR code for your authenticator app' })).toBeInTheDocument();
    expect(screen.getByText('GEZD GNBV GY3T QOJQ GEZD GNBV GY3T QOJQ')).toBeInTheDocument();
    expect(server.bodyOf('POST', '/api/totp/enrol')).toEqual({ password });

    await type('Code from the app', '123456');
    await click('Turn on two-factor login');
    const list = await screen.findByRole('list', { name: 'Recovery codes' });
    expect(within(list).getAllByRole('listitem').map((li) => li.textContent)).toEqual(codes);
    expect(screen.queryByText(/GEZD GNBV/)).not.toBeInTheDocument();
    expect(screen.queryByRole('img', { name: /QR code/ })).not.toBeInTheDocument();
    expect(holdLeave).toHaveBeenCalledOnce();

    const writeText = vi.fn().mockResolvedValue(undefined);
    vi.stubGlobal('navigator', { clipboard: { writeText } });
    await click('Copy codes');
    expect(writeText).toHaveBeenCalledWith(codes.join('\n'));

    let blob: Blob | undefined;
    let name = '';
    URL.createObjectURL = vi.fn((b: Blob) => ((blob = b), 'blob:x')) as typeof URL.createObjectURL;
    URL.revokeObjectURL = vi.fn();
    vi.spyOn(HTMLAnchorElement.prototype, 'click').mockImplementation(function (this: HTMLAnchorElement) {
      name = this.download;
    });
    await click('Download codes');
    expect(name).toBe('lumarack-recovery-codes.txt');
    expect(await blob!.text()).toContain(codes.join('\n'));
    expect(URL.revokeObjectURL).toHaveBeenCalledWith('blob:x');

    // Leaving warns, both the page and an in-app link.
    const unload = new Event('beforeunload', { cancelable: true });
    window.dispatchEvent(unload);
    expect(unload.defaultPrevented).toBe(true);
    const ask = vi.spyOn(window, 'confirm').mockReturnValue(false);
    const cancel = vi.fn();
    for (const fn of navigation.callbacks) fn({ type: 'link', cancel });
    expect(ask).toHaveBeenCalled();
    expect(cancel).toHaveBeenCalled();

    expect(screen.getByRole('button', { name: 'Done' })).toBeDisabled();
    await fireEvent.click(screen.getByRole('checkbox', { name: 'I have saved these codes' }));
    await click('Done');
    expect(release).toHaveBeenCalled();
    expect(screen.queryByText(codes[0])).not.toBeInTheDocument();
    expect(await screen.findByText(/Recovery codes left: 10/)).toBeInTheDocument();
    expectNothingStored(server.calls);
  });

  it('keeps the key on screen after a wrong code, and starts over when the enrolment expired', async () => {
    await enrol({
      'POST /api/totp/confirm': [
        refusal(403, 'The code is wrong.', 'wrong_code'),
        refusal(409, 'Start setting up two-factor login again.', 'enrolment_expired'),
      ],
    });
    await type('Code from the app', '000000');
    await click('Turn on two-factor login');
    expect(await screen.findByRole('alert')).toHaveTextContent('The code is wrong.');
    expect(screen.getByText(/GEZD GNBV/)).toBeInTheDocument();
    expect(valueOf('Code from the app')).toBe('');
    await type('Code from the app', '000000');
    await click('Turn on two-factor login');
    await waitFor(() => expect(screen.queryByText(/GEZD GNBV/)).not.toBeInTheDocument());
    expect(screen.getByRole('alert')).toHaveTextContent('Start setting up');
    expect(valueOf('Your Lumarack password')).toBe('');
  });

  it('shows the refusals of starting it', async () => {
    await account({
      'GET /api/totp': status(),
      'POST /api/totp/enrol': [refusal(403, 'The password is wrong.', 'wrong_password'), refusal(423, 'The vault is sealed.', 'vault_sealed')],
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Set up two-factor login' }));
    await type('Your Lumarack password', 'no');
    await click('Continue');
    expect(await screen.findByRole('alert')).toHaveTextContent('The password is wrong.');
    await type('Your Lumarack password', password);
    await click('Continue');
    await waitFor(() => expect(screen.getByRole('alert')).toHaveTextContent('The vault is sealed.'));
  });

  it('turns it off with the password and a code', async () => {
    const server = await account({
      'GET /api/totp': [status({ enabled: true, recoveryCodesLeft: 4 }), status()],
      'POST /api/totp/disable': [refusal(403, 'The code is wrong.', 'wrong_code'), { status: 204 }],
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Turn off…' }));
    await type('Your Lumarack password', password);
    await type('Code or recovery code', '000000');
    await click('Turn off two-factor login');
    expect(await screen.findByRole('alert')).toHaveTextContent('The code is wrong.');
    expect(valueOf('Your Lumarack password')).toBe('');
    await type('Your Lumarack password', password);
    await type('Code or recovery code', codes[0]);
    await click('Turn off two-factor login');
    expect(await screen.findByText('Two-factor login is off.')).toBeInTheDocument();
    expect(server.bodyOf('POST', '/api/totp/disable')).toEqual({ password, code: codes[0] });
  });

  it('makes new recovery codes and shows them', async () => {
    await account({
      'GET /api/totp': status({ enabled: true, recoveryCodesLeft: 1 }),
      'POST /api/totp/recovery-codes': { status: 200, body: { recoveryCodes: codes } },
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'New recovery codes' }));
    await type('Your Lumarack password', password);
    await type('Code or recovery code', '123456');
    await click('Make new codes');
    expect(await screen.findByRole('list', { name: 'Recovery codes' })).toHaveTextContent(codes[0]);
  });

  it('reads the state again when it changed elsewhere', async () => {
    await account({
      'GET /api/totp': [status(), status({ enabled: true, recoveryCodesLeft: 10 })],
      'POST /api/totp/enrol': refusal(409, 'Two-factor login is already on.', 'already_enabled'),
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Set up two-factor login' }));
    await type('Your Lumarack password', password);
    await click('Continue');
    expect(await screen.findByText(/Recovery codes left: 10/)).toBeInTheDocument();
    expect(screen.getByRole('alert')).toHaveTextContent('already on');
  });

  it('names the workspaces that require it, and offers nothing to an account without a password', async () => {
    await account({ 'GET /api/totp': status({ available: false, requiredBy: [{ id: 'w1', name: 'Client A' }] }) });
    expect(await screen.findByRole('alert')).toHaveTextContent('Client A requires two-factor login');
    expect(screen.getByText(/cannot be set up for this account/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Set up two-factor login' })).not.toBeInTheDocument();
  });

  it('can try again when the state cannot be read', async () => {
    await account({ 'GET /api/totp': [refusal(500, 'Something went wrong.'), status()] });
    expect(await screen.findByRole('alert')).toHaveTextContent('could not be read');
    await click('Try again');
    expect(await screen.findByRole('button', { name: 'Set up two-factor login' })).toBeInTheDocument();
  });

  it('asks for a code to link a provider when it is on', async () => {
    vi.stubGlobal('location', { ...window.location, href: 'https://l.example/account', assign: vi.fn() });
    const server = await account({
      'GET /api/auth/oidc/providers': { status: 200, body: { providers: [{ id: 'corp', name: 'Corp SSO' }] } },
      'GET /api/totp': status({ enabled: true }),
      'POST /api/auth/oidc/corp/link': refusal(403, 'The code is wrong.', 'wrong_code'),
    });
    await screen.findByLabelText('Code or recovery code');
    await type('Your Lumarack password', password);
    await type('Code or recovery code', '123456');
    await click('Link to provider');
    expect(await screen.findByRole('alert')).toHaveTextContent('The code is wrong.');
    expect(server.bodyOf('POST', '/api/auth/oidc/corp/link')).toEqual({ password, code: '123456' });
    expect(valueOf('Code or recovery code')).toBe('');
  });
});

describe('Api: confirming an enrolment replaces the session', () => {
  it('uses the new CSRF token and ignores a 401 meant for the old session', async () => {
    let release: (r: Response) => void = () => {};
    const json = (code: number, body: unknown) => new Response(JSON.stringify(body), { status: code, headers: { 'Content-Type': 'application/json' } });
    const writes: (string | null)[] = [];
    const onUnauthorized = vi.fn();
    const api = new Api(onUnauthorized, async (path, init) => {
      if (path === '/api/session') return json(200, operator);
      if (path === '/api/slow') return new Promise<Response>((resolve) => (release = resolve));
      writes.push(new Headers(init?.headers).get('X-CSRF-Token'));
      if (path === '/api/totp/confirm') return json(200, { recoveryCodes: codes, session: { ...operator, csrfToken: 'csrf-new' } });
      return json(200, {});
    });
    await api.session();
    const old = api.send('GET', '/api/slow');
    const res = await api.confirmTotp('123456');
    expect(res.ok).toBe(true);
    release(json(401, { error: 'ended' }));
    expect((await old).ok).toBe(false);
    expect(onUnauthorized).not.toHaveBeenCalled();
    await api.send('POST', '/api/next', {});
    expect(writes).toEqual(['csrf-operator', 'csrf-new']);
  });

  it('ends a session that arrives after Log out', async () => {
    let release: (r: Response) => void = () => {};
    const json = (code: number, body: unknown) => new Response(JSON.stringify(body), { status: code, headers: { 'Content-Type': 'application/json' } });
    const log: string[] = [];
    const onUnauthorized = vi.fn();
    const api = new Api(onUnauthorized, async (path, init) => {
      log.push(`${path} ${new Headers(init?.headers).get('X-CSRF-Token')}`);
      if (path === '/api/session') return json(200, operator);
      if (path === '/api/totp/confirm') return new Promise<Response>((resolve) => (release = resolve));
      return new Response(null, { status: 204 });
    });
    await api.session();
    const pending = api.confirmTotp('123456');
    await api.logout();
    release(json(200, { recoveryCodes: codes, session: { ...operator, csrfToken: 'csrf-new' } }));
    expect((await pending).ok).toBe(false);
    expect(log.at(-1)).toBe('/api/logout csrf-new');
    expect(onUnauthorized).toHaveBeenCalled();
  });

  it('says so when the late session cannot be ended', async () => {
    let release: (r: Response) => void = () => {};
    const json = (code: number, body: unknown) => new Response(JSON.stringify(body), { status: code, headers: { 'Content-Type': 'application/json' } });
    const onUnauthorized = vi.fn();
    let logouts = 0;
    const api = new Api(onUnauthorized, async (path) => {
      if (path === '/api/totp/confirm') return new Promise<Response>((resolve) => (release = resolve));
      if (++logouts > 1) throw new TypeError('offline');
      return new Response(null, { status: 204 });
    });
    const pending = api.confirmTotp('123456');
    await api.logout();
    release(json(200, { recoveryCodes: codes, session: { ...operator, csrfToken: 'csrf-new' } }));
    await pending;
    expect(logouts).toBe(3);
    expect(onUnauthorized).toHaveBeenCalledWith(expect.stringContaining('may still be signed in'));
  });

  it('reads the session again when the answer cannot be read', async () => {
    const server = fakeServer({
      'POST /api/totp/confirm': { status: 200, text: 'garbled' },
      'GET /api/session': { status: 200, body: { ...operator, csrfToken: 'csrf-new' } },
      'POST /api/next': { status: 204 },
    });
    const api = new Api(() => {});
    expect((await api.confirmTotp('123456')).ok).toBe(false);
    await api.send('POST', '/api/next', {});
    expect(new Headers(server.writes().at(-1)!.init.headers).get('X-CSRF-Token')).toBe('csrf-new');
  });

  it('signs out when the confirmation itself finds no session', async () => {
    fakeServer({ 'POST /api/totp/confirm': refusal(401, 'Sign in.') });
    const onUnauthorized = vi.fn();
    await new Api(onUnauthorized).confirmTotp('123456');
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });
});

async function screenWith<P extends Record<string, unknown>>(component: unknown, props: P, routes: Record<string, Reply | Reply[]>) {
  const server = fakeServer({ 'GET /api/session': { status: 200, body: admin }, ...routes });
  const api = new Api(() => {});
  await api.session();
  const context = new Map<unknown, unknown>([
    ...apiContext(api),
    ...shellContext({ logout: () => {}, instanceAdmin: () => true, userId: () => 'u1' }),
  ]);
  render(component as typeof Notice, { context, props: props as never });
  return { server, api };
}

describe('the workspace requirement', () => {
  const required = status({ requiredBy: [{ id: 'w1', name: 'Client A' }] });

  it('says the open workspace requires it, with the way to set it up', async () => {
    await screenWith(Notice, { workspace: 'w1' }, { 'GET /api/totp': required });
    expect(await screen.findByRole('alert')).toHaveTextContent('This workspace requires two-factor login');
    expect(screen.getByRole('link', { name: 'Set up two-factor login' })).toHaveAttribute('href', '/account');
  });

  it.each([
    ['another workspace', 'w2', required],
    ['an enrolled account', 'w1', status({ enabled: true, requiredBy: [{ id: 'w1', name: 'Client A' }] })],
  ])('says nothing for %s', async (_, workspace, reply) => {
    const { server } = await screenWith(Notice, { workspace }, { 'GET /api/totp': reply });
    await waitFor(() => expect(server.calls.some((c) => c.path === '/api/totp')).toBe(true));
    await new Promise((r) => setTimeout(r, 0));
    expect(screen.queryByRole('alert')).not.toBeInTheDocument();
  });

  it('appears when a call starts being refused', async () => {
    const { api } = await screenWith(Notice, { workspace: 'w1' }, {
      'GET /api/totp': [status(), required],
      'GET /api/workspaces/w1/folders': refusal(403, 'This workspace requires two-factor login.', 'totp_required'),
    });
    await api.send('GET', '/api/workspaces/w1/folders');
    expect(await screen.findByRole('alert')).toHaveTextContent('requires two-factor login');
  });

  const path = '/api/workspaces/w1/require-totp';

  it('is turned on by a workspace admin', async () => {
    const { server } = await screenWith(RequireSetting, { route: 'workspace', workspace: 'w1' }, {
      [`GET ${path}`]: { status: 200, body: { required: false } },
      [`PUT ${path}`]: { status: 200, body: { required: true } },
    });
    const box = await screen.findByRole('checkbox', { name: 'Require two-factor login' });
    await fireEvent.click(box);
    // Nothing is sent before the confirmation.
    expect(screen.getByRole('dialog')).toHaveTextContent('lose access at once');
    expect(server.writes()).toHaveLength(0);
    expect(box).not.toBeChecked();
    await click('Require two-factor login');
    await waitFor(() => expect(box).toBeChecked());
    expect(box).toBeChecked();
    expect(server.bodyOf('PUT', path)).toEqual({ required: true });
  });

  it('refuses to lock the admin out and points to the account page', async () => {
    await screenWith(RequireSetting, { route: 'admin', workspace: 'w1', name: 'Client A' }, {
      'GET /api/admin/workspaces/w1/require-totp': { status: 200, body: { required: false } },
      'PUT /api/admin/workspaces/w1/require-totp': refusal(409, 'Turn on two-factor login for your own account first.', 'enrol_first'),
    });
    const box = await screen.findByRole('checkbox', { name: 'Require two-factor login in Client A' });
    await fireEvent.click(box);
    await click('Require two-factor login');
    expect(await screen.findByRole('alert')).toHaveTextContent('your own account first');
    expect(box).not.toBeChecked();
    expect(screen.getByRole('link', { name: 'Set up two-factor login' })).toHaveAttribute('href', '/account');
  });
});

describe('admin: users with two-factor login', () => {
  const user = (id: string, username: string, totpEnabled: boolean) => ({
    id,
    username,
    instanceAdmin: id === 'u1',
    disabled: false,
    hasPassword: true,
    identity: null,
    totpEnabled,
  });
  const routes = {
    'GET /api/admin/users': { status: 200, body: { users: [user('u1', 'root-admin', true), user('u2', 'oper', true), user('u3', 'plain', false)] } },
    'GET /api/admin/password-login': { status: 200, body: { mode: 'all' } },
    'GET /api/auth/oidc/providers': { status: 200, body: { providers: [{ id: 'corp', name: 'Corp SSO' }] } },
  };

  it('marks enrolled users and resets another one after a confirmation', async () => {
    const { server } = await screenWith(Users, {}, { ...routes, 'DELETE /api/admin/users/u2/totp': { status: 204 } });
    await screen.findByRole('table');
    expect(screen.getAllByText('(two-factor login)')).toHaveLength(2);
    // Not for oneself, nor for a user without it.
    expect(screen.getAllByRole('button', { name: /Reset two-factor login of/ })).toHaveLength(1);
    await click('Reset two-factor login of oper');
    const dialog = screen.getByRole('dialog', { name: 'Reset two-factor login of oper?' });
    expect(dialog).toHaveTextContent('every session of oper ends');
    expect(server.writes()).toHaveLength(0);
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Reset and sign out' }));
    expect(await screen.findByRole('status')).toHaveTextContent('is reset');
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual(['DELETE /api/admin/users/u2/totp']);
  });

  it('points an enrolled admin linking their own account to the account page', async () => {
    await screenWith(Users, {}, {
      ...routes,
      'PUT /api/admin/users/u1/identity': refusal(409, 'Link your own account from account settings.'),
    });
    await fireEvent.click(await screen.findByRole('button', { name: 'Link root-admin' }));
    await type(/Subject/, 'sub-1');
    await click('Save link');
    expect(await screen.findByRole('link', { name: 'account page' })).toHaveAttribute('href', '/account');
  });
});
