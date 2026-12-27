import { fireEvent, render, screen, waitFor, within } from '@testing-library/svelte';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { fakeServer, type Reply } from '../fake-server.test-util';
import Credentials from './Credentials.svelte';
import { revealMs } from './RevealDialog.svelte';

vi.mock('$app/navigation', () => ({ replaceState: vi.fn() }));

const base = '/api/workspaces/w1/credential-profiles';
const secret = 'hunter2-s3cret';
const workspaces = (role: string): Reply => ({
  status: 200,
  body: {
    workspaces: [
      { id: 'w1', name: 'Client A', role },
      { id: 'w2', name: 'Client B', role: 'viewer' },
    ],
  },
});
const profile = {
  id: 'p1',
  name: 'DC1 iDRAC root',
  kind: 'bmc',
  secretType: 'password',
  username: 'root',
  createdAt: '2026-11-01T10:00:00Z',
  rotatedAt: null,
};
const profiles: Reply = { status: 200, body: { profiles: [profile] } };

function routes(role: string, extra: Record<string, Reply | Reply[]> = {}) {
  return fakeServer({
    'GET /api/workspaces': workspaces(role),
    [`GET ${base}`]: profiles,
    'GET /api/workspaces/w2/credential-profiles': { status: 200, body: { profiles: [] } },
    [`POST ${base}/p1/reveal`]: { status: 200, body: { secret } },
    ...extra,
  });
}

function start() {
  return render(Credentials, { context: apiContext(new Api(() => {})) });
}

/** The secret is nowhere in the page: not in text, attributes or field values. */
function expectNoSecret() {
  expect(document.body.innerHTML).not.toContain(secret);
  for (const el of document.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>('input, textarea')) {
    expect(el.value).not.toContain(secret);
  }
}

async function reveal() {
  await fireEvent.click(await screen.findByRole('button', { name: 'Reveal' }));
  const dialog = await screen.findByRole('dialog', { name: 'Reveal password of DC1 iDRAC root' });
  await waitFor(() => expect(within(dialog).getByLabelText<HTMLInputElement>('Password').value).toBe(secret));
  return dialog;
}

function setHidden(hidden: boolean) {
  Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => (hidden ? 'hidden' : 'visible') });
}

beforeEach(() => {
  history.replaceState(null, '', '/credentials');
  localStorage.clear();
  sessionStorage.clear();
});

afterEach(() => {
  vi.useRealTimers();
  vi.unstubAllGlobals();
  setHidden(false);
});

describe('credential profiles', () => {
  it('lists profiles without any admin action for an operator', async () => {
    routes('operator');
    start();
    const row = (await screen.findByText('DC1 iDRAC root')).closest('tr')!;
    expect(within(row).getByText('BMC')).toBeInTheDocument();
    expect(within(row).getByText('Password')).toBeInTheDocument();
    expect(within(row).getByText('root')).toBeInTheDocument();
    expect(within(row).getByText('Never')).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Reveal' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Change' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'Delete' })).toBeNull();
    expect(screen.queryByRole('button', { name: 'New profile' })).toBeNull();
  });

  it('reveals a secret to an admin and clears it after a minute', async () => {
    vi.useFakeTimers({ toFake: ['setTimeout', 'clearTimeout'], shouldAdvanceTime: true });
    const server = routes('admin');
    start();
    const dialog = await reveal();
    expect(within(dialog).getByText(/recorded in the audit log/)).toBeInTheDocument();
    expect(server.writes().map((c) => `${c.method} ${c.path}`)).toEqual([`POST ${base}/p1/reveal`]);

    vi.advanceTimersByTime(revealMs - 1000);
    expect(within(dialog).getByLabelText<HTMLInputElement>('Password').value).toBe(secret);
    vi.advanceTimersByTime(1000);
    expect(await within(dialog).findByText(/cleared after one minute/)).toBeInTheDocument();
    expectNoSecret();
    expect(localStorage.length + sessionStorage.length).toBe(0);
    expect(location.href).not.toContain(secret);
  });

  it('clears the secret when the dialog closes', async () => {
    routes('admin');
    start();
    const dialog = await reveal();
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Close' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    expectNoSecret();
  });

  it('clears the secret when the page is hidden', async () => {
    routes('admin');
    start();
    const dialog = await reveal();
    setHidden(true);
    await fireEvent(document, new Event('visibilitychange'));
    expect(await within(dialog).findByText(/cleared because the page was hidden/)).toBeInTheDocument();
    expectNoSecret();
  });

  it('closes a reveal when the workspace changes', async () => {
    routes('admin');
    start();
    await reveal();
    await fireEvent.change(screen.getByLabelText('Workspace'), { target: { value: 'w2' } });
    expect(screen.queryByRole('dialog')).toBeNull();
    expectNoSecret();
    expect(await screen.findByText('This workspace has no credential profiles yet.')).toBeInTheDocument();
  });

  it('shows a refused reveal as the server sent it', async () => {
    routes('admin', { [`POST ${base}/p1/reveal`]: { status: 503, body: { error: 'The vault is sealed.' } } });
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Reveal' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('The vault is sealed.');
  });

  it('creates a profile and clears the secret field after each submit', async () => {
    const server = routes('admin', {
      [`POST ${base}`]: [
        { status: 400, body: { error: 'The password must be 1 to 1024 bytes of text without control characters.' } },
        { status: 201, body: { ...profile, id: 'p2', name: 'Lab' } },
      ],
    });
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'New profile' }));
    const dialog = screen.getByRole('dialog', { name: 'New credential profile' });
    const field = within(dialog).getByLabelText<HTMLInputElement>('Password');
    expect(field.type).toBe('password');
    expect(field.autocomplete).toBe('new-password');
    await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: 'Lab' } });
    await fireEvent.input(within(dialog).getByLabelText('Username'), { target: { value: 'root' } });
    await fireEvent.input(field, { target: { value: 'first' } });
    await fireEvent.submit(field.form!);
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('The password must be 1 to 1024 bytes');
    expect(field.value).toBe('');
    expect(server.bodyOf('POST', base)).toEqual({ name: 'Lab', kind: 'ssh', secretType: 'password', username: 'root', secret: 'first' });

    await fireEvent.input(field, { target: { value: 'second' } });
    await fireEvent.submit(field.form!);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.bodyOf('POST', base).secret).toBe('second');
    expect(document.body.innerHTML).not.toMatch(/first|second/);
  });

  it('creates a VNC profile, a password without a user name', async () => {
    const vnc = { ...profile, id: 'p3', name: 'KVM', kind: 'vnc', username: '' };
    const server = routes('admin', { [`POST ${base}`]: { status: 201, body: vnc } });
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'New profile' }));
    const dialog = screen.getByRole('dialog', { name: 'New credential profile' });
    await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: 'KVM' } });
    await fireEvent.change(within(dialog).getByLabelText('Kind'), { target: { value: 'vnc' } });
    expect(within(dialog).queryByLabelText('Secret type')).toBeNull();
    expect(within(dialog).getByLabelText('Username')).not.toBeRequired();
    expect(within(dialog).getByText(/first 8 characters/)).toBeInTheDocument();
    const field = within(dialog).getByLabelText<HTMLInputElement>('Password');
    await fireEvent.input(field, { target: { value: 'pw' } });
    await fireEvent.submit(field.form!);
    await waitFor(() => expect(server.bodyOf('POST', base)).toEqual({ name: 'KVM', kind: 'vnc', secretType: 'password', username: '', secret: 'pw' }));
  });

  it('sends only what changed, and a new secret only when one is typed', async () => {
    const server = routes('admin', { [`PATCH ${base}/p1`]: { status: 200, body: { ...profile, username: 'admin' } } });
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Change' }));
    const dialog = screen.getByRole('dialog', { name: 'Change profile DC1 iDRAC root' });
    expect(within(dialog).getByLabelText<HTMLInputElement>('New password').value).toBe('');
    await fireEvent.input(within(dialog).getByLabelText('Username'), { target: { value: 'admin' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Save' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.bodyOf('PATCH', `${base}/p1`)).toEqual({ username: 'admin' });
  });

  it('explains a refused delete and links to the usage', async () => {
    routes('admin', {
      [`DELETE ${base}/p1`]: {
        status: 409,
        body: { error: 'This credential profile is used by folders or hosts. Change those settings first.' },
      },
      [`GET ${base}/p1/usage`]: {
        status: 200,
        body: { folders: [{ id: 'f1', name: 'Frankfurt' }], hosts: [], folderTotal: 1, hostTotal: 0 },
      },
    });
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Delete' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Delete DC1 iDRAC root' }));
    expect(await screen.findByRole('alert')).toHaveTextContent('used by folders or hosts');
    await fireEvent.click(screen.getByRole('button', { name: 'Show where DC1 iDRAC root is used' }));
    expect(await screen.findByRole('link', { name: 'Frankfurt' })).toHaveAttribute('href', '/?w=w1&folder=f1');
  });

  it('lists usage as text links into the workspace, with totals', async () => {
    const hosts = [{ id: 'h1', name: '<b>db-01</b>' }];
    routes('viewer', {
      [`GET ${base}/p1/usage`]: { status: 200, body: { folders: [], hosts, folderTotal: 0, hostTotal: 1500, loginHosts: [{ id: 'h7', name: 'inherits-it', inherited: true }], loginTotal: 1 } },
    });
    start();
    const toggle = await screen.findByRole('button', { name: /DC1 iDRAC root/ });
    expect(toggle).toHaveAttribute('aria-expanded', 'false');
    await fireEvent.click(toggle);
    const link = await screen.findByRole('link', { name: '<b>db-01</b>' });
    expect(link).toHaveAttribute('href', '/?w=w1&host=h1');
    expect(document.querySelector('b')).toBeNull();
    expect(screen.getByText('Showing the first 1 of 1500.')).toBeInTheDocument();
    // Hosts that get it from their folder are named as well.
    expect(screen.getByRole('link', { name: 'inherits-it' })).toHaveAttribute('href', '/?w=w1&host=h7');
    expect(toggle).toHaveAttribute('aria-expanded', 'true');
  });

  it('puts the earlier login back, for the change that is shown', async () => {
    const previous = { username: 'admin', replacedAt: '2026-12-22T10:00:00Z', expiresAt: '2026-12-25T10:00:00Z' };
    const server = routes('admin', {
      [`GET ${base}`]: { status: 200, body: { profiles: [{ ...profile, revision: 4, previous }] } },
      [`POST ${base}/p1/restore`]: { status: 200, body: { ...profile, username: 'admin', revision: 5, previous: null } },
    });
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Undo change' }));
    const dialog = screen.getByRole('dialog', { name: 'Put back the earlier login of DC1 iDRAC root?' });
    expect(dialog).toHaveTextContent('admin');
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Put it back' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.bodyOf('POST', `${base}/p1/restore`)).toEqual({ revision: 4 });
  });

  it('forgets the earlier login after asking', async () => {
    const previous = { username: 'admin', replacedAt: '2026-12-22T10:00:00Z', expiresAt: '2026-12-25T10:00:00Z' };
    const server = routes('admin', {
      [`GET ${base}`]: { status: 200, body: { profiles: [{ ...profile, revision: 4, previous }] } },
      [`POST ${base}/p1/forget-previous`]: { status: 204 },
    });
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Undo change' }));
    await fireEvent.click(screen.getByRole('button', { name: 'Forget the old one now…' }));
    expect(server.writes()).toHaveLength(0);
    await fireEvent.click(screen.getByRole('button', { name: 'Forget it' }));
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(server.bodyOf('POST', `${base}/p1/forget-previous`)).toEqual({ revision: 4 });
  });

  /** Holds back the reveal answer until release() is called. */
  function holdReveal() {
    const real = fetch;
    let release = () => {};
    vi.stubGlobal('fetch', (path: string, init?: RequestInit) =>
      path.endsWith('/reveal')
        ? new Promise<Response>((resolve) => (release = () => resolve(real(path, init))))
        : real(path, init),
    );
    return () => release();
  }

  it.each([
    ['the dialog is closed', async () => fireEvent.click(screen.getByRole('button', { name: 'Close' }))],
    ['the workspace changes', async () => fireEvent.change(screen.getByLabelText('Workspace'), { target: { value: 'w2' } })],
  ])('drops a reveal answered after %s', async (_, act) => {
    routes('admin');
    const release = holdReveal();
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Reveal' }));
    expect(await screen.findByText('Revealing…')).toBeInTheDocument();
    await act();
    release();
    await new Promise((r) => setTimeout(r, 50));
    expectNoSecret();
  });

  it('drops a reveal answered after unmount, as on sign-out', async () => {
    routes('admin');
    const release = holdReveal();
    const view = start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Reveal' }));
    await screen.findByText('Revealing…');
    view.unmount();
    release();
    await new Promise((r) => setTimeout(r, 50));
    expectNoSecret();
  });

  it('says so when the page was hidden while revealing', async () => {
    routes('admin');
    const release = holdReveal();
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Reveal' }));
    await screen.findByText('Revealing…');
    setHidden(true);
    await fireEvent(document, new Event('visibilitychange'));
    release();
    expect(await screen.findByText(/cleared because the page was hidden/)).toBeInTheDocument();
    await new Promise((r) => setTimeout(r, 50));
    expectNoSecret();
  });

  it('takes a private key in a textarea, cleared after each submit and when the type changes', async () => {
    const server = routes('admin', {
      [`POST ${base}/inspect-key`]: { status: 200, body: { type: 'ssh-ed25519', bits: 256, fingerprint: 'SHA256:abc', comment: 'ops', locked: false, opened: true } },
      [`POST ${base}`]: [{ status: 400, body: { error: 'The private key must be an unencrypted Ed25519 key.' } }, { status: 201, body: { ...profile, id: 'p2', kind: 'ssh', secretType: 'private_key' } }],
    });
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'New profile' }));
    const dialog = screen.getByRole('dialog', { name: 'New credential profile' });
    await fireEvent.input(within(dialog).getByLabelText('Password'), { target: { value: 'typed-pass' } });
    await fireEvent.change(within(dialog).getByLabelText('Secret type'), { target: { value: 'private_key' } });
    await fireEvent.change(within(dialog).getByLabelText('Key'), { target: { value: 'paste' } });
    const key = within(dialog).getByLabelText<HTMLTextAreaElement>('Private key');
    expect(key.tagName).toBe('TEXTAREA');
    expect(key.value).toBe('');
    expect(key.getAttribute('autocomplete')).toBe('off');
    await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: 'Key' } });
    await fireEvent.input(within(dialog).getByLabelText('Username'), { target: { value: 'deploy' } });
    await fireEvent.input(key, { target: { value: 'KEY-ONE' } });
    await fireEvent.submit(key.form!);
    expect(within(dialog).getByRole('alert')).toHaveTextContent('still reading');
    expect(server.writes().filter((w) => w.path === base)).toHaveLength(0);
    expect(await within(dialog).findByText('SHA256:abc')).toBeInTheDocument();
    await fireEvent.submit(key.form!);
    await waitFor(() => expect(within(dialog).getByRole('alert')).toHaveTextContent('private key must be'));
    expect(key.value).toBe('');
    expect(server.bodyOf('POST', base)).toMatchObject({ kind: 'ssh', secretType: 'private_key', secret: 'KEY-ONE' });
    await fireEvent.input(key, { target: { value: 'KEY-TWO' } });
    await within(dialog).findByText('SHA256:abc');
    await fireEvent.submit(key.form!);
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull());
    expect(document.body.innerHTML).not.toMatch(/KEY-ONE|KEY-TWO|typed-pass/);
  });

  it('keeps unknown fields of a profile out of the page', async () => {
    routes('viewer', { [`GET ${base}`]: { status: 200, body: { profiles: [{ ...profile, secret }] } } });
    start();
    await screen.findByText('DC1 iDRAC root');
    expectNoSecret();
  });

  it('generates a key, then shows its public half and how to install it', async () => {
    const made = { ...profile, id: 'p2', name: 'Lab key', kind: 'ssh', secretType: 'private_key', comment: 'me@rack' };
    const server = routes('admin', {
      [`POST ${base}`]: { status: 201, body: made },
      [`POST ${base}/p2/public-key`]: { status: 200, body: { publicKey: 'ssh-ed25519 AAAAC3 me@rack' } },
    });
    start();
    await fireEvent.click(await screen.findByRole('button', { name: 'New profile' }));
    const dialog = await screen.findByRole('dialog', { name: 'New credential profile' });
    await fireEvent.input(within(dialog).getByLabelText('Name'), { target: { value: 'Lab key' } });
    await fireEvent.input(within(dialog).getByLabelText('Username'), { target: { value: 'root' } });
    await fireEvent.change(within(dialog).getByLabelText('Secret type'), { target: { value: 'private_key' } });
    expect(within(dialog).queryByLabelText('Private key')).toBeNull();
    await fireEvent.input(within(dialog).getByLabelText('Key comment'), { target: { value: 'me@rack' } });
    await fireEvent.click(within(dialog).getByRole('button', { name: 'Generate key' }));
    const shown = await screen.findByRole('dialog', { name: 'Public key of Lab key' });
    expect(server.bodyOf('POST', base)).toEqual({
      name: 'Lab key',
      kind: 'ssh',
      secretType: 'private_key',
      username: 'root',
      generate: 'ed25519',
      comment: 'me@rack',
    });
    await waitFor(() =>
      expect(within(shown).getByLabelText<HTMLTextAreaElement>('Public key').value).toBe('ssh-ed25519 AAAAC3 me@rack'),
    );
    expect(within(shown).getByLabelText<HTMLTextAreaElement>('Install command').value).toContain('authorized_keys');
  });
});

describe('confirming who the user is before a reveal (R0.15)', () => {
  const need = (method: string, extra: Record<string, unknown> = {}): Reply => ({
    status: 403,
    body: { error: 'Confirm that it is you first.', code: 'confirm_required', method, ...extra },
  });
  const wrong = (code: string, error: string): Reply => ({ status: 403, body: { code, error } });
  const granted: Reply = { status: 200, body: { secret } };

  async function ask(replies: Reply[]) {
    const server = routes('admin', { [`POST ${base}/p1/reveal`]: replies });
    const view = start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Reveal' }));
    return { server, view, dialog: await screen.findByRole('dialog') };
  }
  const field = (label: string) => screen.findByLabelText<HTMLInputElement>(label);
  const type = async (label: string, value: string) => fireEvent.input(await field(label), { target: { value } });
  const submit = () => fireEvent.click(screen.getByRole('button', { name: 'Confirm and reveal' }));

  it('asks for the passphrase, clears a wrong one and reveals with the right one', async () => {
    const { server, dialog } = await ask([need('passphrase'), wrong('wrong_passphrase', 'The unseal passphrase is wrong.'), granted]);
    expect(dialog).toHaveTextContent('holds for 5 minutes in this session');
    expect(await field('Vault passphrase')).toHaveAttribute('autocomplete', 'section-vault current-password');
    expect(server.bodyOf('POST', `${base}/p1/reveal`)).toEqual({});
    await type('Vault passphrase', 'not-the-passphrase');
    await submit();
    expect(await within(dialog).findByRole('alert')).toHaveTextContent('The unseal passphrase is wrong.');
    const box = await field('Vault passphrase');
    expect(box.value).toBe('');
    await waitFor(() => expect(document.activeElement).toBe(box));
    await type('Vault passphrase', 'right-passphrase');
    await submit();
    await waitFor(async () => expect((await field('Password')).value).toBe(secret));
    expect(server.bodyOf('POST', `${base}/p1/reveal`)).toEqual({ passphrase: 'right-passphrase' });
    expect(document.body.innerHTML).not.toContain('right-passphrase');
    expect(Object.keys(localStorage)).toEqual([]);
    expect(Object.keys(sessionStorage)).toEqual([]);
  });

  it.each([
    ['password', 'Your password', false],
    ['password_code', 'Your password', true],
    ['directory', 'Directory password', false],
    ['directory_code', 'Directory password', true],
  ])('asks for what %s needs', async (method, label, code) => {
    const { server } = await ask([need(method), granted]);
    await type(label, 'pw-123456');
    if (code) await type('Code or recovery code', ' 123456 ');
    else expect(screen.queryByLabelText('Code or recovery code')).toBeNull();
    await submit();
    await waitFor(() =>
      expect(server.bodyOf('POST', `${base}/p1/reveal`)).toEqual({ password: 'pw-123456', ...(code ? { code: '123456' } : {}) }),
    );
  });

  it('focuses the code after a wrong code, with both fields cleared, and keeps the dialog on throttling', async () => {
    await ask([
      need('password_code'),
      wrong('wrong_code', 'The code is wrong.'),
      { status: 429, body: { error: 'Too many attempts.' }, headers: { 'Retry-After': '30' } },
    ]);
    await type('Your password', 'pw-123456');
    await type('Code or recovery code', '000000');
    await submit();
    expect(await screen.findByText('The code is wrong.')).toBeInTheDocument();
    expect((await field('Your password')).value).toBe('');
    expect((await field('Code or recovery code')).value).toBe('');
    await waitFor(async () => expect(document.activeElement).toBe(await field('Code or recovery code')));
    await type('Your password', 'pw-123456');
    await type('Code or recovery code', '000001');
    await submit();
    expect(await screen.findByRole('alert')).toHaveTextContent('Too many attempts. You can try again in');
    expect(screen.getByRole('button', { name: 'Confirm and reveal' })).toBeInTheDocument();
  });

  it('closes without asking and keeps nothing typed', async () => {
    const { view } = await ask([need('password')]);
    await type('Your password', 'pw-typed-only');
    await fireEvent.click(screen.getByRole('button', { name: 'Close' }));
    expect(screen.queryByRole('dialog')).toBeNull();
    view.unmount();
    expect(document.body.innerHTML).not.toContain('pw-typed-only');
  });

  it('shows the server message when there is no way to confirm', async () => {
    await ask([need('none', { error: 'Ask an instance admin for one.' })]);
    expect(await screen.findByRole('alert')).toHaveTextContent('Ask an instance admin for one.');
    expect(screen.queryByRole('button', { name: 'Reveal again' })).toBeNull();
  });
});
