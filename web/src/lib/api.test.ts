import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, errorText, formatWait } from './api';
import { admin, fakeServer } from './fake-server.test-util';

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('Api', () => {
  it('sends JSON with the same-origin cookie on every write, and no body on reads', async () => {
    const srv = fakeServer({
      'GET /api/session': { status: 401, body: { error: 'Sign in.' } },
      'POST /api/login': { status: 401, body: { error: 'wrong' } },
      'POST /api/logout': { status: 204 },
      'POST /api/setup': { status: 403, body: { error: 'bad token' } },
      'POST /api/vault/unseal': { status: 204 },
      'POST /api/password': { status: 403, body: { error: 'The current password is wrong.' } },
    });
    const api = new Api(() => {});
    await api.session();
    await api.login('u', 'p');
    await api.logout();
    await api.setup({ token: 't', username: 'u', password: 'p', vaultPassphrase: 'v' });
    await api.unseal('v');
    await api.changePassword('old', 'new');

    expect(srv.writes().map((c) => c.path)).toEqual([
      '/api/login',
      '/api/logout',
      '/api/setup',
      '/api/vault/unseal',
      '/api/password',
    ]);
    for (const call of srv.calls) expect(call.init.credentials).toBe('same-origin');
    for (const call of srv.writes()) {
      expect(new Headers(call.init.headers).get('Content-Type')).toBe('application/json');
      expect(() => JSON.parse(String(call.init.body))).not.toThrow();
    }
    const read = srv.calls.find((c) => c.method === 'GET')!;
    expect(read.init.body).toBeUndefined();
    expect(srv.bodyOf('POST', '/api/logout')).toEqual({});
    expect(srv.bodyOf('POST', '/api/login')).toEqual({ username: 'u', password: 'p' });
    expect(srv.bodyOf('POST', '/api/setup')).toEqual({ token: 't', username: 'u', password: 'p', vaultPassphrase: 'v' });
    expect(srv.bodyOf('POST', '/api/vault/unseal')).toEqual({ passphrase: 'v' });
    expect(srv.bodyOf('POST', '/api/password')).toEqual({ currentPassword: 'old', newPassword: 'new' });
  });

  it('reports a wrong current password as an error, and a 401 from the change as a lost session', async () => {
    fakeServer({
      'POST /api/password': [
        { status: 403, body: { error: 'The current password is wrong.' } },
        { status: 401, body: { error: 'Sign in to continue.' } },
      ],
    });
    const onUnauthorized = vi.fn();
    const api = new Api(onUnauthorized);
    expect(await api.changePassword('a', 'b')).toMatchObject({ ok: false, kind: 'error', status: 403 });
    expect(onUnauthorized).not.toHaveBeenCalled();
    expect(await api.changePassword('a', 'b')).toMatchObject({ ok: false, kind: 'unauthorized' });
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });

  it('calls onUnauthorized on a 401 from unseal, but not from setup', async () => {
    fakeServer({
      'POST /api/setup': { status: 401, body: { error: 'no' } },
      'POST /api/vault/unseal': { status: 401, body: { error: 'expired' } },
    });
    const onUnauthorized = vi.fn();
    const api = new Api(onUnauthorized);
    await api.setup({ token: 't', username: 'u', password: 'p', vaultPassphrase: 'v' });
    expect(onUnauthorized).not.toHaveBeenCalled();
    await api.unseal('v');
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });

  it('reads 404 from GET /api/setup as setup complete', async () => {
    fakeServer({ 'GET /api/setup': { status: 404 } });
    const res = await new Api(() => {}).setupStatus();
    expect(res).toMatchObject({ ok: true, data: { setupRequired: false } });
  });

  it('maps 429 with Retry-After to a throttled result', async () => {
    fakeServer({
      'POST /api/login': {
        status: 429,
        body: { error: 'Too many attempts. Wait and try again.' },
        headers: { 'Retry-After': '30' },
      },
    });
    const res = await new Api(() => {}).login('u', 'p');
    expect(res).toMatchObject({ ok: false, kind: 'throttled', retryAfter: 30 });
    if (!res.ok) expect(errorText(res)).toBe('Too many attempts. Wait and try again. You can try again in 30 seconds.');
  });

  it('ignores a malformed Retry-After', async () => {
    fakeServer({ 'POST /api/login': { status: 429, body: { error: 'Slow down.' }, headers: { 'Retry-After': 'soon' } } });
    const res = await new Api(() => {}).login('u', 'p');
    expect(res).toMatchObject({ kind: 'throttled', retryAfter: null });
    if (!res.ok) expect(errorText(res)).toBe('Slow down.');
  });

  it('calls onUnauthorized only for 401 on calls that need a session', async () => {
    fakeServer({
      'POST /api/login': { status: 401, body: { error: 'wrong' } },
      'GET /api/session': { status: 401, body: { error: 'no session' } },
      'GET /api/vault/status': { status: 401, body: { error: 'expired' } },
    });
    const onUnauthorized = vi.fn();
    const api = new Api(onUnauthorized);
    expect(await api.login('u', 'p')).toMatchObject({ ok: false, kind: 'unauthorized', message: 'wrong' });
    await api.session();
    expect(onUnauthorized).not.toHaveBeenCalled();
    await api.vaultStatus();
    expect(onUnauthorized).toHaveBeenCalledOnce();
  });

  it('describes errors without a JSON body and unreachable servers', async () => {
    fakeServer({ 'GET /api/vault/status': { status: 502 } });
    expect(await new Api(() => {}).vaultStatus()).toMatchObject({
      ok: false,
      kind: 'error',
      message: 'The request failed (HTTP 502).',
    });
    vi.stubGlobal('fetch', vi.fn().mockRejectedValue(new TypeError('offline')));
    const res = await new Api(() => {}).vaultStatus();
    expect(res).toMatchObject({ ok: false, status: 0 });
    if (!res.ok) expect(res.message).toMatch(/cannot be reached/);
  });
});

describe('Api CSRF token (T19)', () => {
  const csrfOf = (init: RequestInit) => new Headers(init.headers).get('X-CSRF-Token');

  it('sends the token from the login body on every later write, and keeps it out of the session', async () => {
    const srv = fakeServer({
      'POST /api/login': { status: 200, body: admin },
      'POST /api/vault/unseal': { status: 204 },
      'POST /api/logout': { status: 204 },
    });
    const api = new Api(() => {});
    const res = await api.login('u', 'p');
    expect(res.ok && 'csrfToken' in res.data).toBe(false);
    await api.unseal('v');
    await api.logout();
    expect(srv.writes().map((c) => csrfOf(c.init))).toEqual([null, 'csrf-admin', 'csrf-admin']);
    for (const call of srv.calls) expect(call.path).not.toContain('csrf');
  });

  it('reads the token from GET /api/session after a reload', async () => {
    const srv = fakeServer({
      'GET /api/session': { status: 200, body: admin },
      'POST /api/vault/unseal': { status: 204 },
    });
    const api = new Api(() => {});
    await api.session();
    await api.unseal('v');
    expect(csrfOf(srv.writes()[0].init)).toBe('csrf-admin');
  });

  it('replaces the token after a password change', async () => {
    const srv = fakeServer({
      'POST /api/login': { status: 200, body: admin },
      'POST /api/password': { status: 200, body: { ...admin, csrfToken: 'csrf-new' } },
      'POST /api/vault/unseal': { status: 204 },
    });
    const api = new Api(() => {});
    await api.login('u', 'p');
    await api.changePassword('old', 'new');
    await api.unseal('v');
    expect(srv.writes().map((c) => csrfOf(c.init))).toEqual([null, 'csrf-admin', 'csrf-new']);
  });

  it('sends no token without a session and reports the 403', async () => {
    const srv = fakeServer({
      'POST /api/vault/unseal': {
        status: 403,
        body: { error: 'The request is missing a valid CSRF token. Reload the page and try again.' },
      },
    });
    const onUnauthorized = vi.fn();
    const res = await new Api(onUnauthorized).unseal('v');
    expect(csrfOf(srv.calls[0].init)).toBeNull();
    expect(res).toMatchObject({ ok: false, kind: 'error', status: 403, message: expect.stringMatching(/CSRF/) });
    expect(onUnauthorized).not.toHaveBeenCalled();
  });

  it('forgets the token after logout and after a 401', async () => {
    const srv = fakeServer({
      'POST /api/login': { status: 200, body: admin },
      'POST /api/logout': { status: 204 },
      'GET /api/vault/status': { status: 401, body: { error: 'expired' } },
      'POST /api/vault/unseal': { status: 204 },
    });
    const api = new Api(() => {});
    await api.login('u', 'p');
    await api.logout();
    await api.unseal('v');
    await api.login('u', 'p');
    await api.vaultStatus();
    await api.unseal('v');
    expect(srv.writes().map((c) => csrfOf(c.init))).toEqual([null, 'csrf-admin', null, null, null]);
  });
});

describe('a session that was renewed meanwhile (R0.19)', () => {
  const me = (token: string, id = 'u1') => ({ status: 200, body: { ...admin, user: { ...admin.user, id }, csrfToken: token } });
  const stale = { status: 403, body: { error: 'The request is missing a valid CSRF token.', code: 'csrf' } };
  const tokens = (srv: ReturnType<typeof fakeServer>, path: string) =>
    srv.calls.filter((c) => c.path === path).map((c) => new Headers(c.init.headers).get('X-CSRF-Token'));
  const path = '/api/workspaces/w1/hosts';
  const any = (_: unknown): _ is unknown => true;

  it('reads the session once and repeats the request once, also for several at a time', async () => {
    const srv = fakeServer({ 'GET /api/session': [me('one'), me('two')], [`POST ${path}`]: [stale, stale, { status: 200, body: {} }] });
    const api = new Api(() => {});
    await api.session();
    const res = await Promise.all([api.send('POST', path, { name: 'a' }, any), api.send('POST', path, { name: 'b' }, any)]);
    expect(res.every((r) => r.ok)).toBe(true);
    expect(tokens(srv, path)).toEqual(['one', 'one', 'two', 'two']);
    expect(srv.calls.filter((c) => c.path === '/api/session')).toHaveLength(2);
  });

  it('gives up after one repeat', async () => {
    const srv = fakeServer({ 'GET /api/session': [me('one'), me('two')], [`POST ${path}`]: stale });
    const api = new Api(() => {});
    await api.session();
    expect(await api.send('POST', path, {}, any)).toMatchObject({ ok: false, status: 403, code: 'csrf' });
    expect(tokens(srv, path)).toEqual(['one', 'two']);
  });

  it('never repeats a request in the name of another user, nor after another refusal', async () => {
    const srv = fakeServer({ 'GET /api/session': [me('one'), me('two', 'u2')], [`POST ${path}`]: stale, [`PUT ${path}`]: { status: 403, body: { error: 'No.' } } });
    const api = new Api(() => {});
    await api.session();
    expect((await api.send('PUT', path, {}, any)).ok).toBe(false);
    expect(srv.calls.filter((c) => c.path === '/api/session')).toHaveLength(1);
    expect((await api.send('POST', path, {}, any)).ok).toBe(false);
    expect((await api.send('POST', path, {}, any)).ok).toBe(false);
    // The other user's token is not taken either.
    expect(new Set(tokens(srv, path))).toEqual(new Set(['one']));
  });

  it('repeats a file with the same bytes', async () => {
    const srv = fakeServer({ 'GET /api/session': [me('one'), me('two')], [`POST ${path}`]: [stale, { status: 200, body: {} }] });
    const api = new Api(() => {});
    await api.session();
    const file = new Blob(['x']);
    expect((await api.postFile(path, file)).ok).toBe(true);
    expect(srv.writes().map((c) => c.init.body)).toEqual([file, file]);
  });

  it('repeats an upload once', async () => {
    fakeServer({ 'GET /api/session': [me('one'), me('two')] });
    const sent: { token: string; body: unknown }[] = [];
    vi.stubGlobal(
      'XMLHttpRequest',
      class {
        upload = {};
        status = 0;
        responseText = '';
        token = '';
        onload = () => {};
        open() {}
        abort() {}
        getResponseHeader = (k: string) => (k === 'Content-Type' ? 'application/json' : null);
        setRequestHeader(k: string, v: string) {
          if (k === 'X-CSRF-Token') this.token = v;
        }
        send(body: unknown) {
          sent.push({ token: this.token, body });
          const reply = this.token === 'two' ? { status: 200, body: { size: 1 } } : stale;
          this.status = reply.status;
          this.responseText = JSON.stringify(reply.body);
          queueMicrotask(() => this.onload());
        }
      },
    );
    const api = new Api(() => {});
    await api.session();
    const file = new Blob(['x']);
    expect((await api.upload(path, file, () => {}).done).ok).toBe(true);
    expect(sent).toEqual([{ token: 'one', body: file }, { token: 'two', body: file }]);
  });
});

describe('Api answers it does not trust', () => {
  it('refuses redirects and sets a timeout on every request', async () => {
    const srv = fakeServer({ 'POST /api/login': { status: 307, headers: { Location: 'https://elsewhere.example/' } } });
    const res = await new Api(() => {}).login('u', 'p');
    expect(res).toMatchObject({ ok: false, kind: 'error', status: 307 });
    expect(srv.calls).toHaveLength(1);
    expect(srv.calls[0].init.redirect).toBe('error');
    expect(srv.calls[0].init.signal).toBeInstanceOf(AbortSignal);
  });

  it.each([
    ['no body', undefined],
    ['no user', { expiresAt: 'x' }],
    ['a user without a name', { user: { id: 'u1', instanceAdmin: false }, passwordChangeRequired: false }],
    ['no passwordChangeRequired flag', { user: { id: 'u1', username: 'u', instanceAdmin: false }, expiresAt: 'x' }],
    ['no CSRF token', { ...admin, csrfToken: undefined }],
    ['an empty CSRF token', { ...admin, csrfToken: '' }],
    [
      'a passwordChangeRequired that is not a boolean',
      { user: { id: 'u1', username: 'u', instanceAdmin: false }, expiresAt: 'x', passwordChangeRequired: 'false' },
    ],
  ])('treats a 200 session with %s as an error', async (_, body) => {
    fakeServer({
      'POST /api/login': { status: 200, body },
      'GET /api/session': { status: 200, body },
      'POST /api/setup': { status: 200, body },
      'POST /api/password': { status: 200, body },
    });
    const api = new Api(() => {});
    expect(await api.login('u', 'p')).toMatchObject({ ok: false, kind: 'error' });
    expect(await api.session()).toMatchObject({ ok: false, kind: 'error' });
    expect(await api.setup({ token: 't', username: 'u', password: 'p', vaultPassphrase: 'v' })).toMatchObject({
      ok: false,
      kind: 'error',
    });
    expect(await api.changePassword('a', 'b')).toMatchObject({ ok: false, kind: 'error' });
  });

  it.each([
    ['no body', undefined],
    ['an unknown state', { state: 'open' }],
  ])('treats a 200 vault status with %s as an error', async (_, body) => {
    fakeServer({ 'GET /api/vault/status': { status: 200, body } });
    expect(await new Api(() => {}).vaultStatus()).toMatchObject({ ok: false, kind: 'error' });
  });
});

describe('formatWait', () => {
  it.each([
    [1, '1 second'],
    [45, '45 seconds'],
    [119, '119 seconds'],
    [900, '15 minutes'],
    [901, '16 minutes'],
  ])('%i → %s', (seconds, text) => {
    expect(formatWait(seconds)).toBe(text);
  });
});

describe('Api.getText (T8.D3)', () => {
  it('returns a text body within the bound, refuses a larger one, and reads errors as JSON', async () => {
    const srv = fakeServer({
      'GET /api/a': { status: 200, text: 'line\n' },
      'GET /api/big': { status: 200, text: 'x'.repeat(11) },
      'GET /api/long': { status: 200, text: 'x', headers: { 'Content-Length': '999' } },
      'GET /api/gone': { status: 410, body: { error: 'The file is missing.' } },
    });
    const api = new Api(() => {});
    expect(await api.getText('/api/a', 10)).toEqual({ ok: true, status: 200, data: 'line\n' });
    expect((await api.getText('/api/big', 10)).ok).toBe(false);
    expect((await api.getText('/api/long', 10)).ok).toBe(false);
    const gone = await api.getText('/api/gone', 10);
    expect(gone.ok === false && gone.message).toBe('The file is missing.');
    expect(srv.calls[0].init).toMatchObject({ credentials: 'same-origin', cache: 'no-store', redirect: 'error' });
    await expect(api.getText('//evil/api/x', 10)).rejects.toThrow();
  });
});
