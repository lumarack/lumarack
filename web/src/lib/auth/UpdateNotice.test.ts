import { fireEvent, render, screen, waitFor } from '@testing-library/svelte';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { Api, apiContext } from '../api';
import { admin, fakeServer, type Reply } from '../fake-server.test-util';
import UpdateNotice from './UpdateNotice.svelte';

const status = (over: Record<string, unknown> = {}): Reply => ({
  status: 200,
  body: {
    supported: true,
    asked: false,
    enabled: false,
    prereleases: false,
    current: '1.1.0',
    latest: null,
    checkedAt: null,
    ...over,
  },
});

async function start() {
  const api = new Api(() => {});
  await api.session();
  return render(UpdateNotice, { context: new Map(apiContext(api)) });
}

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('update notice', () => {
  it('asks once, with equal choices, and stores the answer', async () => {
    const srv = fakeServer({
      'GET /api/session': { status: 200, body: admin },
      'GET /api/update': status(),
      'PUT /api/update': status({ asked: true, enabled: true }),
    });
    await start();
    expect(await screen.findByRole('heading', { name: 'Check for updates?' })).toBeInTheDocument();
    expect(screen.getByText(/never downloads or installs anything/)).toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Check once a day' }));
    await waitFor(() => expect(screen.queryByRole('heading', { name: 'Check for updates?' })).not.toBeInTheDocument());
    expect(srv.bodyOf('PUT', '/api/update')).toEqual({ enabled: true, prereleases: false });
    expect(new Headers(srv.writes()[0].init.headers).get('X-CSRF-Token')).toBe('csrf-admin');
  });

  it('stores Not now as off', async () => {
    const srv = fakeServer({
      'GET /api/session': { status: 200, body: admin },
      'GET /api/update': status(),
      'PUT /api/update': status({ asked: true }),
    });
    await start();
    await fireEvent.click(await screen.findByRole('button', { name: 'Not now' }));
    await waitFor(() => expect(srv.bodyOf('PUT', '/api/update')).toEqual({ enabled: false, prereleases: false }));
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Not now' })).not.toBeInTheDocument());
  });

  it('does not ask in a build that cannot check', async () => {
    fakeServer({ 'GET /api/session': { status: 200, body: admin }, 'GET /api/update': status({ supported: false, current: '' }) });
    await start();
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByRole('heading', { name: 'Check for updates?' })).not.toBeInTheDocument();
  });

  it('shows a newer version and asks Go to open its page', async () => {
    const srv = fakeServer({
      'GET /api/session': { status: 200, body: admin },
      'GET /api/update': status({ asked: true, enabled: true, latest: '1.2.0', checkedAt: '2026-12-06T10:00:00Z' }),
      'POST /api/update/open': { status: 204 },
    });
    await start();
    expect(await screen.findByRole('heading', { name: 'Lumarack 1.2.0 is available' })).toBeInTheDocument();
    expect(screen.getByText(/You have 1\.1\.0/)).toBeInTheDocument();
    // No link: the WebView cannot navigate, and the page never holds a URL.
    expect(screen.queryByRole('link')).not.toBeInTheDocument();
    await fireEvent.click(screen.getByRole('button', { name: 'Open release page' }));
    await waitFor(() => expect(srv.writes().map((c) => `${c.method} ${c.path}`)).toEqual(['POST /api/update/open']));
    expect(srv.bodyOf('POST', '/api/update/open')).toEqual({});
    await fireEvent.click(screen.getByRole('button', { name: 'Dismiss' }));
    expect(screen.queryByRole('heading', { name: /is available/ })).not.toBeInTheDocument();
  });

  it('refuses an answer whose version is not SemVer', async () => {
    fakeServer({
      'GET /api/session': { status: 200, body: admin },
      'GET /api/update': status({ asked: true, enabled: true, latest: '<img src=x onerror=alert(1)>' }),
    });
    await start();
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByRole('heading', { name: /is available/ })).not.toBeInTheDocument();
    expect(document.querySelector('img')).toBeNull();
  });

  it('shows nothing while the check is off', async () => {
    fakeServer({
      'GET /api/session': { status: 200, body: admin },
      'GET /api/update': status({ asked: true, enabled: false, latest: '1.2.0' }),
    });
    await start();
    await new Promise((r) => setTimeout(r, 20));
    expect(screen.queryByRole('heading')).not.toBeInTheDocument();
  });
});
