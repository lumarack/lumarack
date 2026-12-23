import { describe, expect, it } from 'vitest';
import { keepGrant, parseGrant, safeRedirect, waitingGrant, forgetGrant } from './grant';
import { apiHref, socketHref } from './team';

const team = 'a0b1c2d3e4f50617';

describe('a team window', () => {
  it('sends every server path to its server, and nothing of its own', () => {
    expect(apiHref('/api/session', team)).toBe(`/api/desktop/team/${team}/api/session`);
    expect(apiHref('/api/workspaces/w/hosts?q=1', team)).toBe(`/api/desktop/team/${team}/api/workspaces/w/hosts?q=1`);
    expect(apiHref('/api/desktop/servers', team)).toBe('/api/desktop/servers');
    expect(socketHref('/api/workspaces/w/terminal', team)).toBe(`/api/desktop/team/${team}/socket/api/workspaces/w/terminal`);
  });

  it('leaves the app itself as it is', () => {
    expect(apiHref('/api/session', '')).toBe('/api/session');
    expect(socketHref('/api/x', '')).toBe('/api/x');
  });
});

describe('the desktop sign-in request', () => {
  const state = 's'.repeat(43);
  const challenge = 'c'.repeat(43);
  const search = `?port=40000&state=${state}&challenge=${challenge}`;

  it('takes only a complete request', () => {
    expect(parseGrant(search)).toEqual({ port: 40000, state, challenge });
    for (const bad of ['', '?port=80&state=x', search.replace('40000', '80'), search.replace('40000', 'x'), search.replace(state, 'a b')])
      expect(parseGrant(bad)).toBeNull();
  });

  it('is kept for this tab for a few minutes, from its own page only', () => {
    forgetGrant();
    keepGrant('/', search, 0);
    expect(waitingGrant(0)).toBeNull();
    keepGrant('/desktop-signin', search, 0);
    expect(waitingGrant(1000)?.port).toBe(40000);
    expect(waitingGrant(10 * 60_000)).toBeNull();
    forgetGrant();
  });

  it('goes only to this computer at the asked port', () => {
    const grant = parseGrant(search)!;
    expect(safeRedirect('http://127.0.0.1:40000/callback?code=c', grant)).toBe('http://127.0.0.1:40000/callback?code=c');
    for (const bad of ['http://127.0.0.1:40001/callback?x', 'http://evil.example/callback?x', 'http://127.0.0.1:40000@evil.example/', 'javascript:alert(1)', 1])
      expect(safeRedirect(bad, grant)).toBe('');
  });
});
