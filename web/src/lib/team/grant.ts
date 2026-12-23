// The server's side of a desktop sign-in in the browser (R0.12, T145): the
// app opens /desktop-signin with its loopback port, a state and a PKCE
// challenge. They are kept for this tab for as long as the app waits, so that
// they survive signing in first, single sign-on included.

const key = 'lumarack-desktop-signin';
const life = 3 * 60_000;
export const grantPath = '/desktop-signin';

export interface Grant {
  port: number;
  state: string;
  challenge: string;
}

export function parseGrant(search: string): Grant | null {
  const q = new URLSearchParams(search);
  const port = Number(q.get('port'));
  const state = q.get('state') ?? '';
  const challenge = q.get('challenge') ?? '';
  const token = /^[A-Za-z0-9_-]{16,128}$/;
  return Number.isInteger(port) && port >= 1024 && port <= 65535 && token.test(state) && token.test(challenge)
    ? { port, state, challenge }
    : null;
}

/** Keeps the request in the address of this tab, if it is one. */
export function keepGrant(path = location.pathname, search = location.search, now = Date.now()) {
  if (path !== grantPath || parseGrant(search) === null) return;
  try {
    sessionStorage.setItem(key, JSON.stringify({ search, until: now + life }));
  } catch {
    // Kept in the address only.
  }
}

/** The request waiting in this tab, or null. */
export function waitingGrant(now = Date.now()): Grant | null {
  try {
    const kept = JSON.parse(sessionStorage.getItem(key) ?? 'null') as { search?: unknown; until?: unknown } | null;
    if (!kept || typeof kept.search !== 'string' || typeof kept.until !== 'number' || kept.until < now) return null;
    return parseGrant(kept.search);
  } catch {
    return null;
  }
}

export function forgetGrant() {
  try {
    sessionStorage.removeItem(key);
  } catch {
    // Nothing was kept.
  }
}

/** Only this computer's loopback, at the port asked for, is ever gone to. */
export function safeRedirect(redirect: unknown, grant: Grant): string {
  return typeof redirect === 'string' && redirect.startsWith(`http://127.0.0.1:${grant.port}/callback?`) ? redirect : '';
}
