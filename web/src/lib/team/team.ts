// A team window (R0.12): the desktop app's own pages, working on a team
// server through the local API, which passes requests on (T141). The window
// is opened by Go at /?team=<id> and stays that server's for as long as it
// lives, reloads included.

/** The window's own storage, so that a reload never turns it into the local app. */
const key = 'lumarack-team';
const id = /^[a-z0-9]{16}$/;

const desktopOrigin = () => location.protocol === 'wails:' || location.hostname === 'wails.localhost';

/** The team server this window works on, '' for the app itself. */
export function readTeam(): string {
  if (typeof location === 'undefined' || !desktopOrigin()) return '';
  const asked = new URL(location.href).searchParams.get('team') ?? '';
  try {
    if (id.test(asked)) sessionStorage.setItem(key, asked);
    const kept = sessionStorage.getItem(key) ?? '';
    return id.test(kept) ? kept : '';
  } catch {
    return id.test(asked) ? asked : '';
  }
}

export const teamId = readTeam();

/**
 * The address a page asks for a server API path. In a team window every path
 * goes to that server, except this app's own routes under /api/desktop/.
 */
export function apiHref(path: string, team = teamId): string {
  return team && path.startsWith('/api/') && !path.startsWith('/api/desktop/') ? `/api/desktop/team/${team}${path}` : path;
}

/** apiHref for a WebSocket. */
export function socketHref(path: string, team = teamId): string {
  return team ? `/api/desktop/team/${team}/socket${path}` : path;
}
