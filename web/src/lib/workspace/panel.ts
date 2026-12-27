import { errorText, type Api } from '../api';
import { openServerWeb } from '../team/api';
import { teamId } from '../team/team';
import { bmcDirect, bmcPanelDesktop, bmcTicket } from './api';

export type PanelResult = { ok: true } | { ok: false; error: string; status?: number } | { ok: 'blocked'; url: string };

/**
 * A blank tab opened inside the click that asked for a panel, while the
 * browser still allows one; it has lost its link to this page, so what it
 * shows later can never reach the app's window. null when blocked.
 */
export function blankTab(): Window | null {
  if (teamId) return null;
  const w = window.open('about:blank', '_blank');
  if (w) w.opener = null;
  return w;
}

/**
 * Opens a BMC panel in a new tab: tab, if the click already opened one
 * (blankTab), else one opened here, at once. The tab is then sent to the
 * one-time ticket URL, which never enters this page's history. When the
 * browser blocks the tab, the caller shows the link instead.
 *
 * On desktop (T8.D2) the app opens the panel in the default browser
 * itself: no tab opens here, and the page never holds the ticket.
 */
export async function openPanel(api: Api, ws: string, host: string, ep: string, desktop = false, tab?: Window | null): Promise<PanelResult> {
  // A team server's panels are opened by its own web app (R0.12).
  if (teamId) {
    const res = await openServerWeb(api);
    return res.ok ? { ok: true } : { ok: false, error: errorText(res), status: res.status };
  }
  if (desktop) {
    const res = await bmcPanelDesktop(api, ws, host, ep);
    return res.ok ? { ok: true } : { ok: false, error: errorText(res), status: res.status };
  }
  const w = tab === undefined ? blankTab() : tab;
  const res = await bmcTicket(api, ws, host, ep);
  if (!res.ok) {
    w?.close();
    return { ok: false, error: errorText(res), status: res.status };
  }
  if (!w) return { ok: 'blocked', url: res.data.url };
  w.location.replace(res.data.url);
  return { ok: true };
}

/**
 * Opens a card's own address in the user's browser, without Lumarack in
 * between (R0.19). The server writes it down first and builds the address;
 * on desktop the app opens it itself.
 */
export async function openDirect(api: Api, ws: string, host: string, ep: string, desktop = false): Promise<PanelResult> {
  const w = desktop ? null : blankTab();
  const res = await bmcDirect(api, ws, host, ep);
  if (!res.ok) {
    w?.close();
    return { ok: false, error: errorText(res), status: res.status };
  }
  const url = res.data.url;
  if (!url) return { ok: true };
  if (!w) return { ok: 'blocked', url };
  w.location.replace(url);
  return { ok: true };
}
