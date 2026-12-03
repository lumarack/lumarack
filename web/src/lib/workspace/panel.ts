import { errorText, type Api } from '../api';
import { bmcTicket } from './api';

export type PanelResult = { ok: true } | { ok: false; error: string } | { ok: 'blocked'; url: string };

/**
 * Opens a BMC panel in a new tab. The tab opens at once, while the click's
 * activation is valid, and loses its link to this page before it is sent
 * to the ticket URL, so the panel can never reach the app's window. When
 * the browser blocks the tab, the caller shows the link instead.
 */
export async function openPanel(api: Api, ws: string, host: string, ep: string): Promise<PanelResult> {
  const w = window.open('about:blank', '_blank');
  if (w) w.opener = null;
  const res = await bmcTicket(api, ws, host, ep);
  if (!res.ok) {
    w?.close();
    return { ok: false, error: errorText(res) };
  }
  if (!w) return { ok: 'blocked', url: res.data.url };
  w.location.replace(res.data.url);
  return { ok: true };
}
