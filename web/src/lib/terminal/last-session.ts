// The last session's document (R0.10, T103): windows, tabs and panes as IDs,
// pane kinds, serial port labels and arrangement. Never a name, an address,
// a ticket, output or a secret. The server checks the same bounds; what it
// answers is checked again here, and anything else is dropped.
import { isShellId } from '../local/local';
import { maxPanes, maxRatio, minRatio, type Layout, type TerminalTabs } from './tabs.svelte';
import type { Placement } from './layouts';

export type SessionKind = 'terminal' | 'sftp' | 'telnet' | 'serial' | 'local' | 'vnc' | 'rdp';

export interface SessionPane {
  workspace: string;
  host?: string;
  endpoint?: string;
  kind: SessionKind;
  port?: string;
  /** A local terminal's shell ID (R0.11). */
  shell?: string;
}
export type SessionNode = { pane: SessionPane } | { dir: 'row' | 'column'; ratio: number; a: SessionNode; b: SessionNode };
export interface SessionTab {
  root: SessionNode;
}
export interface SessionWindow {
  place?: Placement;
  tabs: SessionTab[];
}
/** The main window first, then the pop-outs. */
export interface LastSession {
  windows: SessionWindow[];
}

export const maxSessionWindows = 8;
export const maxSessionTabs = 32;
export const maxSessionPanes = 64;
export const maxSessionBytes = 32 << 10;
const maxPortLabel = 128;

const ref = /^[A-Za-z0-9_-]{1,64}$/;
const isRef = (v: unknown): v is string => typeof v === 'string' && ref.test(v);
const isPort = (v: unknown): v is string =>
  typeof v === 'string' && v !== '' && new TextEncoder().encode(v).length <= maxPortLabel && !/[\p{Cc}\p{Cf}]/u.test(v);
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
const only = (v: Record<string, unknown>, keys: string[]) => Object.keys(v).every((k) => keys.includes(k));

export function sessionPaneOf(v: unknown): SessionPane | null {
  if (!isObj(v) || !only(v, ['workspace', 'host', 'endpoint', 'kind', 'port', 'shell']) || !isRef(v.workspace)) return null;
  const { workspace, host, endpoint, kind, port, shell } = v;
  if (kind === 'local') return isShellId(shell) && !host && !endpoint && !port ? { workspace, kind, shell } : null;
  if (shell) return null;
  if (kind === 'serial') {
    if (!isPort(port) || endpoint || (host && !isRef(host))) return null;
    return { workspace, kind, port, ...(host ? { host: host as string } : {}) };
  }
  if (kind !== 'terminal' && kind !== 'sftp' && kind !== 'telnet' && kind !== 'vnc' && kind !== 'rdp') return null;
  return isRef(host) && isRef(endpoint) && !port ? { workspace, host, endpoint, kind } : null;
}

export const countPanes = (n: SessionNode): number => ('pane' in n ? 1 : countPanes(n.a) + countPanes(n.b));

function nodeOf(v: unknown, depth: number): SessionNode | null {
  if (!isObj(v)) return null;
  if ('pane' in v) {
    const pane = only(v, ['pane']) ? sessionPaneOf(v.pane) : null;
    return pane && { pane };
  }
  if (depth >= maxPanes - 1 || (v.dir !== 'row' && v.dir !== 'column') || typeof v.ratio !== 'number') return null;
  if (!(v.ratio >= minRatio && v.ratio <= maxRatio)) return null;
  const a = nodeOf(v.a, depth + 1);
  const b = nodeOf(v.b, depth + 1);
  if (!a || !b) return null;
  const n: SessionNode = { dir: v.dir, ratio: v.ratio, a, b };
  return countPanes(n) <= maxPanes ? n : null;
}

export function sessionTabsOf(v: unknown): SessionTab[] | null {
  if (!Array.isArray(v) || v.length > maxSessionTabs) return null;
  const out: SessionTab[] = [];
  for (const t of v) {
    const root = isObj(t) && only(t, ['root']) ? nodeOf(t.root, 0) : null;
    if (!root) return null;
    out.push({ root });
  }
  return out.reduce((n, t) => n + countPanes(t.root), 0) <= maxSessionPanes ? out : null;
}

function placeOf(v: unknown): Placement | null {
  if (!isObj(v)) return null;
  const { screen, x, y, width, height } = v;
  if (![screen, x, y, width, height].every((n) => Number.isInteger(n))) return null;
  return { screen, x, y, width, height } as Placement;
}

/** The server's document if it is well-formed; null otherwise. */
export function lastSessionOf(v: unknown): LastSession | null {
  if (!isObj(v) || !Array.isArray(v.windows) || v.windows.length === 0 || v.windows.length > maxSessionWindows) return null;
  const windows: SessionWindow[] = [];
  let panes = 0;
  for (const w of v.windows) {
    if (!isObj(w)) return null;
    const tabs = sessionTabsOf(w.tabs ?? []);
    if (!tabs) return null;
    panes += tabs.reduce((n, t) => n + countPanes(t.root), 0);
    const place = w.place === undefined ? null : placeOf(w.place);
    windows.push(place ? { place, tabs } : { tabs });
  }
  return panes > 0 && panes <= maxSessionPanes ? { windows } : null;
}

/** This window's tabs as they are now; empty panes are left out. */
export function sessionTabs(tabs: TerminalTabs): SessionTab[] {
  const walk = (l: Layout): SessionNode | null => {
    if ('pane' in l) {
      const p = tabs.pane(l.pane);
      // Server tools panes (R0.15) are not a kind the server keeps.
      if (!p || p.kind === 'empty' || p.kind === 'tools') return null;
      const pane = sessionPaneOf(
        p.kind === 'local'
          ? { workspace: p.workspace, kind: p.kind, shell: p.local?.shellId }
          : p.kind === 'serial'
          ? { workspace: p.workspace, kind: p.kind, port: p.serial?.label, ...(p.serial?.hostTied ? { host: p.hostId } : {}) }
          : { workspace: p.workspace, host: p.hostId, endpoint: p.endpointId, kind: p.kind },
      );
      return pane && { pane };
    }
    const a = walk(l.a);
    const b = walk(l.b);
    if (!a || !b) return a ?? b;
    return { dir: l.dir, ratio: l.ratio, a, b };
  };
  return tabs.tabs.flatMap((t) => {
    const root = walk(t.layout);
    return root ? [{ root }] : [];
  });
}

/** The document within the server's bounds (later tabs are left out), or null when nothing is open. */
export function sessionDocument(main: SessionTab[], others: SessionWindow[]): LastSession | null {
  let panes = 0;
  const bounded = (tabs: SessionTab[]) =>
    tabs.slice(0, maxSessionTabs).filter((t) => {
      const n = countPanes(t.root);
      if (panes + n > maxSessionPanes) return false;
      panes += n;
      return true;
    });
  const windows: SessionWindow[] = [{ tabs: bounded(main) }];
  for (const w of others) {
    if (windows.length >= maxSessionWindows) break;
    const tabs = bounded(w.tabs);
    if (tabs.length) windows.push(w.place ? { place: w.place, tabs } : { tabs });
  }
  if (panes === 0) return null;
  const doc = { windows };
  const size = () => new TextEncoder().encode(JSON.stringify(doc)).length;
  while (size() > maxSessionBytes) {
    const last = [...windows].reverse().find((w) => w.tabs.length > 0)!;
    last.tabs.pop();
    if (last !== windows[0] && last.tabs.length === 0) windows.splice(windows.indexOf(last), 1);
  }
  return doc;
}
