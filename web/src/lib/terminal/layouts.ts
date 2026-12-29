// Saved window layouts (T9.2d): which windows, tabs and split panes the
// user had open in a workspace, stored on the server per user and
// workspace. A layout names hosts and endpoints by ID only: no name,
// address, ticket or terminal ID. Restoring one never connects anything:
// every pane comes back disconnected, with Connect (G11, T72).
import type { Api, ApiResult } from '../api';
import { disabledText, goneText, isShellId, localPane, listShells, type LocalShells } from '../local/local';
import type { Environment } from '../types';
import { enc, getHost, resolvedSettings } from '../workspace/api';
import { maxPanes, minRatio, maxRatio, type Layout, type PaneKind, type RestoreTarget, type TerminalTabs, type Tree } from './tabs.svelte';

/** A pane by host and endpoint, or for a local terminal (R0.11) by shell ID alone. */
export type SavedPane = { host: string; endpoint: string; kind: PaneKind } | { kind: 'local'; shell: string };
export type SavedNode = { pane: SavedPane } | { dir: 'row' | 'column'; ratio: number; a: SavedNode; b: SavedNode };
export interface SavedTab {
  root: SavedNode;
}
/** A desktop window's screen (by index) and its bounds on that screen's work area. */
export interface Placement {
  screen: number;
  x: number;
  y: number;
  width: number;
  height: number;
}
export interface SavedWindow {
  place?: Placement;
  tabs: SavedTab[];
}
/** The main window first, then the pop-outs. */
export interface SavedLayout {
  windows: SavedWindow[];
}
export interface LayoutSummary {
  id: string;
  name: string;
  openAtStart: boolean;
  updatedAt: string;
}

// The server's bounds (internal/core/prefs).
export const maxLayouts = 20;
export const maxNameLength = 64;
export const maxLayoutWindows = 8;
export const maxWindowTabs = 32;
export const maxLayoutPanes = 64;
const maxScreen = 15;
const maxCoord = 100_000;

const refPattern = /^[A-Za-z0-9_-]{1,64}$/;
const layoutIdPattern = /^[0-9a-f]{16}$/;
const kinds: PaneKind[] = ['terminal', 'sftp', 'vnc', 'rdp'];
const isObj = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v);
/** v has exactly these keys, so nothing else (a ticket, say) rides along. */
const exactKeys = (v: Record<string, unknown>, ...keys: string[]) =>
  Object.keys(v).length === keys.length && keys.every((k) => k in v);
const int = (v: unknown, lo: number, hi: number): v is number => Number.isInteger(v) && (v as number) >= lo && (v as number) <= hi;

/** A copy of v if it is a well-formed node at depth, with its pane count; null otherwise. */
function nodeOf(v: unknown, depth: number): [SavedNode, number] | null {
  if (!isObj(v)) return null;
  if ('pane' in v) {
    const p = v.pane;
    if (!exactKeys(v, 'pane') || !isObj(p)) return null;
    if (p.kind === 'local') {
      return exactKeys(p, 'kind', 'shell') && isShellId(p.shell) ? [{ pane: { kind: 'local', shell: p.shell } }, 1] : null;
    }
    if (!exactKeys(p, 'host', 'endpoint', 'kind')) return null;
    if (typeof p.host !== 'string' || !refPattern.test(p.host) || typeof p.endpoint !== 'string' || !refPattern.test(p.endpoint)) return null;
    if (!kinds.includes(p.kind as PaneKind)) return null;
    return [{ pane: { host: p.host, endpoint: p.endpoint, kind: p.kind as PaneKind } }, 1];
  }
  if (depth >= maxPanes - 1 || !exactKeys(v, 'dir', 'ratio', 'a', 'b')) return null;
  if ((v.dir !== 'row' && v.dir !== 'column') || typeof v.ratio !== 'number' || !(v.ratio >= minRatio && v.ratio <= maxRatio)) return null;
  const a = nodeOf(v.a, depth + 1);
  const b = nodeOf(v.b, depth + 1);
  if (!a || !b || a[1] + b[1] > maxPanes) return null;
  return [{ dir: v.dir, ratio: v.ratio, a: a[0], b: b[0] }, a[1] + b[1]];
}

/** A copy of v if it is a well-formed list of at most maxWindowTabs tabs; null otherwise. */
export function savedTabsOf(v: unknown): SavedTab[] | null {
  if (!Array.isArray(v) || v.length > maxWindowTabs) return null;
  const out: SavedTab[] = [];
  let panes = 0;
  for (const t of v) {
    if (!isObj(t) || !exactKeys(t, 'root')) return null;
    const n = nodeOf(t.root, 0);
    if (!n) return null;
    out.push({ root: n[0] });
    panes += n[1];
  }
  return panes <= maxLayoutPanes ? out : null;
}

function placementOf(v: unknown): Placement | null {
  if (!isObj(v) || !exactKeys(v, 'screen', 'x', 'y', 'width', 'height')) return null;
  const { screen, x, y, width, height } = v;
  if (!int(screen, 0, maxScreen) || !int(x, -maxCoord, maxCoord) || !int(y, -maxCoord, maxCoord)) return null;
  if (!int(width, 1, maxCoord) || !int(height, 1, maxCoord)) return null;
  return { screen, x, y, width, height };
}

/** A copy of v if it is a well-formed layout document; null otherwise. */
export function savedLayoutOf(v: unknown): SavedLayout | null {
  if (!isObj(v) || !exactKeys(v, 'windows') || !Array.isArray(v.windows)) return null;
  if (v.windows.length === 0 || v.windows.length > maxLayoutWindows) return null;
  const windows: SavedWindow[] = [];
  for (const w of v.windows) {
    if (!isObj(w) || !('tabs' in w) || !(exactKeys(w, 'tabs') || exactKeys(w, 'tabs', 'place'))) return null;
    const tabs = savedTabsOf(w.tabs);
    if (!tabs) return null;
    if ('place' in w) {
      const place = placementOf(w.place);
      if (!place) return null;
      windows.push({ place, tabs });
    } else windows.push({ tabs });
  }
  return { windows };
}

/** Control, format and line or paragraph separator characters, which a name never holds. */
const badChar = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u;

/** Whether name is a layout name the server takes: 1 to 64 characters of text, no surrounding space. */
export function validLayoutName(name: string): boolean {
  return name.length > 0 && [...name].length <= maxNameLength && name.trim() === name && !badChar.test(name);
}

/**
 * The tabs' arrangement in the workspace: each tab's split tree with
 * panes by host and endpoint ID. Panes of other workspaces are left out,
 * and a tab with none in this workspace goes.
 */
export function snapshot(tabs: TerminalTabs, workspace: string): SavedTab[] {
  const walk = (l: Layout): SavedNode | null => {
    if ('pane' in l) {
      const p = tabs.pane(l.pane);
      // Telnet panes are left out (T9.7): a restore resolves SSH endpoints
      // only, and a saved Telnet pane would need its own prod confirmation.
      // Serial panes too (T10.5b2): a port ID is only good until the next listing.
      // Server tools panes (R0.15) are not a kind the server keeps.
      // A local terminal keeps its shell's ID and nothing else (R0.11).
      if (p?.kind === 'local') return p.workspace === workspace && p.local ? { pane: { kind: 'local', shell: p.local.shellId } } : null;
      return p && p.workspace === workspace && p.kind !== 'telnet' && p.kind !== 'serial' && p.kind !== 'tools' && p.kind !== 'empty'
        ? { pane: { host: p.hostId, endpoint: p.endpointId, kind: p.kind } }
        : null;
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

export function countPanes(n: SavedNode): number {
  return 'pane' in n ? 1 : countPanes(n.a) + countPanes(n.b);
}

/** A host as the server says it is now: its name, environment and SSH and VNC endpoints. */
interface Resolved {
  name: string;
  environment: Environment | null;
  endpoints: Map<string, { kind: string; addr: string }>;
}

const addr = (a: string, port: number) => (a.includes(':') ? `[${a}]:${port}` : `${a}:${port}`);

/**
 * Reads each host the tabs name, as the server resolves it now. A host
 * that is gone or no longer permitted is missing from the result (T72).
 */
async function resolveHosts(api: Api, workspace: string, saved: SavedTab[]): Promise<Map<string, Resolved>> {
  const ids = new Set<string>();
  const collect = (n: SavedNode): void => {
    if ('pane' in n) {
      if ('host' in n.pane) ids.add(n.pane.host);
    } else {
      collect(n.a);
      collect(n.b);
    }
  };
  for (const t of saved) collect(t.root);
  const out = new Map<string, Resolved>();
  await Promise.all(
    [...ids].map(async (id) => {
      try {
        const [detail, settings] = await Promise.all([getHost(api, workspace, id), resolvedSettings(api, workspace, { host: id })]);
        if (!detail.ok || !settings.ok) return;
        const endpoints = new Map(
          detail.data.endpoints
            .filter((e) => e.kind === 'ssh' || e.kind === 'vnc' || e.kind === 'rdp')
            .map((e) => [e.id, { kind: e.kind, addr: addr(e.address, e.port) }]),
        );
        out.set(id, {
          name: detail.data.host.name,
          environment: (settings.data.environment.value as Environment | null) ?? null,
          endpoints,
        });
      } catch {
        // Not a valid ID: no request is sent, and the pane is dropped.
      }
    }),
  );
  return out;
}

/** What a restore did: the tabs it opened and the panes it dropped. */
export interface Restored {
  tabs: number;
  dropped: number;
  /** Local panes (R0.11) left out, each with why. */
  notes: string[];
}

/** Whether any pane of the tabs is a local terminal. */
const hasLocal = (n: SavedNode): boolean => ('pane' in n ? n.pane.kind === 'local' : hasLocal(n.a) || hasLocal(n.b));

/**
 * Opens the saved tabs in tabs, every pane disconnected with Connect,
 * with the names and environments the server resolves now. Panes on hosts
 * or endpoints that are gone or no longer permitted are dropped. Nothing
 * connects (G11, T72). Local terminals come back only with local, which the
 * desktop main window sets; elsewhere they are left out without asking
 * anything.
 */
export async function restoreTabs(api: Api, tabs: TerminalTabs, workspace: string, saved: SavedTab[], local = false): Promise<Restored> {
  const hosts = await resolveHosts(api, workspace, saved);
  let shells: LocalShells | null = null;
  if (local && saved.some((t) => hasLocal(t.root))) {
    const res = await listShells(api, workspace);
    if (res.ok) shells = res.data;
  }
  const notes = new Set<string>();
  let dropped = 0;
  let opened = 0;
  const build = (n: SavedNode): Tree<RestoreTarget> | null => {
    if ('pane' in n) {
      if (!('host' in n.pane)) {
        if (!local) return null;
        const id = n.pane.shell;
        const shell = shells?.shells.find((s) => s.id === id);
        if (!shells || !shell) {
          notes.add(!shells ? 'The shells of this computer could not be listed.' : shells.enabled ? goneText(id) : disabledText);
          return null;
        }
        const made = localPane(workspace, shell, shells.elevated);
        return { pane: { ...made.target, kind: 'local', local: made.local } };
      }
      const h = hosts.get(n.pane.host);
      const found = h?.endpoints.get(n.pane.endpoint);
      // A terminal or files pane needs an SSH endpoint, a screen a VNC or RDP one.
      const endpoint = found && found.kind === (n.pane.kind === 'vnc' || n.pane.kind === 'rdp' ? n.pane.kind : 'ssh') ? found.addr : undefined;
      if (!h || !endpoint) {
        dropped++;
        return null;
      }
      return {
        pane: {
          workspace,
          hostId: n.pane.host,
          hostName: h.name,
          environment: h.environment,
          endpointId: n.pane.endpoint,
          endpoint,
          kind: n.pane.kind,
        },
      };
    }
    const a = build(n.a);
    const b = build(n.b);
    if (!a || !b) return a ?? b;
    return { dir: n.dir, ratio: n.ratio, a, b };
  };
  let first: number | null = null;
  for (const t of saved) {
    const root = build(t.root);
    if (root) {
      const tab = tabs.restore(root);
      first ??= tab.id;
      opened++;
    }
  }
  if (first !== null) tabs.active = first;
  return { tabs: opened, dropped, notes: [...notes] };
}

/** "2 panes were left out: …", or '' when nothing was. */
export function droppedNote(dropped: number): string {
  if (dropped === 0) return '';
  return `${dropped === 1 ? '1 pane was' : `${dropped} panes were`} left out: its host or endpoint is gone or no longer yours to open.`;
}

// The server's routes.

const layoutsPath = (ws: string) => `/api/workspaces/${enc(ws)}/layouts`;

function summaryOf(v: unknown): LayoutSummary | null {
  if (!isObj(v) || typeof v.id !== 'string' || !layoutIdPattern.test(v.id)) return null;
  if (typeof v.name !== 'string' || typeof v.openAtStart !== 'boolean' || typeof v.updatedAt !== 'string') return null;
  return { id: v.id, name: v.name, openAtStart: v.openAtStart, updatedAt: v.updatedAt };
}
const isSummary = (v: unknown): v is LayoutSummary => summaryOf(v) !== null;
const isList = (v: unknown): v is { layouts: LayoutSummary[] } =>
  isObj(v) && Array.isArray(v.layouts) && v.layouts.length <= maxLayouts && v.layouts.every(isSummary);
const isFull = (v: unknown): v is LayoutSummary & { layout: SavedLayout } => isSummary(v) && savedLayoutOf((v as unknown as Record<string, unknown>).layout) !== null;

/** The user's layouts in the workspace, without their documents. */
export async function listLayouts(api: Api, ws: string): Promise<ApiResult<LayoutSummary[]>> {
  const res = await api.send('GET', layoutsPath(ws), undefined, isList);
  return res.ok ? { ...res, data: res.data.layouts.map((l) => summaryOf(l)!) } : res;
}

/** One layout with its document, checked by shape. */
export async function getLayout(api: Api, ws: string, id: string): Promise<ApiResult<SavedLayout>> {
  const res = await api.send('GET', `${layoutsPath(ws)}/${enc(id)}`, undefined, isFull);
  return res.ok ? { ...res, data: savedLayoutOf(res.data.layout)! } : res;
}

export function createLayout(api: Api, ws: string, name: string, layout: SavedLayout): Promise<ApiResult<LayoutSummary>> {
  return api.send('POST', layoutsPath(ws), { name, layout }, isSummary);
}

export function updateLayout(
  api: Api,
  ws: string,
  id: string,
  change: { name?: string; layout?: SavedLayout; openAtStart?: boolean },
): Promise<ApiResult<LayoutSummary>> {
  return api.send('PATCH', `${layoutsPath(ws)}/${enc(id)}`, change, isSummary);
}

export function deleteLayout(api: Api, ws: string, id: string): Promise<ApiResult<unknown>> {
  return api.send('DELETE', `${layoutsPath(ws)}/${enc(id)}`);
}

/** Desktop (T9.2d): where each pop-out window is now, by window ID. */
export async function windowPlacements(api: Api): Promise<Map<string, Placement>> {
  const res = await api.send<unknown>('GET', '/api/desktop/windows');
  const out = new Map<string, Placement>();
  const list = res.ok && isObj(res.data) && Array.isArray(res.data.windows) ? res.data.windows : [];
  for (const w of list.slice(0, maxLayoutWindows)) {
    const place = isObj(w) && typeof w.window === 'string' ? placementOf(w.place) : null;
    if (place) out.set(w.window as string, place);
  }
  return out;
}

