// Recovering the last session (R0.10, T103). The arrangement of the main
// window and its pop-outs is saved as it changes. On the next start it is
// only offered: nothing connects before the user's click, every host and
// right is read again, and prod Telnet and serial panes wait for Reconnect.
import type { Api } from '../api';
import { disabledText, goneText, listShells, localPane } from '../local/local';
import { defaultSettings, getSerialPrefs } from '../serial/serial';
import type { UserSettings } from '../settings/store.svelte';
import type { Environment } from '../types';
import { canEdit, getHost, listTelnetTargets, listWorkspaces, resolvedSettings, telnetAddr } from '../workspace/api';
import {
  lastSessionOf,
  sessionDocument,
  type LastSession,
  type SessionNode,
  type SessionPane,
  type SessionTab,
  type SessionWindow,
} from './last-session';
import type { SavedNode, SavedTab } from './layouts';
import type { Placement } from './layouts';
import type { Pane, RestoreTarget, TerminalTabs, Tree } from './tabs.svelte';

const path = '/api/prefs/last-session';
/** Changes are written this long after the last one. */
export const saveDelayMs = 1000;

/** A pane of the offer, as it would open now. */
export interface OfferPane {
  name: string;
  environment: Environment | null;
  detail: string;
  /** A local terminal: this computer, which has no environment. */
  local?: true;
}

export interface Offer {
  panes: OfferPane[];
  /** Panes that cannot open any more, and why. */
  dropped: string[];
}

/** What the page does for the panes it opens. */
export interface RecoveryHost {
  desktop: boolean;
  tabs: TerminalTabs;
  /** Non-prod Telnet and serial panes reconnect through these; prod ones wait. */
  reconnectTelnet: (p: Pane) => void;
  reconnectSerial: (p: Pane) => void;
  /** Opens pop-outs of connected SSH terminals, one for each window and workspace. */
  openWindows: (windows: { workspace: string; tabs: SavedTab[]; place?: Placement }[]) => void;
  placements: () => Promise<Map<string, Placement>>;
}

const addr = (a: string, port: number) => (a.includes(':') ? `[${a}]:${port}` : `${a}:${port}`);

/** skip: a pane this app never shows (a local terminal on the web). */
type Resolved = RestoreTarget | { gone: string } | { skip: true };

export class Recovery {
  offer = $state<Offer | null>(null);
  busy = $state(false);
  #api: Api;
  #settings: UserSettings;
  #host: RecoveryHost;
  /** The session the offer is about, kept in memory so saving cannot lose it. */
  #stored: LastSession | null = null;
  #checked = false;
  /** Whether the server holds a session, as far as this page knows. */
  #held = false;
  /** Whether panes were open in this page. */
  #seen = false;
  #latest: { main: SessionTab[]; others: [string, SessionTab[]][]; touched: boolean } | null = null;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #written = '';
  #writing: Promise<unknown> = Promise.resolve();
  #stopped = false;

  constructor(api: Api, settings: UserSettings, host: RecoveryHost) {
    this.#api = api;
    this.#settings = settings;
    this.#host = host;
  }

  /** The screen is going (sign-out, Lock): nothing more is written or deleted. */
  stop() {
    this.#stopped = true;
    clearTimeout(this.#timer);
    this.offer = null;
    this.#stored = null;
  }

  /** Reads the stored session once and offers it when nothing is open. */
  async check(): Promise<void> {
    await this.#settings.load();
    const res = await this.#api.send<unknown>('GET', path);
    if (this.#stopped) return;
    const doc = res.ok && res.data && typeof res.data === 'object' ? lastSessionOf((res.data as { session?: unknown }).session) : null;
    if (doc) {
      this.#held = true;
      if (this.#settings.recover && !this.#latest?.touched) {
        this.#stored = doc;
        const offer = await this.#describe(doc);
        if (this.#stopped) return;
        this.offer = offer;
      }
    }
    this.#checked = true;
    this.#schedule();
  }

  /**
   * The arrangement changed. touched: some pane is one the user opened or
   * connected, not only a disconnected pane of a saved layout.
   */
  changed(main: SessionTab[], others: [string, SessionTab[]][], touched: boolean) {
    this.#latest = { main, others, touched: touched || others.length > 0 };
    this.#schedule();
  }

  #schedule() {
    clearTimeout(this.#timer);
    if (!this.#checked || this.#stopped) return;
    this.#timer = setTimeout(() => {
      this.#writing = this.#writing.then(() => this.#flush());
    }, saveDelayMs);
  }

  async #flush() {
    if (this.#stopped) return;
    if (!this.#settings.recover) {
      this.offer = null;
      await this.#forget();
      return;
    }
    const now = this.#latest;
    if (!now || (this.offer && !now.touched)) return;
    const places = now.others.length ? await this.#host.placements() : new Map<string, Placement>();
    if (this.#stopped) return;
    const others: SessionWindow[] = now.others.map(([w, tabs]) => ({ place: places.get(w), tabs }));
    const doc = sessionDocument(now.main, others);
    if (!doc) {
      // The user closed the last pane.
      if (this.#seen) await this.#forget();
      return;
    }
    this.#seen = true;
    const body = JSON.stringify(doc);
    if (body === this.#written) return;
    const res = await this.#api.send<undefined>('PUT', path, doc);
    if (res.ok) {
      this.#written = body;
      this.#held = true;
    }
  }

  async #forget() {
    if (!this.#held) return;
    const res = await this.#api.send<undefined>('DELETE', path);
    if (res.ok) {
      this.#held = false;
      this.#written = '';
    }
  }

  /** The offer is refused; with nothing open, the stored session goes too. */
  dismiss() {
    this.offer = null;
    this.#stored = null;
    if (!this.#latest?.touched) this.#writing = this.#writing.then(() => this.#forget());
  }

  /** Each pane as the server resolves it now. */
  #resolver() {
    const cache = new Map<string, Promise<unknown>>();
    const once = <T>(key: string, read: () => Promise<T>): Promise<T> => {
      if (!cache.has(key)) cache.set(key, read());
      return cache.get(key) as Promise<T>;
    };
    const gone = { gone: 'A host that is gone or no longer yours to open.' };
    return async (p: SessionPane): Promise<Resolved> => {
      // The web never shows or asks for anything of the local terminal (R0.11).
      if (p.kind === 'local' && !this.#host.desktop) return { skip: true };
      try {
        const workspaces = await once('workspaces', () => listWorkspaces(this.#api));
        const ws = workspaces.ok ? workspaces.data.find((w) => w.id === p.workspace) : undefined;
        if (!ws || !canEdit(ws.role)) return gone;
        if (p.kind === 'local') {
          const listed = await once(`l:${p.workspace}`, () => listShells(this.#api, p.workspace));
          if (!listed.ok) return { gone: 'A local terminal: the shells of this computer could not be listed.' };
          if (!listed.data.enabled) return { gone: `A local terminal: ${disabledText}` };
          const shell = listed.data.shells.find((s) => s.id === p.shell);
          if (!shell) return { gone: goneText(p.shell!) };
          const made = localPane(p.workspace, shell, listed.data.elevated);
          return { ...made.target, kind: 'local', local: made.local };
        }
        if (p.kind === 'serial' && !this.#host.desktop) return { gone: `Serial port ${p.port}: serial consoles open only in the desktop app.` };
        let name = 'Serial';
        let environment: Environment | null = null;
        let detail;
        if (p.host) {
          const [d, s] = await Promise.all([
            once(`h:${p.workspace}:${p.host}`, () => getHost(this.#api, p.workspace, p.host!)),
            once(`s:${p.workspace}:${p.host}`, () => resolvedSettings(this.#api, p.workspace, { host: p.host! })),
          ]);
          if (!d.ok || !s.ok) return gone;
          detail = d.data;
          name = d.data.host.name;
          environment = (s.data.environment.value as Environment | null) ?? null;
        }
        const base = { workspace: p.workspace, hostId: p.host ?? '', hostName: name, environment, kind: p.kind };
        if (p.kind === 'serial') {
          const prefs = await once(`p:${p.workspace}`, () => getSerialPrefs(this.#api, p.workspace));
          const saved = prefs.ok ? prefs.data.get(p.port!) : undefined;
          const tied = saved && saved.host === (p.host ?? '') ? saved : undefined;
          const serial = {
            portId: '',
            label: p.port!,
            settings: tied?.settings ?? defaultSettings,
            hostTied: !!p.host,
            confirmProd: false,
            target: tied?.target ?? '',
          };
          return { ...base, endpointId: '', endpoint: p.port!, serial };
        }
        if (p.kind === 'telnet') {
          const targets = await once(`t:${p.workspace}:${p.host}`, () => listTelnetTargets(this.#api, p.workspace, p.host!));
          const t = targets.ok ? targets.data.find((x) => x.id === p.endpoint) : undefined;
          return t ? { ...base, endpointId: t.id, endpoint: telnetAddr(t) } : { gone: `${name}: its Telnet target is gone.` };
        }
        const wanted = p.kind === 'vnc' || p.kind === 'rdp' ? p.kind : 'ssh';
        const e = detail!.endpoints.find((x) => x.id === p.endpoint && x.kind === wanted);
        return e
          ? { ...base, endpointId: e.id, endpoint: addr(e.address, e.port) }
          : { gone: `${name}: its ${wanted.toUpperCase()} endpoint is gone.` };
      } catch {
        return gone;
      }
    };
  }

  async #describe(doc: LastSession): Promise<Offer | null> {
    const resolve = this.#resolver();
    const all: SessionPane[] = [];
    const walk = (n: SessionNode): void => {
      if ('pane' in n) all.push(n.pane);
      else {
        walk(n.a);
        walk(n.b);
      }
    };
    for (const w of doc.windows) for (const t of w.tabs) walk(t.root);
    const offer: Offer = { panes: [], dropped: [] };
    for (const got of await Promise.all(all.map(resolve))) {
      if ('skip' in got) continue;
      if ('gone' in got) offer.dropped.push(got.gone);
      else if (got.kind === 'local') {
        offer.panes.push({ name: got.hostName, environment: null, local: true, detail: 'local terminal, waits for Open again' });
      } else {
        const waits = (got.kind === 'telnet' || got.kind === 'serial') && got.environment === 'prod';
        const what = { terminal: 'terminal', sftp: 'files', telnet: 'Telnet', serial: 'serial', local: 'local terminal', vnc: 'VNC', rdp: 'Remote Desktop', tools: 'server tools', empty: '' }[got.kind];
        const wait = got.kind === 'vnc' || got.kind === 'rdp' ? ', waits for Connect' : waits ? ', waits for Reconnect' : '';
        offer.panes.push({ name: got.hostName, environment: got.environment, detail: `${what} ${got.endpoint}${wait}` });
      }
    }
    return offer.panes.length || offer.dropped.length ? offer : null;
  }

  /** The user's click: tabs, splits and pop-outs open again, hosts and rights read anew. */
  async recover(): Promise<void> {
    const doc = this.#stored;
    if (!doc || this.busy) return;
    this.busy = true;
    try {
      const resolve = this.#resolver();
      const { tabs } = this.#host;
      const build = async (n: SessionNode): Promise<Tree<RestoreTarget> | null> => {
        if ('pane' in n) {
          const got = await resolve(n.pane);
          return 'gone' in got || 'skip' in got ? null : { pane: got };
        }
        const [a, b] = await Promise.all([build(n.a), build(n.b)]);
        if (!a || !b) return a ?? b;
        return { dir: n.dir, ratio: n.ratio, a, b };
      };
      const [main, ...rest] = doc.windows;
      const roots = await Promise.all(main.tabs.map((t) => build(t.root)));
      // Pop-outs hold moved SSH terminals only, one workspace a window here.
      const windows: { workspace: string; tabs: SavedTab[]; place?: Placement }[] = [];
      for (const w of rest) {
        const byWorkspace = new Map<string, SavedTab[]>();
        for (const t of w.tabs) {
          const root = await build(t.root);
          if (!root) continue;
          // A pop-out never holds a local terminal.
          const saved = (n: Tree<RestoreTarget>): { ws: string; node: SavedNode } =>
            'pane' in n
              ? { ws: n.pane.workspace, node: { pane: { host: n.pane.hostId, endpoint: n.pane.endpointId, kind: n.pane.kind } } }
              : { ws: saved(n.a).ws, node: { dir: n.dir, ratio: n.ratio, a: saved(n.a).node, b: saved(n.b).node } };
          const { ws, node } = saved(root);
          byWorkspace.set(ws, [...(byWorkspace.get(ws) ?? []), { root: node }]);
        }
        for (const [workspace, t] of byWorkspace) windows.push({ workspace, tabs: t, place: w.place });
      }
      if (this.#stopped || this.offer === null) return;
      this.offer = null;
      this.#stored = null;
      let first: number | null = null;
      const opened: Pane[] = [];
      for (const root of roots) {
        if (!root) continue;
        const tab = tabs.restore(root, 'session');
        first ??= tab.id;
        opened.push(...tabs.panesOf(tab));
      }
      if (first !== null) tabs.active = first;
      for (const p of opened) {
        if (p.kind === 'terminal' || p.kind === 'sftp') tabs.reconnect(p.id);
        // A local terminal waits for its own click (R0.11).
        else if (p.environment === 'prod' || p.kind === 'local') continue;
        else if (p.kind === 'telnet') this.#host.reconnectTelnet(p);
        else if (p.kind === 'serial') this.#host.reconnectSerial(p);
      }
      if (windows.length) this.#host.openWindows(windows);
    } finally {
      this.busy = false;
    }
  }
}
