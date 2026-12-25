// The open host pages of the window (R0.16). A page is a view of a host: its
// terminals and files are the window's ordinary tabs, so nothing here owns or
// remounts one. Pages live in memory only; a reload connects nothing.
import type { Api } from '../api';
import { ToolsConnection } from '../servertools/connection.svelte';
import type { SecurityReport } from '../servertools/api';
import type { LogPick } from '../servertools/context';
import type { Environment } from '../types';
import type { PaneKind, TerminalTab, TerminalTabs } from '../terminal/tabs.svelte';

export type Section = 'overview' | 'terminal' | 'files' | 'docker' | 'services' | 'logs' | 'cron' | 'updates' | 'security' | 'bmc';

/** The sections whose content is the window's tabs. */
export const isTabSection = (s: Section): s is 'terminal' | 'files' => s === 'terminal' || s === 'files';

export interface HostTarget {
  workspace: string;
  hostId: string;
  hostName: string;
  environment: Environment | null;
  /** The SSH endpoint and its address; '' for a host without one. */
  endpointId: string;
  endpoint: string;
}

export class HostPage implements HostTarget {
  readonly id: number;
  readonly workspace: string;
  readonly hostId: string;
  readonly endpointId: string;
  hostName = $state('');
  environment = $state<Environment | null>(null);
  endpoint = $state('');
  #section = $state<Section>('overview');
  /** The page beside this one (R0.18). They share the section and nothing else (T214). */
  beside = $state.raw<HostPage | null>(null);
  /** The log another section asked for, and a count, so that the same one can be asked for again. */
  log = $state.raw<{ pick: LogPick; n: number } | null>(null);
  /** Services opens with only the failed ones; a count, as above. */
  failed = $state(0);
  /** The last security check, for as long as the page is open. */
  security = $state.raw<SecurityReport | null>(null);
  /** Notes beside the sections' names, such as "1 failed". */
  notes = $state<Partial<Record<Section, string>>>({});
  readonly tools: ToolsConnection;

  constructor(id: number, api: Api, t: HostTarget) {
    this.id = id;
    this.workspace = t.workspace;
    this.hostId = t.hostId;
    this.endpointId = t.endpointId;
    this.hostName = t.hostName;
    this.environment = t.environment;
    this.endpoint = t.endpoint;
    this.tools = new ToolsConnection(api, this, true);
  }

  get section(): Section {
    return this.#section;
  }

  /** Changes the section, and that of the page beside this one. */
  set section(s: Section) {
    this.#section = s;
    if (this.beside) this.beside.#section = s;
  }

  openLog(pick: LogPick) {
    this.log = { pick, n: (this.log?.n ?? 0) + 1 };
    this.section = 'logs';
  }

  /** Whether a pane of this kind is this page's: SSH goes over the page's own endpoint, whose login it is. */
  reaches(kind: PaneKind, endpointId?: string): boolean {
    return !['terminal', 'sftp', 'tools'].includes(kind) || endpointId === this.endpointId;
  }

}

/** Whether a tab belongs to pages on screen: every pane of it is on one of their hosts. */
export function owned(pages: HostPage[], tabs: TerminalTabs, tab: TerminalTab): boolean {
  const panes = tabs.panesOf(tab).filter((p) => p.kind !== 'empty');
  return (
    panes.length > 0 &&
    panes.every((p) => pages.some((x) => p.workspace === x.workspace && p.hostId === x.hostId && x.reaches(p.kind, p.endpointId))) &&
    !panes.every((p) => p.kind === 'tools')
  );
}

/** Whether a tab of these pages shows in the section: files alone are Files, all else is Terminal. */
export function shows(pages: HostPage[], tabs: TerminalTabs, tab: TerminalTab, section: Section): boolean {
  if (!isTabSection(section) || !owned(pages, tabs, tab)) return false;
  const files = tabs.panesOf(tab).every((p) => p.kind === 'sftp' || p.kind === 'empty');
  return files === (section === 'files');
}

/** Tabs that hold a terminal or files of these hosts beside panes of others. */
export function mixed(pages: HostPage[], tabs: TerminalTabs): TerminalTab[] {
  return tabs.tabs.filter(
    (t) => !owned(pages, tabs, t) && tabs.panesOf(t).some((p) => p.kind !== 'tools' && pages.some((x) => p.workspace === x.workspace && p.hostId === x.hostId)),
  );
}

export class HostPages {
  list = $state<HostPage[]>([]);
  /** The page on show, or null for the workspace. */
  current = $state<number | null>(null);
  /** The two pages that stand side by side whenever one of them is on show (R0.18), left and right. */
  pair = $state.raw<readonly [number, number] | null>(null);
  /** The window has no room for two. */
  narrow = $state(false);
  readonly #api: Api;
  #next = 1;

  constructor(api: Api) {
    this.#api = api;
  }

  get page(): HostPage | null {
    return this.list.find((p) => p.id === this.current) ?? null;
  }

  /** The pages on screen: none, one, or two side by side. */
  shown = $derived.by((): HostPage[] => {
    const page = this.page;
    if (!page) return [];
    if (this.narrow || !this.pair?.includes(page.id)) return [page];
    return this.pair.map((id) => this.list.find((p) => p.id === id)).filter((p) => p !== undefined);
  });

  /** Puts another open page of the same workspace beside a page, in its section. */
  setBeside(left: HostPage, right: HostPage): boolean {
    if (left.id === right.id || left.workspace !== right.workspace) return false;
    this.alone();
    this.pair = [left.id, right.id];
    left.beside = right;
    right.beside = left;
    right.section = left.section;
    this.current = left.id;
    return true;
  }

  /** Ends side by side; both pages stay open. */
  alone() {
    for (const p of this.list) p.beside = null;
    this.pair = null;
  }

  /** Shows a host's page, opening it if it is not open. */
  open(t: HostTarget, section?: Section): HostPage {
    let page = this.list.find((p) => p.workspace === t.workspace && p.hostId === t.hostId && p.endpointId === t.endpointId);
    if (!page) {
      page = new HostPage(this.#next++, this.#api, t);
      this.list.push(page);
      page = this.list[this.list.length - 1];
      if (page.endpointId) void page.tools.connect();
    }
    page.environment = t.environment;
    page.hostName = t.hostName;
    page.endpoint = t.endpoint;
    if (section) page.section = section;
    this.current = page.id;
    return page;
  }

  /** Leaves the pages for the workspace: every sudo password is forgotten; the pages stay open. */
  leave() {
    this.current = null;
    this.forgetSudo();
  }

  forgetSudo() {
    for (const p of this.list) p.tools.leave();
  }

  close(id: number) {
    const i = this.list.findIndex((p) => p.id === id);
    if (i < 0) return;
    const other = this.list[i].beside;
    this.list[i].tools.leave();
    if (other) this.alone();
    this.list.splice(i, 1);
    if (this.current !== id) return;
    if (other) {
      this.current = other.id;
      return;
    }
    this.current = this.list[Math.min(i, this.list.length - 1)]?.id ?? null;
  }
}
