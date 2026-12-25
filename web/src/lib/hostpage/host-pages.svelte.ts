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
  section = $state<Section>('overview');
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

  openLog(pick: LogPick) {
    this.log = { pick, n: (this.log?.n ?? 0) + 1 };
    this.section = 'logs';
  }

  /** Whether a pane of this kind is this page's: SSH goes over the page's own endpoint, whose login it is. */
  reaches(kind: PaneKind, endpointId?: string): boolean {
    return !['terminal', 'sftp', 'tools'].includes(kind) || endpointId === this.endpointId;
  }

  /** Whether a tab belongs to this page: every pane of it is on its host. */
  owns(tabs: TerminalTabs, tab: TerminalTab): boolean {
    const panes = tabs.panesOf(tab).filter((p) => p.kind !== 'empty');
    return panes.length > 0 && panes.every((p) => p.workspace === this.workspace && p.hostId === this.hostId && this.reaches(p.kind, p.endpointId)) && !panes.every((p) => p.kind === 'tools');
  }

  /** Whether a tab of this page shows in the section: files alone are Files, all else is Terminal. */
  shows(tabs: TerminalTabs, tab: TerminalTab, section: Section): boolean {
    if (!isTabSection(section) || !this.owns(tabs, tab)) return false;
    const files = tabs.panesOf(tab).every((p) => p.kind === 'sftp' || p.kind === 'empty');
    return files === (section === 'files');
  }

  /** Tabs that hold a terminal or files of this host beside panes of other hosts. */
  mixed(tabs: TerminalTabs): TerminalTab[] {
    return tabs.tabs.filter((t) => !this.owns(tabs, t) && tabs.panesOf(t).some((p) => p.workspace === this.workspace && p.hostId === this.hostId && p.kind !== 'tools'));
  }
}

export class HostPages {
  list = $state<HostPage[]>([]);
  /** The page on show, or null for the workspace. */
  current = $state<number | null>(null);
  readonly #api: Api;
  #next = 1;

  constructor(api: Api) {
    this.#api = api;
  }

  get page(): HostPage | null {
    return this.list.find((p) => p.id === this.current) ?? null;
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
    this.list[i].tools.leave();
    this.list.splice(i, 1);
    if (this.current !== id) return;
    this.current = this.list[Math.min(i, this.list.length - 1)]?.id ?? null;
  }
}
