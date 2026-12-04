// The open workspace's Redfish status list, shared by the tree, the detail
// panel and the fleet table (T5.2 Decision 2). It reads the server's cache
// once on start and then every minute while the page is visible, one read
// at a time; a hidden page reads nothing and reads once when it shows
// again. It never asks for a BMC poll.
import { errorText, type Api } from '../api';
import { listStatus, type StatusRow } from './api';
import type { BmcSummary } from '../types';
import { bmcSummary, hostStatus, type HostStatus } from './summary';

/** How often the list is read while the page is visible. */
export const statusRefreshMs = 60_000;

export class RedfishStatus {
  /** Rows by host ID; replaced as a whole on each read. */
  #byHost = $state.raw<Map<string, StatusRow[]>>(new Map());
  /** When the last read succeeded; null before the first. */
  loadedAt = $state<Date | null>(null);
  /** Why the last read failed; '' when it worked. */
  error = $state('');

  #api: Api;
  #now: () => Date;
  #timer: ReturnType<typeof setInterval> | null = null;
  #inFlight = false;
  #stopped = false;
  readonly workspace: string;

  constructor(api: Api, workspace: string, now: () => Date = () => new Date()) {
    this.#api = api;
    this.workspace = workspace;
    this.#now = now;
  }

  /** The host's worst status over its BMC endpoints; null when it has none in the list. */
  byHost(hostId: string): HostStatus | null {
    const rows = this.#byHost.get(hostId);
    // loadedAt is read so the relative times follow each read.
    return rows ? hostStatus(rows, this.loadedAt ?? this.#now()) : null;
  }

  /** The host's status for a table row; null when it has no BMC endpoint in the list. */
  summaryOf(hostId: string): BmcSummary | null {
    return bmcSummary(this.#byHost.get(hostId) ?? []);
  }

  /** The host's endpoint rows, as the last read listed them. */
  rowsOf(hostId: string): readonly StatusRow[] {
    return this.#byHost.get(hostId) ?? [];
  }

  /** A page shown again reads at once if its last good read is a refresh interval old. */
  #onVisibility = () => {
    if (document.hidden) return;
    const at = this.loadedAt;
    if (!at || this.#now().getTime() - at.getTime() >= statusRefreshMs) void this.refresh();
  };

  /** Reads now and then every statusRefreshMs while the page is visible. */
  start() {
    this.stop();
    this.#stopped = false;
    void this.refresh();
    this.#timer = setInterval(() => {
      if (!document.hidden) void this.refresh();
    }, statusRefreshMs);
    document.addEventListener('visibilitychange', this.#onVisibility);
  }

  /** Stops reading; a read in flight is dropped when it answers. */
  stop() {
    this.#stopped = true;
    if (this.#timer !== null) clearInterval(this.#timer);
    this.#timer = null;
    document.removeEventListener('visibilitychange', this.#onVisibility);
  }

  /** Reads the list now, unless a read is already in flight. A failed read keeps the last rows. */
  async refresh(): Promise<void> {
    if (this.#inFlight || this.#stopped) return;
    this.#inFlight = true;
    try {
      const res = await listStatus(this.#api, this.workspace);
      if (this.#stopped) return;
      if (!res.ok) {
        this.error = errorText(res);
        return;
      }
      const byHost = new Map<string, StatusRow[]>();
      for (const r of res.data) {
        const list = byHost.get(r.hostId);
        if (list) list.push(r);
        else byHost.set(r.hostId, [r]);
      }
      this.#byHost = byHost;
      this.error = '';
      this.loadedAt = this.#now();
    } finally {
      this.#inFlight = false;
    }
  }
}
