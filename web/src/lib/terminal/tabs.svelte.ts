// The open terminal tabs of the page. They live in the workspace screen's
// memory only: a reload ends them (no reconnect across reloads in v1.0),
// and nothing about them is stored.
import type { Environment } from '../types';

export interface TerminalTarget {
  workspace: string;
  hostId: string;
  hostName: string;
  /** The host's resolved environment when the tab opened. */
  environment: Environment | null;
  endpointId: string;
  /** address:port, to tell two SSH endpoints of one host apart. */
  endpoint: string;
}

export interface TerminalTab extends TerminalTarget {
  id: number;
  /** Raised by Reconnect, which opens a new terminal in the tab. */
  generation: number;
}

export class TerminalTabs {
  tabs = $state<TerminalTab[]>([]);
  active = $state<number | null>(null);
  #next = 1;

  open(target: TerminalTarget): TerminalTab {
    const tab: TerminalTab = { ...target, id: this.#next++, generation: 0 };
    this.tabs.push(tab);
    this.active = tab.id;
    return tab;
  }

  close(id: number) {
    const i = this.tabs.findIndex((t) => t.id === id);
    if (i < 0) return;
    this.tabs.splice(i, 1);
    if (this.active === id) this.active = this.tabs[Math.min(i, this.tabs.length - 1)]?.id ?? null;
  }

  /** The tab after (step 1) or before (step -1) the active one, wrapping. */
  move(step: 1 | -1) {
    const n = this.tabs.length;
    if (n === 0) return;
    const i = this.tabs.findIndex((t) => t.id === this.active);
    this.active = this.tabs[(i + step + n) % n].id;
  }

  reconnect(id: number) {
    const tab = this.tabs.find((t) => t.id === id);
    if (tab) tab.generation++;
  }
}
