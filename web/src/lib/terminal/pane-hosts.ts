// The hosts a new pane can be opened on (R0.10), read from the server as the
// workspace shows them now; absent in pop-out windows.
import type { Environment } from '../types';
import type { TerminalTarget } from './tabs.svelte';

export interface HostOption {
  id: string;
  name: string;
  environment: Environment | null;
}

export interface PaneHosts {
  /** The workspace's hosts with an SSH endpoint; complete is false when some could not be read. */
  load(): Promise<{ hosts: HostOption[]; complete: boolean }>;
  /** Where a terminal on the host connects, with its environment now; or why not. */
  target(hostId: string): Promise<TerminalTarget | string>;
}
