// The command palette's sources: hosts searched on the server (debounced,
// bounded, stale answers dropped), folders and smart folders matched in the
// browser from the loaded tree, and the actions the screen offers.
import type { Component } from 'svelte';
import { errorText, type Api } from '../api';
import { cleanQuery, debounceMs, findHosts, maxQuery, maxQueryBytes } from '../hosts/find';
import type { Folder, Host, SmartFolder } from './api';

/** Folders, smart folders and actions listed at most, each. */
export const maxLocal = 20;
export { cleanQuery, debounceMs, maxQuery, maxQueryBytes };

/** Hosts a search answers at most. */
export const searchLimit = 20;

const has = (name: string, q: string) => name.toLocaleLowerCase().includes(q.toLocaleLowerCase());

/** Items whose name contains q, at most maxLocal, in tree order. */
export function matchNames<T extends Folder | SmartFolder>(items: T[], q: string): T[] {
  if (!q) return [];
  return items.filter((x) => has(x.name, q)).slice(0, maxLocal);
}

export interface Action {
  id: string;
  label: string;
  icon?: Component<{ 'aria-hidden'?: 'true' }>;
  run: () => void;
}

/** Actions whose label contains q; all of them for an empty query. */
export function matchActions(actions: Action[], q: string): Action[] {
  return (q ? actions.filter((a) => has(a.label, q)) : actions).slice(0, maxLocal);
}

export type HostState =
  | { phase: 'idle' }
  | { phase: 'searching' }
  | { phase: 'ready'; hosts: Host[]; more: boolean }
  | { phase: 'failed'; error: string };

/**
 * Searches hosts by name, address, tag and folder as the query changes: one request per pause in
 * typing, and only the answer to the latest query is kept.
 */
export class HostSearch {
  state = $state<HostState>({ phase: 'idle' });

  #api: Api;
  #ws: string;
  #timer: ReturnType<typeof setTimeout> | undefined;
  #seq = 0;

  constructor(api: Api, ws: string) {
    this.#api = api;
    this.#ws = ws;
  }

  /** Searches for q after the debounce; '' clears the results. */
  query(q: string) {
    clearTimeout(this.#timer);
    const seq = ++this.#seq;
    if (!q) {
      this.state = { phase: 'idle' };
      return;
    }
    this.state = { phase: 'searching' };
    this.#timer = setTimeout(async () => {
      const res = await findHosts(this.#api, this.#ws, q, null, searchLimit);
      if (seq !== this.#seq) return;
      this.state = res.ok
        ? { phase: 'ready', hosts: res.data.hosts.slice(0, searchLimit), more: res.data.next !== null }
        : { phase: 'failed', error: errorText(res) };
    }, debounceMs);
  }

  /** Drops any pending search; its answer is ignored. */
  stop() {
    clearTimeout(this.#timer);
    this.#seq++;
  }
}
