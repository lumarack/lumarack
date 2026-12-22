// The command palette's sources: hosts searched on the server (debounced,
// bounded, stale answers dropped), folders and smart folders matched in the
// browser from the loaded tree, and the actions the screen offers.
import type { Component } from 'svelte';
import { errorText, type Api } from '../api';
import { searchHosts, type Folder, type Host, type SmartFolder } from './api';

/** The longest query sent or matched; host names are at most 128 bytes. */
export const maxQuery = 64;
/** The longest query in UTF-8 bytes, as the server bounds a name. */
export const maxQueryBytes = 128;
/** Folders, smart folders and actions listed at most, each. */
export const maxLocal = 20;
/** Quiet time after a keystroke before the host search is sent. */
export const debounceMs = 200;

/**
 * The query as it is searched: trimmed and cut to maxQuery characters and
 * to the server's 128 bytes of UTF-8, or '' when it holds characters a host
 * name cannot (control, format or separator characters), which the server
 * would refuse.
 */
export function cleanQuery(text: string): string {
  const enc = new TextEncoder();
  let cut = '';
  for (const ch of [...text.trim()].slice(0, maxQuery)) {
    if (enc.encode(cut + ch).length > maxQueryBytes) break;
    cut += ch;
  }
  const q = cut.trim();
  return /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/u.test(q) ? '' : q;
}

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
 * Searches host names as the query changes: one request per pause in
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
      const res = await searchHosts(this.#api, this.#ws, q);
      if (seq !== this.#seq) return;
      this.state = res.ok
        ? { phase: 'ready', hosts: res.data.hosts, more: res.data.next !== null }
        : { phase: 'failed', error: errorText(res) };
    }, debounceMs);
  }

  /** Drops any pending search; its answer is ignored. */
  stop() {
    clearTimeout(this.#timer);
    this.#seq++;
  }
}
