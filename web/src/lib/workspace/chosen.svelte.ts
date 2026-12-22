// The hosts chosen for editing several at once (R0.10), shared by the tree
// and the fleet table. IDs only; the server's preview names them and says
// which the caller may change.
import { SvelteSet } from 'svelte/reactivity';

/** The most hosts one bulk edit takes, as the server bounds it. */
export const maxChosen = 500;

export class Chosen {
  ids = new SvelteSet<string>();
  /** Whether a choice was left out because maxChosen was reached. */
  full = $state(false);
  /** Where a range starts: the host chosen last. */
  #anchor: string | null = null;

  get size() {
    return this.ids.size;
  }

  has(id: string) {
    return this.ids.has(id);
  }

  add(...ids: string[]) {
    for (const id of ids) {
      if (this.ids.has(id)) continue;
      if (this.ids.size >= maxChosen) this.full = true;
      else this.ids.add(id);
    }
  }

  delete(...ids: string[]) {
    for (const id of ids) this.ids.delete(id);
    this.full = false;
  }

  toggle(id: string) {
    this.#anchor = id;
    if (this.ids.has(id)) this.delete(id);
    else this.add(id);
  }

  /** Chooses every host of order from the one chosen last (or from) up to to. */
  range(order: string[], to: string, from: string | null = null) {
    const start = order.indexOf(this.#anchor ?? from ?? to);
    const end = order.indexOf(to);
    if (end < 0) return;
    const a = start < 0 ? end : start;
    this.#anchor ??= order[a];
    this.add(...order.slice(Math.min(a, end), Math.max(a, end) + 1));
  }

  clear() {
    this.ids.clear();
    this.full = false;
    this.#anchor = null;
  }
}
