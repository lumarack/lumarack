<!--
  Find a host by name, address, tag or folder, above the tree. While the field holds a query, the
  server's matches replace the tree (which stays as it was underneath). A
  click or Space on a match selects it; Enter or a double click also opens it,
  and so does a single click where the user's settings say so, as in the tree.
  A right click, Shift+F10 or the menu key opens the menu it has in the tree.
  Down and Up move between the field and the matches, and Escape clears.
-->
<script lang="ts">
  import { tick, type Snippet } from 'svelte';
  import { getApi } from '../api';
  import { addressOf } from '../hosts/find';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { Host } from './api';
  import HostIcon from './HostIcon.svelte';
  import { cleanQuery, HostSearch, maxQuery } from './palette-search.svelte';
  import type { TreeModel } from './tree-model.svelte';

  interface Props {
    model: TreeModel;
    onOpen: (host: Host) => void;
    /** Selects a match without opening it. */
    onPick: (host: Host) => void;
    /** Opens a match's menu, the one it has in the tree. */
    onMenu?: (host: Host, at: { x: number; y: number; right?: boolean }) => void;
    /** Changes when hosts were changed: the search is asked again. */
    revision?: number;
    openOnClick?: boolean;
    /** The tree, shown while nothing is searched. */
    children: Snippet;
  }

  let { model, onOpen, onPick, onMenu, revision = 0, openOnClick = false, children }: Props = $props();

  const api = getApi();
  const uid = $props.id();
  let text = $state('');
  let list = $state<HTMLUListElement>();
  let field = $state<HTMLInputElement>();
  const query = $derived(cleanQuery(text));
  const search = $derived(new HostSearch(api, model.workspace));

  $effect(() => {
    void revision;
    search.query(query);
    const s = search;
    return () => s.stop();
  });

  const found = $derived(search.state.phase === 'ready' ? search.state.hosts : []);
  const status = $derived.by(() => {
    const s = search.state;
    if (s.phase === 'searching') return 'Searching…';
    if (s.phase === 'failed') return s.error;
    if (s.phase !== 'ready') return '';
    if (s.hosts.length === 0) return 'No hosts match.';
    return s.more ? `The first ${s.hosts.length} matches; type more.` : `${s.hosts.length} ${s.hosts.length === 1 ? 'match' : 'matches'}.`;
  });

  const rows = () => [...(list?.querySelectorAll<HTMLButtonElement>('button') ?? [])];

  /** A click event without a count comes from the keyboard. */
  function click(event: MouseEvent, h: Host) {
    const keyboard = event.detail === 0;
    if (keyboard || (openOnClick ? event.detail === 1 : event.detail === 2)) onOpen(h);
    else if (event.detail === 1) onPick(h);
  }

  function menu(event: MouseEvent, h: Host) {
    if (!onMenu) return;
    event.preventDefault();
    const row = event.currentTarget as HTMLElement;
    // Focus comes back to the match when the menu closes.
    row.focus();
    // The menu key and Shift+F10 also arrive here, without a pointer.
    const box = row.getBoundingClientRect();
    onMenu(h, event.clientX || event.clientY ? { x: event.clientX, y: event.clientY } : { x: box.right, y: box.bottom, right: true });
  }

  async function clear() {
    text = '';
    await tick();
    field?.focus();
  }

  /** Some browsers click a button on Space's release, which would open it. */
  function keyup(event: KeyboardEvent) {
    if (event.key === ' ' && event.target instanceof HTMLButtonElement) event.preventDefault();
  }

  function keydown(event: KeyboardEvent) {
    // Space on a match only selects, as in the tree; Enter opens.
    const at = rows().indexOf(event.target as HTMLButtonElement);
    if (event.key === ' ' && at >= 0) {
      event.preventDefault();
      if (!event.repeat) onPick(found[at]);
      return;
    }
    if ((event.key === 'ContextMenu' || (event.shiftKey && event.key === 'F10')) && at >= 0 && onMenu) {
      event.preventDefault();
      const box = (event.target as HTMLElement).getBoundingClientRect();
      onMenu(found[at], { x: box.right, y: box.bottom, right: true });
      return;
    }
    // A held Enter opens once, not once per repeat.
    if (event.key === 'Enter' && event.repeat) return event.preventDefault();
    if (event.key === 'Escape' && text) {
      event.preventDefault();
      void clear();
      return;
    }
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return;
    const all: HTMLElement[] = [field!, ...rows()];
    const i = all.indexOf(document.activeElement as HTMLElement);
    const to = all[i + (event.key === 'ArrowDown' ? 1 : -1)];
    event.preventDefault();
    to?.focus();
  }
</script>

<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="finder" onkeydown={keydown} onkeyup={keyup}>
  <label class="lr-visually-hidden" for="{uid}-find">Find a host</label>
  <input bind:this={field} id="{uid}-find" class="lr-input" type="search" placeholder="Find by name, address, tag…" autocomplete="off" spellcheck="false" maxlength={maxQuery} bind:value={text} />
  <p class="small status" role="status">{query ? status : ''}</p>
  {#if query}
    <ul bind:this={list} class="results" aria-label="Matching hosts">
      {#each found as h (h.id)}
        <li>
          <button type="button" class="result" aria-keyshortcuts={onMenu ? 'Shift+F10' : undefined} onclick={(e) => click(e, h)} oncontextmenu={(e) => menu(e, h)}>
            <HostIcon icon={h.icon} detected={h.detectedIcon} />
            <span class="mono-small name">{h.name}</span>
            <EnvironmentTag environment={h.environment} />
            <span class="mono-small path">{addressOf(h, query)}</span>
            <span class="small path">{h.folderId ? model.pathOf(h.folderId).join(' / ') : 'Unfiled'}</span>
          </button>
        </li>
      {/each}
    </ul>
  {/if}
  <div class="below" hidden={!!query}>{@render children()}</div>
</div>

<style>
  .finder {
    flex: 1;
    min-height: 0;
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .finder input {
    width: 100%;
    box-sizing: border-box;
  }

  .status {
    margin: 0;
    color: var(--ink-200);
  }

  .status:empty {
    display: none;
  }

  .results,
  .below {
    flex: 1;
    min-height: 0;
    overflow: auto;
  }

  .results {
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .below {
    display: flex;
    flex-direction: column;
  }

  .below[hidden] {
    display: none;
  }

  .result {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-1) var(--space-2);
    width: 100%;
    padding: var(--space-2);
    border: 0;
    border-radius: var(--radius-sm);
    background: none;
    color: var(--ink-100);
    text-align: left;
    cursor: pointer;
  }

  .result:hover {
    background: var(--bg-200);
  }

  .result:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .name {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .path {
    flex-basis: 100%;
    color: var(--ink-200);
    overflow-wrap: anywhere;
  }
</style>
