<!--
  Choosing hosts (R0.18), one or several: the hosts are listed at once and
  narrowed while typing by name, address, tag or folder. The server does the
  matching and answers only what the user may list. Focus stays in the search
  field: Down and Up move through the list, Enter takes the marked host. What
  is chosen stands above the list, each with a way out, also while the search
  shows other hosts. Names are text.
-->
<script lang="ts">
  import Check from '@lucide/svelte/icons/check';
  import X from '@lucide/svelte/icons/x';
  import { onDestroy, untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { clean } from '../redfish/api';
  import { listFolders, type Host } from '../workspace/api';
  import HostIcon from '../workspace/HostIcon.svelte';
  import { addressOf, cleanQuery, debounceMs, findHosts, folderPaths, maxQuery, pickedOf, type PickedHost } from './find';

  interface Props {
    workspace: string;
    /** The chosen hosts, in the order chosen; not used with onPick. */
    chosen?: PickedHost[];
    /** At most this many. */
    max?: number;
    /** Takes one host at once, instead of collecting several. */
    onPick?: (h: Host) => void;
    /** Why a host cannot be taken, in a few words, or ''. */
    unfit?: (h: Host) => string;
    label?: string;
  }

  let { workspace, chosen = $bindable([]), max = 500, onPick, unfit = () => '', label = 'Find hosts' }: Props = $props();

  /** Hosts read with each request. */
  const page = 100;

  const api = getApi();
  const uid = $props.id();
  const optionId = (i: number) => `${uid}-option-${i}`;

  let text = $state('');
  let hosts = $state.raw<Host[] | null>(null);
  let next = $state<string | null>(null);
  let error = $state('');
  let loading = $state(true);
  /** What the list on show was searched with. */
  let shownFor = $state('');
  let active = $state(0);
  let paths = $state.raw(new Map<string, string>());
  let seq = 0;
  let timer: ReturnType<typeof setTimeout> | undefined;

  const q = $derived(cleanQuery(text));
  const ids = $derived(new Set(chosen.map((c) => c.id)));
  const list = $derived(hosts ?? []);
  /** Text that no name holds: nothing is searched for it, and nothing may be taken. */
  const invalid = $derived(text.trim() !== '' && !q);
  /** The list is the answer to what stands in the field. */
  const fresh = $derived(!loading && !error && !invalid && shownFor === q);
  const free = $derived(onPick ? [] : list.filter((h) => !ids.has(h.id) && !unfit(h)));
  const full = $derived(!onPick && chosen.length >= max);

  async function load(query: string, cursor: string | null) {
    const mine = ++seq;
    loading = true;
    const res = await findHosts(api, workspace, query, cursor, page);
    if (mine !== seq) return;
    loading = false;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    error = '';
    hosts = cursor ? [...(hosts ?? []), ...res.data.hosts] : res.data.hosts;
    next = res.data.next;
    shownFor = query;
    if (!cursor) active = 0;
  }

  // The first list at once, later ones after a pause in typing.
  let first = true;
  $effect(() => {
    const query = q;
    clearTimeout(timer);
    seq++;
    untrack(() => {
      loading = true;
      if (first) void load(query, null);
      else timer = setTimeout(() => void load(query, null), debounceMs);
      first = false;
    });
  });
  onDestroy(() => {
    clearTimeout(timer);
    seq++;
  });

  void listFolders(api, untrack(() => workspace)).then((res) => {
    if (res.ok) paths = folderPaths(res.data);
  });

  const where = (h: Host) => (h.folderId ? (paths.get(h.folderId) ?? '') : 'Unfiled');

  function take(h: Host | undefined) {
    if (!h || invalid || unfit(h)) return;
    if (onPick) onPick(h);
    else if (ids.has(h.id)) remove(h.id);
    else if (!full) chosen = [...chosen, pickedOf(h)];
  }

  const remove = (id: string) => (chosen = chosen.filter((c) => c.id !== id));

  /** What is listed, never what is not. */
  function takeAll() {
    chosen = [...chosen, ...free.slice(0, max - chosen.length).map(pickedOf)];
  }

  function keydown(event: KeyboardEvent) {
    const n = list.length;
    if (event.key === 'ArrowDown' && n) active = Math.min(active + 1, n - 1);
    else if (event.key === 'ArrowUp' && n) active = Math.max(active - 1, 0);
    else if (event.key === 'Enter') {
      // Never the form around it, and never a host of the search before.
      if (fresh && !event.repeat) take(list[active]);
    } else return;
    event.preventDefault();
    if (event.key !== 'Enter') document.getElementById(optionId(active))?.scrollIntoView?.({ block: 'nearest' });
  }

  const status = $derived.by(() => {
    if (invalid) return 'No name or address holds this text.';
    if (error) return 'The search failed. The list is from before.';
    if (loading && shownFor !== q) return 'Searching…';
    if (!hosts) return 'Loading the hosts…';
    if (list.length === 0) return q ? 'No host matches. Try a part of its name, address, tag or folder.' : 'This workspace has no hosts yet.';
    return `${list.length}${next ? ' or more' : ''} ${list.length === 1 && !next ? 'host' : 'hosts'}${q ? (list.length === 1 && !next ? ' matches' : ' match') : ''}.`;
  });
</script>

<div class="hostpicker" data-transient>
  {#if !onPick && chosen.length}
    <div class="chosen">
      <div class="row">
        <span class="small strong" role="status">{chosen.length === 1 ? '1 host' : `${chosen.length} hosts`} chosen{full ? `, the most there can be` : ''}</span>
        <Button variant="ghost" onclick={() => (chosen = [])}>Remove all</Button>
      </div>
      <ul class="chips" aria-label="Chosen hosts">
        {#each chosen as c (c.id)}
          <li>
            <span class="mono-small">{c.name || c.id}</span>
            {#if c.name}<EnvironmentTag environment={c.environment} />{/if}
            <button type="button" aria-label="Remove {c.name || c.id}" title="Remove" onclick={() => remove(c.id)}><X size={16} aria-hidden="true" /></button>
          </li>
        {/each}
      </ul>
    </div>
  {/if}
  <div class="lr-field">
    <label class="lr-field__label" for="{uid}-find">{label}</label>
    <input
      id="{uid}-find"
      class="lr-input"
      type="search"
      role="combobox"
      placeholder="Name, address, tag or folder"
      aria-expanded="true"
      aria-controls="{uid}-list"
      aria-autocomplete="list"
      aria-activedescendant={list.length ? optionId(active) : undefined}
      autocomplete="off"
      spellcheck="false"
      maxlength={maxQuery}
      bind:value={text}
      onkeydown={keydown}
    />
  </div>
  <div class="row">
    <span class="small muted" role="status">{status}</span>
    {#if free.length > 0 && fresh}
      <Button variant="ghost" disabled={full} onclick={takeAll}>Select all shown ({free.length})</Button>
    {/if}
  </div>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if list.length}
    <ul id="{uid}-list" class="list" role="listbox" aria-label="Hosts" aria-multiselectable={!onPick} class:old={!fresh}>
      {#each list as h, i (h.id)}
        {@const why = unfit(h)}
        {@const on = ids.has(h.id)}
        <!-- Reached from the search field (aria-activedescendant); a click takes one. -->
        <!-- svelte-ignore a11y_click_events_have_key_events -->
        <li
          id={optionId(i)}
          role="option"
          tabindex="-1"
          aria-selected={onPick ? i === active : on}
          aria-disabled={!!why || (full && !on)}
          class:active={i === active}
          onmousedown={(e) => e.preventDefault()}
          onclick={() => ((active = i), take(h))}
        >
          {#if !onPick}<span class="tick" class:on aria-hidden="true">{#if on}<Check size={16} />{/if}</span>{/if}
          <HostIcon icon={h.icon} detected={h.detectedIcon} />
          <span class="mono-small name">{clean(h.name, 128)}</span>
          <EnvironmentTag environment={h.environment} />
          <span class="mono-small muted">{addressOf(h, q)}</span>
          <span class="small muted path">{why || where(h)}</span>
        </li>
      {/each}
    </ul>
    {#if next}<div><Button disabled={loading} onclick={() => void load(shownFor, next)}>Show more</Button></div>{/if}
  {/if}
</div>

<style>
  .hostpicker {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    align-self: stretch;
    min-width: 0;
  }

  .hostpicker p {
    margin: 0;
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-1) var(--space-3);
    min-height: 36px;
  }

  .chosen {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding: var(--space-2) var(--space-3);
    background: var(--bg-200);
    border-radius: var(--radius-md);
  }

  .chips {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
    max-height: 8rem;
    margin: 0;
    padding: 0;
    overflow: auto;
    list-style: none;
  }

  .chips li {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
    max-width: 100%;
    padding: var(--space-1) var(--space-1) var(--space-1) var(--space-2);
    background: var(--bg-000);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-sm);
    overflow-wrap: anywhere;
  }

  .chips button {
    display: inline-flex;
    padding: var(--space-1);
    border: 0;
    border-radius: var(--radius-sm);
    background: none;
    color: var(--ink-200);
    cursor: pointer;
  }

  .chips button:hover {
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .chips button:focus-visible {
    outline: 2px solid var(--focus);
  }

  .list {
    max-height: 18rem;
    margin: 0;
    padding: 0;
    overflow: auto;
    border: 1px solid var(--border-100);
    border-radius: var(--radius-md);
    list-style: none;
  }

  .list.old {
    opacity: 0.6;
  }

  .list li {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-1) var(--space-2);
    min-height: 36px;
    padding: var(--space-1) var(--space-3);
    cursor: pointer;
  }

  .list li:hover {
    background: var(--bg-200);
  }

  /* The marked host, while the keyboard is in the search field. */
  .hostpicker:focus-within .list li.active {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .list li[aria-selected='true'] {
    background: var(--accent-subtle);
  }

  .list li[aria-disabled='true'] {
    cursor: default;
  }

  .tick {
    display: inline-flex;
    flex: none;
    width: 16px;
    height: 16px;
    border: 1px solid var(--border-200);
    border-radius: var(--radius-sm);
    color: var(--on-accent);
  }

  .tick.on {
    background: var(--accent);
    border-color: var(--accent);
  }

  .name {
    overflow-wrap: anywhere;
  }

  .path {
    margin-left: auto;
    text-align: right;
    overflow-wrap: anywhere;
  }

  .strong {
    font-weight: 600;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
