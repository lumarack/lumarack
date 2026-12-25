<!--
  Picks a run's targets (T9.3c): hosts chosen one by one, a folder's
  subtree, a smart folder or a tag. It only names them; the server
  resolves the hosts inside the workspace at preview and again at the run.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import { clean } from '../redfish/api';
  import type { Environment } from '../types';
  import { getHost, listFolders, listSmartFolders, searchHosts, type Folder, type SmartFolder } from '../workspace/api';
  import { maxHosts, type Targets } from './api';

  export type Mode = 'hosts' | 'folder' | 'smart' | 'tag';
  export interface Initial {
    mode: Mode;
    hostIds?: string[];
    folder?: string;
    smart?: string;
  }

  interface Props {
    workspace: string;
    initial: Initial;
    /** The targets as picked, or null while the pick is incomplete. */
    value: Targets | null;
    /** The ways to pick that are offered; all of them when left out. */
    modes?: Mode[];
  }

  let { workspace, initial, value = $bindable(), modes }: Props = $props();

  const api = getApi();
  const modeText: Record<Mode, string> = { hosts: 'Hosts', folder: 'Folder', smart: 'Smart folder', tag: 'Tag' };
  /** Host names fetched for hosts the page was opened with, at most this many. */
  const maxNamed = 50;

  interface Picked {
    id: string;
    name: string;
    environment: Environment | null;
  }

  // svelte-ignore state_referenced_locally
  let mode = $state<Mode>(initial.mode);
  // svelte-ignore state_referenced_locally
  let picked = $state<Picked[]>((initial.hostIds ?? []).slice(0, maxHosts).map((id) => ({ id, name: '', environment: null })));
  // svelte-ignore state_referenced_locally
  let folder = $state(initial.folder ?? '');
  // svelte-ignore state_referenced_locally
  let smart = $state(initial.smart ?? '');
  let tag = $state('');
  let search = $state('');
  let found = $state<Picked[] | null>(null);
  let searchError = $state('');
  let folders = $state<{ id: string; path: string }[]>([]);
  let smarts = $state<SmartFolder[]>([]);
  let loadError = $state('');
  const uid = $props.id();

  $effect(() => {
    if (mode === 'hosts') value = picked.length > 0 ? { hostIds: picked.map((p) => p.id) } : null;
    else if (mode === 'folder') value = folder ? { filter: { field: 'folder', op: 'under', value: folder } } : null;
    else if (mode === 'smart') value = smart ? { smartFolderId: smart } : null;
    else value = tag.trim() ? { filter: { field: 'tag', op: 'has', value: tag.trim() } } : null;
  });

  /** Folder paths such as "DC1 / Rack 4", sorted, for the folder choice. */
  function paths(list: Folder[]): { id: string; path: string }[] {
    const byId = new Map(list.map((f) => [f.id, f]));
    const pathOf = (f: Folder): string => {
      const names: string[] = [];
      const seen = new Set<string>();
      for (let at: Folder | undefined = f; at && !seen.has(at.id); at = at.parentId ? byId.get(at.parentId) : undefined) {
        seen.add(at.id);
        names.unshift(clean(at.name, 128));
      }
      return names.join(' / ');
    };
    return list.map((f) => ({ id: f.id, path: pathOf(f) })).sort((a, b) => a.path.localeCompare(b.path));
  }

  async function load() {
    const [f, s] = await Promise.all([listFolders(api, workspace), listSmartFolders(api, workspace)]);
    if (f.ok) folders = paths(f.data);
    if (s.ok) smarts = s.data.filter((x) => !x.corrupt);
    loadError = !f.ok ? errorText(f) : !s.ok ? errorText(s) : '';
    // Names for the hosts the page was opened with; the preview names them anyway.
    for (const p of picked.slice(0, maxNamed)) {
      if (p.name) continue;
      const res = await getHost(api, workspace, p.id);
      if (res.ok) picked = picked.map((x) => (x.id === p.id ? { ...x, name: clean(res.data.host.name, 128), environment: res.data.host.environment } : x));
    }
  }

  async function find(event: SubmitEvent) {
    event.preventDefault();
    const text = search.trim();
    if (!text) return;
    searchError = '';
    const res = await searchHosts(api, workspace, text);
    if (!res.ok) {
      searchError = errorText(res);
      found = null;
      return;
    }
    found = res.data.hosts.map((h) => ({ id: h.id, name: clean(h.name, 128), environment: h.environment }));
  }

  function add(h: Picked) {
    if (picked.length >= maxHosts || picked.some((p) => p.id === h.id)) return;
    picked = [...picked, h];
  }

  function addAll() {
    for (const h of found ?? []) add(h);
  }

  const remove = (id: string) => (picked = picked.filter((p) => p.id !== id));

  void load();
</script>

<fieldset class="picker">
  <legend class="label">Targets</legend>
  <div class="modes" role="radiogroup" aria-label="Pick targets by">
    {#each Object.entries(modeText).filter(([m]) => !modes || modes.includes(m as Mode)) as [m, text] (m)}
      <label class="mode"><input type="radio" name="{uid}-mode" value={m} bind:group={mode} />{text}</label>
    {/each}
  </div>
  {#if loadError}<p class="lr-field__error" role="alert">{loadError}</p>{/if}

  {#if mode === 'hosts'}
    <form class="inline" onsubmit={find}>
      <Input label="Find hosts by name" bind:value={search} autocomplete="off" spellcheck={false} />
      <Button type="submit" disabled={!search.trim()}>Find</Button>
    </form>
    {#if searchError}<p class="lr-field__error" role="alert">{searchError}</p>{/if}
    {#if found}
      {#if found.length === 0}
        <p class="small muted">No host name contains that text.</p>
      {:else}
        <ul class="list" aria-label="Found hosts">
          {#each found as h (h.id)}
            <li>
              <span class="mono-small">{h.name}</span>
              <EnvironmentTag environment={h.environment} />
              <Button variant="ghost" disabled={picked.some((p) => p.id === h.id) || picked.length >= maxHosts} onclick={() => add(h)}>Add {h.name}</Button>
            </li>
          {/each}
        </ul>
        <Button variant="ghost" onclick={addAll}>Add all found</Button>
      {/if}
    {/if}
    <p class="small">{picked.length} of at most {maxHosts} hosts chosen.</p>
    {#if picked.length > 0}
      <ul class="list" aria-label="Chosen hosts">
        {#each picked as p (p.id)}
          <li>
            <span class="mono-small">{p.name || p.id}</span>
            {#if p.name}<EnvironmentTag environment={p.environment} />{/if}
            <Button variant="ghost" onclick={() => remove(p.id)}>Remove {p.name || p.id}</Button>
          </li>
        {/each}
      </ul>
    {/if}
  {:else if mode === 'folder'}
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-folder">Folder and every folder below it</label>
      <select id="{uid}-folder" class="lr-input" bind:value={folder}>
        <option value="">Choose a folder</option>
        {#each folders as f (f.id)}<option value={f.id}>{f.path}</option>{/each}
      </select>
    </div>
  {:else if mode === 'smart'}
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-smart">Smart folder</label>
      <select id="{uid}-smart" class="lr-input" bind:value={smart}>
        <option value="">Choose a smart folder</option>
        {#each smarts as s (s.id)}<option value={s.id}>{clean(s.name, 128)}</option>{/each}
      </select>
    </div>
  {:else}
    <Input label="Tag" help="Hosts with this tag, own or inherited, such as role:web." bind:value={tag} mono autocomplete="off" spellcheck={false} />
  {/if}
</fieldset>

<style>
  .picker {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-3);
    margin: 0;
    padding: var(--space-4);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-md);
    min-width: 0;
    align-self: stretch;
  }

  .picker p {
    margin: 0;
  }

  .modes {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-4);
  }

  .mode {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
  }

  .inline {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: var(--space-3);
  }

  .list {
    margin: 0;
    padding: 0;
    list-style: none;
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    max-height: 16rem;
    overflow: auto;
    align-self: stretch;
  }

  .list li {
    display: flex;
    align-items: center;
    gap: var(--space-3);
  }

  .muted {
    color: var(--ink-200);
  }
</style>
