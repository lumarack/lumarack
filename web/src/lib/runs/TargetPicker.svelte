<!--
  Picks a run's targets (T9.3c): hosts chosen one by one, a folder's
  subtree, a smart folder or a tag. It only names them; the server
  resolves the hosts inside the workspace at preview and again at the run.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Input from '../components/Input.svelte';
  import { clean } from '../redfish/api';
  import { folderPaths, pickedOf, type PickedHost } from '../hosts/find';
  import HostPicker from '../hosts/HostPicker.svelte';
  import { getHost, listFolders, listSmartFolders, type SmartFolder } from '../workspace/api';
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

  // svelte-ignore state_referenced_locally
  let mode = $state<Mode>(initial.mode);
  // svelte-ignore state_referenced_locally
  let picked = $state<PickedHost[]>((initial.hostIds ?? []).slice(0, maxHosts).map((id) => ({ id, name: '', environment: null })));
  // svelte-ignore state_referenced_locally
  let folder = $state(initial.folder ?? '');
  // svelte-ignore state_referenced_locally
  let smart = $state(initial.smart ?? '');
  let tag = $state('');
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

  async function load() {
    const [f, s] = await Promise.all([listFolders(api, workspace), listSmartFolders(api, workspace)]);
    if (f.ok) folders = [...folderPaths(f.data)].map(([id, path]) => ({ id, path })).sort((a, b) => a.path.localeCompare(b.path));
    if (s.ok) smarts = s.data.filter((x) => !x.corrupt);
    loadError = !f.ok ? errorText(f) : !s.ok ? errorText(s) : '';
    // Names for the hosts the page was opened with; the preview names them anyway.
    for (const p of picked.slice(0, maxNamed)) {
      if (p.name) continue;
      const res = await getHost(api, workspace, p.id);
      if (res.ok) picked = picked.map((x) => (x.id === p.id ? pickedOf(res.data.host) : x));
    }
  }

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
    <HostPicker {workspace} bind:chosen={picked} max={maxHosts} />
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
</style>
