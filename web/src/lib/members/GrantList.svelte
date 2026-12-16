<!--
  A folder-scoped member's grants (T10.1c): each folder with its role and,
  for operators, the "Run commands" tick; change or remove each, and add a
  grant for a folder the member does not hold yet. The server decides.
-->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import type { FolderPath, Grant, GrantRole } from './api';

  let {
    username,
    grants,
    folders,
    disabled,
    onset,
    onremove,
  }: {
    username: string;
    grants: Grant[];
    folders: FolderPath[];
    disabled: boolean;
    onset: (folderId: string, role: GrantRole, fleet: boolean) => Promise<boolean>;
    onremove: (folderId: string) => void;
  } = $props();

  const pathOf = (id: string) => folders.find((f) => f.id === id)?.path ?? 'A folder you cannot see';
  const free = $derived(folders.filter((f) => !grants.some((g) => g.folderId === f.id)));
  let folder = $state('');
  let role = $state<GrantRole>('viewer');
  let fleet = $state(false);

  async function add(event: SubmitEvent) {
    event.preventDefault();
    if (folder && (await onset(folder, role, fleet))) [folder, role, fleet] = ['', 'viewer', false];
  }
</script>

<div class="grants">
  {#if grants.length === 0}
    <p class="small muted">No folder grants yet.</p>
  {:else}
    <ul>
      {#each grants as g (g.folderId)}
        <li>
          <span class="path">{pathOf(g.folderId)}</span>
          <select class="lr-input" aria-label="Role of {username} in {pathOf(g.folderId)}" value={g.role} {disabled} onchange={(e) => onset(g.folderId, (e.currentTarget as HTMLSelectElement).value as GrantRole, g.fleet)}>
            <option value="viewer">Viewer</option>
            <option value="operator">Operator</option>
          </select>
          {#if g.role === 'operator'}
            <label class="check">
              <input type="checkbox" checked={g.fleet} {disabled} onchange={(e) => onset(g.folderId, 'operator', (e.currentTarget as HTMLInputElement).checked)} />
              Run commands<span class="lr-visually-hidden"> for {username} in {pathOf(g.folderId)}</span>
            </label>
          {/if}
          <Button variant="ghost" {disabled} onclick={() => onremove(g.folderId)}>Remove grant for {pathOf(g.folderId)}</Button>
        </li>
      {/each}
    </ul>
  {/if}
  <form class="add" onsubmit={add}>
    <div class="lr-field">
      <label class="lr-field__label" for="grant-folder-{username}">Folder for {username}</label>
      <select id="grant-folder-{username}" class="lr-input" bind:value={folder} {disabled}>
        <option value="">Choose a folder</option>
        {#each free as f (f.id)}<option value={f.id}>{f.path}</option>{/each}
      </select>
    </div>
    <div class="lr-field">
      <label class="lr-field__label" for="grant-role-{username}">Grant role</label>
      <select id="grant-role-{username}" class="lr-input" bind:value={role} {disabled}>
        <option value="viewer">Viewer</option>
        <option value="operator">Operator</option>
      </select>
    </div>
    {#if role === 'operator'}
      <label class="check"><input type="checkbox" bind:checked={fleet} {disabled} /> Run commands</label>
    {/if}
    <Button type="submit" disabled={disabled || !folder}>Add grant</Button>
  </form>
</div>

<style>
  .grants {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  .grants p {
    margin: 0;
    color: var(--ink-200);
  }

  ul {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    list-style: none;
  }

  li,
  .add {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: var(--space-3);
  }

  li {
    align-items: center;
  }

  .path {
    min-width: 12rem;
    color: var(--ink-100);
  }

  .check {
    display: inline-flex;
    align-items: center;
    gap: var(--space-2);
  }
</style>
