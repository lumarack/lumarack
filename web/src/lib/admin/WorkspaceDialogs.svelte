<!--
  Rename and delete of one workspace (R0.14, T182). Delete first reads what
  the workspace holds: with something that must be moved or removed there is
  no delete button; otherwise what goes with it is listed and the exact name
  has to be typed.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import {
    deleteWorkspace,
    describeItem,
    renameWorkspace,
    workspaceContents,
    type AdminWorkspace,
    type WorkspaceContents,
  } from './workspaces-api';

  interface Props {
    action: 'rename' | 'delete';
    workspace: AdminWorkspace;
    /** Whether no other workspace exists. */
    last: boolean;
    /** The desktop app has one user and no members to speak of. */
    desktop: boolean;
    onClose: () => void;
    onRenamed: (to: AdminWorkspace) => void;
    onDeleted: () => void;
  }

  let { action, workspace, last, desktop, onClose, onRenamed, onDeleted }: Props = $props();

  const api = getApi();
  // The dialog is made anew for each workspace and action.
  // svelte-ignore state_referenced_locally
  let name = $state(action === 'rename' ? workspace.name : '');
  let contents = $state<WorkspaceContents | null>(null);
  let error = $state('');
  let busy = $state(false);

  const lost = $derived((contents?.lost ?? []).filter((i) => !(desktop && i.kind === 'members')));

  async function read() {
    contents = null;
    const res = await workspaceContents(api, workspace.id);
    if (res.ok) contents = res.data;
    else error = `${error} What the workspace holds could not be read. ${errorText(res)}`.trim();
  }

  async function rename(event: SubmitEvent) {
    event.preventDefault();
    const wanted = name.trim();
    if (busy || !wanted || wanted === workspace.name) return;
    busy = true;
    error = '';
    const res = await renameWorkspace(api, workspace.id, wanted);
    busy = false;
    if (res.ok) onRenamed(res.data);
    else error = errorText(res);
  }

  async function remove(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !contents || name !== workspace.name) return;
    busy = true;
    error = '';
    const res = await deleteWorkspace(api, workspace.id, name, contents.lost);
    if (res.ok) {
      onDeleted();
      return;
    }
    error = errorText(res);
    // Something was added since the list was read.
    if (res.status === 409) {
      name = '';
      await read();
    }
    busy = false;
  }

  // svelte-ignore state_referenced_locally
  if (action === 'delete') void read();
</script>

{#if action === 'rename'}
  <Dialog title="Rename {workspace.name}" {onClose}>
    <form class="lr-dialog__form" onsubmit={rename}>
      <Input label="Workspace name" name="rename" autocomplete="off" maxlength={128} required bind:value={name} />
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={onClose}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy || !name.trim() || name.trim() === workspace.name}>Rename</Button>
      </div>
    </form>
  </Dialog>
{:else}
  <Dialog title="Delete {workspace.name}?" {onClose}>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    {#if !contents}
      {#if !error}<p class="lr-dialog__body" role="status">Reading what the workspace holds…</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={onClose}>Cancel</Button>
      </div>
    {:else if contents.blocking.length > 0}
      <p class="lr-dialog__body">This workspace cannot be deleted yet. First move or remove:</p>
      <ul class="lr-dialog__list" aria-label="Move or remove first">
        {#each contents.blocking as item (item.kind)}
          <li>{describeItem(item)}</li>
        {/each}
      </ul>
      <div class="lr-dialog__actions">
        <Button onclick={onClose}>Close</Button>
      </div>
    {:else}
      {#if lost.length > 0}
        <p class="lr-dialog__body">Deleting the workspace also removes:</p>
        <ul class="lr-dialog__list" aria-label="Removed with the workspace">
          {#each lost as item (item.kind)}
            <li>{describeItem(item)}</li>
          {/each}
        </ul>
      {/if}
      <p class="lr-dialog__body">This cannot be undone. The audit log keeps its entries.</p>
      {#if last}
        <p class="lr-dialog__body">
          {#if desktop}
            This is your only workspace. You have none until you create one, or start Lumarack again, which makes an empty one named Local.
          {:else}
            This is the only workspace. Until an instance admin creates one, nobody can add hosts or credentials.
          {/if}
        </p>
      {/if}
      <form class="lr-dialog__form" onsubmit={remove}>
        <div data-transient>
          <Input label="Type {workspace.name} to confirm" name="confirm" autocomplete="off" spellcheck="false" bind:value={name} />
        </div>
        <div class="lr-dialog__actions">
          <Button onclick={onClose}>Cancel</Button>
          <Button type="submit" variant="danger" disabled={busy || name !== workspace.name}>Delete workspace</Button>
        </div>
      </form>
    {/if}
  </Dialog>
{/if}
