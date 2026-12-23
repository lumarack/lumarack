<!--
  Edit several hosts at once (R0.10): pick one change, see what the server
  says it would meet host by host, then apply it. Nothing changes before the
  preview, deleting prod hosts needs "prod" typed, and the server checks and
  audits every host as for a single change.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { environments } from '../settings/store.svelte';
  import type { Environment } from '../types';
  import { bulkHosts, listProfileNames, type BulkAction, type BulkHost, type BulkRequest, type ProfileName } from './api';
  import { linesOf } from './detail';

  interface Props {
    workspace: { id: string; role: string };
    /** The chosen hosts, 1 to 500. */
    ids: string[];
    /** The folders to move to, each with its path of names. */
    folders: { id: string; path: string[] }[];
    /** Called once the server has applied the change. */
    onApplied: (action: BulkAction, results: BulkHost[]) => void;
    onClose: () => void;
  }

  let { workspace, ids, folders, onApplied, onClose }: Props = $props();

  const api = getApi();
  const uid = $props.id();
  const isAdmin = $derived(workspace.role === 'admin');

  let action = $state<BulkAction>('move');
  let folderId = $state('');
  let addTags = $state('');
  let removeTags = $state('');
  let environment = $state('');
  let profile = $state('');
  let confirmText = $state('');
  let phase = $state<'form' | 'preview' | 'done'>('form');
  let hosts = $state.raw<BulkHost[]>([]);
  let error = $state('');
  let busy = $state(false);
  let needsProd = $state(false);
  let profiles = $state<ProfileName[] | null>(null);
  let profilesError = $state('');

  $effect(() => {
    if (!isAdmin) return;
    void listProfileNames(api, workspace.id).then((res) => {
      if (res.ok) profiles = res.data;
      else profilesError = errorText(res);
    });
  });

  const kind = $derived(action === 'bmcProfile' ? 'bmc' : 'ssh');
  const count = (n: number) => `${n} ${n === 1 ? 'host' : 'hosts'}`;
  const able = $derived(hosts.filter((h) => !h.error).length);
  const failed = $derived(hosts.filter((h) => h.error));
  const verb = $derived(action === 'delete' ? 'Delete' : action === 'move' ? 'Move' : 'Change');

  function request(): BulkRequest | null {
    const r: BulkRequest = { hosts: ids, action };
    if (action === 'move') r.folderId = folderId || null;
    if (action === 'environment') r.value = environment;
    if (action === 'sshProfile' || action === 'bmcProfile') r.value = profile;
    if (action === 'tags') {
      r.addTags = linesOf(addTags);
      r.removeTags = linesOf(removeTags);
      if (r.addTags.length + r.removeTags.length === 0) return null;
    }
    return r;
  }

  async function preview(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    const r = request();
    if (!r) {
      error = 'Enter at least one tag to add or remove.';
      return;
    }
    error = '';
    if (await read(r)) phase = 'preview';
  }

  /** Reads what the change would meet; the word typed for an earlier list no longer counts. */
  async function read(r: BulkRequest): Promise<boolean> {
    busy = true;
    const res = await bulkHosts(api, workspace.id, 'preview', r);
    busy = false;
    if (!res.ok) {
      error = errorText(res);
      return false;
    }
    hosts = res.data;
    confirmText = '';
    needsProd = action === 'delete' && res.data.some((h) => !h.error && h.environment === 'prod');
    return true;
  }

  async function apply(event: SubmitEvent) {
    event.preventDefault();
    const r = request();
    if (busy || !r || able === 0 || (needsProd && confirmText !== 'prod')) return;
    error = '';
    // Only what the list offered is deleted, and the word covers the hosts it
    // showed as prod: one that could not be read may be either.
    const left = action === 'delete' ? hosts.filter((h) => h.error) : [];
    if (left.length > 0) r.hosts = hosts.filter((h) => !h.error).map((h) => h.id);
    const shown = hosts.filter((h) => !h.error && h.environment === 'prod').map((h) => h.id);
    busy = true;
    const res = await bulkHosts(api, workspace.id, 'apply', needsProd ? { ...r, confirm: confirmText, prod: shown } : r);
    busy = false;
    if (!res.ok) {
      // A host became prod since the preview: show the list again, and ask for the word.
      if (action === 'delete' && res.status === 409 && (await read(r))) needsProd = true;
      error = errorText(res);
      return;
    }
    hosts = [...res.data, ...left];
    phase = 'done';
    onApplied(action, res.data);
  }

  function close() {
    if (!busy) onClose();
  }
</script>

{#snippet list(items: BulkHost[])}
  <ul class="hosts" aria-label="Hosts">
    {#each items as h (h.id)}
      <li>
        <span class="mono-small name">{h.name || h.id}</span>
        {#if h.name}<EnvironmentTag environment={(h.environment || null) as Environment | null} />{/if}
        {#if h.error}<span class="lr-field__error">{h.error}</span>{/if}
      </li>
    {/each}
  </ul>
{/snippet}

<Dialog title="Edit {count(ids.length)}" wide onClose={close}>
  {#if phase === 'form'}
    <form class="lr-dialog__form" onsubmit={preview}>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-action">Change</label>
        <select id="{uid}-action" class="lr-input" bind:value={action} onchange={() => ((profile = ''), (error = ''))}>
          <option value="move">Move to a folder</option>
          <option value="tags">Add or remove tags</option>
          <option value="environment">Set the environment</option>
          {#if isAdmin}
            <option value="sshProfile">Set the SSH credential profile</option>
            <option value="bmcProfile">Set the BMC credential profile</option>
          {/if}
          <option value="delete">Delete</option>
        </select>
      </div>
      {#if action === 'move'}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-folder">Destination</label>
          <select id="{uid}-folder" class="lr-input" bind:value={folderId}>
            <option value="">No folder (Unfiled)</option>
            {#each folders as f (f.id)}<option value={f.id}>{f.path.join(' / ')}</option>{/each}
          </select>
          <p class="lr-field__help">The hosts inherit the settings of the destination.</p>
        </div>
      {:else if action === 'tags'}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-add">Tags to add</label>
          <textarea id="{uid}-add" class="lr-input lr-input--mono" rows="3" placeholder="role:web" bind:value={addTags}></textarea>
          <p class="lr-field__help">One key:value per line.</p>
        </div>
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-remove">Tags to remove</label>
          <textarea id="{uid}-remove" class="lr-input lr-input--mono" rows="3" bind:value={removeTags}></textarea>
        </div>
      {:else if action === 'environment'}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-env">Environment</label>
          <select id="{uid}-env" class="lr-input" bind:value={environment}>
            <option value="">Inherit from the folder</option>
            {#each environments as e (e)}<option value={e}>{e}</option>{/each}
          </select>
        </div>
      {:else if action === 'sshProfile' || action === 'bmcProfile'}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-profile">{kind.toUpperCase()} credential profile</label>
          <select id="{uid}-profile" class="lr-input" bind:value={profile}>
            <option value="">{profiles ? 'Inherit from the folder' : profilesError ? 'Profiles could not be read' : 'Loading profiles…'}</option>
            {#each (profiles ?? []).filter((p) => p.kind === kind) as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
          </select>
        </div>
      {/if}
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={close} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy || ((action === 'sshProfile' || action === 'bmcProfile') && !profiles)}>Preview</Button>
      </div>
    </form>
  {:else if phase === 'preview'}
    <form class="lr-dialog__form" onsubmit={apply}>
      <p class="lr-dialog__body" role="status">
        {able} of {count(hosts.length)} can be {action === 'delete' ? 'deleted' : 'changed'}. Nothing has changed yet.
        {#if action === 'delete'}Deleting cannot be undone.{/if}
      </p>
      {@render list(hosts)}
      {#if needsProd}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-prod">Type prod to delete prod hosts</label>
          <input id="{uid}-prod" class="lr-input lr-input--mono" autocomplete="off" spellcheck="false" bind:value={confirmText} />
        </div>
      {/if}
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={() => ((phase = 'form'), (error = ''))} disabled={busy}>Back</Button>
        <Button
          type="submit"
          variant={action === 'delete' ? 'danger' : 'primary'}
          disabled={busy || able === 0 || (needsProd && confirmText !== 'prod')}
        >
          {verb} {count(able)}
        </Button>
      </div>
    </form>
  {:else}
    <div class="lr-dialog__form">
      <p class="lr-dialog__body" role="status">
        {count(hosts.length - failed.length)} {action === 'delete' ? 'deleted' : 'changed'}{failed.length ? `, ${failed.length} left as they were:` : '.'}
      </p>
      {#if failed.length}{@render list(failed)}{/if}
      <div class="lr-dialog__actions">
        <Button variant="primary" onclick={close}>Done</Button>
      </div>
    </div>
  {/if}
</Dialog>

<style>
  .hosts {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    max-height: 40vh;
    overflow: auto;
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .hosts li {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }

  .name {
    overflow-wrap: anywhere;
  }

  .lr-field__help,
  .lr-field__error {
    margin: 0;
  }
</style>
