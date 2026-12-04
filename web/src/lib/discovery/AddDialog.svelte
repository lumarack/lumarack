<!--
  Adds the picked rows of a finished run as hosts (T5.3 item 18). The
  request names the folder, the addresses and a host name each; the server
  takes the endpoint kind, port and driver from the stored run. No
  credential and no pin come with an added host (T44, T45).
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { listFolders, type Folder } from '../workspace/api';
  import { addHosts, maxAddItems, type AddResult, type Outcome, type Row } from './api';

  interface Props {
    workspace: string;
    run: string;
    rows: Row[];
    /** Runs on close; added is true when the server answered the add. */
    onClose: (added: boolean) => void;
  }

  let { workspace, run, rows, onClose }: Props = $props();

  const api = getApi();
  const uid = $props.id();

  let folders = $state<{ id: string; label: string }[] | null>(null);
  let folder = $state('');
  let loadError = $state('');
  let error = $state('');
  let busy = $state(false);
  let results = $state<AddResult[] | null>(null);
  // The rows are fixed while the dialog is open.
  // svelte-ignore state_referenced_locally
  let names = $state<Record<string, string>>(Object.fromEntries(rows.map((r) => [r.address, r.address])));

  const outcomeText: Record<Outcome, string> = {
    added: 'Added',
    exists: 'Already in the inventory, skipped',
    name_taken: 'Name already taken, not added',
    invalid: 'Not valid, not added',
    not_in_run: 'Not in this run, not added',
    limit: 'Host limit reached, not added',
  };

  const counts = $derived.by(() => {
    const by = { bmc: 0, ssh: 0, https: 0 };
    for (const r of rows) if (r.suggest) by[r.suggest.kind]++;
    return by;
  });
  const summary = $derived.by(() => {
    const parts = [
      counts.bmc && `${counts.bmc} with a BMC endpoint`,
      counts.ssh && `${counts.ssh} with an SSH endpoint`,
      counts.https && `${counts.https} with an HTTPS endpoint`,
    ].filter(Boolean);
    return `Adds ${rows.length} ${rows.length === 1 ? 'host' : 'hosts'}: ${parts.join(', ')}.`;
  });
  const blank = $derived(rows.filter((r) => (names[r.address] ?? '').trim() === '').length);

  function pathOf(f: Folder, byId: Map<string, Folder>): string {
    const out: string[] = [];
    const seen = new Set<string>();
    for (let at: Folder | undefined = f; at && !seen.has(at.id); at = at.parentId ? byId.get(at.parentId) : undefined) {
      seen.add(at.id);
      out.unshift(at.name);
    }
    return out.join(' / ');
  }

  async function load() {
    loadError = '';
    const res = await listFolders(api, workspace);
    if (!res.ok) {
      loadError = errorText(res);
      return;
    }
    const byId = new Map(res.data.map((f) => [f.id, f]));
    folders = res.data
      .map((f) => ({ id: f.id, label: pathOf(f, byId) }))
      .sort((a, b) => a.label.localeCompare(b.label, undefined, { sensitivity: 'base' }));
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy || results || blank > 0 || rows.length === 0 || rows.length > maxAddItems) return;
    busy = true;
    error = '';
    const items = rows.map((r) => ({ address: r.address, name: names[r.address].trim() }));
    const res = await addHosts(api, workspace, run, folder, items);
    busy = false;
    if (res.ok) results = res.data;
    else error = errorText(res);
  }

  function close() {
    if (!busy) onClose(results !== null);
  }

  void load();
</script>

<Dialog title="Add discovered devices" onClose={close}>
  <form class="lr-dialog__form" onsubmit={submit}>
    {#if results}
      {@const added = results.filter((r) => r.outcome === 'added').length}
      <p class="lr-dialog__body" role="status">{added} of {results.length} added.</p>
      <ul class="outcomes">
        {#each results as r (r.address)}
          <li><span class="mono-small">{r.address}</span>: {outcomeText[r.outcome]}</li>
        {/each}
      </ul>
      {#if added > 0}
        <p class="small">Each new BMC or HTTPS endpoint shows "Certificate not confirmed" until an admin confirms it.</p>
      {/if}
      <div class="lr-dialog__actions">
        <Button variant="primary" onclick={close}>Close</Button>
      </div>
    {:else}
      <p class="lr-dialog__body">{summary}</p>
      <p class="small">
        No credential is assigned and no certificate is trusted. Each host takes its folder's settings, and no credential
        is sent to a BMC until an admin has fetched and confirmed its certificate.
      </p>
      {#if loadError}
        <p class="lr-field__error" role="alert">The folders could not be read. {loadError}</p>
        <Button onclick={load}>Try again</Button>
      {:else if !folders}
        <p class="small" role="status">Loading folders…</p>
      {:else}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-folder">Folder</label>
          <select id="{uid}-folder" class="lr-input" bind:value={folder}>
            <option value="">Unfiled (no folder)</option>
            {#each folders as f (f.id)}<option value={f.id}>{f.label}</option>{/each}
          </select>
        </div>
        <fieldset class="names">
          <legend class="lr-field__label">Host names</legend>
          {#each rows as r (r.address)}
            <div class="lr-field">
              <label class="lr-field__label mono-small" for="{uid}-name-{r.address}">Name for {r.address}</label>
              <input id="{uid}-name-{r.address}" class="lr-input" maxlength="128" bind:value={names[r.address]} />
            </div>
          {/each}
        </fieldset>
        {#if blank > 0}<p class="lr-field__error">Every host needs a name.</p>{/if}
        {#if rows.length > maxAddItems}<p class="lr-field__error">One add takes at most {maxAddItems} devices.</p>{/if}
      {/if}
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={close} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy || !folders || blank > 0 || rows.length > maxAddItems}>
          Add {rows.length} {rows.length === 1 ? 'host' : 'hosts'}
        </Button>
      </div>
    {/if}
  </form>
</Dialog>

<style>
  p,
  .outcomes {
    margin: 0;
  }

  .outcomes {
    padding-left: var(--space-6);
    max-height: 40vh;
    overflow: auto;
  }

  .names {
    border: 0;
    margin: 0;
    padding: 0;
    max-height: 40vh;
    overflow: auto;
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }
</style>
