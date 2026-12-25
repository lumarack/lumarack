<!--
  The hosts where the server tools may ask for a sudo password (R0.16, T195).
  Off for every host until a workspace admin allows it. The password itself is
  never a setting: it is typed on the host's page and kept for five minutes.
-->
<script lang="ts">
  import { onMount } from 'svelte';
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import type { PickedHost } from '../hosts/find';
  import HostPicker from '../hosts/HostPicker.svelte';
  import { allowSudo, failureText, listSudoHosts, type SudoHost } from './api';

  let { workspace, admin }: { workspace: string; admin: boolean } = $props();
  const api = getApi();

  let allowed = $state.raw<SudoHost[] | null>(null);
  let error = $state('');
  let status = $state('');
  let busy = $state('');
  let choosing = $state(false);
  let chosen = $state<PickedHost[]>([]);
  let chooseError = $state('');

  async function load() {
    error = '';
    const res = await listSudoHosts(api, workspace);
    if (res.ok) allowed = res.data.hosts;
    else error = failureText(res);
  }

  onMount(() => {
    if (admin) void load();
  });

  async function set(id: string, name: string, allow: boolean): Promise<string> {
    if (busy) return '';
    busy = id;
    status = '';
    const res = await allowSudo(api, workspace, id, allow);
    busy = '';
    if (!res.ok) return failureText(res);
    status = allow ? `Sudo is allowed on ${name}.` : `Sudo is no longer allowed on ${name}.`;
    await load();
    return '';
  }

  function choose() {
    chosen = [];
    chooseError = '';
    choosing = true;
  }

  async function allowChosen() {
    chooseError = '';
    for (const h of [...chosen]) {
      chooseError = await set(h.id, h.name, true);
      if (chooseError) return;
      chosen = chosen.filter((c) => c.id !== h.id);
    }
    choosing = false;
  }

  const have = $derived(new Set((allowed ?? []).map((h) => h.id)));
</script>

<div class="sudo">
  <p class="small muted">
    On the hosts listed here, members with connect can type their sudo password on the host's page to do what needs root: change services, install
    updates, read protected logs. Lumarack always asks. It never stores the password, and forgets it after 5 minutes.
  </p>
  {#if !admin}
    <p class="small">Only workspace admins see and change which hosts allow it.</p>
  {:else}
    {#if error}
      <p class="lr-field__error" role="alert">{error}</p>
      <div><Button onclick={() => void load()}>Try again</Button></div>
    {/if}
    {#if allowed}
      {#if allowed.length === 0}
        <p class="small">No host allows sudo.</p>
      {:else}
        <ul aria-label="Hosts that allow sudo">
          {#each allowed as h (h.id)}
            <li>
              <span class="name">{h.name}</span>
              <Button aria-label="Remove {h.name}" disabled={busy !== ''} onclick={async () => (error = await set(h.id, h.name, false))}>Remove</Button>
            </li>
          {/each}
        </ul>
      {/if}
      <div><Button onclick={() => void choose()}>Allow hosts…</Button></div>
    {:else if !error}
      <p class="small muted" role="status">Loading…</p>
    {/if}
    <p class="small" role="status">{status}</p>
  {/if}
</div>

{#if choosing}
  <Dialog title="Allow sudo on hosts" onClose={() => !busy && (choosing = false)} dirty={chosen.length > 0} wide>
    <div class="lr-dialog__form">
      <p class="lr-dialog__body">Allow it only where the people who may connect are meant to work as root.</p>
      <HostPicker {workspace} bind:chosen unfit={(h) => (have.has(h.id) ? 'Allowed already' : '')} />
      {#if chooseError}<p class="lr-field__error" role="alert">{chooseError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={() => (choosing = false)} disabled={busy !== ''}>Cancel</Button>
        <Button variant="primary" disabled={!chosen.length || busy !== ''} onclick={() => void allowChosen()}>Allow sudo on {chosen.length === 1 ? '1 host' : `${chosen.length} hosts`}</Button>
      </div>
    </div>
  </Dialog>
{/if}

<style>
  .sudo {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  p {
    margin: 0;
  }

  .muted {
    color: var(--ink-200);
  }

  ul {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: 0;
    padding: 0;
    list-style: none;
  }

  li {
    display: flex;
    align-items: center;
    gap: var(--space-2);
  }

  .name {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }
</style>
