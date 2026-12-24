<!--
  The hosts where the server tools may ask for a sudo password (R0.16, T195).
  Off for every host until a workspace admin allows it. The password itself is
  never a setting: it is typed on the host's page and kept for five minutes.
-->
<script lang="ts">
  import { onMount } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import type { Environment } from '../types';
  import { fleetLimit, listFolders, listHosts, subtreeHosts, type Host } from '../workspace/api';
  import { allowSudo, failureText, listSudoHosts, type SudoHost } from './api';

  let { workspace, admin }: { workspace: string; admin: boolean } = $props();
  const api = getApi();

  let allowed = $state.raw<SudoHost[] | null>(null);
  let error = $state('');
  let status = $state('');
  let busy = $state('');
  let choosing = $state(false);
  let hosts = $state.raw<Host[] | null>(null);
  let complete = $state(true);
  let query = $state('');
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

  async function choose() {
    choosing = true;
    query = chooseError = '';
    hosts = null;
    complete = true;
    const folders = await listFolders(api, workspace);
    if (!folders.ok) {
      chooseError = errorText(folders);
      return;
    }
    const roots = folders.data.filter((f) => f.parentId === null);
    const pages = await Promise.all([listHosts(api, workspace, { unfiled: true }, null), ...roots.map((f) => subtreeHosts(api, workspace, f.id))]);
    const out = new Map<string, Host>();
    for (const page of pages) {
      if (!page.ok) {
        complete = false;
        continue;
      }
      if (page.data.next !== null || page.data.hosts.length >= fleetLimit) complete = false;
      for (const h of page.data.hosts) out.set(h.id, h);
    }
    hosts = [...out.values()].sort((a, b) => a.name.localeCompare(b.name));
  }

  const shown = $derived.by(() => {
    const q = query.trim().toLocaleLowerCase();
    const have = new Set((allowed ?? []).map((h) => h.id));
    return (hosts ?? []).filter((h) => !have.has(h.id) && (!q || h.name.toLocaleLowerCase().includes(q))).slice(0, 100);
  });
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
      <div><Button onclick={() => void choose()}>Allow a host…</Button></div>
    {:else if !error}
      <p class="small muted" role="status">Loading…</p>
    {/if}
    <p class="small" role="status">{status}</p>
  {/if}
</div>

{#if choosing}
  <Dialog title="Allow sudo on a host" onClose={() => (choosing = false)} dirty={false}>
    <div class="lr-dialog__form">
      <p class="lr-dialog__body">Allow it only where the people who may connect are meant to work as root.</p>
      <Input label="Search hosts" type="search" bind:value={query} maxlength={64} />
      {#if chooseError}<p class="lr-field__error" role="alert">{chooseError}</p>{/if}
      {#if !hosts}
        {#if !chooseError}<p class="small" role="status">Loading hosts…</p>{/if}
      {:else}
        {#if !complete}<p class="small">Not every host is listed here. The host's own page can allow it, too.</p>{/if}
        <ul class="choose" aria-label="Hosts">
          {#each shown as h (h.id)}
            <li>
              <span class="name">{h.name}</span>
              <EnvironmentTag environment={(h.environment as Environment | null) ?? null} />
              <Button aria-label="Allow sudo on {h.name}" disabled={busy !== ''} onclick={async () => (chooseError = await set(h.id, h.name, true))}>Allow</Button>
            </li>
          {:else}
            <li class="small">No host matches.</li>
          {/each}
        </ul>
      {/if}
      <div class="lr-dialog__actions"><Button onclick={() => (choosing = false)}>Done</Button></div>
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

  .choose {
    max-height: 20rem;
    overflow-y: auto;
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
