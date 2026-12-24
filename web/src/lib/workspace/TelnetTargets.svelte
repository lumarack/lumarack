<!--
  A host's Telnet targets in the detail panel (T9.7). Shown while the
  workspace's Telnet policy is on, or when targets exist: while it is off
  they stay listed, marked off, with no Open button. Only workspace admins
  add, change and delete targets (Decision 1); members with connect open
  them. Every Open says Telnet and unencrypted. Server messages are shown
  as text.
-->
<script lang="ts">
  import Pencil from '@lucide/svelte/icons/pencil';
  import Plus from '@lucide/svelte/icons/plus';
  import SquareTerminal from '@lucide/svelte/icons/square-terminal';
  import Trash from '@lucide/svelte/icons/trash-2';
  import { untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import { pages } from '../pages';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import {
    createTelnetTarget,
    defaultTelnetPort,
    deleteTelnetTarget,
    listTelnetTargets,
    maxTelnetTargets,
    telnetAddr,
    updateTelnetTarget,
    type TelnetMode,
    type TelnetTarget,
    type Workspace,
  } from './api';

  interface Props {
    workspace: Workspace;
    hostId: string;
    hostName: string;
    /** The workspace's Telnet policy; null while unknown (not read, or refused). */
    policy: TelnetMode | null;
    /** Opens a Telnet pane on a target; only for roles with connect. */
    onOpen?: (target: TelnetTarget) => void;
    /** The host's targets, each time they load or change. */
    onTargets?: (hostId: string, targets: TelnetTarget[]) => void;
  }

  let { workspace, hostId, hostName, policy, onOpen, onTargets }: Props = $props();

  type Open = { kind: 'edit'; target: TelnetTarget | null } | { kind: 'delete'; target: TelnetTarget };

  const api = getApi();
  const isAdmin = $derived(workspace.role === 'admin');
  const on = $derived(policy === 'on');

  let targets = $state<TelnetTarget[] | null>(null);
  let loadError = $state('');
  let open = $state<Open | null>(null);
  let busy = $state(false);
  let formError = $state('');
  let address = $state('');
  let port = $state('');

  const offText = 'Telnet is off in this workspace. Workspace admins turn it on in Workspace settings.';
  const addReason = $derived(
    !on ? offText : (targets?.length ?? 0) >= maxTelnetTargets ? `A host has at most ${maxTelnetTargets} Telnet targets.` : '',
  );

  async function load() {
    loadError = '';
    const res = await listTelnetTargets(api, workspace.id, hostId);
    if (res.ok) targets = res.data;
    else loadError = errorText(res);
  }

  $effect(() => {
    if (targets) onTargets?.(hostId, targets);
  });

  function begin(o: Open) {
    formError = '';
    open = o;
    if (o.kind === 'edit') {
      address = o.target?.address ?? '';
      port = o.target ? String(o.target.port) : '';
    }
  }

  function close() {
    if (!busy) open = null;
  }

  async function run(write: () => Promise<string>) {
    if (busy) return;
    busy = true;
    formError = '';
    const err = await write();
    busy = false;
    if (err) formError = err;
    else open = null;
  }

  function save(event: SubmitEvent) {
    event.preventDefault();
    const cur = open?.kind === 'edit' ? open.target : null;
    const p = port.trim();
    if (p !== '' && !/^\d{1,5}$/.test(p)) {
      formError = 'The port must be a whole number between 1 and 65535.';
      return;
    }
    const input = { address: address.trim(), port: p === '' ? null : Number(p) };
    void run(async () => {
      const res = cur
        ? await updateTelnetTarget(api, workspace.id, hostId, cur.id, { address: input.address, port: input.port ?? defaultTelnetPort })
        : await createTelnetTarget(api, workspace.id, hostId, input);
      if (!res.ok) return errorText(res);
      const list = targets ?? [];
      targets = cur ? list.map((t) => (t.id === cur.id ? res.data : t)) : [...list, res.data];
      return '';
    });
  }

  function remove(event: SubmitEvent, t: TelnetTarget) {
    event.preventDefault();
    void run(async () => {
      const res = await deleteTelnetTarget(api, workspace.id, hostId, t.id);
      if (!res.ok) return errorText(res);
      targets = (targets ?? []).filter((x) => x.id !== t.id);
      return '';
    });
  }

  untrack(() => void load());
</script>

{#if on || (targets && targets.length > 0)}
  <section class="section" aria-labelledby="detail-telnet">
    <div class="section-head">
      <h3 id="detail-telnet" class="label section-title">Telnet targets</h3>
      {#if isAdmin}
        <Button
          variant="ghost"
          aria-label="Add Telnet target"
          title="Add Telnet target"
          disabled={addReason !== ''}
          disabledReason={addReason || undefined}
          onclick={() => begin({ kind: 'edit', target: null })}
        >
          {#snippet icon()}<Plus />{/snippet}
        </Button>
      {/if}
    </div>
    {#if !on}
      <p class="small muted">
        Telnet is off in this workspace. Workspace admins turn it on in
        <a href="{pages.workspaceSettings.href}?{new URLSearchParams({ w: workspace.id })}#telnet">Workspace settings</a>.
      </p>
    {:else}
      <p class="small muted">Telnet is unencrypted. You type the device's login yourself; Lumarack never sends a stored credential.</p>
    {/if}
    {#if loadError}
      <p class="lr-field__error" role="alert">{loadError}</p>
      <Button onclick={load}>Try again</Button>
    {:else if !targets}
      <p class="small muted" role="status">Loading Telnet targets…</p>
    {:else if targets.length === 0}
      <p class="small muted">No Telnet targets yet.</p>
    {:else}
      <ul class="list">
        {#each targets as t (t.id)}
          <li class="target">
            <div class="target-main">
              <span class="mono-small value">{telnetAddr(t)}</span>
              {#if !on}
                <span><Badge status="unknown" label="Telnet is off" /></span>
              {:else if onOpen}
                <span>
                  <Button aria-label="Open Telnet (unencrypted) on {telnetAddr(t)}" onclick={() => onOpen(t)}>
                    {#snippet icon()}<SquareTerminal />{/snippet}Open Telnet
                  </Button>
                </span>
              {/if}
            </div>
            {#if isAdmin}
              {#if on}
                <Button variant="ghost" aria-label="Edit Telnet target {telnetAddr(t)}" title="Edit" onclick={() => begin({ kind: 'edit', target: t })}>
                  {#snippet icon()}<Pencil />{/snippet}
                </Button>
              {/if}
              <Button variant="ghost" aria-label="Delete Telnet target {telnetAddr(t)}" title="Delete" onclick={() => begin({ kind: 'delete', target: t })}>
                {#snippet icon()}<Trash />{/snippet}
              </Button>
            {/if}
          </li>
        {/each}
      </ul>
    {/if}
  </section>
{/if}

{#if open?.kind === 'edit'}
  {@const cur = open.target}
  <Dialog title={cur ? `Edit Telnet target ${telnetAddr(cur)} of ${hostName}` : `Add a Telnet target to ${hostName}`} onClose={close}>
    <form class="lr-dialog__form" onsubmit={save}>
      <p class="lr-dialog__body">
        Telnet is unencrypted and has no device identity. Members with connect can open this target from the Lumarack
        server's network, or through the host's jump host.
      </p>
      <Input label="Address" mono required autocomplete="off" spellcheck={false} bind:value={address} help="An IP address or DNS name." />
      <Input label="Port" mono inputmode="numeric" autocomplete="off" bind:value={port} help="Empty for {defaultTelnetPort}." />
      {#if formError}<p class="lr-field__error" role="alert">{formError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={close} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy}>{cur ? 'Save Telnet target' : 'Add Telnet target'}</Button>
      </div>
    </form>
  </Dialog>
{:else if open?.kind === 'delete'}
  {@const t = open.target}
  <Dialog title="Delete the Telnet target {telnetAddr(t)}?" onClose={close}>
    <form class="lr-dialog__form" onsubmit={(ev) => remove(ev, t)}>
      <p class="lr-dialog__body">Open Telnet terminals on it end. This cannot be undone.</p>
      {#if formError}<p class="lr-field__error" role="alert">{formError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={close} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="danger" disabled={busy}>Delete Telnet target</Button>
      </div>
    </form>
  </Dialog>
{/if}

<style>
  .section {
    margin-top: var(--space-6);
  }

  .section-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: var(--space-2);
    margin-bottom: var(--space-2);
  }

  .section-title {
    margin: 0;
    color: var(--ink-200);
  }

  .muted {
    margin: 0 0 var(--space-2);
    color: var(--ink-200);
  }

  .list {
    list-style: none;
    margin: 0 0 var(--space-2);
    padding: 0;
  }

  .value {
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }

  .target {
    display: flex;
    align-items: flex-start;
    gap: var(--space-1);
    padding: var(--space-2) 0;
    border-bottom: 1px solid var(--border-100);
  }

  .target-main {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    flex: 1;
    min-width: 0;
  }
</style>
