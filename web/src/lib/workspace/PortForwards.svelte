<!--
  An SSH endpoint's local port forwards, desktop only (T8.D2): 127.0.0.1 on
  this computer to a destination as the SSH host sees it, like ssh -L. Any
  program run by this Windows user, the browser and its pages included,
  can use an open forward; other users of the computer cannot. The server checks connect, the seal and the pins,
  bounds and audits every forward, and ends them all at Lock.
-->
<script lang="ts">
  import ArrowRightLeft from '@lucide/svelte/icons/arrow-right-left';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import type { Environment } from '../types';
  import { listForwards, openForward, stopForward, type PortForward, type Workspace } from './api';

  interface Props {
    workspace: Workspace;
    hostId: string;
    hostName: string;
    endpointId: string;
    environment: Environment | null;
  }

  let { workspace, hostId, hostName, endpointId, environment }: Props = $props();

  const api = getApi();
  const uid = $props.id();

  let forwards = $state<PortForward[]>([]);
  let formOpen = $state(false);
  let localPort = $state('');
  let remoteHost = $state('localhost');
  let remotePort = $state('');
  let busy = $state(false);
  let error = $state('');
  let message = $state('');

  const mine = $derived(forwards.filter((f) => f.endpointId === endpointId));

  async function load() {
    const res = await listForwards(api, workspace.id);
    if (res.ok) forwards = res.data;
  }

  /** A whole number in [min, max], or null. */
  function port(v: string, min: number): number | null {
    if (!/^\d{1,5}$/.test(v.trim())) return null;
    const n = Number(v.trim());
    return n >= min && n <= 65535 ? n : null;
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    error = '';
    message = '';
    const local = localPort.trim() === '' ? 0 : port(localPort, 1024);
    const remote = port(remotePort, 1);
    const host = remoteHost.trim().toLowerCase();
    if (local === null) {
      error = 'Choose a local port from 1024 to 65535, or leave it empty for any free port.';
      return;
    }
    if (remote === null || host === '') {
      error = 'Give the destination host and a port from 1 to 65535.';
      return;
    }
    busy = true;
    const res = await openForward(api, workspace.id, hostId, endpointId, { localPort: local, remoteHost: host, remotePort: remote });
    busy = false;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    formOpen = false;
    localPort = '';
    remotePort = '';
    message = `Forwarding 127.0.0.1:${res.data.localPort} to ${res.data.remoteHost}:${res.data.remotePort}.`;
    await load();
  }

  async function stop(f: PortForward) {
    error = '';
    message = '';
    const res = await stopForward(api, workspace.id, f.id);
    // 404: it ended meanwhile, which is what was asked.
    if (!res.ok && res.status !== 404) {
      error = errorText(res);
      return;
    }
    message = `Stopped forwarding 127.0.0.1:${f.localPort}.`;
    await load();
  }

  void load();
</script>

<div class="forwards" aria-labelledby="{uid}-title" role="group">
  <div class="head">
    <span id="{uid}-title" class="small label">Port forwards</span>
    {#if !formOpen}
      <span>
        <Button aria-label="Add a port forward through {hostName}" onclick={() => ((formOpen = true), (error = ''), (message = ''))}>
          {#snippet icon()}<ArrowRightLeft />{/snippet}Forward a port
        </Button>
      </span>
    {/if}
  </div>
  {#if mine.length > 0}
    <ul class="list">
      {#each mine as f (f.id)}
        <li class="row">
          <span class="mono-small value">127.0.0.1:{f.localPort} → {f.remoteHost}:{f.remotePort}</span>
          <span class="small muted">{f.connections} {f.connections === 1 ? 'connection' : 'connections'}</span>
          <span><Button aria-label="Stop forwarding 127.0.0.1:{f.localPort}" onclick={() => stop(f)}>Stop</Button></span>
        </li>
      {/each}
    </ul>
  {/if}
  {#if formOpen}
    <form class="form" onsubmit={submit}>
      <p class="small muted">
        <EnvironmentTag {environment} />
        Connections to 127.0.0.1 on this computer go through {hostName} to the destination, as that host sees it. Any program you run, and any web page open in
        your browser, can use an open forward. Stop it when you are done.
      </p>
      <div class="fields">
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-local">Local port</label>
          <input id="{uid}-local" class="lr-input mono-small" inputmode="numeric" placeholder="any" bind:value={localPort} />
        </div>
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-host">Destination host</label>
          <input id="{uid}-host" class="lr-input mono-small" autocomplete="off" spellcheck="false" bind:value={remoteHost} />
        </div>
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-port">Destination port</label>
          <input id="{uid}-port" class="lr-input mono-small" inputmode="numeric" bind:value={remotePort} />
        </div>
      </div>
      <div class="actions">
        <Button onclick={() => (formOpen = false)} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy}>Start forwarding</Button>
      </div>
    </form>
  {/if}
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if message}<p class="small muted" role="status">{message}</p>{/if}
</div>

<style>
  .forwards {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .head,
  .row,
  .actions {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }

  .list {
    list-style: none;
    margin: 0;
    padding: 0;
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
  }

  .form {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .fields {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(8rem, 1fr));
    gap: var(--space-2);
  }

  .muted {
    color: var(--ink-200);
  }

  .value {
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }
</style>
