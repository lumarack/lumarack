<!-- The hosts where a workspace admin allows schedules (R0.17). -->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import type { Targets } from '../runs/api';
  import TargetPicker from '../runs/TargetPicker.svelte';
  import { allowedHosts, allowHosts, type Allowed } from './api';

  let { workspace }: { workspace: string } = $props();

  const api = getApi();
  let hosts = $state<Allowed[] | null>(null);
  let error = $state('');
  let adding = $state(false);
  let targets = $state<Targets | null>(null);
  let busy = $state(false);
  const ids = $derived(targets && 'hostIds' in targets ? targets.hostIds : []);

  export async function load() {
    const res = await allowedHosts(api, workspace);
    if (res.ok) {
      hosts = res.data;
      error = '';
    } else error = errorText(res);
  }

  async function change(list: string[], allow: boolean) {
    busy = true;
    error = '';
    const res = await allowHosts(api, workspace, list, allow);
    busy = false;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    if (allow) {
      adding = false;
      targets = null;
    }
    await load();
  }

  void load();
</script>

<section class="allowed" aria-labelledby="allowed-title">
  <h2 class="heading-2" id="allowed-title">Hosts where schedules may run</h2>
  <p class="small muted">Nothing is scheduled on a host unless it is listed here. Removing a host stops the schedules that run on it.</p>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if hosts === null}
    {#if !error}<p class="small muted" role="status">Loading the hosts…</p>{/if}
  {:else}
    {#if hosts.length === 0}
      <p class="small">No host is allowed yet.</p>
    {:else}
      <ul aria-label="Allowed hosts">
        {#each hosts as h (h.id)}
          <li>
            <span class="mono-small">{h.name}</span>
            <Button variant="ghost" disabled={busy} onclick={() => change([h.id], false)}>Remove <span class="lr-visually-hidden">{h.name}</span></Button>
          </li>
        {/each}
      </ul>
    {/if}
    {#if adding}
      <TargetPicker {workspace} initial={{ mode: 'hosts' }} modes={['hosts']} bind:value={targets} />
      <div class="row">
        <Button variant="primary" disabled={busy || ids.length === 0} onclick={() => change(ids, true)}>
          Allow {ids.length === 1 ? '1 host' : `${ids.length} hosts`}
        </Button>
        <Button onclick={() => ((adding = false), (targets = null))}>Cancel</Button>
      </div>
    {:else}
      <div><Button onclick={() => (adding = true)}>Allow hosts</Button></div>
    {/if}
  {/if}
</section>

<style>
  .allowed {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    flex: none;
  }

  h2,
  p {
    margin: 0;
  }

  ul {
    list-style: none;
    margin: 0;
    padding: 0;
    max-height: 16rem;
    overflow: auto;
  }

  li,
  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-3);
  }

  .muted {
    color: var(--ink-200);
  }
</style>
