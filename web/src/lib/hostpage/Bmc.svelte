<!--
  The BMC section of a host page (R0.16): the panel, the console lock, the
  hardware state and the power actions, all with the parts, rights and
  confirmations they have in the detail panel.
-->
<script lang="ts">
  import Monitor from '@lucide/svelte/icons/monitor';
  import Plus from '@lucide/svelte/icons/plus';
  import RefreshCw from '@lucide/svelte/icons/refresh-cw';
  import { onMount } from 'svelte';
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import { getChangeLogin } from '../credentials/change-login';
  import { canEdit, type Endpoint, type Workspace } from '../workspace/api';
  import BmcAccess from '../workspace/BmcAccess.svelte';
  import ConsoleLock from '../workspace/ConsoleLock.svelte';
  import RedfishStatus from '../workspace/RedfishStatus.svelte';
  import { readBmcs, type Bmc } from './bmc-endpoints.svelte';
  import type { HostPage } from './host-pages.svelte';

  interface Props {
    page: HostPage;
    workspace: Workspace;
    /** The page is on screen. */
    visible: boolean;
    onOpenPanel: (e: Endpoint) => void;
    /** Opens the card's own address, without Lumarack. */
    onOpenDirect: (e: Endpoint) => void;
    /** Opens the detail panel's form for a new endpoint. */
    onAddBmc: () => void;
    onShowHost: () => void;
    onRedfishChanged?: () => void;
  }

  let { page, workspace, visible, onOpenPanel, onOpenDirect, onAddBmc, onShowHost, onRedfishChanged }: Props = $props();
  const api = getApi();
  const changeLogin = getChangeLogin();

  let list = $state.raw<Bmc[] | null>(null);
  let error = $state('');

  async function load() {
    const res = await readBmcs(api, page.workspace, page.hostId);
    error = res.error;
    if (!res.error) list = res.list;
  }
  onMount(() => void load());

  /** The page may be open for hours: whether the host is prod is read again before a power action asks. */
  async function fresh() {
    if (await page.tools.prod()) page.environment = 'prod';
  }

  const connect = $derived(canEdit(workspace.role));
  const addr = (e: Endpoint) => (e.address.includes(':') ? `[${e.address}]:${e.port}` : `${e.address}:${e.port}`);
</script>

<div class="head">
  <h2 class="heading-2">BMC</h2>
  <Button onclick={() => void load()}>{#snippet icon()}<RefreshCw />{/snippet}Refresh</Button>
</div>
{#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
{#if !list}
  {#if !error}<p class="small muted" role="status">Reading the endpoints…</p>{/if}
{:else if list.length === 0}
  <div class="panel">
    <p>
      This host has no management card in Lumarack. If the server has an iDRAC, iLO or Supermicro card, add its address to control the power and see
      the screen from here.
    </p>
    <Button disabled={!connect} disabledReason="You may not change this host." onclick={onAddBmc}>{#snippet icon()}<Plus />{/snippet}Add BMC address</Button>
  </div>
{:else}
  {#each list as b (b.endpoint.id)}
    {@const e = b.endpoint}
    <section class="panel" aria-label="{e.kind === 'bmc' ? 'BMC' : 'Web panel'} {addr(e)}">
      <div class="head">
        <h3 class="label">{e.kind === 'bmc' ? 'BMC' : 'Web panel'}{e.driver ? ` · ${e.driver}` : ''}</h3>
        <span class="mono-small muted">{addr(e)}</span>
        <Button disabled={!connect} disabledReason="You may not connect to this host." onclick={() => onOpenPanel(e)}>
          {#snippet icon()}<Monitor />{/snippet}{e.kind === 'bmc' ? 'Open BMC panel' : 'Open panel'}
        </Button>
        <Button variant="ghost" onclick={onShowHost}>Certificate and login</Button>
      </div>
      {#if connect}
        <BmcAccess
          {workspace}
          {visible}
          hostId={page.hostId}
          hostName={page.hostName}
          endpoint={e}
          onOpenPanel={() => onOpenPanel(e)}
          onOpenDirect={() => onOpenDirect(e)}
          onChanged={() => void load()}
        />
      {/if}
      {#if connect && e.experimentalLogin}
        <ConsoleLock {workspace} hostId={page.hostId} hostName={page.hostName} endpointId={e.id} environment={page.environment} {visible} beforeAsk={fresh} />
      {/if}
      {#if e.kind === 'bmc'}
        <RedfishStatus
          {workspace}
          {visible}
          hostId={page.hostId}
          endpointId={e.id}
          hostName={page.hostName}
          environment={page.environment}
          address={addr(e)}
          refreshList={onRedfishChanged}
          beforeAsk={fresh}
          onHostSettings={onShowHost}
          onChangeLogin={changeLogin?.can(page.workspace)
            ? (refused) => changeLogin.open({ workspace: page.workspace, hostId: page.hostId, hostName: page.hostName, endpointId: e.id, kind: 'bmc', refused })
            : undefined}
        />
      {/if}
    </section>
  {/each}
  <p class="small muted">The server's screen (KVM) opens from its BMC panel.</p>
{/if}

<style>
  .head {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2) var(--space-3);
  }

  .heading-2 {
    flex: 1;
  }

  h2,
  h3,
  p {
    margin: 0;
  }

  .panel {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-3);
    max-width: 60rem;
    padding: var(--space-4);
    background: var(--bg-100);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-lg);
  }

  .panel > :global(*) {
    max-width: 100%;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
