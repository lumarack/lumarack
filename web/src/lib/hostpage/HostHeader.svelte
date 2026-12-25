<!--
  The head of a host page (R0.16): which host, its environment, login and
  system, whether sudo is on and for how long, and whether Lumarack reaches it.
-->
<script lang="ts">
  import Lock from '@lucide/svelte/icons/lock';
  import LockOpen from '@lucide/svelte/icons/lock-open';
  import { onDestroy } from 'svelte';
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Badge from '../components/Badge.svelte';
  import { allowSudo, failureText } from '../servertools/api';
  import { sudoReason } from '../servertools/connection.svelte';
  import SudoDialog from '../servertools/SudoDialog.svelte';
  import type { HostPage } from './host-pages.svelte';
  import PowerMenu from './PowerMenu.svelte';

  /** visible: the page is on screen, not covered by another one. */
  let { page, visible = true, asking = $bindable(false) }: { page: HostPage; visible?: boolean; asking?: boolean } = $props();
  const api = getApi();

  const tools = $derived(page.tools);
  const o = $derived(tools.overview);
  const on = $derived(tools.sudoUntil > 0);
  let now = $state(Date.now());
  let error = $state('');
  let said = $state('');
  let busy = $state(false);

  $effect(() => {
    if (tools.expired > 0) said = 'The 5 minutes are over. The sudo password was forgotten.';
  });

  const left = $derived(Math.max(0, Math.ceil((tools.sudoUntil - now) / 1000)));
  const clock = $derived(`${Math.floor(left / 60)}:${String(left % 60).padStart(2, '0')}`);

  const timer = setInterval(() => (now = Date.now()), 1000);
  onDestroy(() => clearInterval(timer));

  $effect(() => {
    if (!ctx) asking = false;
  });

  async function off() {
    error = '';
    if (await tools.turnOffSudo()) said = 'The sudo password was forgotten.';
    else error = 'The server did not answer, so sudo may still be on. It ends by itself after 5 minutes.';
  }

  async function allow() {
    if (busy) return;
    busy = true;
    error = '';
    const res = await allowSudo(api, page.workspace, page.hostId, true);
    if (res.ok) await tools.reload();
    else error = failureText(res);
    busy = false;
  }

  const user = $derived(o?.user ? `${o.user}@` : '');
  const ctx = $derived(tools.context({ onScreen: visible }));
</script>

<header class="host edge-{page.environment ?? 'none'}">
  <h1 class="heading-2 name">{page.hostName}</h1>
  <EnvironmentTag environment={page.environment} />
  {#if page.endpoint}<span class="mono-small muted wrap">{user}{page.endpoint}</span>{/if}
  {#if o?.system}<span class="small muted">{o.system}</span>{/if}
  <div class="state">
    {#if o && o.linux}
      <div class="sudo" role="group" aria-label="Sudo">
        {#if on}
          <LockOpen size={16} aria-hidden="true" /><strong>Sudo on</strong>
          <span class="muted">forgotten in <span class="mono-small">{clock}</span></span>
          <Button onclick={() => void off()}>Turn off</Button>
        {:else if o.root === 'root'}
          <span class="muted">Root login: no sudo needed</span>
        {:else if o.root === 'sudo'}
          <span class="muted">Sudo works without a password</span>
        {:else if o.sudo.blocked}
          <Lock size={16} aria-hidden="true" /><span class="muted">Sudo off</span>
          {#if o.sudo.blocked === 'not_allowed' && o.sudo.mayAllow}
            <Button disabled={busy} title="Members with connect may then use their sudo password on this host" onclick={() => void allow()}>Allow sudo on this host</Button>
          {:else}
            <Button disabled disabledReason={sudoReason(o.sudo.blocked, o.sudo.waitSeconds)}>Turn on</Button>
            <span class="small muted">{sudoReason(o.sudo.blocked, o.sudo.waitSeconds).replace(/^Needs root[.,]? (and )?/, '')}</span>
          {/if}
        {:else}
          <Lock size={16} aria-hidden="true" /><span class="muted">Sudo off</span>
          <Button onclick={() => (asking = true)}>Turn on</Button>
        {/if}
      </div>
    {/if}
    {#if page.endpointId}
      {#if o}
        <Badge status="ok" label="Connected" />
      {:else if tools.failure}
        <Badge status={tools.failure.code === 'tools_off' ? 'unknown' : 'crit'} label={tools.failure.code === 'tools_off' ? 'Server tools off' : 'Not connected'} />
      {:else}
        <Badge status="unknown" label="Connecting…" />
      {/if}
    {:else}
      <Badge status="unknown" label="No SSH address" />
    {/if}
    <PowerMenu {page} {ctx} />
  </div>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  <p class="lr-visually-hidden" role="status">{said}</p>
</header>

{#if asking && ctx}
  <SudoDialog {ctx} environment={page.environment} onClose={() => (asking = false)} />
{/if}

<style>
  .host {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    align-content: flex-start;
    gap: var(--space-2) var(--space-3);
    padding: var(--space-3) var(--space-6);
    background: var(--bg-100);
    border-bottom: 1px solid var(--border-100);
    color: var(--ink-100);
  }

  .edge-prod {
    box-shadow: inset 0 3px 0 var(--env-prod);
  }

  .edge-staging {
    box-shadow: inset 0 3px 0 var(--env-staging);
  }

  .edge-lab {
    box-shadow: inset 0 3px 0 var(--env-lab);
  }

  .name {
    margin: 0;
    overflow-wrap: anywhere;
  }

  .wrap {
    overflow-wrap: anywhere;
  }

  .muted {
    color: var(--ink-200);
  }

  .state {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2) var(--space-4);
    margin-left: auto;
  }

  .sudo {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }

  p {
    margin: 0;
  }
</style>
