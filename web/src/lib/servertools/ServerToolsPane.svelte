<!--
  A host's server tools (R0.15): Docker, services, cron and logs over SSH.
  Nothing is read before the pane opens, and nothing keeps running on the
  host: a hidden or closed pane asks for nothing. Every string from the host
  is shown as text.
-->
<script lang="ts">
  import LayoutDashboard from '@lucide/svelte/icons/layout-dashboard';
  import Columns2 from '@lucide/svelte/icons/columns-2';
  import Rows2 from '@lucide/svelte/icons/rows-2';
  import Wrench from '@lucide/svelte/icons/wrench';
  import X from '@lucide/svelte/icons/x';
  import { onMount, tick, untrack } from 'svelte';
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import OwnTabButtons, { type OwnTab } from '../terminal/OwnTabButtons.svelte';
  import type { Edge, Pane } from '../terminal/tabs.svelte';
  import { readJournal } from './api';
  import { ToolsConnection } from './connection.svelte';
  import Cron from './Cron.svelte';
  import Docker from './Docker.svelte';
  import LogView from './LogView.svelte';
  import Services from './Services.svelte';
  import ToolsBody from './ToolsBody.svelte';
  import ToolsGate from './ToolsGate.svelte';

  interface Props {
    pane: Pane;
    /** False while the pane is not on screen. */
    visible: boolean;
    focused?: boolean;
    onSplit?: (edge: Edge) => void;
    onClose?: () => void;
    ownTab?: OwnTab;
    onShowHostKey: () => void;
    /** Opens the host's page (R0.16), where sudo can be turned on. */
    onHostPage?: () => void;
  }

  let { pane, visible, focused = false, onSplit, onClose, ownTab, onShowHostKey, onHostPage }: Props = $props();
  const api = getApi();
  const env = $derived(pane.environment ?? 'none');
  const tools = untrack(() => new ToolsConnection(api, pane, false));
  let section = $state<'docker' | 'services' | 'cron' | 'logs'>('docker');
  const sections = [
    ['docker', 'Docker'],
    ['services', 'Services'],
    ['cron', 'Cron'],
    ['logs', 'Logs'],
  ] as const;
  let nav = $state<HTMLElement>();

  const overview = $derived(tools.overview);
  const who = $derived(
    !overview
      ? ''
      : overview.root === 'root'
        ? `Logged in as ${overview.user}, the root login.`
        : overview.root === 'sudo'
          ? `Logged in as ${overview.user}. sudo without a password works.`
          : `Logged in as ${overview.user}. Not root: what needs root is off here. The host page can ask for your sudo password.`,
  );

  onMount(() => void tools.connect());

  // A tab that comes to the front gives its focused pane (or its only one) the keyboard.
  $effect(() => {
    if (!visible || !(focused || !onClose)) return;
    void tick().then(() => {
      if (!nav?.closest('.tools')?.contains(document.activeElement)) nav?.querySelector<HTMLElement>('[aria-pressed="true"]')?.focus();
    });
  });
</script>

<section class="tools" class:hidden={!visible} aria-label="Server tools of {pane.hostName}">
  <header class="head edge-{env}" class:focused>
    <Wrench size={16} aria-hidden="true" />
    <span class="label name">{pane.hostName}</span>
    <EnvironmentTag environment={pane.environment} />
    <span class="mono-small muted">{pane.endpoint}</span>
    <span class="push"></span>
    {#if onSplit}
      <button type="button" class="act" aria-label="Split right: terminal on {pane.hostName}" title="Split right (Alt+Shift+=)" onclick={() => onSplit('right')}>
        <Columns2 size={16} aria-hidden="true" />
      </button>
      <button type="button" class="act" aria-label="Split down: terminal on {pane.hostName}" title="Split down (Alt+Shift+-)" onclick={() => onSplit('bottom')}>
        <Rows2 size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if onHostPage}
      <button type="button" class="act" aria-label="Open the host page of {pane.hostName}" title="Open the host page" onclick={onHostPage}>
        <LayoutDashboard size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if ownTab}<OwnTabButtons {ownTab} name={pane.hostName} />{/if}
    {#if onClose}
      <button type="button" class="act" aria-label="Close pane on {pane.hostName}" title="Close pane (Alt+Shift+W)" onclick={onClose}>
        <X size={16} aria-hidden="true" />
      </button>
    {/if}
  </header>

  <div class="body">
  <ToolsBody>
    <ToolsGate {tools} place={pane} onShowHost={onShowHostKey}>
      {#snippet children(ctx)}
        {@const o = ctx.overview}
        <p class="small">{who}</p>
        {#if ctx.viewOnly}<p class="small st-muted">{ctx.viewOnly}</p>{/if}
        <nav class="st-bar" aria-label="Server tools sections" bind:this={nav}>
          {#each sections as [id, label] (id)}
            <Button aria-pressed={section === id} onclick={() => (section = id)}>{label}</Button>
          {/each}
        </nav>
        <div class="content">
          {#if section === 'docker'}
            <Docker {ctx} {visible} />
          {:else if section === 'services'}
            <Services {ctx} {visible} />
          {:else if section === 'cron'}
            <Cron {ctx} />
          {:else if o.systemd.journal === 'no'}
            <p class="small">This login cannot read a systemd journal on this host.</p>
          {:else}
            {#if o.systemd.journal === 'own'}
              <p class="small">This login only sees its own messages in the journal.</p>
            {/if}
            <LogView label="Journal of the system" journal {visible} load={(q) => readJournal(api, tools.target, { ...q, source: '', unit: '' })} />
          {/if}
        </div>
      {/snippet}
    </ToolsGate>
  </ToolsBody>
  </div>
</section>

<style>
  .tools {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
    min-height: 0;
    background: var(--bg-100);
    color: var(--ink-100);
  }

  .hidden {
    display: none;
  }

  .head {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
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

  .head.focused {
    border-bottom: 2px solid var(--accent);
  }

  .name {
    overflow-wrap: anywhere;
  }

  .muted {
    color: var(--ink-200);
  }

  .push {
    margin-left: auto;
  }

  .act {
    display: inline-flex;
    padding: var(--space-1);
    border: none;
    background: none;
    color: var(--ink-200);
    cursor: pointer;
    border-radius: var(--radius-md);
  }

  .act:hover {
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .act:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .body {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    flex: 1;
    min-height: 0;
    overflow: auto;
    padding: var(--space-3);
  }

  .content {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }
</style>
