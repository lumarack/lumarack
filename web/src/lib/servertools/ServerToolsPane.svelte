<!--
  A host's server tools (R0.15): Docker, services, cron and logs over SSH.
  Nothing is read before the pane opens, and nothing keeps running on the
  host: a hidden or closed pane asks for nothing. Every string from the host
  is shown as text.
-->
<script lang="ts">
  import Columns2 from '@lucide/svelte/icons/columns-2';
  import Rows2 from '@lucide/svelte/icons/rows-2';
  import Wrench from '@lucide/svelte/icons/wrench';
  import X from '@lucide/svelte/icons/x';
  import { onMount, tick, untrack } from 'svelte';
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { getChangeLogin } from '../credentials/change-login';
  import OwnTabButtons, { type OwnTab } from '../terminal/OwnTabButtons.svelte';
  import { credentialCodes, hostKeyCodes } from '../terminal/session.svelte';
  import type { Edge, Pane } from '../terminal/tabs.svelte';
  import type { Environment } from '../types';
  import { listWorkspaces, resolvedSettings } from '../workspace/api';
  import { failureText, getOverview, readJournal, setToolsPolicy, type Overview, type ToolsMode, type ToolsTarget } from './api';
  import type { ToolsContext } from './context';
  import Cron from './Cron.svelte';
  import Docker from './Docker.svelte';
  import LogView from './LogView.svelte';
  import Services from './Services.svelte';

  interface Props {
    pane: Pane;
    /** False while the pane is not on screen. */
    visible: boolean;
    focused?: boolean;
    onSplit?: (edge: Edge) => void;
    onClose?: () => void;
    ownTab?: OwnTab;
    onShowHostKey: () => void;
  }

  let { pane, visible, focused = false, onSplit, onClose, ownTab, onShowHostKey }: Props = $props();
  const api = getApi();
  const changeLogin = getChangeLogin();
  const env = $derived(pane.environment ?? 'none');
  const target: ToolsTarget = untrack(() => ({ workspace: pane.workspace, hostId: pane.hostId, endpointId: pane.endpointId }));

  let overview = $state.raw<Overview | null>(null);
  let failure = $state<{ message: string; code: string } | null>(null);
  let admin = $state(false);
  let section = $state<'docker' | 'services' | 'cron' | 'logs'>('docker');
  const sections = [
    ['docker', 'Docker'],
    ['services', 'Services'],
    ['cron', 'Cron'],
    ['logs', 'Logs'],
  ] as const;
  let nav = $state<HTMLElement>();

  async function connect() {
    failure = null;
    overview = null;
    const res = await getOverview(api, target);
    if (res.ok) {
      overview = res.data;
      return;
    }
    const code = (res.kind === 'error' && res.code) || '';
    if (code === 'tools_off') {
      const list = await listWorkspaces(api);
      admin = list.ok && list.data.find((w) => w.id === target.workspace)?.role === 'admin';
    }
    failure = { message: failureText(res), code };
  }

  async function turnOn(mode: ToolsMode) {
    const res = await setToolsPolicy(api, target.workspace, mode);
    if (res.ok) await connect();
    else failure = { message: failureText(res), code: 'tools_off' };
  }

  /** The environment as the server resolves it now; unknown counts as prod. */
  async function prod(): Promise<boolean> {
    try {
      const res = await resolvedSettings(api, target.workspace, { host: target.hostId });
      if (!res.ok) return true;
      pane.environment = (res.data.environment.value as Environment | null) ?? null;
      return pane.environment === 'prod';
    } catch {
      return true;
    }
  }

  const ctx = $derived<ToolsContext | null>(overview && { api, target, hostName: pane.hostName, overview, prod });
  const who = $derived(
    !overview
      ? ''
      : overview.root === 'root'
        ? `Logged in as ${overview.user}, the root login.`
        : overview.root === 'sudo'
          ? `Logged in as ${overview.user}. sudo without a password works.`
          : `Logged in as ${overview.user}. No root: services and other users' things are read-only. Lumarack never asks for a sudo password.`,
  );

  onMount(() => void connect());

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
    <span class="mono-small st-muted">{pane.endpoint}</span>
    <span class="push"></span>
    {#if onSplit}
      <button type="button" class="act" aria-label="Split right: terminal on {pane.hostName}" title="Split right (Alt+Shift+=)" onclick={() => onSplit('right')}>
        <Columns2 size={16} aria-hidden="true" />
      </button>
      <button type="button" class="act" aria-label="Split down: terminal on {pane.hostName}" title="Split down (Alt+Shift+-)" onclick={() => onSplit('bottom')}>
        <Rows2 size={16} aria-hidden="true" />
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
    {#if failure?.code === 'tools_off'}
      <p class="small">
        Server tools show a Linux host's Docker containers, systemd services, cron jobs and logs, and can start, stop and change them. They
        are off in this workspace.
      </p>
      {#if admin}
        <div class="st-bar">
          <Button variant="primary" onclick={() => void turnOn('view')}>Turn on: view only</Button>
          <Button onclick={() => void turnOn('change')}>Turn on: view and change</Button>
        </div>
        <p class="small st-muted">{failure.message}</p>
      {:else}
        <p class="small">Ask a workspace admin to turn them on.</p>
      {/if}
    {:else if failure}
      <p class="lr-field__error" role="alert">{failure.message}</p>
      <div class="st-bar">
        {#if hostKeyCodes.includes(failure.code)}
          <Button onclick={onShowHostKey}>Show host key</Button>
        {:else if credentialCodes.includes(failure.code)}
          {#if changeLogin?.can(pane.workspace)}
            {@const code = failure.code}
            <Button
              variant="primary"
              onclick={() =>
                changeLogin.open({ workspace: pane.workspace, hostId: pane.hostId, hostName: pane.hostName, endpointId: pane.endpointId, kind: 'ssh', refused: code === 'auth_failed' })}
              >{code === 'auth_failed' ? 'Enter the new login' : 'Enter a login'}</Button
            >
          {/if}
          <Button onclick={onShowHostKey}>Show host settings</Button>
        {/if}
        <Button onclick={() => void connect()}>Try again</Button>
      </div>
    {:else if !ctx}
      <p class="small st-muted" role="status">Connecting…</p>
    {:else if !ctx.overview.linux}
      <p class="small">This host does not run Linux. The server tools work on Linux hosts only.</p>
    {:else}
      {@const o = ctx.overview}
      <p class="small">{who}</p>
      {#if !o.mayChange}
        <p class="small st-muted">
          {o.policy === 'view' ? 'Server tools only show in this workspace; changes are off.' : 'You may look but not change things on this host.'}
        </p>
      {/if}
      {#if Math.abs(o.skewSeconds) > 60}
        <p class="st-note small" role="alert">
          The host's clock is {Math.abs(o.skewSeconds)} seconds {o.skewSeconds > 0 ? 'ahead of' : 'behind'} this server's. Times of logs and jobs
          follow the host's clock.
        </p>
      {/if}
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
          <LogView label="Journal of the system" journal {visible} load={(q) => readJournal(api, target, { ...q, unit: '' })} />
        {/if}
      </div>
    {/if}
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

  .body :global(p),
  .body :global(h3),
  .tools :global(dl),
  .tools :global(dd) {
    margin: 0;
  }

  .tools :global([aria-pressed='true']) {
    background: var(--accent-subtle);
  }

  .tools :global(.st-bar) {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }

  .tools :global(.st-pick) {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
  }

  .tools :global(.st-muted) {
    color: var(--ink-200);
  }

  .tools :global(.st-note) {
    padding: var(--space-2) var(--space-3);
    background: var(--bg-200);
    border-left: 4px solid var(--status-warn);
    border-radius: var(--radius-sm);
  }

  .tools :global(.st-table th),
  .tools :global(.st-table td) {
    vertical-align: top;
    overflow-wrap: anywhere;
  }

  .tools :global(.st-table td) {
    padding: var(--space-2) var(--space-3);
    border-bottom: 1px solid var(--border-100);
  }

  /* Short words stay whole; long names may break anywhere. */
  .tools :global(.st-table thead th),
  .tools :global(.st-table .st-state) {
    white-space: nowrap;
  }

  .tools :global(.st-actions) {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-1);
  }

  .tools :global(.st-link) {
    border: 0;
    padding: 0;
    background: none;
    color: var(--accent-text);
    text-align: left;
    cursor: pointer;
  }

  .tools :global(.st-link:focus-visible) {
    outline: 2px solid var(--focus);
    outline-offset: 2px;
  }

  .tools :global(.st-state) {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
  }

  .tools :global(.st-state--running svg),
  .tools :global(.st-state--active) {
    color: var(--status-ok);
  }

  .tools :global(.st-state--dead svg),
  .tools :global(.st-state--failed) {
    color: var(--status-crit);
  }

  .tools :global(.st-facts) {
    display: grid;
    grid-template-columns: max-content minmax(0, 1fr);
    gap: var(--space-1) var(--space-3);
    overflow-wrap: anywhere;
  }

  .tools :global(.st-log) {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  .tools :global(.st-lines) {
    height: 24rem;
    overflow: auto;
    padding: var(--space-2);
    border: 1px solid var(--border-100);
    border-radius: var(--radius-sm);
  }

  .tools :global(.st-line) {
    display: flex;
    flex-wrap: wrap;
    column-gap: var(--space-2);
    border-left: 3px solid transparent;
    padding-left: var(--space-1);
  }

  .tools :global(.st-line.crit) {
    border-left-color: var(--status-crit);
  }

  .tools :global(.st-line.warn) {
    border-left-color: var(--status-warn);
  }

  .tools :global(.st-text),
  .tools :global(.st-command) {
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .tools :global(.st-priority) {
    font-weight: 600;
  }

  .tools :global(.st-jobs) {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .tools :global(.st-job) {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    padding: var(--space-3);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
  }

  .tools :global(.st-job--off) {
    border-style: dashed;
    color: var(--ink-200);
  }

  .tools :global(.st-words) {
    font-size: 16px;
    line-height: 24px;
    font-weight: 600;
  }

  .tools :global(.st-runs) {
    margin: 0;
    padding-left: var(--space-6);
  }

  .tools :global(.st-warning) {
    display: flex;
    align-items: flex-start;
    gap: var(--space-1);
    padding: var(--space-1) var(--space-2);
    border-left: 4px solid var(--border-200);
  }

  .tools :global(.st-warning--warn) {
    border-left-color: var(--status-warn);
    background: var(--bg-200);
  }

  .tools :global(.st-preview),
  .tools :global(.st-fields) {
    display: grid;
    gap: var(--space-2);
  }

  .tools :global(.st-fields) {
    grid-template-columns: repeat(auto-fit, minmax(8rem, 1fr));
  }

  .tools :global(.st-days) {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }

  .tools :global(.st-compare) {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(16rem, 1fr));
    gap: var(--space-2);
  }

  .tools :global(.st-plain) {
    margin: 0;
    max-height: 20rem;
    overflow: auto;
    padding: var(--space-2);
    background: var(--bg-200);
    border-radius: var(--radius-sm);
    white-space: pre-wrap;
    overflow-wrap: anywhere;
  }

  .tools :global(.st-diff--add) {
    font-weight: 600;
  }

  .tools :global(.st-diff--del) {
    text-decoration: line-through;
  }

  /* The queries measure a table's own box, never one a dialog sits in. */
  .tools :global(.st-cq) {
    container: st / inline-size;
  }

  /* A narrow pane shows each row of a table as a block. */
  @container st (max-width: 40rem) {
    .tools :global(.st-table thead) {
      display: none;
    }

    .tools :global(.st-table tr),
    .tools :global(.st-table th),
    .tools :global(.st-table td) {
      display: block;
    }

    .tools :global(.st-table td:not(:empty)[data-label]::before) {
      content: attr(data-label) ': ';
      color: var(--ink-200);
    }

    .tools :global(.st-table .st-actions) {
      display: flex;
    }
  }
</style>
