<!--
  A BMC endpoint's console lock (T4.3b2): the BMC's single-user console is
  held by one Lumarack panel at a time. Members with connect see who holds
  it and since when; the holder is told it is open in another tab of
  theirs. Admins release it, which closes the holder's console but not
  their panel. Shown only for endpoints with a driver: a manual login has
  no lock. The server still decides.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import { question } from '../components/question';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { attended } from '../servertools/attended';
  import type { Environment } from '../types';
  import { getConsoleLock, releaseConsole, type ConsoleLock, type Workspace } from './api';

  interface Props {
    workspace: Workspace;
    hostId: string;
    hostName: string;
    endpointId: string;
    environment: Environment | null;
    /** On screen; off it nothing is read. */
    visible?: boolean;
    /** Before the release asks: brings the host's environment up to date. */
    beforeAsk?: () => Promise<void>;
  }

  let { workspace, hostId, hostName, endpointId, environment, visible = true, beforeAsk }: Props = $props();

  /** The lock changes in other browsers; read it again this often. */
  const REFRESH_MS = 30_000;

  const api = getApi();
  const isAdmin = $derived(workspace.role === 'admin');

  let lock = $state<ConsoleLock | null>(null);
  let message = $state('');
  let open = $state(false);
  let busy = $state(false);
  let formError = $state('');

  const holder = $derived(lock?.holder ?? 'a former member');
  const since = $derived(lock?.since ? at(new Date(lock.since)) : '');

  /** "14:02" today, otherwise with its date. */
  function at(d: Date): string {
    const time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
    return d.toDateString() === new Date().toDateString() ? time : `${d.toLocaleDateString()} ${time}`;
  }

  async function load() {
    const res = await getConsoleLock(api, workspace.id, hostId, endpointId);
    // The lock is advisory here: a failed read shows nothing, and the proxy still refuses.
    lock = res.ok ? res.data : null;
  }

  // Off the screen the question ends, and when there is nothing to release.
  $effect(() => {
    if (!visible || (!lock && !busy)) untrack(() => (open = false));
  });

  async function begin() {
    formError = '';
    message = '';
    const mine = question();
    await beforeAsk?.();
    if (visible && mine()) open = true;
  }

  function close() {
    if (!busy) open = false;
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    formError = '';
    const res = await releaseConsole(api, workspace.id, hostId, endpointId);
    busy = false;
    if (!res.ok && res.status !== 409) {
      formError = errorText(res);
      return;
    }
    // 409: it was released meanwhile, which is what was asked.
    open = false;
    await load();
    message = 'The console is released.';
  }

  $effect(() => {
    const timer = setInterval(() => {
      if (visible && attended()) void load();
    }, REFRESH_MS);
    const onFocus = () => {
      if (visible) void load();
    };
    window.addEventListener('focus', onFocus);
    return () => {
      clearInterval(timer);
      window.removeEventListener('focus', onFocus);
    };
  });
  // The first read, and one whenever it is on screen again.
  $effect(() => {
    if (visible) untrack(() => void load());
  });
</script>

{#if lock?.inUse}
  <div class="console-lock">
    {#if lock.byYou}
      <span class="small muted" role="status">Console open in another tab</span>
    {:else}
      <span class="small muted" role="status">Console in use by <strong class="value">{holder}</strong>{#if since}{' '}since <time datetime={lock.since}>{since}</time>{/if}</span>
    {/if}
    {#if isAdmin}
      <span><Button aria-label="Release the console of {hostName}" onclick={begin}>Release</Button></span>
    {/if}
  </div>
{/if}
{#if message}<span class="small muted" role="status">{message}</span>{/if}

{#if open && lock}
  <Dialog title="Release the console of {hostName}?" onClose={close}>
    <form class="lr-dialog__form" onsubmit={submit}>
      <p class="lr-dialog__body">
        <EnvironmentTag {environment} />
        {#if lock.byYou}Your console in another tab is closed.{:else}The console of <strong>{holder}</strong> is closed.{/if}
        Their panel stays open; to use the console again they open the panel again from Lumarack.
      </p>
      {#if formError}<p class="lr-field__error" role="alert">{formError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={close} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="danger" disabled={busy}>Release console</Button>
      </div>
    </form>
  </Dialog>
{/if}

<style>
  .console-lock {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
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
