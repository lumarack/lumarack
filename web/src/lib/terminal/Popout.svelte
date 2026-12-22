<!--
  A pop-out window (T9.2b): terminals moved here from the main window, on
  another screen. It asks its opener for them, attaches each with its
  ticket, and can move them back. Close window moves every terminal back
  first; closing it any other way ends them, as closing a page does. A
  pop-out whose opener is gone shows its panes disconnected, with Connect.
-->
<script lang="ts">
  import PageHeader from '../components/PageHeader.svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import { pages } from '../pages';
  import X from '@lucide/svelte/icons/x';
  import { onMount, untrack } from 'svelte';
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import { getShell } from '../shell';
  import type { Environment } from '../types';
  import { resolvedSettings } from '../workspace/api';
  import ConnectAll from './ConnectAll.svelte';
  import { sessionTabs } from './last-session';
  import { droppedNote, restoreTabs, type SavedTab } from './layouts';
  import { canMove, desktopLink, PopoutWindow, webLink } from './moves.svelte';
  import { TerminalTabs, type Pane } from './tabs.svelte';
  import Terminals from './Terminals.svelte';

  const tabs = new TerminalTabs();
  const api = getApi();
  const desktop = getShell()?.desktop?.() ?? false;
  /** A saved layout's window (T9.2d): its tabs open disconnected, as the server resolves their hosts now. */
  async function restore(workspace: string, saved: SavedTab[], connect?: boolean) {
    const { dropped } = await restoreTabs(api, tabs, workspace, saved);
    tabs.notice = droppedNote(dropped);
    // Recovering the last session (R0.10): the main window's click connects SSH here too.
    if (connect) for (const p of [...tabs.panes]) if (p.kind === 'terminal' || p.kind === 'sftp') tabs.reconnect(p.id);
  }
  // On the desktop, Go opened this window and the tickets come through its handoff (T9.2c).
  const pop: PopoutWindow = new PopoutWindow(
    tabs,
    getShell()?.userId?.() ?? null,
    location.search,
    desktop ? desktopLink(api, () => pop.channel) : webLink,
    restore,
  );
  onMount(() => {
    const stop = pop.start();
    void recheck();
    return stop;
  });

  /**
   * Remembered panes (a reload) show the environment the server resolves
   * now, not the stored one; panes on hosts that are gone or no longer
   * permitted are dropped (T72).
   */
  async function recheck() {
    for (const p of tabs.panes.filter((x) => x.disconnected)) {
      let res;
      try {
        res = await resolvedSettings(api, p.workspace, { host: p.hostId });
      } catch {
        res = null;
      }
      if (!tabs.pane(p.id)) continue;
      if (res?.ok) p.environment = (res.data.environment.value as Environment | null) ?? null;
      else if (!res || res.status === 403 || res.status === 404) {
        tabs.closePane(p.id);
        tabs.notice = 'A host this window showed is gone or no longer yours to open.';
      }
    }
  }

  // The arrangement, for the last session (R0.10); reading it follows every change.
  $effect(() => {
    const arrangement = sessionTabs(tabs);
    if (pop.state !== 'waiting') untrack(() => pop.shareSession(arrangement));
  });

  // Every change of the panes is told to the other windows (descriptors only).
  $effect(() => {
    void tabs.panes.length;
    if (pop.state !== 'waiting') pop.announce();
  });

  /** The workspace's tab shortcuts that make sense here (Alt+Shift). */
  const keys = ['KeyW', 'BracketRight', 'BracketLeft', 'ArrowRight', 'ArrowLeft', 'KeyF'];
  const isShortcut = (e: KeyboardEvent) => e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && keys.includes(e.code);

  function onKey(e: KeyboardEvent) {
    if (!isShortcut(e)) return;
    e.preventDefault();
    const focused = tabs.pane(tabs.tab(tabs.active)?.focused ?? -1);
    if (e.code === 'KeyW' && focused) tabs.closePane(focused.id);
    else if (e.code === 'KeyF' && focused) {
      tabs.maximized = tabs.maximized === null ? focused.id : null;
      tabs.focusAsks++;
    } else if (e.code === 'BracketRight') tabs.focusNext(1);
    else if (e.code === 'BracketLeft') tabs.focusNext(-1);
    else if (e.code === 'ArrowRight') tabs.move(1);
    else if (e.code === 'ArrowLeft') tabs.move(-1);
  }

  /** A closed browser window ends its terminals: the browser asks first (not on the desktop, where Go closes it). */
  function beforeUnload(e: BeforeUnloadEvent) {
    if (!desktop && !pop.closing && [...tabs.sessions.values()].some((s) => s.phase === 'connected')) e.preventDefault();
  }

  const moveBack = {
    kind: 'back' as const,
    can: (ids: number[]) => canMove(tabs, ids),
    run: (ids: number[]) => void pop.moveBack(ids),
  };

  function showHostKey(p: Pane) {
    tabs.notice = `Open ${p.hostName} in the main window to check its host key.`;
  }
</script>

<svelte:window onkeydown={onKey} onbeforeunload={beforeUnload} />

<main class="popout">
  <PageHeader title={pages.popout.label} icon={pages.popout.icon} compact>
    {#snippet action()}
      <ConnectAll {tabs} />
      <Button
        variant="ghost"
        disabled={pop.closing}
        title="Moves every terminal back to the main window, if it is open, then closes this window"
        onclick={() => void pop.close()}
      >
        {#snippet icon()}<X />{/snippet}Close window
      </Button>
    {/snippet}
  </PageHeader>
  {#if pop.state === 'invalid'}
    <p class="body note" role="alert">This window was not opened from Lumarack. Close it.</p>
  {:else if pop.state === 'waiting'}
    <p class="body note" role="status">Waiting for the main window…</p>
  {:else if tabs.tabs.length === 0}
    {#if tabs.notice}<p class="body note" role="status">{tabs.notice}</p>{/if}
    <EmptyState
      icon={pages.popout.icon}
      text={pop.state === 'orphan' ? 'Nothing moved to this window: the main window did not answer.' : 'This window holds no terminals.'}
    >
      Close this window, then move a terminal out of the main window.
    </EmptyState>
  {:else}
    <Terminals {tabs} {isShortcut} onShowHostKey={showHostKey} move={moveBack} onMoved={(p) => pop.moved(p.id)} />
  {/if}
</main>

<style>
  .popout {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-height: 0;
    background: var(--bg-000);
  }

  .note {
    margin: 0;
    padding: var(--space-4);
    color: var(--ink-100);
  }
</style>
