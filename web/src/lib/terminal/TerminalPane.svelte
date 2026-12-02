<!--
  One terminal: the host and its environment above the screen (so every
  pane shows them), the connection state, and xterm. Output is written to
  xterm as bytes and never rendered as HTML (T21); error texts are shown as
  text. A paste with a line break into a prod host asks first.
-->
<script lang="ts">
  import { onMount, tick } from 'svelte';
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { terminalPath } from '../workspace/api';
  import { hostKeyCodes, TerminalSession } from './session.svelte';
  import type { TerminalTab } from './tabs.svelte';
  import type { Xterm } from './xterm';

  interface Props {
    tab: TerminalTab;
    visible: boolean;
    /** Keys the workspace handles (tab shortcuts); xterm leaves them alone. */
    isShortcut: (e: KeyboardEvent) => boolean;
    onReconnect: () => void;
    onShowHostKey: () => void;
  }

  let { tab, visible, isShortcut, onReconnect, onShowHostKey }: Props = $props();

  const api = getApi();
  let screen = $state<HTMLDivElement>();
  let session = $state<TerminalSession | null>(null);
  let ready = $state(false);
  /** Why the terminal cannot be drawn here, if it cannot. */
  let failure = $state('');
  let pasteText = $state<string | null>(null);
  let term: Xterm | null = null;

  /** Pastes above this many characters are refused rather than queued. */
  const maxPaste = 1 << 20;
  let notice = $state('');

  const prod = $derived(tab.environment === 'prod');

  // A login that ended (idle or expired) returns the page to sign-in, which
  // closes every pane: the scrollback does not stay on an unattended screen.
  $effect(() => {
    const code = session?.ended?.code;
    if (code === 'session_ended' || code === 'expired') void api.send('GET', '/api/session');
  });
  const env = $derived(tab.environment ?? 'none');
  const lineCount = (t: string) => t.replace(/(\r\n|\r|\n)$/, '').split(/\r\n|\r|\n/).length;
  const clamp = (n: number, max: number) => Math.min(Math.max(Math.floor(n) || 1, 1), max);

  /**
   * A paste from the user's clipboard, never xterm's own. ESC and C1
   * controls are dropped, so a paste cannot end bracketed paste early
   * (\e[201~); on prod, a line break or any other control character
   * (Ctrl-O runs the line in bash) asks first. Above maxPaste is refused.
   */
  function onPaste(e: ClipboardEvent) {
    e.preventDefault();
    e.stopPropagation();
    const text = (e.clipboardData?.getData('text/plain') ?? '').replace(/[\x1b\x80-\x9f]/g, '');
    session?.active();
    notice = '';
    if (!text || session?.phase !== 'connected') return;
    if (text.length > maxPaste) notice = 'The paste is larger than 1 MiB and was not sent.';
    else if (prod && /[\x00-\x08\x0a-\x1f\x7f]/.test(text)) pasteText = text;
    else term?.paste(text);
  }

  function confirmPaste() {
    const text = pasteText;
    pasteText = null;
    if (text !== null && session?.phase === 'connected') term?.paste(text);
  }

  const onPointer = () => session?.active();

  onMount(() => {
    let gone = false;
    let observer: ResizeObserver | undefined;
    const el = screen!;
    el.addEventListener('paste', onPaste, true);
    el.addEventListener('pointerdown', onPointer, true);
    el.addEventListener('wheel', onPointer, { capture: true, passive: true });

    (async () => {
      const { createXterm, webglSupported } = await import('./xterm');
      if (gone) return;
      if (!webglSupported()) {
        failure = 'This browser cannot draw the terminal: WebGL 2 is turned off or not available.';
        return;
      }
      const t = await createXterm(el);
      if (gone) {
        t.dispose();
        return;
      }
      term = t;
      t.fit();
      const path = terminalPath(tab.workspace, tab.hostId, tab.endpointId);
      const s = new TerminalSession(api.terminalSocket(path, clamp(t.cols, 500), clamp(t.rows, 200)), (d) => t.write(d));
      session = s;
      t.onData((d) => s.input(d));
      // Mouse reports in some modes: one byte per character.
      t.onBinary((d) => s.input(Uint8Array.from(d, (c) => c.charCodeAt(0) & 0xff)));
      t.onResize((c, r) => s.resize(c, r));
      t.onKey((e) => {
        if (isShortcut(e)) return false;
        if (e.type === 'keydown') s.active();
        return true;
      });
      t.onLost(() => s.close({ code: 'display_lost', message: 'The browser stopped drawing the terminal. Reconnect to continue.' }));
      observer = new ResizeObserver(() => term?.fit());
      observer.observe(el);
      ready = true;
    })().catch(() => {
      if (!gone) failure = 'The terminal could not be loaded. Reload the page and try again.';
    });

    return () => {
      gone = true;
      observer?.disconnect();
      el.removeEventListener('paste', onPaste, true);
      el.removeEventListener('pointerdown', onPointer, true);
      el.removeEventListener('wheel', onPointer, { capture: true });
      session?.close();
      term?.dispose();
      term = null;
    };
  });

  // A tab that comes to the front fits its pane and takes the focus.
  $effect(() => {
    if (!visible || !ready) return;
    void tick().then(() => {
      term?.fit();
      term?.focus();
    });
  });
</script>

<section class="pane" class:hidden={!visible} aria-label="Terminal on {tab.hostName}">
  <header class="head edge-{env}">
    <span class="label name">{tab.hostName}</span>
    <EnvironmentTag environment={tab.environment} />
    <span class="mono-small muted">{tab.endpoint}</span>
    <span class="state small">
      {#if failure}
        <span role="alert">{failure}</span>
      {:else if !session || session.phase === 'connecting'}
        <span role="status">Connecting…</span>
      {:else if notice}
        <span role="alert">{notice}</span>
      {:else if session.phase === 'connected'}
        <span role="status">Connected</span>
      {/if}
    </span>
  </header>
  {#if session?.phase === 'closed' && session.ended}
    {@const ended = session.ended}
    <div class="ended">
      <p class="small" role="alert">{ended.message}</p>
      {#if hostKeyCodes.includes(ended.code)}
        <Button onclick={onShowHostKey}>Show host key</Button>
      {/if}
      <Button onclick={onReconnect}>Reconnect</Button>
    </div>
  {/if}
  <div class="screen" bind:this={screen}></div>
</section>

{#if pasteText !== null}
  {@const n = lineCount(pasteText)}
  <Dialog title="Paste into prod host {tab.hostName}?" onClose={() => (pasteText = null)}>
    <p class="lr-dialog__body">
      The text has {n} line{n === 1 ? '' : 's'} and contains line breaks or control characters, so it may run commands on
      a production host.
    </p>
    <div class="lr-dialog__actions">
      <Button onclick={() => (pasteText = null)}>Cancel</Button>
      <Button variant="danger" onclick={confirmPaste}>Paste</Button>
    </div>
  </Dialog>
{/if}

<style>
  .pane {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-height: 0;
    background: var(--terminal-bg);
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
    background: var(--bg-100);
    border-bottom: 1px solid var(--border-100);
  }

  /* The environment's top edge, as on the tab; the word is in the tag. */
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
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }

  .muted,
  .state {
    color: var(--ink-200);
  }

  .state {
    margin-left: auto;
  }

  .ended {
    display: flex;
    align-items: center;
    flex-wrap: wrap;
    gap: var(--space-2);
    padding: var(--space-2) var(--space-3);
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .ended p {
    margin: 0;
    flex: 1;
  }

  .screen {
    flex: 1;
    min-height: 0;
    padding: var(--space-2);
    overflow: hidden;
  }

  /* xterm's own scrollbar colours, which it would set in an inline <style> the CSP blocks. */
  .screen :global(.xterm .xterm-scrollable-element > .scrollbar > .slider) {
    background: var(--border-200);
  }
</style>
