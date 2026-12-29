<!--
  One VNC screen (R0.11). The host and its environment stand above it, with
  the path and, on an unencrypted one, a warning. It connects only when the
  user opened or reconnected the pane; on a prod host the name is typed
  first, every time. noVNC takes every key while the screen has the
  keyboard, so Alt+Shift+Up gives it back, and the app's own shortcuts are
  handed on. The clipboard is off in both directions until switched on here.
  A password the server asks for stays in this pane's memory and goes to
  noVNC only. An endpoint with a stored password offers it instead (R0.12):
  the server then answers, and the page never gets it. VNC panes are not part of MultiExec, Run Command or runbooks.
-->
<script lang="ts">
  import Columns2 from '@lucide/svelte/icons/columns-2';
  import Keyboard from '@lucide/svelte/icons/keyboard';
  import Maximize2 from '@lucide/svelte/icons/maximize-2';
  import Rows2 from '@lucide/svelte/icons/rows-2';
  import X from '@lucide/svelte/icons/x';
  import { onMount, tick, untrack } from 'svelte';
  import { errorText, getApi, type SocketTicket } from '../api';
  import { fieldPasteKeys, readClipboard } from '../clipboard';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { getShell } from '../shell';
  import type { Edge, Pane } from '../terminal/tabs.svelte';
  import SshAskForm from '../credentials/SshAsk.svelte';
  import { SshAsk } from '../credentials/ssh-ask.svelte';
  import { credentialCodes, hostKeyButton, hostKeyCodes, vncPasswordCodes } from '../terminal/session.svelte';
  import { getChangeLogin } from '../credentials/change-login';
  import type { Environment } from '../types';
  import { getHost, resolvedSettings } from '../workspace/api';
  import { vncPath } from './remote';
  import RemoteConfirm from './RemoteConfirm.svelte';
  import OwnTabButtons, { type OwnTab } from '../terminal/OwnTabButtons.svelte';
  import { loadRFB } from './rfb';
  import { VncSession } from './vnc-session.svelte';

  interface Props {
    pane: Pane;
    visible: boolean;
    focused?: boolean;
    focusAsk?: number;
    isShortcut: (e: KeyboardEvent) => boolean;
    onSplit?: (edge: Edge) => void;
    onClose?: () => void;
    /** Move to own tab and Unsplit all; absent where they do not apply. */
    ownTab?: OwnTab;
    onReconnect: () => void;
    onShowHostKey: () => void;
    onMaximize?: () => void;
    /** Opens this screen in another window, disconnected there; absent where it cannot. */
    onNewWindow?: () => void;
  }

  let { pane, visible, focused = false, focusAsk = 0, isShortcut, onSplit, onClose, ownTab, onReconnect, onShowHostKey, onMaximize, onNewWindow }: Props = $props();
  const changeLogin = getChangeLogin();

  const api = getApi();
  const ask = untrack(() => new SshAsk(api, { workspace: pane.workspace, hostId: pane.hostId, hostName: pane.hostName, endpointId: pane.endpointId }));
  const desktop = getShell()?.desktop?.() ?? false;
  const webview = getShell()?.webview?.() ?? desktop;
  const uid = $props.id();

  let screen = $state<HTMLDivElement>();
  let head = $state<HTMLElement>();
  let session = $state<VncSession | null>(null);
  let failure = $state('');
  let confirming = $state(false);
  /** Waiting for the user to pick the stored password or to type one. */
  let choosing = $state(false);
  let stored = false;
  let fit = $state(true);
  let viewOnly = $state(false);
  /** Not stored: off again for every new connection. */
  let clipboard = $state(false);
  let username = $state('');
  let password = $state('');
  let outgoing = $state('');
  let copied = $state('');

  const connected = $derived(session?.phase === 'connected');
  const env = $derived(pane.environment ?? 'none');
  const pathText = { direct: 'Direct', jump: 'Through the jump host', ssh: 'Through SSH' };

  $effect(() => {
    if (session?.ended?.code === 'session_ended') void api.send('GET', '/api/session');
  });

  let gone = false;

  async function open(confirmProd: boolean) {
    const path = vncPath(pane.workspace, pane.hostId, pane.endpointId);
    const RFB = await loadRFB();
    let ticket: SocketTicket | undefined;
    if (webview) {
      const res = await api.socketTicket(path);
      if (gone) return;
      if (!res.ok) {
        failure = 'The screen could not be opened. Reconnect to try again.';
        return;
      }
      ticket = res.data;
    }
    if (gone || !screen) return;
    session = new VncSession(api.vncSocket(path, confirmProd, ticket, stored ? 'password=stored' : ''), screen, RFB);
  }

  const failed = () => {
    if (!gone) failure = 'The VNC viewer could not be loaded. Reload the page and try again.';
  };

  /** Reads the environment as it is now: a prod host is confirmed first. */
  async function start() {
    const res = await resolvedSettings(api, pane.workspace, { host: pane.hostId });
    if (gone) return;
    if (!res.ok) {
      failure = errorText(res);
      return;
    }
    pane.environment = (res.data.environment.value as Environment | null) ?? null;
    // Without the host's answer the password is typed, as before.
    const host = await getHost(api, pane.workspace, pane.hostId);
    if (gone) return;
    if (host.ok && host.data.endpoints.some((e) => e.id === pane.endpointId && e.credential)) choosing = true;
    else await proceed();
  }

  async function proceed() {
    if (pane.environment === 'prod') confirming = true;
    else await open(false);
  }

  function choose(useStored: boolean) {
    stored = useStored;
    choosing = false;
    void proceed().catch(failed);
  }

  function confirmProd() {
    confirming = false;
    void open(true).catch(failed);
  }

  function cancelConfirm() {
    confirming = false;
    pane.disconnected = true;
  }

  // A server that says the host is prod now asks for the confirmation.
  $effect(() => {
    if (session?.ended?.code === 'prod_unconfirmed') pane.environment = 'prod';
  });

  function login(event: SubmitEvent) {
    event.preventDefault();
    session?.login(username, password);
    username = '';
    password = '';
    void tick().then(() => session?.focus());
  }

  function release() {
    session?.releaseKeys();
    head?.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus();
  }

  /** Runs before noVNC sees the key. */
  function onKeydown(e: KeyboardEvent) {
    const out = e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && e.code === 'ArrowUp';
    if (!out && !isShortcut(e)) {
      session?.active();
      return;
    }
    e.preventDefault();
    e.stopPropagation();
    if (out) release();
    else {
      session?.releaseKeys();
      const { key, code, altKey, shiftKey, ctrlKey, metaKey, repeat } = e;
      window.dispatchEvent(new KeyboardEvent('keydown', { key, code, altKey, shiftKey, ctrlKey, metaKey, repeat }));
    }
  }

  const onUsed = () => session?.active();
  const onFocusout = () => session?.releaseKeys();

  onMount(() => {
    // A restored pane waits for Connect.
    if (pane.disconnected) return;
    const el = screen!;
    el.addEventListener('keydown', onKeydown, true);
    el.addEventListener('pointerdown', onUsed, true);
    el.addEventListener('wheel', onUsed, { capture: true, passive: true });
    el.addEventListener('focusout', onFocusout);
    void start().catch(failed);
    return () => {
      gone = true;
      el.removeEventListener('keydown', onKeydown, true);
      el.removeEventListener('pointerdown', onUsed, true);
      el.removeEventListener('wheel', onUsed, { capture: true });
      el.removeEventListener('focusout', onFocusout);
      password = '';
      session?.close();
    };
  });

  // As a terminal does: the pane that comes to the front takes the keyboard.
  $effect(() => {
    if (!visible || !connected) return;
    void focusAsk;
    const take = focused || !onClose;
    void tick().then(() => take && session?.focus());
  });

  function toggleClipboard() {
    clipboard = !clipboard;
    outgoing = '';
    copied = '';
    session?.setClipboard(clipboard);
  }

  async function copy() {
    copied = '';
    try {
      await navigator.clipboard.writeText(session?.clipboardText ?? '');
      copied = 'Copied.';
    } catch {
      copied = 'The browser did not allow copying. Select the text and copy it.';
    }
  }

  async function sendMine() {
    const asked = session;
    const clip = await readClipboard(api, webview, `Click the field, press ${fieldPasteKeys()} and send the text.`);
    if (!session || session !== asked) return;
    if ('problem' in clip) session.notice = clip.problem;
    else if (clipboard) session.sendClipboard(clip.text);
  }
</script>

<section class="pane" class:hidden={!visible} aria-label="VNC screen of {pane.hostName}">
  <header class="head edge-{env}" class:focused bind:this={head}>
    <span class="label name">{pane.hostName}</span>
    <EnvironmentTag environment={pane.environment} />
    <Badge status="unknown" label="VNC" />
    <span class="mono-small muted" title={pane.endpoint}>{pane.endpoint}</span>
    {#if session?.path && session.phase !== 'closed'}<span class="small muted">{pathText[session.path]}</span>{/if}
    <span class="state small">
      {#if failure}
        <span role="alert">{failure}</span>
      {:else if pane.disconnected}
        <span role="status">Not connected</span>
      {:else if choosing}
        <span role="status">Waiting for your choice</span>
      {:else if confirming}
        <span role="status">Waiting for confirmation</span>
      {:else if !session || session.phase === 'connecting'}
        <span role="status">{session?.asks ? 'Waiting for the password' : 'Connecting…'}</span>
      {:else if session.phase === 'connected'}
        <span role="status">Connected</span>
      {/if}
    </span>
    {#if onNewWindow}
      <Button variant="ghost" title="Disconnects here and opens this screen in another window, where you connect again" onclick={onNewWindow}>
        New window
      </Button>
    {/if}
    {#if onMaximize}
      <button type="button" class="act" aria-label="Maximize pane: {pane.hostName}" title="Maximize pane (Alt+Shift+F)" onclick={onMaximize}>
        <Maximize2 size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if onSplit}
      <button type="button" class="act" aria-label="Split right: VNC on {pane.hostName}" title="Split right (Alt+Shift+=)" onclick={() => onSplit('right')}>
        <Columns2 size={16} aria-hidden="true" />
      </button>
      <button type="button" class="act" aria-label="Split down: VNC on {pane.hostName}" title="Split down (Alt+Shift+-)" onclick={() => onSplit('bottom')}>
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

  <!-- Said as soon as the path is known: before any password is typed. -->
  {#if session?.path && session.phase !== 'closed'}
    {#if !session.encrypted}
      <p class="banner warn small" role="note">
        This connection is not encrypted: what you see and type, a password included, can be read or changed on the network. A VNC target reached through SSH is encrypted.
      </p>
    {:else if session.path === 'jump'}
      <p class="banner small" role="note">Encrypted up to the jump host only: from there to the target it is not encrypted by Lumarack.</p>
    {/if}
  {/if}

  {#if connected}
    <div class="bar" role="group" aria-label="Remote screen controls">
      <Button variant="ghost" title="Gives the keyboard to the remote screen" onclick={() => session?.focus()}>
        {#snippet icon()}<Keyboard />{/snippet}Type on screen
      </Button>
      <Button variant="ghost" aria-pressed={fit} title="Scales the screen to the pane; off shows it 1:1" onclick={() => session?.setFit((fit = !fit))}>
        {fit ? 'Fit to pane' : 'Actual size (1:1)'}
      </Button>
      <Button variant="ghost" aria-pressed={viewOnly} onclick={() => session?.setViewOnly((viewOnly = !viewOnly))}>
        View only: {viewOnly ? 'on' : 'off'}
      </Button>
      <Button
        variant="ghost"
        disabled={viewOnly}
        disabledReason="View only is on."
        onclick={() => {
          session?.ctrlAltDel();
          session?.focus();
        }}
      >
        Send Ctrl+Alt+Del
      </Button>
      <label class="lr-setting__toggle small">
        <input type="checkbox" role="switch" checked={clipboard} onchange={toggleClipboard} />
        Clipboard
      </label>
      <span class="small muted">Alt+Shift+Up releases the keyboard from the remote screen.</span>
      {#if session?.name}<span class="small muted name-of-desktop" title={session.name}>{session.name}</span>{/if}
    </div>
    {#if clipboard && session}
      <div class="clip">
        <label class="lr-field__label" for="{uid}-in">Remote clipboard</label>
        <textarea id="{uid}-in" class="lr-input lr-input--mono" rows="2" readonly value={session.clipboardText}></textarea>
        <Button disabled={!session.clipboardText} onclick={copy}>Copy to this computer</Button>
        <label class="lr-field__label" for="{uid}-out">Text to send</label>
        <textarea id="{uid}-out" class="lr-input lr-input--mono" rows="2" bind:value={outgoing} disabled={viewOnly}></textarea>
        <Button disabled={!outgoing || viewOnly} onclick={() => session?.sendClipboard(outgoing) && (outgoing = '')}>Send text</Button>
        <Button disabled={viewOnly} onclick={sendMine}>Send my clipboard</Button>
        <span class="small muted" role="status">{session.notice || copied}</span>
      </div>
    {/if}
  {/if}

  {#if pane.disconnected}
    <div class="ended">
      <p class="small">
        {pane.restored === 'session'
          ? 'From your previous session. Nothing is connected until you connect.'
          : pane.restored
            ? 'Restored from a saved layout. Nothing is connected until you connect.'
            : 'Not connected.'}
      </p>
      <Button onclick={onReconnect}>Connect</Button>
    </div>
  {:else if failure}
    <div class="ended"><Button onclick={onReconnect}>Reconnect</Button></div>
  {:else if session?.phase === 'closed' && session.ended}
    {#if (session.ended.code === 'key_locked' || session.ended.code === 'second_password') && session.ended.key}
      <SshAskForm {ask} code={session.ended.code} message={session.ended.message} key_={session.ended.key} onRetry={onReconnect} />
    {/if}
    <div class="ended">
      <p class="small" role="alert">{session.ended.message}</p>
      {#if hostKeyCodes.includes(session.ended.code)}
        <Button onclick={onShowHostKey}>{hostKeyButton(session.ended.code)}</Button>
      {:else if credentialCodes.includes(session.ended.code)}
        <Button onclick={onShowHostKey}>Show host settings</Button>
      {/if}
      {#if vncPasswordCodes.includes(session.ended.code) && changeLogin?.can(pane.workspace)}
        {@const refused = session.ended.code === 'password_rejected'}
        <Button
          variant="primary"
          onclick={() =>
            changeLogin.open({
              workspace: pane.workspace,
              hostId: pane.hostId,
              hostName: pane.hostName,
              endpointId: pane.endpointId,
              kind: 'vnc',
              refused,
            })}>{refused ? 'Enter the new password' : 'Enter the password'}</Button
        >
      {/if}
      <Button onclick={onReconnect}>Reconnect</Button>
    </div>
  {/if}

  {#if choosing}
    <div class="login" role="group" aria-label="VNC password">
      <p class="small">This endpoint has a stored password. VNC reads the first 8 characters of a password only.</p>
      <div class="lr-dialog__actions">
        <Button onclick={() => choose(false)}>Type a password</Button>
        <Button variant="primary" onclick={() => choose(true)}>Use stored password</Button>
      </div>
    </div>
  {/if}

  {#if session?.asks}
    <!-- A login typed here is never stored. -->
    <form class="login" onsubmit={login} aria-label="VNC login">
      <p class="small">The server asks for a login. It is kept in this pane only and sent to the server, never stored.</p>
      {#if session.asks.includes('username')}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-user">User name</label>
          <input id="{uid}-user" class="lr-input" autocomplete="off" spellcheck="false" bind:value={username} oninput={onUsed} />
        </div>
      {/if}
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-password">Password</label>
        <input id="{uid}-password" class="lr-input" type="password" autocomplete="off" bind:value={password} oninput={onUsed} />
      </div>
      {#if !session.asks.includes('username')}
        <p class="small">VNC reads the first 8 characters of a password only.</p>
      {/if}
      <div class="lr-dialog__actions">
        <Button onclick={() => session?.close()}>Cancel</Button>
        <Button type="submit" variant="primary">Log in</Button>
      </div>
    </form>
  {/if}

  <div class="screen" bind:this={screen}></div>
</section>

{#if confirming}
  <RemoteConfirm
    what="VNC"
    hostName={pane.hostName}
    environment={pane.environment}
    address={pane.endpoint}
    onConfirm={confirmProd}
    onClose={cancelConfirm}
  />
{/if}

<style>
  .pane {
    display: flex;
    flex-direction: column;
    flex: 1;
    min-width: 0;
    min-height: 0;
    background: var(--bg-000);
  }

  .hidden {
    display: none;
  }

  .head,
  .bar,
  .clip,
  .ended {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
    padding: var(--space-1) var(--space-3);
    background: var(--bg-100);
    color: var(--ink-100);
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

  .name-of-desktop {
    max-width: 20rem;
    overflow: hidden;
    text-overflow: ellipsis;
    white-space: nowrap;
  }

  .muted {
    color: var(--ink-200);
  }

  .state {
    margin-left: auto;
    color: var(--ink-200);
  }

  .banner {
    margin: 0;
    padding: var(--space-2) var(--space-3);
    background: var(--bg-200);
    color: var(--ink-100);
    border-left: 4px solid var(--border-200);
  }

  .banner.warn {
    border-left-color: var(--status-warn);
  }

  .ended p {
    margin: 0;
    flex: 1;
  }

  .clip textarea {
    flex: 1;
    min-width: 12rem;
  }

  .login {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    max-width: 24rem;
    padding: var(--space-3);
    color: var(--ink-100);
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

  /* noVNC fills this; the ring shows that the keyboard is on the remote screen. */
  .screen {
    flex: 1;
    min-height: 0;
    overflow: hidden;
  }

  .screen:focus-within {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }
</style>
