<!--
  One Remote Desktop inside Lumarack (R0.19D). Before a login is typed, the
  server's certificate is read: only one that a workspace admin confirmed
  lets the login form appear, and the server side compares it again when the
  screen connects (T227). On a prod host the name is typed first. The
  password is typed for each connection, goes to the viewer and is dropped
  (T228). The clipboard is shared only when chosen here. The screen takes
  every key, so Alt+Shift+Up gives the keyboard back, and the app's own
  shortcuts are handed on. RDP panes are not part of MultiExec, Run Command
  or runbooks.
-->
<script lang="ts">
  import Columns2 from '@lucide/svelte/icons/columns-2';
  import Keyboard from '@lucide/svelte/icons/keyboard';
  import Maximize2 from '@lucide/svelte/icons/maximize-2';
  import Rows2 from '@lucide/svelte/icons/rows-2';
  import X from '@lucide/svelte/icons/x';
  import { onMount, tick, untrack, type Snippet } from 'svelte';
  import { errorText, getApi, type LockedKey, type SocketTicket } from '../api';
  import { fieldPasteKeys, readClipboard } from '../clipboard';
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { getShell } from '../shell';
  import OwnTabButtons, { type OwnTab } from '../terminal/OwnTabButtons.svelte';
  import type { Edge, Pane } from '../terminal/tabs.svelte';
  import { getChangeLogin } from '../credentials/change-login';
  import SshAskForm from '../credentials/SshAsk.svelte';
  import { SshAsk } from '../credentials/ssh-ask.svelte';
  import { credentialCodes, hostKeyButton, hostKeyCodes } from '../terminal/session.svelte';
  import type { Environment } from '../types';
  import { getHost, resolvedSettings } from '../workspace/api';
  import { loadRdp, screenSize, type RdpModule } from './rdp';
  import { RdpSession } from './rdp-session.svelte';
  import { confirmRdpCert, forgetRdpCert, rdpCheck, rdpScreenPath, type RdpCert, type RdpCheck } from './remote';
  import RemoteConfirm from './RemoteConfirm.svelte';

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
    /** The ways out of a full screen, which here stand in the header: the remote screen needs the room. */
    exits?: Snippet;
    /** Opens this screen in another window, disconnected there; absent where it cannot. */
    onNewWindow?: () => void;
    /** Opens the target in this computer's own client; absent in pop-out windows. */
    onClient?: () => void;
  }

  let { pane, visible, focused = false, focusAsk = 0, isShortcut, onSplit, onClose, ownTab, onReconnect, onShowHostKey, onMaximize, exits, onNewWindow, onClient }: Props = $props();

  const api = getApi();
  const ask = untrack(() => new SshAsk(api, { workspace: pane.workspace, hostId: pane.hostId, hostName: pane.hostName, endpointId: pane.endpointId }));
  const admin = untrack(() => getChangeLogin()?.can(pane.workspace) ?? false);
  const webview = getShell()?.webview?.() ?? getShell()?.desktop?.() ?? false;
  /** Lumarack itself runs in this window, rather than on a team server. */
  const local = getShell()?.desktop?.() ?? false;
  const uid = $props.id();

  let area = $state<HTMLDivElement>();
  let canvas = $state<HTMLCanvasElement>();
  let pointer = $state<HTMLCanvasElement>();
  let head = $state<HTMLElement>();
  let form = $state<HTMLFormElement>();
  let session = $state<RdpSession | null>(null);
  let failure = $state<{ message: string; code?: string; key?: LockedKey } | null>(null);
  let confirming = $state(false);
  let check = $state<RdpCheck | null>(null);
  let certError = $state('');
  let busy = $state(false);
  let prodConfirmed = false;

  let username = $state('');
  let domain = $state('');
  let password = $state('');
  let clipboard = $state(false);
  let loginError = $state('');
  /** The viewer is being loaded, or the ticket fetched. */
  let opening = $state(false);
  let outgoing = $state('');
  let copied = $state('');
  /** The clipboard panel lies over the screen, so that the server's screen keeps its size. */
  let clipOpen = $state(false);
  /** What the panel says, and what it said when it was last open. */
  const clipSays = $derived(session ? session.notice + session.clipboardText : '');
  let clipSaid = $state('');
  const clipNews = $derived(!clipOpen && !!clipSays && clipSays !== clipSaid);

  const connected = $derived(session?.phase === 'connected');
  /** The certificate is the confirmed one, and nothing is connected or connecting. */
  const asking = $derived(check?.state === 'confirmed' && !session && !opening);
  const env = $derived(pane.environment ?? 'none');
  const pathText = { direct: 'Direct', jump: 'Through the jump host', ssh: 'Through SSH' };

  $effect(() => {
    if (session?.ended?.code === 'session_ended') void api.send('GET', '/api/session');
  });

  let gone = false;

  /** Reads the environment and the endpoint as they are now: a prod host is confirmed first. */
  async function start() {
    const [settings, host] = await Promise.all([resolvedSettings(api, pane.workspace, { host: pane.hostId }), getHost(api, pane.workspace, pane.hostId)]);
    if (gone) return;
    if (!settings.ok) {
      failure = { message: errorText(settings) };
      return;
    }
    if (!host.ok) {
      failure = { message: errorText(host) };
      return;
    }
    pane.environment = (settings.data.environment.value as Environment | null) ?? null;
    const e = host.data.endpoints.find((x) => x.id === pane.endpointId && x.kind === 'rdp');
    if (!e) {
      failure = { message: 'That Remote Desktop endpoint is gone.' };
      return;
    }
    username = e.username ?? '';
    domain = e.domain ?? '';
    clipboard = !!e.share?.clipboard;
    if (pane.environment === 'prod') confirming = true;
    else await look();
  }

  /** Reads the server's certificate: no login, nothing on its screen. */
  async function look() {
    failure = null;
    certError = '';
    check = null;
    const res = await rdpCheck(api, pane.workspace, pane.hostId, pane.endpointId, prodConfirmed);
    if (gone) return;
    if (!res.ok) {
      failure = { message: errorText(res), code: res.code, key: 'key' in res ? res.key : undefined };
      // The host became prod since the pane opened.
      if (res.code === 'prod_unconfirmed') pane.environment = 'prod';
      return;
    }
    check = res.data;
    await tick();
    if (check?.state === 'confirmed' && visible) focusForm();
  }

  function focusForm() {
    form?.querySelector<HTMLInputElement>(username ? 'input[type=password]' : 'input')?.focus();
  }

  const failed = () => {
    if (!gone) failure = { message: 'The Remote Desktop viewer could not be loaded. Reload the page and try again.' };
    opening = false;
  };

  function confirmProd() {
    confirming = false;
    prodConfirmed = true;
    void look().catch(failed);
  }

  function cancelConfirm() {
    confirming = false;
    pane.disconnected = true;
  }

  async function changeCert(run: () => ReturnType<typeof forgetRdpCert>) {
    if (busy) return;
    busy = true;
    certError = '';
    const res = await run();
    busy = false;
    if (gone) return;
    if (res.ok) await look();
    else certError = errorText(res);
  }
  const trust = () => changeCert(() => confirmRdpCert(api, pane.workspace, pane.hostId, pane.endpointId, check!.seen.fingerprint));
  const forget = () => changeCert(() => forgetRdpCert(api, pane.workspace, pane.hostId, pane.endpointId));

  const sizeNow = () => screenSize(area!.clientWidth, area!.clientHeight, window.devicePixelRatio);

  async function login(event: SubmitEvent) {
    event.preventDefault();
    if (!asking) return;
    // DOMAIN\user is how people write it.
    const [, d, u] = /^([^\\]*)\\(.*)$/.exec(username.trim()) ?? [, domain.trim(), username.trim()];
    if (!u || !password) {
      loginError = u ? 'Enter the password.' : 'Enter the user name.';
      return;
    }
    loginError = '';
    const typed = { username: u, domain: d ?? '', password };
    password = '';
    opening = true;
    const path = rdpScreenPath(pane.workspace, pane.hostId, pane.endpointId);
    let module: RdpModule;
    let ticket: SocketTicket | undefined;
    try {
      module = await loadRdp();
      if (webview) {
        const res = await api.socketTicket(path);
        if (!res.ok) throw new Error('no ticket');
        ticket = res.data;
      }
    } catch {
      typed.password = '';
      return failed();
    }
    if (gone || !canvas || !pointer || !area) {
      typed.password = '';
      return;
    }
    session = new RdpSession(api.vncSocket(path, prodConfirmed, ticket, check?.nla ? '' : 'plain=ok'), module, typed, { canvas, pointer, size: sizeNow(), clipboard });
    opening = false;
  }

  /** Back to the form after a refused login. */
  function again() {
    session = null;
    void tick().then(focusForm);
  }

  function release() {
    session?.viewer?.releaseKeys();
    head?.querySelector<HTMLButtonElement>('button:not(:disabled)')?.focus();
  }

  function onKey(e: KeyboardEvent) {
    if (!connected) return;
    const out = e.altKey && e.shiftKey && !e.ctrlKey && !e.metaKey && e.code === 'ArrowUp';
    if (e.type === 'keydown' && (out || isShortcut(e))) {
      e.preventDefault();
      e.stopPropagation();
      if (out) release();
      else {
        session?.viewer?.releaseKeys();
        const { key, code, altKey, shiftKey, ctrlKey, metaKey, repeat } = e;
        window.dispatchEvent(new KeyboardEvent('keydown', { key, code, altKey, shiftKey, ctrlKey, metaKey, repeat }));
      }
      return;
    }
    session?.active();
    if (session?.viewer?.key(e)) {
      e.preventDefault();
      e.stopPropagation();
    }
  }

  function onButton(e: PointerEvent) {
    if (!connected) return;
    e.preventDefault();
    session?.active();
    if (e.type === 'pointerdown') {
      canvas?.focus({ preventScroll: true });
      canvas?.setPointerCapture?.(e.pointerId);
    }
    session?.viewer?.button(e, e.type === 'pointerdown');
  }

  // Not passive: the page must not scroll under the remote screen.
  function onWheel(e: WheelEvent) {
    if (!connected) return;
    e.preventDefault();
    session?.active();
    session?.viewer?.wheel(e);
  }

  /** The screen as large as the pane, in its own proportions. */
  function fit() {
    if (!canvas || !area || !canvas.width || !canvas.height) return;
    const k = Math.min(area.clientWidth / canvas.width, area.clientHeight / canvas.height);
    canvas.style.width = `${Math.max(1, Math.floor(canvas.width * k))}px`;
    canvas.style.height = `${Math.max(1, Math.floor(canvas.height * k))}px`;
  }

  onMount(() => {
    // A restored pane waits for Connect.
    if (pane.disconnected) return;
    const el = canvas!;
    el.addEventListener('wheel', onWheel, { passive: false });
    let later: ReturnType<typeof setTimeout> | undefined;
    const seen = new ResizeObserver(() => {
      fit();
      clearTimeout(later);
      // Hidden, the pane has no size; the server's screen keeps its own.
      if (area!.clientWidth && area!.clientHeight) later = setTimeout(() => connected && session?.viewer?.resize(sizeNow()), 300);
    });
    seen.observe(area!);
    // The viewer gives the canvas the size of the server's screen.
    const sized = new MutationObserver(fit);
    sized.observe(el, { attributes: true, attributeFilter: ['width', 'height'] });
    void start().catch(failed);
    return () => {
      gone = true;
      clearTimeout(later);
      seen.disconnect();
      sized.disconnect();
      el.removeEventListener('wheel', onWheel);
      password = '';
      session?.close();
    };
  });

  // As a terminal does: the pane that comes to the front takes the keyboard.
  $effect(() => {
    if (!visible || !connected) return;
    void focusAsk;
    const take = focused || !onClose;
    void tick().then(() => {
      fit();
      if (take) canvas?.focus({ preventScroll: true });
    });
  });

  function press(...keys: string[]) {
    session?.active();
    session?.viewer?.press(...keys);
    canvas?.focus({ preventScroll: true });
  }

  function toggleClip() {
    clipOpen = !clipOpen;
    clipSaid = clipSays;
    if (!clipOpen) canvas?.focus({ preventScroll: true });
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
    else session.sendClipboard(clip.text);
  }

  const day = (s: string) => {
    const d = new Date(s);
    return Number.isNaN(d.getTime()) ? 'unknown' : d.toLocaleDateString();
  };
</script>

{#snippet cert(c: RdpCert)}
  <span class="fingerprint mono-small">{c.fingerprint.match(/.{1,8}/g)?.join(' ')}</span>
  <span class="small muted">Name in it: {c.name || 'none'} · valid until {day(c.notAfter)}{c.confirmedAt ? ` · confirmed ${day(c.confirmedAt)}` : ''}</span>
{/snippet}

{#snippet client()}
  {#if onClient}<Button onclick={onClient}>Use this computer’s Remote Desktop</Button>{/if}
{/snippet}

<section class="pane" class:hidden={!visible} aria-label="Remote Desktop of {pane.hostName}">
  <header class="head edge-{env}" class:focused bind:this={head}>
    <span class="label name" title={pane.endpoint}>{pane.hostName}</span>
    <EnvironmentTag environment={pane.environment} />
    {#if !connected}<Badge status="unknown" label="Remote Desktop" />{/if}
    <span class="mono-small muted" class:spare={connected} title={session?.path ? `${pane.endpoint}. ${pathText[session.path]}` : pane.endpoint}>{pane.endpoint}</span>
    <span class="state small">
      {#if failure}
        <span role="status">Not connected</span>
      {:else if pane.disconnected}
        <span role="status">Not connected</span>
      {:else if confirming}
        <span role="status">Waiting for confirmation</span>
      {:else if connected}
        <span role="status">Connected</span>
      {:else if session?.phase === 'connecting' || opening}
        <span role="status">Connecting…</span>
      {:else if asking}
        <span role="status">Waiting for the login</span>
      {:else if check && !session}
        <span role="status">Waiting for the certificate</span>
      {:else if !session}
        <span role="status">Asking the server…</span>
      {/if}
    </span>
    {#if connected}
      <button type="button" class="act" aria-label="Type on screen" title="Gives the keyboard to the remote screen. Alt+Shift+Up takes it back." onclick={() => canvas?.focus()}>
        <Keyboard size={16} aria-hidden="true" />
      </button>
      <Button variant="ghost" title="Sends Ctrl+Alt+Del to the server" onclick={() => press('ControlLeft', 'AltLeft', 'Delete')}>Ctrl+Alt+Del</Button>
      <Button variant="ghost" title="Opens the server's Start menu" onclick={() => press('MetaLeft')}>Windows key</Button>
      {#if clipboard}
        <Button variant="ghost" aria-expanded={clipOpen} title="Clipboard text from and to the server" onclick={toggleClip}>
          Clipboard{clipNews ? ': new' : ''}
        </Button>
      {/if}
      <Button variant="ghost" title="Closes this screen; the session on the server goes on" onclick={() => session?.close()}>Disconnect</Button>
    {/if}
    {#if onNewWindow}
      <Button variant="ghost" title="Disconnects here and opens this screen in another window, where you connect again" onclick={onNewWindow}>
        New window
      </Button>
    {/if}
    {@render exits?.()}
    {#if onMaximize}
      <button type="button" class="act" aria-label="Maximize pane: {pane.hostName}" title="Maximize pane (Alt+Shift+F)" onclick={onMaximize}>
        <Maximize2 size={16} aria-hidden="true" />
      </button>
    {/if}
    {#if onSplit}
      <button type="button" class="act" aria-label="Split right: Remote Desktop on {pane.hostName}" title="Split right (Alt+Shift+=)" onclick={() => onSplit('right')}>
        <Columns2 size={16} aria-hidden="true" />
      </button>
      <button type="button" class="act" aria-label="Split down: Remote Desktop on {pane.hostName}" title="Split down (Alt+Shift+-)" onclick={() => onSplit('bottom')}>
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
    {#if (failure.code === 'key_locked' || failure.code === 'second_password') && failure.key}
      <SshAskForm {ask} code={failure.code} message={failure.message} key_={failure.key} onRetry={() => void look().catch(failed)} />
    {:else}
      <div class="ended">
        <p class="small" role="alert">{failure.message}</p>
        {#if failure.code && hostKeyCodes.includes(failure.code)}
          <Button onclick={onShowHostKey}>{hostKeyButton(failure.code)}</Button>
        {:else if failure.code && credentialCodes.includes(failure.code)}
          <Button onclick={onShowHostKey}>Show host settings</Button>
        {/if}
        {@render client()}
        <Button onclick={onReconnect}>Try again</Button>
      </div>
    {/if}
  {:else if session?.phase === 'closed' && session.ended}
    <div class="ended">
      <p class="small" role="alert">{session.ended.message}</p>
      {#if session.ended.code === 'login_refused'}
        <Button variant="primary" onclick={again}>Enter the login again</Button>
      {/if}
      {@render client()}
      <Button onclick={onReconnect}>Reconnect</Button>
    </div>
  {:else if check && check.state !== 'confirmed'}
    <div class="login" role="group" aria-label="Certificate of the server">
      {#if check.state === 'changed' && check.confirmed}
        <p class="small" role="alert">
          The server shows another certificate than the confirmed one. Windows makes itself a new one about every six months, but
          somebody else may also be answering. Nothing was sent to it.
        </p>
        <p class="small label">Confirmed until now</p>
        {@render cert(check.confirmed)}
        <p class="small label">Shown now</p>
      {:else}
        <p class="small">Nobody has confirmed this server’s certificate yet. It shows who answers, before you type a password. SHA-256:</p>
      {/if}
      {@render cert(check.seen)}
      {#if admin}
        <p class="small">
          Compare it with the one on the server itself. In PowerShell there, as administrator:
          <code class="mono-small command">Get-ChildItem 'Cert:\LocalMachine\Remote Desktop' | ForEach-Object {'{'} $_.GetCertHashString('SHA256') {'}'}</code>
        </p>
      {:else}
        <p class="small">A workspace admin must compare and confirm it, in the main window.</p>
      {/if}
      {#if certError}<p class="lr-field__error" role="alert">{certError}</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={() => void look().catch(failed)}>Check again</Button>
        {#if admin}<Button variant="primary" disabled={busy} onclick={trust}>It is the same: confirm</Button>{/if}
      </div>
    </div>
  {:else if asking}
    <!-- A login typed here is never stored. -->
    <form class="login" bind:this={form} onsubmit={login} aria-label="Remote Desktop login" novalidate>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-user">User name</label>
        <input id="{uid}-user" class="lr-input" autocomplete="off" spellcheck="false" maxlength="256" bind:value={username} />
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-domain">Domain (if any)</label>
        <input id="{uid}-domain" class="lr-input" autocomplete="off" spellcheck="false" maxlength="256" bind:value={domain} />
      </div>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-password">Password</label>
        <input id="{uid}-password" class="lr-input" type="password" autocomplete="off" maxlength="512" data-transient bind:value={password} />
        <p class="lr-field__help">Used for this connection only, never stored.</p>
      </div>
      {#if check && !check.nla}
        <p class="small" role="note">
          This server takes logins without Network Level Authentication. The password then passes, unencrypted, through the
          memory of {local ? 'this app' : 'the Lumarack server'}; on the network it stays encrypted.
        </p>
      {/if}
      <label class="lr-setting__toggle small">
        <input type="checkbox" bind:checked={clipboard} />
        Share clipboard text with the server
      </label>
      <p class="small muted">The remote screen takes every key. Alt+Shift+Up gives the keyboard back.</p>
      {#if loginError}<p class="lr-field__error" role="alert">{loginError}</p>{/if}
      <div class="lr-dialog__actions">
        {@render client()}
        <Button type="submit" variant="primary">Connect</Button>
      </div>
      {#if check?.confirmed && admin}
        <details>
          <summary class="small">Certificate</summary>
          <div class="known">
            {@render cert(check.confirmed)}
            {#if certError}<p class="lr-field__error" role="alert">{certError}</p>{/if}
            <Button disabled={busy} onclick={forget}>Forget this certificate</Button>
          </div>
        </details>
      {/if}
    </form>
  {/if}

  <div class="screen" class:off={!connected} bind:this={area}>
    <!-- A screen to work on, not a picture: a screen reader is to pass every key on. -->
    <!-- svelte-ignore a11y_no_interactive_element_to_noninteractive_role, a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
    <canvas
      bind:this={canvas}
      tabindex={connected ? 0 : -1}
      role="application"
      aria-label="Remote screen of {pane.hostName}"
      aria-describedby="{uid}-keys"
      onkeydown={onKey}
      onkeyup={onKey}
      onblur={() => session?.viewer?.releaseKeys()}
      onpointerdown={onButton}
      onpointerup={onButton}
      onpointermove={(e) => connected && session?.viewer?.move(e)}
      oncontextmenu={(e) => e.preventDefault()}
    ></canvas>
    <span id="{uid}-keys" hidden>Alt+Shift+Up releases the keyboard.</span>
    <canvas class="pointer" bind:this={pointer} hidden aria-hidden="true"></canvas>
    {#if connected && clipboard && clipOpen && session}
      <div class="clip" role="group" aria-label="Clipboard">
        <label class="lr-field__label" for="{uid}-in">Remote clipboard</label>
        <textarea id="{uid}-in" class="lr-input lr-input--mono" rows="3" readonly value={session.clipboardText}></textarea>
        <Button disabled={!session.clipboardText} onclick={copy}>Copy to this computer</Button>
        <label class="lr-field__label" for="{uid}-out">Text to send</label>
        <textarea id="{uid}-out" class="lr-input lr-input--mono" rows="3" bind:value={outgoing}></textarea>
        <div class="lr-dialog__actions">
          <Button disabled={!outgoing} onclick={() => session?.sendClipboard(outgoing) && (outgoing = '')}>Send text</Button>
          <Button onclick={sendMine}>Send my clipboard</Button>
        </div>
        <span class="small muted" role="status">{session.notice || copied}</span>
        <Button variant="ghost" onclick={toggleClip}>Close</Button>
      </div>
    {/if}
  </div>
</section>

{#if confirming}
  <RemoteConfirm
    what="Remote Desktop"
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
    container-type: inline-size;
  }

  /* One row in most panes: the remote screen needs the height. The name's tooltip has the address too. */
  @container (max-width: 72rem) {
    .spare {
      display: none;
    }
  }

  .hidden {
    display: none;
  }

  .head,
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

  .muted {
    color: var(--ink-200);
  }

  .state {
    margin-left: auto;
    color: var(--ink-200);
  }

  .ended p,
  .login p {
    margin: 0;
  }

  .ended p {
    flex: 1;
  }

  .clip {
    position: absolute;
    top: var(--space-2);
    right: var(--space-2);
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    width: 24rem;
    max-width: calc(100% - 2 * var(--space-2));
    max-height: calc(100% - 2 * var(--space-2));
    overflow: auto;
    padding: var(--space-3);
    background: var(--bg-100);
    color: var(--ink-100);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
  }

  .login {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    max-width: 36rem;
    padding: var(--space-3);
    color: var(--ink-100);
    overflow: auto;
  }

  .known {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-2);
    padding-top: var(--space-2);
  }

  .fingerprint,
  .command {
    overflow-wrap: anywhere;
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

  /* Measured before it connects, so it keeps its place; only the picture is missing. */
  .screen {
    position: relative;
    display: flex;
    align-items: center;
    justify-content: center;
    flex: 1;
    min-height: 0;
    overflow: hidden;
  }

  .off canvas {
    visibility: hidden;
  }

  .screen canvas {
    display: block;
    outline: none;
    touch-action: none;
  }

  .screen canvas.pointer {
    position: absolute;
    pointer-events: none;
  }

  .screen canvas[hidden] {
    display: none;
  }

  /* The ring shows that the keyboard is on the remote screen. */
  .screen:has(canvas:focus) {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }
</style>
