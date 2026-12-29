<!--
  Asks, in the pane that connects, for what the connection lacks (R0.19): the
  passphrase of a locked key, the password a server wants after the key, a
  login, or a look at a host key nobody has
  confirmed. It never connects by itself except after another pane opened the
  same key or typed that password.
-->
<script lang="ts">
  import { onMount, untrack } from 'svelte';
  import { errorText, getApi, type LockedKey } from '../api';
  import Button from '../components/Button.svelte';
  import { confirmHostKey, getHost, getHostKey, type HostKey } from '../workspace/api';
  import { getChangeLogin } from './change-login';
  import LoginFields from './LoginFields.svelte';
  import { emptyDraft, forgetSecret, noManager } from './login';
  import { openings, type Keep, type SshAsk } from './ssh-ask.svelte';

  interface Props {
    ask: SshAsk;
    code: string;
    message: string;
    /** The key, for key_locked and second_password. */
    key_?: LockedKey;
    /** The pane is in front and has the keyboard. */
    focused?: boolean;
    /** Connects again, with the ticket of a typed login if there is one. */
    onRetry: (login?: string) => void;
    onShowHost?: () => void;
    /** The button that connects again without an answer. */
    again?: string;
  }

  let { ask, code, message, key_, focused = false, onRetry, onShowHost, again = 'Reconnect' }: Props = $props();

  const api = getApi();
  const uid = $props.id();
  const place = untrack(() => ask.place);
  /** Admins store logins and confirm host keys; the server decides again. */
  const admin = untrack(() => getChangeLogin()?.can(place.workspace) ?? false);

  let passphrase = $state('');
  let password = $state('');
  let draft = $state(emptyDraft());
  let keep = $state<Keep>('once');
  let inFolder = $state(false);
  let hostKey = $state<HostKey | null>(null);
  let keyError = $state('');
  let error = $state('');
  let busy = $state(false);
  let form = $state<HTMLFormElement>();
  const asksLogin = $derived(code === 'no_credential' || code === 'login_second' || code === 'login_refused' || code === 'login_ticket' || code === 'login_method');
  const waiting = $derived(hostKey?.state === 'pending' && !hostKey.chainChanged ? hostKey.pending : null);

  // Many panes may wait for one key: whoever is asked first opens it for all.
  const before = untrack(() => (key_ ? openings(key_.id) : 0));
  $effect(() => {
    if (key_ && openings(key_.id) !== before) untrack(() => onRetry());
  });

  onMount(() => {
    if (focused) form?.querySelector<HTMLElement>('input, select')?.focus();
    if (admin && asksLogin) {
      void getHost(api, place.workspace, place.hostId).then((h) => (inFolder = h.ok && !!h.data.host.folderId));
    }
    if (code === 'host_key_unconfirmed') void readKey();
    return () => {
      passphrase = '';
      password = '';
      forgetSecret(draft);
    };
  });

  async function readKey() {
    const res = await getHostKey(api, place.workspace, place.hostId, place.endpointId);
    if (res.ok) hostKey = res.data;
    else keyError = errorText(res);
  }

  async function run(work: () => Promise<string>) {
    if (busy) return;
    busy = true;
    error = '';
    error = await work();
    busy = false;
  }

  const unlock = (e: SubmitEvent) => {
    e.preventDefault();
    void run(async () => {
      if (!key_) return '';
      if (!passphrase) return 'Enter the passphrase.';
      const typed = passphrase;
      passphrase = '';
      return ask.open(key_.id, typed);
    });
  };

  const second = (e: SubmitEvent) => {
    e.preventDefault();
    void run(async () => {
      if (!key_) return '';
      if (!password) return 'Enter the password.';
      const typed = password;
      password = '';
      return ask.hold(key_.id, key_.at ?? place.endpointId, typed);
    });
  };

  const login = (e: SubmitEvent) => {
    e.preventDefault();
    void run(async () => {
      const res = await ask.login(draft, keep);
      if ('error' in res) return res.error;
      onRetry(res.ticket);
      return '';
    });
  };

  const trust = () =>
    run(async () => {
      if (!waiting) return '';
      const res = await confirmHostKey(api, place.workspace, place.hostId, place.endpointId, waiting.fingerprint);
      if (!res.ok) {
        await readKey();
        return errorText(res);
      }
      onRetry();
      return '';
    });
</script>

<div class="ask">
  {#if code === 'key_locked' && key_}
    <form bind:this={form} class="lr-dialog__form" onsubmit={unlock}>
      <p class="small" role="status">The SSH key “{key_.name}” is locked. Its passphrase opens it for every host that uses it, until you lock or close Lumarack, or log out.</p>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-pass">Passphrase of the key</label>
        <input {...noManager} id="{uid}-pass" class="lr-input" type="password" autocomplete="off" bind:value={passphrase} />
      </div>
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div class="row">
        <Button type="submit" variant="primary" disabled={busy}>{busy ? 'Opening the key…' : 'Open key and connect'}</Button>
        <Button onclick={() => onRetry()}>{again}</Button>
      </div>
    </form>
  {:else if code === 'second_password' && key_}
    <form bind:this={form} class="lr-dialog__form" onsubmit={second}>
      <p class="small" role="alert">{message}</p>
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-second">Password after the key “{key_.name}”</label>
        <input {...noManager} id="{uid}-second" class="lr-input" type="password" autocomplete="off" aria-describedby="{uid}-second-help" bind:value={password} />
        <p id="{uid}-second-help" class="lr-field__help">
          It is the password of your user on the server, not the passphrase of the key. Lumarack remembers it until you lock or close it, or log out, and
          never stores it.
        </p>
      </div>
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div class="row">
        <Button type="submit" variant="primary" disabled={busy}>Connect</Button>
        <Button onclick={() => onRetry()}>{again}</Button>
      </div>
    </form>
  {:else if code === 'host_key_unconfirmed'}
    <p class="small" role="alert">
      {waiting ? `Lumarack has not connected to ${place.hostName} before. Nothing was sent to it yet.` : message}
    </p>
    {#if waiting}
      <dl class="small">
        <dt>Address</dt>
        <dd class="mono-small">{hostKey?.address}:{hostKey?.port}</dd>
        <dt>{waiting.type}</dt>
        <dd class="mono-small print">{waiting.fingerprint}</dd>
      </dl>
      {#if admin}
        <p class="small">
          Compare the fingerprint with the one the server shows itself, for example with
          <code class="mono-small">for f in /etc/ssh/ssh_host_*_key.pub; do ssh-keygen -lf $f; done</code>. If it differs, somebody else may be
          answering.
        </p>
      {:else}
        <p class="small">A workspace admin must compare and confirm it.</p>
      {/if}
    {:else if hostKey && hostKey.jumpChain.length > 0}
      <p class="small">It may be the key of a jump host in front of it: {hostKey.jumpChain.map((j) => j.name).join(', ')}. Open that host first.</p>
    {/if}
    {#if keyError || error}<p class="lr-field__error" role="alert">{error || keyError}</p>{/if}
    <div class="row">
      {#if waiting && admin}<Button variant="primary" disabled={busy} onclick={trust}>It is the same: confirm and connect</Button>{/if}
      {#if onShowHost}<Button onclick={onShowHost}>Show host key</Button>{/if}
      <Button onclick={() => onRetry()}>{again}</Button>
    </div>
  {:else if asksLogin}
    <form bind:this={form} class="lr-dialog__form" onsubmit={login} novalidate>
      <p class="small" role={code === 'no_credential' ? 'status' : 'alert'}>
        {code === 'no_credential' ? `No SSH login is stored for ${place.hostName}. Its host key is the confirmed one.` : message}
      </p>
      <LoginFields workspace={place.workspace} kind="ssh" bind:draft once={keep === 'once'} />
      {#if draft.secretType === 'private_key'}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-after">Password after the key, if the server wants one</label>
          <input {...noManager} id="{uid}-after" class="lr-input" type="password" autocomplete="off" bind:value={draft.second} />
        </div>
      {/if}
      {#if admin}
        <fieldset>
          <legend class="lr-field__label">Use it</legend>
          <label class="lr-setting__toggle small"><input type="radio" bind:group={keep} value="once" /> Only this time</label>
          <label class="lr-setting__toggle small"><input type="radio" bind:group={keep} value="host" /> Save for this host</label>
          {#if inFolder}
            <label class="lr-setting__toggle small"><input type="radio" bind:group={keep} value="folder" /> Save for the folder: every host in it without a login of its own</label>
          {/if}
        </fieldset>
        {#if keep !== 'once'}<p class="lr-field__help">It is saved once the host has accepted it.</p>{/if}
      {:else}
        <p class="lr-field__help">It is used for this connection only and stored nowhere.</p>
      {/if}
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div class="row">
        <Button type="submit" variant="primary" disabled={busy}>Connect</Button>
        {#if onShowHost}<Button onclick={onShowHost}>Show host settings</Button>{/if}
        <Button onclick={() => onRetry()}>{again}</Button>
      </div>
    </form>
  {/if}
</div>

<style>
  .ask {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    padding: var(--space-3);
    max-height: 100%;
    overflow-y: auto;
  }
  .row {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }
  fieldset {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    border: none;
    min-width: 0;
  }
  legend {
    padding: 0;
    margin-bottom: var(--space-2);
  }
  dl,
  dd,
  p {
    margin: 0;
  }
  .print {
    overflow-wrap: anywhere;
  }
</style>
