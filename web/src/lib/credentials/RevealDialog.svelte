<!--
  Shows a profile's secret (T15). The secret lives only in this component's
  state: it is cleared after revealMs, when the page is hidden, when the
  dialog closes and when it unmounts (workspace switch, sign-out). It is
  never put in the URL, storage, a log or an error message.

  Before it shows one the server may ask to confirm who the user is (R0.15,
  T189). What is typed for that is cleared after each submit and on close.
-->
<script lang="ts" module>
  /** How long a revealed secret stays on screen. */
  export const revealMs = 60_000;
</script>

<script lang="ts">
  import { onDestroy, tick } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { teamId } from '../team/team';
  import { confirmAtProvider, revealSecret, type Confirm, type Profile, type Proof } from './api';

  interface Props {
    workspace: string;
    profile: Profile;
    onClose: () => void;
    /** Leaves the page for the sign-in provider. */
    go?: (url: string) => void;
  }

  let { workspace, profile, onClose, go = (url: string) => location.assign(url) }: Props = $props();

  const api = getApi();
  const uid = $props.id();

  let secret = $state('');
  let busy = $state(false);
  let error = $state('');
  /** Why a shown secret was cleared, or '' while none was. */
  let cleared = $state('');
  let copied = $state('');
  let timer: ReturnType<typeof setTimeout> | undefined;
  let alive = true;
  let gen = 0;

  /** The confirmation the server asks for, or null. */
  let ask = $state<Confirm | null>(null);
  let passphrase = $state('');
  let password = $state('');
  let code = $state('');
  let form = $state<HTMLFormElement>();

  const needsCode = $derived(ask?.method === 'password_code' || ask?.method === 'directory_code');
  const directory = $derived(ask?.method === 'directory' || ask?.method === 'directory_code');

  function forgetTyped() {
    passphrase = password = code = '';
  }

  async function focusField(name: string) {
    await tick();
    form?.querySelector<HTMLInputElement>(`input[name="${name}"]`)?.focus();
  }

  const fieldOf = (c: Confirm) => (c.method === 'passphrase' ? 'vault-passphrase' : 'current-password');

  const word = $derived(profile.secretType === 'private_key' ? 'private key' : 'password');

  function wipe(why: string) {
    clearTimeout(timer);
    gen++;
    busy = false;
    if (secret) cleared = why;
    secret = '';
    copied = '';
  }

  async function reveal(proof: Proof = {}) {
    wipe('');
    cleared = '';
    error = '';
    busy = true;
    const at = gen;
    const res = await revealSecret(api, workspace, profile.id, proof);
    if (!alive || at !== gen) return;
    busy = false;
    if (!res.ok) {
      if (res.confirm) {
        ask = res.confirm;
        if (ask.method !== 'none' && ask.method !== 'provider') void focusField(fieldOf(ask));
        return;
      }
      // Another way of confirming now applies: ask the server again.
      if (res.code === 'confirm_method') ask = null;
      error = errorText(res);
      if (ask) void focusField(res.code === 'wrong_code' ? 'one-time-code' : fieldOf(ask));
      return;
    }
    ask = null;
    if (document.visibilityState === 'hidden') {
      cleared = 'It was cleared because the page was hidden.';
      return;
    }
    secret = res.data;
    timer = setTimeout(() => wipe('It was cleared after one minute.'), revealMs);
  }

  function confirm(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !ask) return;
    const proof: Proof =
      ask.method === 'passphrase' ? { passphrase } : needsCode ? { password, code: code.trim() } : { password };
    forgetTyped();
    void reveal(proof);
  }

  async function confirmProvider() {
    if (busy) return;
    busy = true;
    error = '';
    const at = gen;
    const res = await confirmAtProvider(api);
    if (!alive || at !== gen) return;
    busy = false;
    if (res.ok) go(res.data);
    else error = errorText(res);
  }

  async function copy() {
    const at = gen;
    try {
      await navigator.clipboard.writeText(secret);
      if (at === gen) copied = 'Copied. The clipboard is not cleared later.';
    } catch {
      if (at === gen) copied = 'Copying failed. Select the text and copy it.';
    }
  }

  function onVisibility() {
    if (document.visibilityState !== 'hidden') return;
    const inFlight = busy;
    wipe('It was cleared because the page was hidden.');
    // A reveal answered after this is dropped, but the server has audited it.
    if (inFlight) {
      cleared = 'It was cleared because the page was hidden.';
      ask = null;
    }
  }

  function close() {
    forgetTyped();
    wipe('');
    onClose();
  }

  onDestroy(() => {
    alive = false;
    forgetTyped();
    wipe('');
  });

  void reveal();
</script>

<svelte:document onvisibilitychange={onVisibility} />

<Dialog title="Reveal {word} of {profile.name}" onClose={close} dirty={false}>
  <p class="lr-dialog__notice">
    This reveal is recorded in the audit log. The {word} is shown for one minute. Copy does not clear the clipboard
    afterwards. One confirmation of who you are holds for 5 minutes in this session.
  </p>
  {#if ask?.method === 'none'}
    <p class="lr-field__error" role="alert">{ask.message}</p>
  {:else if ask?.method === 'provider'}
    {#if teamId}
      <p class="lr-dialog__body">
        Your account confirms at {ask.providerName}, which this window cannot do. Reveal it in this server's web app.
      </p>
    {:else}
      <p class="lr-dialog__body">
        Confirm that it is you at {ask.providerName} first. The page then comes back to Credential profiles, and Reveal
        works for 5 minutes.
      </p>
      <div><Button disabled={busy} onclick={confirmProvider}>Confirm at {ask.providerName}</Button></div>
    {/if}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {:else if ask}
    <form class="lr-dialog__form" bind:this={form} onsubmit={confirm} aria-label="Confirm that it is you">
      <p class="lr-dialog__body">Confirm that it is you first.</p>
      {#if ask.method === 'passphrase'}
        <Input
          label="Vault passphrase"
          name="vault-passphrase"
          type="password"
          autocomplete="section-vault current-password"
          required
          bind:value={passphrase}
        />
      {:else}
        <Input
          label={directory ? 'Directory password' : 'Your password'}
          name="current-password"
          type="password"
          autocomplete="current-password"
          required
          bind:value={password}
        />
        {#if needsCode}
          <Input
            label="Code or recovery code"
            name="one-time-code"
            autocomplete="one-time-code"
            spellcheck="false"
            autocapitalize="off"
            maxlength={32}
            required
            help="6 digits from your authenticator app, or a recovery code."
            bind:value={code}
          />
        {/if}
      {/if}
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      <div><Button type="submit" variant="primary" disabled={busy}>Confirm and reveal</Button></div>
    </form>
  {:else if busy}
    <p class="lr-dialog__body" role="status">Revealing…</p>
  {:else if error}
    <p class="lr-field__error" role="alert">{error}</p>
  {:else if secret}
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-secret">{profile.secretType === 'private_key' ? 'Private key' : 'Password'}</label>
      {#if profile.secretType === 'private_key'}
        <textarea id="{uid}-secret" class="lr-input lr-input--mono" readonly rows="8" spellcheck="false" autocomplete="off" value={secret}></textarea>
      {:else}
        <input id="{uid}-secret" class="lr-input lr-input--mono" readonly spellcheck="false" autocomplete="off" value={secret} />
      {/if}
      {#if copied}<p class="lr-field__help" role="status">{copied}</p>{/if}
    </div>
  {:else if cleared}
    <p class="lr-dialog__body" role="status">The {word} is no longer shown. {cleared}</p>
  {/if}
  <div class="lr-dialog__actions">
    {#if secret}
      <Button onclick={copy}>Copy</Button>
    {:else if !busy && !ask}
      <Button onclick={() => reveal()}>Reveal again</Button>
    {/if}
    <Button variant="primary" onclick={close}>Close</Button>
  </div>
</Dialog>
