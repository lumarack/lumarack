<!--
  Shows a profile's secret (T15). The secret lives only in this component's
  state: it is cleared after revealMs, when the page is hidden, when the
  dialog closes and when it unmounts (workspace switch, sign-out). It is
  never put in the URL, storage, a log or an error message.
-->
<script lang="ts" module>
  /** How long a revealed secret stays on screen. */
  export const revealMs = 60_000;
</script>

<script lang="ts">
  import { onDestroy } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { revealSecret, type Profile } from './api';

  interface Props {
    workspace: string;
    profile: Profile;
    onClose: () => void;
  }

  let { workspace, profile, onClose }: Props = $props();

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

  const word = $derived(profile.secretType === 'private_key' ? 'private key' : 'password');

  function wipe(why: string) {
    clearTimeout(timer);
    gen++;
    busy = false;
    if (secret) cleared = why;
    secret = '';
    copied = '';
  }

  async function reveal() {
    wipe('');
    cleared = '';
    error = '';
    busy = true;
    const at = gen;
    const res = await revealSecret(api, workspace, profile.id);
    if (!alive || at !== gen) return;
    busy = false;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    if (document.visibilityState === 'hidden') {
      cleared = 'It was cleared because the page was hidden.';
      return;
    }
    secret = res.data;
    timer = setTimeout(() => wipe('It was cleared after one minute.'), revealMs);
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
    if (inFlight) cleared = 'It was cleared because the page was hidden.';
  }

  function close() {
    wipe('');
    onClose();
  }

  onDestroy(() => {
    alive = false;
    wipe('');
  });

  void reveal();
</script>

<svelte:document onvisibilitychange={onVisibility} />

<Dialog title="Reveal {word} of {profile.name}" onClose={close}>
  <p class="lr-dialog__notice">
    This reveal is recorded in the audit log. The {word} is shown for one minute. Copy does not clear the clipboard
    afterwards.
  </p>
  {#if busy}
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
    {:else if !busy}
      <Button onclick={reveal}>Reveal again</Button>
    {/if}
    <Button variant="primary" onclick={close}>Close</Button>
  </div>
</Dialog>
