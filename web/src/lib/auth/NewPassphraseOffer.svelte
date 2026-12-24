<!--
  Offered after the recovery key unsealed the vault (R0.15): set a new
  passphrase with it, or later. The key is the caller's and is dropped on
  onDone; what is typed here is cleared after each submit.
-->
<script lang="ts" module>
  /** How long the key may be used here without typing it again. */
  export const offerMs = 5 * 60_000;
</script>

<script lang="ts">
  import { onDestroy } from 'svelte';
  import { errorText, getApi } from '../api';
  import { changePassphrase } from '../admin/vault-api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import { newPassphraseError, passphraseHelp } from './passphrase';

  interface Props {
    recoveryKey: string;
    onDone: (changed: boolean) => void;
    /** The offer stood for offerMs: whoever sits here now may be someone else. */
    onExpired: () => void;
  }
  let { recoveryKey, onDone, onExpired }: Props = $props();

  const api = getApi();
  let first = $state('');
  let again = $state('');
  let error = $state('');
  let busy = $state(false);

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    error = newPassphraseError(first, again);
    const next = first;
    first = again = '';
    if (error) return;
    busy = true;
    const res = await changePassphrase(api, { recoveryKey }, next);
    busy = false;
    if (res.ok) onDone(true);
    else error = errorText(res);
  }

  const timer = setTimeout(() => onExpired(), offerMs);
  onDestroy(() => {
    clearTimeout(timer);
    first = again = '';
  });
</script>

<section class="offer" aria-labelledby="offer-title">
  <h2 id="offer-title" class="body-strong">Set a new vault passphrase</h2>
  <p class="body">
    The vault is open. If the passphrase is lost, set a new one now. Your recovery key keeps working.
  </p>
  <form class="lr-formrow" onsubmit={submit} aria-label="Set a new vault passphrase">
    <Input
      label="New passphrase"
      name="new-vault-passphrase"
      type="password"
      autocomplete="section-vault new-password"
      required
      help={passphraseHelp}
      bind:value={first}
    />
    <Input
      label="Repeat the new passphrase"
      name="new-vault-passphrase-repeat"
      type="password"
      autocomplete="section-vault new-password"
      required
      bind:value={again}
    />
    <Button type="submit" variant="primary" disabled={busy}>Set new passphrase</Button>
    <Button disabled={busy} onclick={() => onDone(false)}>Later</Button>
  </form>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
</section>

<style>
  .offer {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-3) var(--space-4);
    background: var(--bg-200);
    border-bottom: 1px solid var(--border-100);
  }

  .offer h2,
  .offer p {
    margin: 0;
  }
</style>
