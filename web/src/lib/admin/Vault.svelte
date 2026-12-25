<!--
  Administration, "Vault" (R0.15): change the unseal passphrase, with the
  current one or the recovery key, and make, replace or revoke the recovery
  key. Secrets live only here: cleared after each submit (a recovery key with
  a typing error stays, to be corrected), and when the page goes.
-->
<script lang="ts">
  import { onDestroy, tick } from 'svelte';
  import { errorText, getApi, type ApiError } from '../api';
  import { newPassphraseError, passphraseHelp } from '../auth/passphrase';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import RecoveryKeyDialog from './RecoveryKeyDialog.svelte';
  import NewDataKey from './NewDataKey.svelte';
  import { changePassphrase, createRecoveryKey, recoveryShown, recoveryStatus, revokeRecoveryKey, waitingDataKey } from './vault-api';

  const api = getApi();
  let alive = true;

  const why = (e: ApiError & { status: number }) => (e.status === 423 ? 'Unseal the vault first.' : errorText(e));

  let lost = $state(false);
  let current = $state('');
  let key = $state('');
  let first = $state('');
  let again = $state('');
  let error = $state('');
  let notice = $state('');
  let busy = $state(false);

  async function change(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    notice = '';
    error = newPassphraseError(first, again);
    const next = first;
    first = again = '';
    if (error) {
      current = '';
      return;
    }
    busy = true;
    const proof = lost ? { recoveryKey: key } : { passphrase: current };
    current = '';
    const res = await changePassphrase(api, proof, next);
    if (res.ok || res.code !== 'invalid_recovery_key') key = '';
    busy = false;
    if (res.ok) notice = 'The passphrase was changed.';
    else error = why(res);
  }

  function switchProof() {
    lost = !lost;
    current = key = first = again = error = notice = '';
  }

  /** Whether a recovery key exists; null until known. */
  let exists = $state<boolean | null>(null);
  /** The database file still waits to be cleaned of old rows. */
  let cleaning = $state(false);
  /** The old recovery key is dead, and nobody was shown the new one. */
  let unseen = $state(false);
  /** The data key whose recovery key nobody was shown, or 0. */
  let waiting = 0;
  /** A new data key is being made in the dialog below. */
  let making = $state(false);
  let lookAgain: ReturnType<typeof setTimeout> | undefined;
  let proof = $state('');
  let keyError = $state('');
  let keyNotice = $state('');
  let keyBusy = $state(false);
  /** A new recovery key, on screen once. */
  let shown = $state('');

  /** The key of a new data key is on screen from here on, and the server hears so. */
  function show(key: string, number: number) {
    shown = key;
    unseen = false;
    void tick().then(() => {
      if (alive && shown === key) void recoveryShown(api, number);
    });
  }

  async function load() {
    const res = await recoveryStatus(api);
    if (!alive) return;
    if (res.ok) {
      exists = res.data.exists;
      cleaning = res.data.cleaning === true;
      unseen = res.data.unseen === true && !shown && !making;
      waiting = res.data.number ?? 0;
      if (unseen && !shown) {
        // Its answer may still wait for this sign-in.
        const late = await waitingDataKey(api);
        if (!alive) return;
        if (late?.recoveryKey) {
          show(late.recoveryKey, late.number);
        }
      }
      clearTimeout(lookAgain);
      if (cleaning) lookAgain = setTimeout(() => void load(), 15_000);
    } else keyError = why(res);
  }

  async function create(event: SubmitEvent) {
    event.preventDefault();
    if (keyBusy || exists === null) return;
    keyBusy = true;
    keyError = keyNotice = '';
    const sent = proof;
    proof = '';
    const res = await createRecoveryKey(api, sent);
    if (!alive) return;
    keyBusy = false;
    if (res.ok) {
      exists = true;
      if (waiting) show(res.data, waiting);
      else shown = res.data;
    } else keyError = why(res);
  }

  async function revoke() {
    if (keyBusy) return;
    keyNotice = '';
    keyError = proof ? '' : 'Enter the current passphrase to revoke the recovery key.';
    if (keyError) return;
    keyBusy = true;
    const sent = proof;
    proof = '';
    const res = await revokeRecoveryKey(api, sent);
    if (!alive) return;
    keyBusy = false;
    if (res.ok) {
      exists = false;
      unseen = false;
      keyNotice = 'The recovery key was revoked.';
    } else keyError = why(res);
  }

  onDestroy(() => {
    alive = false;
    clearTimeout(lookAgain);
    current = key = first = again = proof = shown = '';
  });

  void load();
</script>

<section class="vault" aria-labelledby="vault-title">
  <h2 id="vault-title" class="heading-2">Vault</h2>

  <h3 class="body-strong">Change the passphrase</h3>
  <p class="body">
    Hosts, stored passwords and open sessions stay as they are. Unlock with the system keychain and key files keep
    working, and so does a recovery key. Backups made before the change still need the old passphrase.
  </p>
  <form class="lr-formrow" onsubmit={change} aria-label="Change the vault passphrase">
    {#if lost}
      <Input
        label="Recovery key"
        name="vault-recovery-key"
        autocomplete="off"
        spellcheck="false"
        autocapitalize="off"
        maxlength={256}
        size={76}
        mono
        required
        bind:value={key}
      />
    {:else}
      <Input
        label="Current passphrase"
        name="vault-passphrase"
        type="password"
        autocomplete="section-vault current-password"
        required
        bind:value={current}
      />
    {/if}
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
    <Button type="submit" variant="primary" disabled={busy}>Change passphrase</Button>
  </form>
  <div><Button variant="ghost" disabled={busy} onclick={switchProof}>{lost ? 'Use the current passphrase' : 'I lost the passphrase'}</Button></div>
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if notice}<p class="body" role="status">{notice}</p>{/if}

  <h3 class="body-strong">Recovery key</h3>
  <p class="body">
    A long key that opens the vault if the passphrase is lost. Without it a lost passphrase cannot be recovered.
    {#if exists === true}
      A recovery key exists. Replacing it stops the old key working at once. Backups made before can still be opened with
      a replaced or revoked key.
    {:else if exists === false}
      There is no recovery key yet.
    {/if}
  </p>
  {#if unseen}
    <p class="lr-field__error" role="alert">
      Your old recovery key does not work any more: a new data key replaced it, and the new one was never shown. Replace it here to get one that works.
    </p>
  {/if}
  {#if exists !== null}
    <form class="lr-formrow" onsubmit={create} aria-label="Recovery key">
      <Input
        label="Current passphrase"
        name="vault-passphrase"
        type="password"
        autocomplete="section-vault current-password"
        required
        bind:value={proof}
      />
      <Button type="submit" variant="primary" disabled={keyBusy}>{exists ? 'Replace recovery key' : 'Create recovery key'}</Button>
      {#if exists}
        <Button variant="danger" disabled={keyBusy} onclick={revoke}>Revoke recovery key</Button>
      {/if}
    </form>
  {/if}
  {#if keyError}<p class="lr-field__error" role="alert">{keyError}</p>{/if}
  {#if keyNotice}<p class="body" role="status">{keyNotice}</p>{/if}

  <NewDataKey bind:busy={making} onRecoveryKey={show} onDone={() => void load()} />
  {#if cleaning}
    <p class="body" role="status">
      The database file still holds what the old data key encrypted, until Lumarack can write the file anew. It tries again by itself, also after a
      restart. If this stays, check the free space on the disk.
    </p>
  {/if}
</section>

{#if shown}
  <RecoveryKeyDialog recoveryKey={shown} onClose={() => (shown = '')} />
{/if}

<style>
  .vault {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  h2,
  h3,
  p {
    margin: 0;
  }
</style>
