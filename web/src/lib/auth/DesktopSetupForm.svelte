<!--
  Desktop first-run setup (T8.D1): the vault passphrase, typed twice, and
  whether the system keychain keeps an unseal key so the vault opens at
  launch. There is no account to create: the desktop has one local user,
  signed in by the operating system. The passphrase is cleared after each
  submit. The page is not told the platform, so the wording names both
  keychains.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';

  /** onDone runs after setup (or when it was already complete). */
  let { keychainAvailable, onDone }: { keychainAvailable: boolean; onDone: () => void } = $props();

  const api = getApi();
  let passphrase = $state('');
  let passphrase2 = $state('');
  /** Off unless the person turns it on: the passphrase-only mode is the safer default. */
  let keychain = $state(false);
  let passphraseError = $state('');
  let error = $state('');
  let warning = $state('');
  let busy = $state(false);

  const keychainFailed =
    'The vault is set up, but the system keychain could not store the unseal key. Unseal with your passphrase, ' +
    'and try turning the keychain on again under Administration.';

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    error = '';
    passphraseError = passphrase === passphrase2 ? '' : 'The passphrases do not match.';
    if (passphraseError) {
      passphrase = passphrase2 = '';
      return;
    }
    busy = true;
    const res = await api.desktopSetup(passphrase, keychain && keychainAvailable);
    passphrase = passphrase2 = '';
    busy = false;
    // The server's warning text names Windows on every platform, so the
    // page words the one case it reports itself.
    if (res.ok && res.data.warning) warning = keychainFailed;
    else if (res.ok || res.status === 409) onDone();
    else error = errorText(res);
  }
</script>

{#if warning}
  <section class="auth-card" aria-labelledby="desktop-setup-warning">
    <h1 id="desktop-setup-warning" class="heading-2">Lumarack is set up</h1>
    <p class="lr-field__error" role="alert">{warning}</p>
    <Button variant="primary" onclick={onDone}>Continue</Button>
  </section>
{:else}
  <form class="auth-card" onsubmit={submit} aria-labelledby="desktop-setup-title">
    <h1 id="desktop-setup-title" class="heading-2">Set up Lumarack</h1>
    <p class="body">Choose the vault passphrase. It encrypts every credential you store on this computer.</p>
    <Input
      label="Vault passphrase"
      name="vault-passphrase"
      type="password"
      autocomplete="section-vault new-password"
      required
      help="12 characters or more. Keep it in a password manager or offline. A recovery key can be made later under Administration; without it a lost passphrase cannot be recovered."
      bind:value={passphrase}
    />
    <Input
      label="Repeat the vault passphrase"
      name="vault-passphrase-repeat"
      type="password"
      autocomplete="section-vault new-password"
      required
      error={passphraseError}
      bind:value={passphrase2}
    />
    <label class="check body">
      <input type="checkbox" name="keychain" bind:checked={keychain} disabled={!keychainAvailable} />
      <span>
        Unlock with the system keychain
        <span class="small help">
          {#if keychainAvailable}
            The system keychain (Windows Credential Manager, or the Secret Service on Linux) keeps an unseal key for your
            account, so the vault opens when you start Lumarack. Anything running as you on this computer can then open
            it; leave this off to type the passphrase at every start.
          {:else}
            No system keychain is available (Windows Credential Manager, or the Secret Service on Linux), so the
            passphrase is needed at every start.
          {/if}
        </span>
      </span>
    </label>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <Button type="submit" variant="primary" disabled={busy}>Set up</Button>
  </form>
{/if}

<style>
  .check {
    display: flex;
    align-items: flex-start;
    gap: var(--space-2);
  }

  .check input {
    margin-top: var(--space-1);
  }

  .help {
    display: block;
    color: var(--ink-200);
  }
</style>
