<!--
  Desktop first-run setup (T8.D1): the vault passphrase, typed twice, and
  whether Windows keeps an unseal key in its Credential Manager so the
  vault opens at launch. There is no account to create: the desktop has
  one local user, signed in by Windows. The passphrase is cleared after
  each submit.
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
    if (res.ok && res.data.warning) warning = res.data.warning;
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
      help="12 characters or more. It cannot be recovered: keep it in a password manager or offline."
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
        Unlock with Windows
        <span class="small help">
          {#if keychainAvailable}
            Windows keeps an unseal key for your account in its Credential Manager, so the vault opens when you start
            Lumarack. Anything running as you in Windows can then open it; leave this off to type the passphrase at
            every start.
          {:else}
            The Windows Credential Manager is not available, so the passphrase is needed at every start.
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
