<!--
  Desktop only (T8.D1): whether the system keychain (Windows Credential
  Manager or the Linux Secret Service) keeps an unseal key so the vault
  opens at launch. Turning it on needs the vault passphrase; turning it off
  removes the key from the vault and from the keychain. The passphrase is
  cleared after each submit. The page is not told the platform, so the
  wording names both.
-->
<script lang="ts">
  import { errorText, getApi, type DesktopStatus } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';

  const api = getApi();
  let status = $state<DesktopStatus | null>(null);
  let passphrase = $state('');
  let error = $state('');
  let notice = $state('');
  let busy = $state(false);

  async function load() {
    const res = await api.desktopStatus();
    if (res.ok) status = res.data;
    else error = `The keychain state could not be read. ${errorText(res)}`;
  }

  async function change(enabled: boolean, event?: SubmitEvent) {
    event?.preventDefault();
    if (busy) return;
    busy = true;
    error = notice = '';
    const res = await api.desktopKeychain(enabled, enabled ? passphrase : '');
    passphrase = '';
    busy = false;
    if (res.ok) notice = enabled ? 'The vault now opens when you start Lumarack.' : 'The vault now asks for the passphrase at every start.';
    else error = errorText(res);
    await load();
  }

  void load();
</script>

<section class="keychain" aria-labelledby="keychain-title">
  <h2 id="keychain-title" class="heading-2">Unlock with the system keychain</h2>
  {#if status && !status.keychainAvailable}
    <p class="body">
      No system keychain is available (Windows Credential Manager, or the Secret Service on Linux), so the passphrase is
      needed at every start.
    </p>
  {:else if status?.keychainEnabled}
    <p class="body">
      On. The system keychain keeps an unseal key for your account, and the vault opens when you start Lumarack. Anything
      running as you on this computer can open it.
    </p>
    <div><Button disabled={busy} onclick={() => change(false)}>Turn off</Button></div>
  {:else if status}
    <p class="body">Off. The vault asks for its passphrase at every start.</p>
    <form class="on" onsubmit={(e) => change(true, e)} aria-label="Turn on unlock with the system keychain">
      <Input
        label="Vault passphrase"
        name="vault-passphrase"
        type="password"
        autocomplete="section-vault current-password"
        required
        bind:value={passphrase}
      />
      <Button type="submit" variant="primary" disabled={busy || status.vault !== 'unsealed'}>Turn on</Button>
    </form>
    {#if status.vault !== 'unsealed'}<p class="small">Unseal the vault first.</p>{/if}
  {/if}
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {#if notice}<p class="body" role="status">{notice}</p>{/if}
</section>

<style>
  .keychain {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
  }

  h2,
  p {
    margin: 0;
  }

  .on {
    display: flex;
    align-items: flex-end;
    gap: var(--space-3);
  }
</style>
