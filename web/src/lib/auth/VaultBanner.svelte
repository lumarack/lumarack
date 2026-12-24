<!--
  Shown while the vault is sealed. Instance admins get the unseal form; the
  server still decides who may unseal (T6). The recovery key (R0.15) opens it
  too. What is typed is cleared after each submit, except a recovery key with
  a typing error, so that it can be corrected.
-->
<script lang="ts">
  import { onDestroy } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';

  interface Props {
    admin: boolean;
    onChange: () => void;
    /** Given the recovery key that just unsealed, to set a new passphrase with. */
    onRecovered?: (recoveryKey: string) => void;
  }

  let { admin, onChange, onRecovered }: Props = $props();

  const api = getApi();
  let recovering = $state(false);
  let recoveryKey = $state('');
  let passphrase = $state('');
  let error = $state('');
  let busy = $state(false);

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = '';
    const sent = recovering ? recoveryKey : passphrase;
    const res = recovering ? await api.unsealWithRecoveryKey(sent) : await api.unseal(sent);
    passphrase = '';
    if (res.ok || res.code !== 'invalid_recovery_key') recoveryKey = '';
    busy = false;
    if (res.ok && recovering) onRecovered?.(sent);
    // 409 means another admin unsealed it, or it cannot be unsealed here:
    // show the message and refresh the state either way.
    if (!res.ok) error = errorText(res);
    if (res.ok || res.status === 409) onChange();
  }

  function switchMode() {
    recovering = !recovering;
    passphrase = recoveryKey = error = '';
  }

  onDestroy(() => (passphrase = recoveryKey = ''));
</script>

<section class="vault-banner" aria-labelledby="vault-banner-title">
  <h2 id="vault-banner-title" class="body-strong">The vault is sealed</h2>
  <p class="body">
    BMC and SSH connections are disabled until an instance admin unseals the vault.
    {#if !admin}Ask an instance admin to unseal it.{/if}
  </p>
  {#if admin}
    <form class="unseal" onsubmit={submit} aria-label="Unseal the vault">
      {#if recovering}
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
          help="Starts with LRK1. Spaces and dashes do not matter."
          bind:value={recoveryKey}
        />
      {:else}
        <Input
          label="Vault passphrase"
          name="vault-passphrase"
          type="password"
          autocomplete="section-vault current-password"
          required
          bind:value={passphrase}
        />
      {/if}
      <Button type="submit" variant="primary" disabled={busy}>Unseal vault</Button>
      <Button variant="ghost" disabled={busy} onclick={switchMode}>{recovering ? 'Use the passphrase' : 'Use the recovery key'}</Button>
    </form>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  {/if}
</section>

<style>
  .vault-banner {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    padding: var(--space-3) var(--space-4);
    background: var(--bg-200);
    border-bottom: 1px solid var(--border-100);
    border-left: var(--space-1) solid var(--status-warn);
  }

  .vault-banner h2,
  .vault-banner p {
    margin: 0;
  }

  .unseal {
    display: flex;
    align-items: flex-end;
    gap: var(--space-3);
  }
</style>
