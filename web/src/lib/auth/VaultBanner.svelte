<!--
  Shown while the vault is sealed. Instance admins get the unseal form; the
  server still decides who may unseal (T6).
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';

  let { admin, onChange }: { admin: boolean; onChange: () => void } = $props();

  const api = getApi();
  let passphrase = $state('');
  let error = $state('');
  let busy = $state(false);

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = '';
    const res = await api.unseal(passphrase);
    passphrase = '';
    busy = false;
    // 409 means another admin unsealed it, or it cannot be unsealed here:
    // show the message and refresh the state either way.
    if (!res.ok) error = errorText(res);
    if (res.ok || res.status === 409) onChange();
  }
</script>

<section class="vault-banner" aria-labelledby="vault-banner-title">
  <h2 id="vault-banner-title" class="body-strong">The vault is sealed</h2>
  <p class="body">
    BMC and SSH connections are disabled until an instance admin unseals the vault.
    {#if !admin}Ask an instance admin to unseal it.{/if}
  </p>
  {#if admin}
    <form class="unseal" onsubmit={submit} aria-label="Unseal the vault">
      <Input
        label="Vault passphrase"
        name="vault-passphrase"
        type="password"
        autocomplete="section-vault current-password"
        required
        bind:value={passphrase}
      />
      <Button type="submit" variant="primary" disabled={busy}>Unseal vault</Button>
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
