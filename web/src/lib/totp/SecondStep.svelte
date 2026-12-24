<!--
  The second step of a login (T1.8b): a code from the authenticator app or a
  recovery code, under the server's pending-login cookie. While the vault is
  sealed only a recovery code can be checked, and an instance admin may
  unseal from here, also with the recovery key (R0.15). Every secret is cleared
  after each submit, except a recovery key with a typing error.
-->
<script lang="ts">
  import { onDestroy, onMount, tick } from 'svelte';
  import { errorText, getApi, type CodeLogin, type SecondFactor } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';

  interface Props {
    factor: SecondFactor;
    onLogin: (login: CodeLogin) => void;
    /** Back to the password, with why. */
    onRestart: (message: string) => void;
  }

  let { factor, onLogin, onRestart }: Props = $props();

  const api = getApi();
  // The server's answer can change while the step is open: a seal or an unseal.
  let sealed = $state(false);
  let code = $state('');
  let passphrase = $state('');
  let recovering = $state(false);
  let recoveryKey = $state('');
  let error = $state('');
  let notice = $state('');
  let busy = $state(false);
  let form = $state<HTMLFormElement>();

  const expired = 'Sign in again: the second step took too long or had too many wrong codes.';

  async function focusCode() {
    await tick();
    form?.querySelector('input')?.focus();
  }

  function switchMode() {
    recovering = !recovering;
    passphrase = recoveryKey = error = '';
  }

  onDestroy(() => (code = passphrase = recoveryKey = ''));

  onMount(() => {
    sealed = factor.vaultSealed;
    void focusCode();
  });

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = notice = '';
    const sent = code.trim();
    code = '';
    const res = await api.loginCode(sent);
    busy = false;
    if (res.ok) return onLogin(res.data);
    if (res.code === 'login_expired') return onRestart(expired);
    if (res.code === 'vault_sealed') sealed = true;
    error = errorText(res);
    void focusCode();
  }

  async function unseal(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = notice = '';
    const byKey = recovering;
    const sent = byKey ? recoveryKey : passphrase;
    passphrase = '';
    const res = byKey ? await api.loginUnsealWithRecoveryKey(sent) : await api.loginUnseal(sent);
    if (res.ok || res.code !== 'invalid_recovery_key') recoveryKey = '';
    busy = false;
    if (!res.ok && res.code === 'login_expired') return onRestart(expired);
    // 409: unsealed already, by another admin.
    if (res.ok || res.status === 409) {
      sealed = false;
      notice = 'The vault is unsealed. Enter the code from your app.';
      if (res.ok && byKey) notice += ' If the passphrase is lost, set a new one under Administration, Vault.';
      void focusCode();
    } else error = errorText(res);
  }
</script>

<div class="auth-card">
  <h1 id="second-title" class="heading-2">Two-factor login</h1>
  {#if sealed}
    <p class="body">
      The vault is sealed, so codes from your authenticator app cannot be checked. Use a recovery code{factor.canUnseal
        ? ', or unseal the vault.'
        : factor.vaultSealed
          ? '. Otherwise wait until an instance admin has unsealed the vault, then sign in again.'
          : '. Otherwise go back and sign in again: an instance admin can then unseal the vault here, and others wait until one has.'}
    </p>
  {/if}
  <form bind:this={form} onsubmit={submit} aria-labelledby="second-title">
    <Input
      label={sealed ? 'Recovery code' : 'Code or recovery code'}
      name="one-time-code"
      autocomplete="one-time-code"
      spellcheck="false"
      autocapitalize="off"
      maxlength={32}
      required
      help={sealed ? 'One of the codes you saved, such as ABCD-EFGH-IJKL-MNOP.' : '6 digits from your authenticator app, or a recovery code.'}
      bind:value={code}
    />
    <Button type="submit" variant="primary" disabled={busy}>Sign in</Button>
  </form>
  {#if sealed && factor.canUnseal}
    <form onsubmit={unseal} aria-label="Unseal the vault">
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
        <Input label="Vault passphrase" name="vault-passphrase" type="password" autocomplete="section-vault current-password" required bind:value={passphrase} />
      {/if}
      <Button type="submit" disabled={busy}>Unseal vault</Button>
      <Button variant="ghost" disabled={busy} onclick={switchMode}>{recovering ? 'Use the passphrase' : 'Use the recovery key'}</Button>
    </form>
  {/if}
  {#if notice}<p class="body" role="status">{notice}</p>{/if}
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  <Button variant="ghost" disabled={busy} onclick={() => onRestart('')}>Back to sign in</Button>
</div>

<style>
  form {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }
</style>
