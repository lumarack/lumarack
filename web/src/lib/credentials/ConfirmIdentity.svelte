<!--
  Asks the user to prove again who they are, in the way the server named
  (R0.15, T189): before a stored secret is shown and before an encrypted
  backup is made. What is typed is cleared after each submit and when this
  goes away; it is never stored or logged.
-->
<script lang="ts" module>
  /** What the server answered to a proof. */
  export interface ProofError {
    message: string;
    code?: string;
  }
</script>

<script lang="ts">
  import { onDestroy, tick, untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import { teamId } from '../team/team';
  import { confirmAtProvider, type Confirm, type Proof } from './api';

  interface Props {
    ask: Confirm;
    busy: boolean;
    error: ProofError | null;
    /** The submit button, such as "Confirm and reveal". */
    action: string;
    /** What happens after the page comes back from the sign-in provider. */
    comeBack: string;
    /** What to do instead where the provider cannot be opened. */
    elsewhere: string;
    /** What the confirmation is for; decides the page the provider returns to. */
    purpose?: 'backup' | 'address';
    onProof: (proof: Proof) => void;
    /** Leaves the page for the sign-in provider. */
    go?: (url: string) => void;
  }

  let {
    ask,
    busy,
    error,
    action,
    comeBack,
    elsewhere,
    purpose,
    onProof,
    go = (url: string) => location.assign(url),
  }: Props = $props();

  const api = getApi();

  let passphrase = $state('');
  let password = $state('');
  let code = $state('');
  let form = $state<HTMLFormElement>();
  let leaving = $state(false);
  let providerError = $state('');
  let alive = true;

  const needsCode = $derived(ask.method === 'password_code' || ask.method === 'directory_code');
  const directory = $derived(ask.method === 'directory' || ask.method === 'directory_code');

  function forgetTyped() {
    passphrase = password = code = '';
  }

  async function focusField(name: string) {
    await tick();
    form?.querySelector<HTMLInputElement>(`input[name="${name}"]`)?.focus();
  }

  // The first field at first, and the one to correct after a refusal.
  $effect(() => {
    const first = ask.method === 'passphrase' ? 'vault-passphrase' : 'current-password';
    const name = error?.code === 'wrong_code' ? 'one-time-code' : first;
    untrack(() => void focusField(name));
  });

  function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    const proof: Proof =
      ask.method === 'passphrase' ? { passphrase } : needsCode ? { password, code: code.trim() } : { password };
    forgetTyped();
    onProof(proof);
  }

  async function atProvider() {
    if (leaving) return;
    leaving = true;
    providerError = '';
    const res = await confirmAtProvider(api, purpose);
    if (!alive) return;
    leaving = false;
    if (res.ok) go(res.data);
    else providerError = errorText(res);
  }

  onDestroy(() => {
    alive = false;
    forgetTyped();
  });
</script>

{#if ask.method === 'none'}
  <p class="lr-field__error" role="alert">{ask.message}</p>
{:else if ask.method === 'provider'}
  {#if teamId}
    <p class="lr-dialog__body">Your account confirms at {ask.providerName}, which this window cannot do. {elsewhere}</p>
  {:else}
    <p class="lr-dialog__body">Confirm that it is you at {ask.providerName} first. {comeBack}</p>
    <div><Button disabled={leaving} onclick={atProvider}>Confirm at {ask.providerName}</Button></div>
  {/if}
  {#if providerError}<p class="lr-field__error" role="alert">{providerError}</p>{/if}
{:else}
  <form class="lr-dialog__form" bind:this={form} onsubmit={submit} aria-label="Confirm that it is you">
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
    {#if error}<p class="lr-field__error" role="alert">{error.message}</p>{/if}
    <div><Button type="submit" variant="primary" disabled={busy}>{action}</Button></div>
  </form>
{/if}
