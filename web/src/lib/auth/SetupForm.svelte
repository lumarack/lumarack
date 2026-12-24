<!--
  First-run setup (G8): the setup token, the first instance admin and the
  vault passphrase. Every secret is cleared after each submit.
-->
<script lang="ts">
  import { errorText, getApi, type Session } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';

  /** onGone runs on a 404: setup was completed elsewhere meanwhile. */
  let { onSetup, onGone }: { onSetup: (session: Session) => void; onGone: () => void } = $props();

  const api = getApi();
  let token = $state('');
  let username = $state('');
  let password = $state('');
  let password2 = $state('');
  let passphrase = $state('');
  let passphrase2 = $state('');
  let passwordError = $state('');
  let passphraseError = $state('');
  let error = $state('');
  let busy = $state(false);

  function clearSecrets() {
    token = password = password2 = passphrase = passphrase2 = '';
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    error = '';
    passwordError = password === password2 ? '' : 'The passwords do not match.';
    passphraseError = passphrase === passphrase2 ? '' : 'The passphrases do not match.';
    if (passwordError || passphraseError) {
      error = 'Enter each password and passphrase twice, the same both times.';
      clearSecrets();
      return;
    }
    busy = true;
    const res = await api.setup({ token: token.trim(), username, password, vaultPassphrase: passphrase });
    clearSecrets();
    busy = false;
    if (res.ok) onSetup(res.data);
    else if (res.status === 404) onGone();
    else error = errorText(res);
  }
</script>

<form class="auth-card" onsubmit={submit} aria-labelledby="setup-title">
  <h1 id="setup-title" class="heading-2">Set up Lumarack</h1>
  <p class="body">Create the first instance admin and the vault passphrase.</p>
  <Input
    label="Setup token"
    name="token"
    autocomplete="one-time-code"
    spellcheck="false"
    autocapitalize="off"
    mono
    required
    help="The server prints it to its console (standard error) at start, in the LUMARACK FIRST-RUN SETUP block. It works once and expires; restart the server for a new one."
    bind:value={token}
  />
  <Input
    label="Admin username"
    name="username"
    autocomplete="username"
    spellcheck="false"
    autocapitalize="off"
    required
    bind:value={username}
  />
  <Input
    label="Admin password"
    name="password"
    type="password"
    autocomplete="new-password"
    required
    help="12 characters or more."
    bind:value={password}
  />
  <Input
    label="Repeat the admin password"
    name="password-repeat"
    type="password"
    autocomplete="new-password"
    required
    error={passwordError}
    bind:value={password2}
  />
  <Input
    label="Vault passphrase"
    name="vault-passphrase"
    type="password"
    autocomplete="section-vault new-password"
    required
    help="12 characters or more. It unseals the vault after every restart. A recovery key can be made later under Administration; without it a lost passphrase cannot be recovered. Keep it apart from the admin password: offline or in a dedicated password vault, not in this browser."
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
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  <Button type="submit" variant="primary" disabled={busy}>Complete setup</Button>
</form>
