<!--
  Change the signed-in user's password: current, new and new again. After a
  reset (T1.6) it is the only view until the change succeeds, and the
  current password is the one-time password from the CLI. Every secret is
  cleared after each submit.
-->
<script lang="ts">
  import { errorText, getApi, type Session } from '../api';
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';

  interface Props {
    /** Fills the hidden username field, so password managers update the right entry. */
    username: string;
    /** After a reset: no way back to the workspace until the change succeeds. */
    forced: boolean;
    /**
     * Runs as a request starts and returns its outcome handlers, so the shell
     * can ignore an answer that arrives after a sign-out. ended is a 409: a
     * reset or another change won, and every session has ended.
     */
    begin: () => { changed: (session: Session) => void; ended: (message: string) => void };
    onCancel?: () => void;
  }

  let { username, forced, begin, onCancel }: Props = $props();

  const api = getApi();
  let current = $state('');
  let password = $state('');
  let password2 = $state('');
  let repeatError = $state('');
  let error = $state('');
  let busy = $state(false);

  function clearSecrets() {
    current = password = password2 = '';
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    error = '';
    repeatError = password === password2 ? '' : 'The new passwords do not match.';
    if (repeatError) {
      error = 'Enter the new password twice, the same both times.';
      clearSecrets();
      return;
    }
    busy = true;
    const done = begin();
    const res = await api.changePassword(current, password);
    clearSecrets();
    busy = false;
    if (res.ok) done.changed(res.data);
    else if (res.status === 409) done.ended(res.message);
    else error = errorText(res);
  }
</script>

<form class="auth-card" onsubmit={submit} aria-labelledby="password-title">
  <h1 id="password-title" class="heading-2">{forced ? 'Choose a new password' : 'Change password'}</h1>
  {#if forced}
    <p class="body">
      Your password was reset. Enter the one-time password you signed in with, then choose a new password to continue.
    </p>
  {:else}
    <p class="body">Your other sessions are signed out after the change.</p>
  {/if}
  <input type="text" name="username" autocomplete="username" value={username} readonly hidden />
  <Input
    label={forced ? 'One-time password' : 'Current password'}
    name="current-password"
    type="password"
    autocomplete="current-password"
    spellcheck="false"
    autocapitalize="off"
    required
    bind:value={current}
  />
  <Input
    label="New password"
    name="new-password"
    type="password"
    autocomplete="new-password"
    required
    help="12 characters or more, different from the current one."
    bind:value={password}
  />
  <Input
    label="Repeat the new password"
    name="new-password-repeat"
    type="password"
    autocomplete="new-password"
    required
    error={repeatError}
    bind:value={password2}
  />
  {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
  <div class="actions">
    <Button type="submit" variant="primary" disabled={busy}>Change password</Button>
    {#if !forced && onCancel}
      <Button variant="ghost" disabled={busy} onclick={onCancel}>Cancel</Button>
    {/if}
  </div>
</form>

<style>
  .actions {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
  }
</style>
