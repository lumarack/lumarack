<!--
  Creates a profile, or changes one's name, username or secret. The secret
  field never shows a stored secret, the browser is asked not to fill or
  save it, and it is cleared after every submit, whatever the result.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { createProfile, updateProfile, type Kind, type Profile, type SecretType } from './api';

  interface Props {
    workspace: string;
    /** The profile to change; absent to create one. */
    profile?: Profile;
    onDone: () => void;
    onClose: () => void;
  }

  let { workspace, profile, onDone, onClose }: Props = $props();

  const api = getApi();
  const uid = $props.id();
  // The dialog is opened for one profile; later prop changes do not reset it.
  const old = untrack(() => profile);

  let name = $state(old?.name ?? '');
  let username = $state(old?.username ?? '');
  let kind = $state<Kind>(old?.kind ?? 'ssh');
  let secretType = $state<SecretType>(old?.secretType ?? 'password');
  let secret = $state('');
  let error = $state('');
  let busy = $state(false);

  // BMC profiles hold a password only.
  const type = $derived<SecretType>(kind === 'bmc' ? 'password' : secretType);
  const isKey = $derived(type === 'private_key');
  const secretLabel = $derived(old ? `New ${isKey ? 'private key' : 'password'}` : isKey ? 'Private key' : 'Password');

  // Changing the kind or secret type clears what was typed, so a password
  // never shows in the key field (or a key goes out as a password).

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy) return;
    busy = true;
    error = '';
    const sent = secret;
    secret = '';
    let res;
    if (old) {
      const change: { name?: string; username?: string; secret?: string } = {};
      if (name !== old.name) change.name = name;
      if (username !== old.username) change.username = username;
      if (sent) change.secret = sent;
      if (Object.keys(change).length === 0) {
        busy = false;
        onClose();
        return;
      }
      res = await updateProfile(api, workspace, old.id, change);
    } else {
      res = await createProfile(api, workspace, { name, kind, secretType: type, username, secret: sent });
    }
    busy = false;
    if (!res.ok) {
      error = errorText(res);
      return;
    }
    onDone();
  }

  function close() {
    secret = '';
    if (!busy) onClose();
  }
</script>

<Dialog title={old ? `Change profile ${old.name}` : 'New credential profile'} onClose={close}>
  <form class="lr-dialog__form" onsubmit={submit}>
    <Input label="Name" required autocomplete="off" bind:value={name} />
    {#if !old}
      <div class="lr-field">
        <label class="lr-field__label" for="{uid}-kind">Kind</label>
        <select id="{uid}-kind" class="lr-input" bind:value={kind} onchange={() => (secret = '')}>
          <option value="ssh">SSH</option>
          <option value="bmc">BMC</option>
        </select>
      </div>
      {#if kind === 'ssh'}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-type">Secret type</label>
          <select id="{uid}-type" class="lr-input" bind:value={secretType} onchange={() => (secret = '')}>
            <option value="password">Password</option>
            <option value="private_key">Private key</option>
          </select>
        </div>
      {/if}
    {/if}
    <Input label="Username" required autocomplete="off" bind:value={username} />
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-secret">{secretLabel}</label>
      {#if isKey}
        <textarea
          id="{uid}-secret"
          class="lr-input lr-input--mono"
          rows="6"
          spellcheck="false"
          autocomplete="off"
          required={!old}
          aria-describedby="{uid}-secret-help"
          bind:value={secret}
        ></textarea>
      {:else}
        <input
          id="{uid}-secret"
          class="lr-input"
          type="password"
          autocomplete="new-password"
          required={!old}
          aria-describedby="{uid}-secret-help"
          bind:value={secret}
        />
      {/if}
      <p id="{uid}-secret-help" class="lr-field__help">
        {#if old}Leave empty to keep the stored {isKey ? 'key' : 'password'}.{:else if isKey}An unencrypted Ed25519 or RSA key in PEM form.{:else}Stored encrypted; only admins can reveal it.{/if}
      </p>
    </div>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={close} disabled={busy}>Cancel</Button>
      <Button type="submit" variant="primary" disabled={busy}>{old ? 'Save' : 'Create'}</Button>
    </div>
  </form>
</Dialog>
