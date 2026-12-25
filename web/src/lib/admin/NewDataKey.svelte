<!--
  Administration, "Vault", "New data key" (R0.17, T212): encrypts everything
  stored again, so that an old recovery key or passphrase opens nothing that is
  stored from now on. It says plainly what it cannot do.
-->
<script lang="ts">
  import { onDestroy } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import { newDataKey } from './vault-api';

  /** busy: a new data key is being made, and its answer belongs to this dialog. */
  let {
    onRecoveryKey,
    onDone,
    busy = $bindable(false),
  }: { onRecoveryKey: (key: string, number: number) => void; onDone?: () => void; busy?: boolean } = $props();
  const api = getApi();

  let open = $state(false);
  let passphrase = $state('');
  let understood = $state(false);
  /** The key file or keychain key cannot be read: the user may give it up. */
  let keyMissing = $state(false);
  let dropKey = $state(false);
  let error = $state('');
  let notice = $state('');
  let alive = true;

  function begin() {
    error = notice = passphrase = '';
    understood = keyMissing = dropKey = false;
    open = true;
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (busy || !understood) return;
    busy = true;
    error = '';
    const sent = passphrase;
    passphrase = '';
    const res = await newDataKey(api, sent, dropKey, () => alive);
    busy = false;
    if (!alive) return;
    if (!res.ok) {
      const code = res.kind === 'error' ? res.code : undefined;
      if (code === 'key_needed') keyMissing = true;
      error =
        res.status === 423
          ? 'Unseal the vault first.'
          : code || (res.status >= 400 && res.status < 500)
            ? errorText(res)
            : `${errorText(res)} The change may have been made all the same: look for "The vault got a new data key" in the audit log. If it was made and you had a recovery key, create a new one.`;
      return;
    }
    const r = res.data;
    open = false;
    notice =
      `Done: ${r.secrets} stored secrets were encrypted again. The backup from before is ${r.backup}. It still opens with the old passphrase, key file and recovery key, so delete it once everything works.` +
      (r.unreadable ? ` ${r.unreadable} secrets could not be read before either and stay unreadable.` : '') +
      (r.droppedKey ? ' The key file or keychain does not open the vault any more.' : '');
    if (r.recoveryKey) onRecoveryKey(r.recoveryKey, r.number);
    onDone?.();
  }

  onDestroy(() => {
    alive = false;
    passphrase = '';
  });
</script>

<h3 class="body-strong">New data key</h3>
<p class="body">
  Changing the passphrase or revoking a recovery key does not change the key that encrypts what is stored. If an old passphrase, key file or
  recovery key may be in wrong hands, give the vault a new data key.
</p>
<div><Button onclick={begin}>Make a new data key…</Button></div>
{#if notice}<p class="body" role="status">{notice}</p>{/if}

{#if open}
  <Dialog title="Make a new data key?" onClose={() => (open = false)} dirty={false} locked={busy}>
    <form class="lr-dialog__form" onsubmit={submit}>
      <p class="lr-dialog__body">
        Lumarack makes a backup, then encrypts every stored password, key and recording key again. Hosts, sessions, the passphrase, a key file and
        the keychain stay as they are. A recovery key is replaced by a new one, which is shown once.
      </p>
      <div class="lr-dialog__notice" role="note">
        <p>
          <strong>This does not protect old copies.</strong> A copy or backup of the database made before still opens with the old passphrase, key file or
          recovery key, and holds the passwords of that time. If somebody may have such a copy, change those passwords on your devices, too.
        </p>
        <label><input type="checkbox" bind:checked={understood} /> I understand</label>
      </div>
      <Input label="Current passphrase" name="vault-passphrase" type="password" autocomplete="section-vault current-password" required bind:value={passphrase} />
      {#if keyMissing}
        <label class="body"><input type="checkbox" bind:checked={dropKey} /> Go on without it: the key file or keychain then does not open the vault any more</label>
      {/if}
      {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
      {#if busy}<p class="small" role="status">This can take some minutes. Leave this page open: the new recovery key is shown here.</p>{/if}
      <div class="lr-dialog__actions">
        <Button onclick={() => (open = false)} disabled={busy}>Cancel</Button>
        <Button type="submit" variant="primary" disabled={busy || !understood || !passphrase}>Make a new data key</Button>
      </div>
    </form>
  </Dialog>
{/if}

<style>
  h3,
  p {
    margin: 0;
  }
</style>
