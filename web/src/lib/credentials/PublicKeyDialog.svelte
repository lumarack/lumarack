<!--
  The public half of a key profile, with the steps to install it on a
  server. The private key is not asked for and never shown here.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { publicKey, type Profile } from './api';
  import { installCommand } from './install';

  interface Props {
    workspace: string;
    profile: Profile;
    onClose: () => void;
  }

  let { workspace, profile, onClose }: Props = $props();

  const api = getApi();
  const uid = $props.id();

  let line = $state('');
  let error = $state('');
  let loading = $state(true);
  let copied = $state('');

  async function load() {
    loading = true;
    error = '';
    const res = await publicKey(api, workspace, profile.id);
    loading = false;
    if (res.ok) line = res.data;
    else error = errorText(res);
  }

  async function copy(text: string, what: string) {
    try {
      await navigator.clipboard.writeText(text);
      copied = `${what} copied.`;
    } catch {
      copied = 'Copying failed. Select the text and copy it.';
    }
  }

  void load();
</script>

<Dialog title="Public key of {profile.name}" {onClose}>
  {#if loading}
    <p class="lr-dialog__body" role="status">Reading the key…</p>
  {:else if error}
    <p class="lr-field__error" role="alert">{error}</p>
    <div class="lr-dialog__actions">
      <Button onclick={load}>Try again</Button>
      <Button variant="primary" onclick={onClose}>Close</Button>
    </div>
  {:else}
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-key">Public key</label>
      <textarea id="{uid}-key" class="lr-input lr-input--mono" readonly rows="4" spellcheck="false" data-transient value={line}></textarea>
      <p class="lr-field__help">This half is not secret. The private key stays in the vault.</p>
    </div>
    <p class="lr-dialog__body">To let this profile sign in, add the key to each server once:</p>
    <ol class="lr-dialog__list">
      <li>Sign in to the server as <span class="lr-dialog__value">{profile.username}</span> in any way that works today.</li>
      <li>Linux, BSD or macOS: run the command below. It appends the key to <code>~/.ssh/authorized_keys</code>.</li>
      <li>
        Windows with OpenSSH: add the key as one line to <code>.ssh\authorized_keys</code> in the user's folder; for an
        administrator, to <code>C:\ProgramData\ssh\administrators_authorized_keys</code>.
      </li>
      <li>Switches, firewalls and BMCs: paste the key into the device's own SSH key setting.</li>
      <li>Set this profile on the host or its folder, then connect.</li>
    </ol>
    <div class="lr-field">
      <label class="lr-field__label" for="{uid}-command">Install command</label>
      <textarea id="{uid}-command" class="lr-input lr-input--mono" readonly rows="4" spellcheck="false" data-transient value={installCommand(line)}></textarea>
    </div>
    {#if copied}<p class="lr-field__help" role="status">{copied}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={() => copy(installCommand(line), 'Command')}>Copy command</Button>
      <Button onclick={() => copy(line, 'Public key')}>Copy public key</Button>
      <Button variant="primary" onclick={onClose}>Close</Button>
    </div>
  {/if}
</Dialog>
