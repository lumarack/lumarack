<!--
  A private key from a file (R0.19): a PuTTY .ppk or an OpenSSH key, with or
  without a passphrase. The server reads it and names its type and
  fingerprint before anything is stored. For a file with a passphrase the
  user chooses whether it stays the key's protection, or the vault's is enough.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import { inspectKey } from './api';
  import { maxKeyFile, noManager, type LoginDraft } from './login';

  interface Props {
    workspace: string;
    draft: LoginDraft;
    label: string;
    /** For one connection only: nothing is stored, so there is nothing to choose and no preview. */
    once?: boolean;
    required?: boolean;
    invalid?: boolean;
    help?: string;
  }

  let { workspace, draft = $bindable(), label, once = false, required = false, invalid = false, help = '' }: Props = $props();

  const api = getApi();
  const uid = $props.id();
  let picker = $state<HTMLInputElement>();
  let fileError = $state('');
  const info = $derived(draft.file?.of === draft.secret ? draft.file.info : null);
  const problem = $derived(draft.file?.of === draft.secret ? draft.file.error : '');
  const mayHave = $derived(once ? draft.secret !== '' : !!info?.locked);
  const typeText = (t: string, bits: number) => (t === 'ssh-ed25519' ? 'Ed25519' : t === 'ssh-rsa' ? `RSA ${bits}` : t);

  // Read once the typing or pasting is over; an answer for older text is dropped.
  $effect(() => {
    const secret = draft.secret;
    if (once || secret === '' || untrack(() => draft.file?.of === secret)) return;
    const timer = setTimeout(async () => {
      const res = await inspectKey(api, workspace, secret);
      if (draft.secret !== secret) return;
      draft.file = { of: secret, info: res.ok ? res.data : null, error: res.ok ? '' : errorText(res) };
    }, 250);
    return () => clearTimeout(timer);
  });

  async function load(event: Event) {
    const input = event.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    input.value = '';
    if (!file) return;
    fileError = '';
    if (file.size > maxKeyFile) {
      fileError = 'That file is too large for a private key.';
      return;
    }
    try {
      const text = new TextDecoder('utf-8', { fatal: true }).decode(await file.arrayBuffer());
      draft.passphrase = '';
      draft.secret = text;
    } catch {
      fileError = 'The file could not be read as text. If its comment has special characters, change the comment in PuTTYgen and save it again.';
    }
  }
</script>

<div class="lr-field">
  <label class="lr-field__label" for="{uid}-secret">{label}</label>
  <textarea
    {...noManager}
    id="{uid}-secret"
    class="lr-input lr-input--mono"
    rows="5"
    spellcheck="false"
    autocomplete="off"
    {required}
    aria-invalid={invalid || problem ? 'true' : undefined}
    aria-describedby="{uid}-secret-help"
    bind:value={draft.secret}
  ></textarea>
  <input bind:this={picker} class="lr-visually-hidden" type="file" tabindex="-1" aria-hidden="true" onchange={load} />
  <span><Button onclick={() => picker?.click()}>Load from a file…</Button></span>
  <p id="{uid}-secret-help" class="lr-field__help">
    {help} A PuTTY .ppk file or an OpenSSH key, Ed25519 or RSA, with or without a passphrase.
  </p>
  {#if fileError}<p class="lr-field__error" role="alert">{fileError}</p>{/if}
  <div role="status">
    {#if info}
      <p class="lr-field__help">
        {typeText(info.type, info.bits)}{info.comment ? `, “${info.comment}”` : ''}{info.locked ? ', locked with a passphrase' : ''}<br />
        <span class="mono-small print">{info.fingerprint}</span>{#if info.locked}<br />So says the file. It is checked when the key is opened with its passphrase.{/if}
      </p>
    {:else if problem}<p class="lr-field__error">{problem}</p>{/if}
  </div>
</div>
{#if mayHave}
  <div class="lr-field">
    <label class="lr-field__label" for="{uid}-pass">Passphrase of the key{once ? ', if it has one' : draft.keepLocked ? ' (optional)' : ''}</label>
    <input {...noManager} id="{uid}-pass" class="lr-input" type="password" autocomplete="off" bind:value={draft.passphrase} aria-describedby={!once && draft.keepLocked ? `${uid}-pass-help` : undefined} />
    {#if !once && draft.keepLocked}
      <p id="{uid}-pass-help" class="lr-field__help">You can leave it empty: Lumarack asks for it at the first connection. If you type it now, Lumarack checks that it fits. Without it, a key this one replaces can still be put back until the first connection, for 72 hours at most.</p>
    {/if}
  </div>
{/if}
{#if mayHave && !once}
  <fieldset class="keep">
    <legend class="lr-field__label">Afterwards</legend>
    <label class="lr-setting__toggle small">
      <input type="radio" name="{uid}-keep" checked={draft.keepLocked} onchange={() => (draft.keepLocked = true)} />
      Ask for the passphrase once per start
    </label>
    <p class="lr-field__help">The key stays locked, also inside the vault. The first connection asks; then it works for every host until you lock or close Lumarack, or log out.</p>
    <label class="lr-setting__toggle small">
      <input type="radio" name="{uid}-keep" checked={!draft.keepLocked} onchange={() => (draft.keepLocked = false)} />
      Let the vault protect it
    </label>
    <p class="lr-field__help">You are not asked again. The passphrase itself is never stored.</p>
  </fieldset>
{/if}

<style>
  .print {
    overflow-wrap: anywhere;
  }
  .keep {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    border: none;
    min-width: 0;
  }
  .keep legend {
    padding: 0;
    margin-bottom: var(--space-2);
  }
  p {
    margin: 0;
  }
</style>
