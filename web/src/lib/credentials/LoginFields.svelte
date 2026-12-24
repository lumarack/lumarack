<!--
  The fields of a login typed where it is needed: user name, and a password
  or an SSH key to paste, load from a file or have made by the server. A
  stored secret is never shown here, and the browser is asked not to fill or
  save what is typed.
-->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import Input from '../components/Input.svelte';
  import type { Kind, Profile, SecretType } from './api';
  import { generating, maxKeyFile, noManager, sameUser, type LoginDraft } from './login';

  interface Props {
    kind: Kind;
    draft: LoginDraft;
    /** The type cannot change: an existing login gets a new secret. */
    fixedType?: SecretType;
    /** A user name that is fixed elsewhere, shown instead of the field. */
    fixedUser?: string;
    /** The workspace's stored logins, to offer one with the same user name. */
    profiles?: Profile[] | null;
    onUse?: (id: string) => void;
    /** Only the choice of the key the server makes: the type of login is fixed by the caller. */
    keyOnly?: boolean;
    error?: string;
  }

  let { kind, draft = $bindable(), fixedType, fixedUser, profiles = null, onUse, keyOnly = false, error = '' }: Props = $props();

  const uid = $props.id();
  const type = $derived<SecretType>(fixedType ?? (kind === 'ssh' ? draft.secretType : 'password'));
  const making = $derived(!fixedType && generating(kind, draft));
  const similar = $derived(onUse && !fixedType ? sameUser(profiles, kind, draft.username).slice(0, 3) : []);
  let picker = $state<HTMLInputElement>();
  let fileError = $state('');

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
      draft.secret = await file.text();
    } catch {
      fileError = 'The file could not be read.';
    }
  }
</script>

{#if fixedUser !== undefined}
  <p class="lr-field__help">User <span class="mono-small">{fixedUser}</span></p>
{:else if kind !== 'vnc'}
  <Input label="User name" required mono autocomplete="off" spellcheck="false" autocapitalize="off" {...noManager} bind:value={draft.username} />
  {#if similar.length}
    <div class="similar" role="status">
      <p class="lr-field__help">
        {similar.length === 1 ? 'A login' : 'Logins'} for this user {similar.length === 1 ? 'is' : 'are'} stored already. Using
        {similar.length === 1 ? 'it' : 'one'} keeps a later password change in one place.
      </p>
      {#each similar as p (p.id)}<Button onclick={() => onUse?.(p.id)}>Use {p.name}</Button>{/each}
    </div>
  {/if}
{/if}
{#if kind === 'ssh' && !fixedType && !keyOnly}
  <div class="lr-field">
    <label class="lr-field__label" for="{uid}-type">Log in with</label>
    <select
      id="{uid}-type"
      class="lr-input"
      bind:value={() => (draft.secretType === 'password' ? 'password' : draft.source),
      (v) => {
        // What was typed as a password never shows in the key field, nor the other way round.
        draft.secret = '';
        draft.secretType = v === 'password' ? 'password' : 'private_key';
        if (v !== 'password') draft.source = v;
      }}
    >
      <option value="password">Password</option>
      <option value="paste">SSH key that exists already</option>
      <option value="generate">New SSH key, made by Lumarack</option>
    </select>
  </div>
{/if}
{#if making}
  <div class="lr-field">
    <label class="lr-field__label" for="{uid}-generate">Key type</label>
    <select id="{uid}-generate" class="lr-input" bind:value={draft.generate} aria-describedby="{uid}-generate-help">
      <option value="ed25519">Ed25519 (recommended)</option>
      <option value="rsa3072">RSA 3072</option>
      <option value="rsa4096">RSA 4096</option>
    </select>
    <p id="{uid}-generate-help" class="lr-field__help">
      {keyOnly ? 'The server makes the key and stores it encrypted.' : 'After saving you get the public half to add on the server.'}
      Choose RSA only for devices that do not accept Ed25519.
    </p>
  </div>
{:else}
  <div class="lr-field">
    <label class="lr-field__label" for="{uid}-secret">{fixedType ? 'New ' : ''}{type === 'private_key' ? (fixedType ? 'private key' : 'Private key') : fixedType ? 'password' : 'Password'}</label>
    {#if type === 'private_key'}
      <textarea
        {...noManager}
        id="{uid}-secret"
        class="lr-input lr-input--mono"
        rows="5"
        spellcheck="false"
        autocomplete="off"
        aria-invalid={error ? 'true' : undefined}
        aria-describedby="{uid}-secret-help"
        bind:value={draft.secret}
      ></textarea>
      <input bind:this={picker} class="lr-visually-hidden" type="file" tabindex="-1" aria-hidden="true" onchange={load} />
      <span><Button onclick={() => picker?.click()}>Load from a file…</Button></span>
    {:else}
      <input
        {...noManager}
        id="{uid}-secret"
        class="lr-input"
        type="password"
        autocomplete="new-password"
        aria-invalid={error ? 'true' : undefined}
        aria-describedby="{uid}-secret-help"
        bind:value={draft.secret}
      />
    {/if}
    <p id="{uid}-secret-help" class="lr-field__help">
      {#if type === 'private_key'}An Ed25519 or RSA key without a passphrase.{:else if kind === 'vnc'}VNC reads the first 8 characters only.{/if}
      Stored encrypted and never shown again in a form.
    </p>
    {#if fileError}<p class="lr-field__error" role="alert">{fileError}</p>{/if}
  </div>
{/if}
{#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}

<style>
  .similar {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2);
  }
  p {
    margin: 0;
  }
</style>
