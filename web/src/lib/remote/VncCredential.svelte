<!--
  A VNC endpoint's stored password (R0.12): the profile, and an admin's
  consent to use it where the server cannot be told apart from another. Only
  admins change either; others see what is set.
-->
<script lang="ts">
  import type { ProfileName } from '../workspace/api';

  interface Props {
    credential: string;
    consent: boolean;
    isAdmin: boolean;
    profiles: ProfileName[] | null;
    profilesError: string;
    /** The path proves who answers, so no consent is needed. */
    proven: boolean;
    /** A consent given before does not count for the path now. */
    stale: boolean;
    /** Saving removes the stored password, which this user cannot assign again. */
    removes: boolean;
    /** The value of a further choice: enter a password here. */
    entering?: string;
  }

  let { credential = $bindable(), consent = $bindable(), isAdmin, profiles, profilesError, proven, stale, removes, entering }: Props = $props();

  const uid = $props.id();
  const options = $derived.by(() => {
    const list = (profiles ?? []).filter((p) => p.kind === 'vnc');
    if (credential && credential !== entering && !list.some((p) => p.id === credential)) list.unshift({ id: credential, name: 'Unknown profile', kind: 'vnc' });
    return list;
  });
</script>

<div class="lr-field">
  <label class="lr-field__label" for="{uid}-profile">Stored password</label>
  <select id="{uid}-profile" class="lr-input" bind:value={credential} disabled={!isAdmin} aria-describedby="{uid}-profile-help">
    <option value="">None: type it when connecting</option>
    {#if entering}<option value={entering}>Enter a password to store…</option>{/if}
    {#each options as p (p.id)}<option value={p.id}>{p.name}</option>{/each}
  </select>
  <p id="{uid}-profile-help" class="lr-field__help">
    {#if !isAdmin}
      Only workspace admins can change the stored password.
    {:else}
      Stored in the vault and used when you open VNC. VNC reads the first 8 characters only.
    {/if}
  </p>
  {#if profilesError}<p class="lr-field__error">Credential profiles could not be read: {profilesError}</p>{/if}
  {#if removes}
    <p class="lr-field__help" role="status">Saving a new address, port or path removes the stored password.</p>
  {/if}
</div>

{#if credential}
  {#if proven}
    <p class="lr-field__help">Through SSH to the host itself, the stored password is used without further consent.</p>
  {:else}
    <div class="lr-field">
      {#if stale}
        <p class="lr-field__error" role="status">The consent given before no longer applies: the path to this target has changed.</p>
      {/if}
      <label class="lr-setting__toggle small">
        <input type="checkbox" bind:checked={consent} disabled={!isAdmin} aria-describedby="{uid}-consent-help" />
        Use the stored password on this path without verifying the server
      </label>
      <p id="{uid}-consent-help" class="lr-field__help">
        VNC cannot prove who the server is: whoever answers at this address could learn the password. Without this it is used
        only through SSH to the host itself (127.0.0.1); you can always type it.
      </p>
    </div>
  {/if}
{/if}
