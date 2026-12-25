<!--
  Says that saved passwords wait for an admin before they go to a new address
  or key, for one host or the whole workspace, and asks for the yes with a
  fresh proof of who it is (R0.17, T211). After the admin confirmed a key of
  this host it asks at once.
-->
<script lang="ts">
  import { untrack } from 'svelte';
  import { getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import { addressChanges, confirmAddresses, waitingAddresses, type LoginAddress } from './addresses.svelte';
  import type { Confirm, Proof } from './api';
  import ConfirmIdentity, { type ProofError } from './ConfirmIdentity.svelte';

  let { workspace, hostId = '' }: { workspace: string; hostId?: string } = $props();
  const api = getApi();

  let list = $state.raw<LoginAddress[]>([]);
  let more = $state(false);
  let open = $state(false);
  let busy = $state(false);
  let ask = $state.raw<Confirm | null>(null);
  let error = $state.raw<ProofError | null>(null);
  let reading = 0;

  async function load(show = false) {
    const mine = ++reading;
    const res = await waitingAddresses(api, workspace, hostId);
    if (mine !== reading) return;
    // Without the list nothing is said here; the login itself still refuses.
    list = res.ok ? res.data.addresses : [];
    more = res.ok && res.data.more;
    if (show && list.length) begin();
  }

  $effect(() => {
    void workspace;
    void hostId;
    const n = addressChanges.n;
    untrack(() => void load(n > 0 && !!hostId && addressChanges.hostId === hostId && n !== seen));
    seen = n;
  });
  let seen = addressChanges.n;

  function begin() {
    ask = null;
    error = null;
    open = true;
  }

  async function confirm(proof: Proof = {}) {
    if (busy) return;
    busy = true;
    error = null;
    const res = await confirmAddresses(api, workspace, list, proof);
    busy = false;
    if (res.ok) {
      open = false;
      await load();
      return;
    }
    if (res.confirm) {
      ask = res.confirm;
      return;
    }
    if (res.code === 'confirm_method') ask = null;
    if (res.code === 'changed') await load();
    error = { message: res.message, code: res.code };
  }

  const count = $derived(`${list.length}${more ? ' or more' : ''}`);
</script>

{#if list.length}
  <div class="lr-dialog__notice notice" role="note">
    <p>
      <strong>{hostId ? 'The saved password is not used here yet.' : `${count} saved ${list.length === 1 ? 'password waits' : 'passwords wait'} for you.`}</strong>
      The address or key is new. Lumarack sends a saved password there only after an admin confirms it.
    </p>
    <Button onclick={begin}>{hostId ? 'Confirm address' : 'Look at them'}</Button>
  </div>
{/if}

{#if open}
  <Dialog title={hostId ? 'Send the saved password to this address?' : 'Send saved passwords to these addresses?'} onClose={() => (open = false)} dirty={false} locked={busy} wide={!hostId}>
    <p class="lr-dialog__body">
      Whoever runs the server at an address can read the password sent to it. Confirm only addresses you know. One confirmation of who you are holds
      for 5 minutes.
    </p>
    <ul class="list small">
      {#each list as a (a.endpointId + a.profileId)}
        <li>
          <strong>{a.hostName}</strong> <span class="mono-small">{a.address}:{a.port}</span>
          <br />Login: {a.profileName}{a.username ? ` (${a.username})` : ''}
          <br /><span class="muted mono-small key">{a.key || 'This server proves no key: anybody at this address gets the password.'}</span>
        </li>
      {/each}
    </ul>
    {#if more}<p class="small">There are more. They are shown after these.</p>{/if}
    {#if ask}
      <ConfirmIdentity
        {ask}
        {busy}
        {error}
        purpose="address"
        action="Confirm and allow"
        comeBack="The page then comes back, and you can allow the addresses for 5 minutes."
        elsewhere="Do it in this server's web app."
        onProof={(p) => void confirm(p)}
      />
    {:else if error}
      <p class="lr-field__error" role="alert">{error.message}</p>
    {/if}
    <div class="lr-dialog__actions">
      <Button onclick={() => (open = false)} disabled={busy}>Not now</Button>
      {#if !ask}<Button variant="primary" disabled={busy || !list.length} onclick={() => void confirm()}>{list.length === 1 ? 'Allow this address' : `Allow ${list.length} addresses`}</Button>{/if}
    </div>
  </Dialog>
{/if}

<style>
  .notice {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-2);
  }

  p {
    margin: 0;
  }

  .list {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    max-height: 20rem;
    margin: 0;
    padding: 0;
    overflow-y: auto;
    list-style: none;
  }

  .muted {
    color: var(--ink-200);
  }

  .key {
    overflow-wrap: anywhere;
  }
</style>
