<!--
  Confirms ejecting a virtual media slot, or a one-time boot from virtual
  media (T9.9c). It names the host, its environment, the endpoint, the
  System and what is mounted, and says what the action does. The boot on
  prod needs the host's name typed exactly (T9.9 Decision 5); the server
  checks it again. Errors stay in the dialog, in our own words; a second
  request while one is pending is impossible.
-->
<script lang="ts">
  import type { ApiResult } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import { mediaErrorText, mountedText, type MediaSlot } from '../redfish/media';
  import type { Environment } from '../types';

  interface Props {
    kind: 'eject' | 'boot';
    hostName: string;
    environment: Environment | null;
    address: string;
    systemId: string;
    /** The slot to eject, or the inserted CD and DVD slots a boot starts from. */
    slots: MediaSlot[];
    /** Sends the action with the typed name (empty when none is needed). */
    send: (confirm: string) => Promise<ApiResult<unknown>>;
    onSent: () => void;
    onClose: () => void;
  }

  let { kind, hostName, environment, address, systemId, slots, send, onSent, onClose }: Props = $props();

  let typed = $state('');
  let pending = $state(false);
  let error = $state('');

  const typedNeeded = $derived(kind === 'boot' && environment === 'prod');
  // Exact and case-sensitive; an empty name never confirms.
  const confirmed = $derived(!typedNeeded || (hostName !== '' && typed === hostName));
  const title = $derived(kind === 'eject' ? `Eject ${slots[0]?.id ?? ''} on ${hostName}?` : `Boot ${hostName} from virtual media once?`);

  function close() {
    if (!pending) onClose();
  }

  async function submit(event: SubmitEvent) {
    event.preventDefault();
    if (pending || !confirmed) return;
    pending = true;
    error = '';
    const res = await send(typedNeeded ? typed : '');
    pending = false;
    if (res.ok) {
      onSent();
      return;
    }
    error = mediaErrorText(res);
  }
</script>

<Dialog {title} onClose={close}>
  <form class="lr-dialog__form" onsubmit={submit}>
    <dl class="facts">
      <dt class="label">Host</dt>
      <dd><span class="mono-small lr-dialog__value">{hostName}</span> <EnvironmentTag {environment} /></dd>
      <dt class="label">Endpoint</dt>
      <dd class="mono-small">{address}</dd>
      <dt class="label">System</dt>
      <dd class="mono-small">{systemId}</dd>
      {#each slots as s (s.id)}
        <dt class="label">Slot <span class="mono-small">{s.id}</span></dt>
        <dd>{mountedText(s)}</dd>
      {/each}
    </dl>
    {#if kind === 'eject'}
      <p class="lr-dialog__body">
        Ejecting stops the BMC reading the image. An install still reading it fails. A link to a library image stops working.
      </p>
    {:else}
      <p class="lr-dialog__body">
        The next time this server starts, it boots once from its virtual CD or DVD. This does not restart it: restart it with a
        power action when you are ready.
      </p>
    {/if}
    {#if typedNeeded}
      <Input label="Type the host name to confirm" help="Type {hostName} exactly." mono autocomplete="off" spellcheck={false} bind:value={typed} />
    {/if}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={close} disabled={pending}>Cancel</Button>
      <Button type="submit" variant={kind === 'eject' ? 'danger' : 'primary'} disabled={pending || !confirmed}>
        {kind === 'eject' ? 'Eject' : 'Boot from it once'}
      </Button>
    </div>
  </form>
</Dialog>

<style>
  .facts {
    display: grid;
    grid-template-columns: auto 1fr;
    gap: var(--space-1) var(--space-3);
    margin: 0;
    align-items: baseline;
  }

  .facts dd {
    margin: 0;
    overflow-wrap: anywhere;
  }
</style>
