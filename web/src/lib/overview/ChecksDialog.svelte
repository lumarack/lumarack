<!--
  Asks before hosts are checked, or no longer checked (R0.17). It says
  plainly that Lumarack then logs in by itself, and for whom.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import { chooseTargets } from '../alerts/api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';

  interface Props {
    workspace: string;
    hosts: { id: string; name: string }[];
    add: boolean;
    onDone: () => void;
    onClose: () => void;
  }

  let { workspace, hosts, add, onDone, onClose }: Props = $props();

  const api = getApi();
  let pending = $state(false);
  let error = $state('');
  const count = $derived(hosts.length === 1 ? '1 host' : `${hosts.length} hosts`);

  async function go(event: SubmitEvent) {
    event.preventDefault();
    if (pending) return;
    pending = true;
    error = '';
    const res = await chooseTargets(api, workspace, hosts.map((h) => h.id), [], add);
    pending = false;
    if (res.ok) onDone();
    else error = errorText(res);
  }
</script>

<Dialog title={add ? `Check ${count}?` : `Stop checking ${count}?`} onClose={() => !pending && onClose()}>
  <form class="lr-dialog__form" onsubmit={go}>
    {#if add}
      <p class="lr-dialog__body">
        Lumarack then logs in to {hosts.length === 1 ? 'this host' : 'these hosts'} by itself about every 5 minutes with {hosts.length === 1 ? 'its' : 'their'}
        saved login. It only reads and never uses sudo. The checks run on behalf of you.
      </p>
    {:else}
      <p class="lr-dialog__body">
        Lumarack forgets what it knows about {hosts.length === 1 ? 'this host' : 'these hosts'} and ends the open problems. A host that is checked because
        of its folder stays checked; remove the folder on the Alerts page.
      </p>
    {/if}
    <ul class="lr-dialog__list names" aria-label="Hosts">
      {#each hosts as h (h.id)}<li class="mono-small">{h.name}</li>{/each}
    </ul>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose} disabled={pending}>Cancel</Button>
      <Button type="submit" variant="primary" disabled={pending}>{add ? `Check ${count}` : `Stop checking ${count}`}</Button>
    </div>
  </form>
</Dialog>

<style>
  .names {
    max-height: 12rem;
    overflow: auto;
  }
</style>
