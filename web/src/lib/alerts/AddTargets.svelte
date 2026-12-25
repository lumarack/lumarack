<!--
  Adds hosts or folders to those that are checked (R0.17). A folder counts
  for hosts added to it later, too, and the dialog says so.
-->
<script lang="ts">
  import { errorText, getApi } from '../api';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import type { Targets } from '../runs/api';
  import TargetPicker from '../runs/TargetPicker.svelte';
  import { chooseTargets } from './api';

  interface Props {
    workspace: string;
    onDone: () => void;
    onClose: () => void;
  }

  let { workspace, onDone, onClose }: Props = $props();

  const api = getApi();
  let targets = $state<Targets | null>(null);
  let pending = $state(false);
  let error = $state('');

  const hosts = $derived(targets && 'hostIds' in targets ? targets.hostIds : []);
  const folder = $derived(targets && 'filter' in targets ? (targets.filter as { field: string; value: string }) : null);
  const folders = $derived(folder?.field === 'folder' ? [folder.value] : []);
  const ready = $derived(hosts.length + folders.length > 0);

  async function go() {
    if (pending || !ready) return;
    pending = true;
    error = '';
    const res = await chooseTargets(api, workspace, hosts, folders, true);
    pending = false;
    if (res.ok) onDone();
    else error = errorText(res);
  }
</script>

<Dialog title="Add hosts to check" onClose={() => !pending && onClose()} wide dirty={ready}>
  <!-- The picker has a form of its own, so the dialog's action is a button. -->
  <div class="lr-dialog__form">
    <TargetPicker {workspace} initial={{ mode: 'hosts' }} modes={['hosts', 'folder']} bind:value={targets} />
    {#if folders.length}
      <p class="lr-dialog__body"><strong>Hosts added to this folder later are checked, too.</strong></p>
    {/if}
    <p class="lr-dialog__body">
      Lumarack logs in to them by itself about every 5 minutes with their saved login. It only reads and never uses sudo. The checks run on behalf of you.
    </p>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose} disabled={pending}>Cancel</Button>
      <Button variant="primary" disabled={pending || !ready} onclick={go}>
        {folders.length ? 'Check this folder' : hosts.length === 1 ? 'Check 1 host' : `Check ${hosts.length} hosts`}
      </Button>
    </div>
  </div>
</Dialog>
