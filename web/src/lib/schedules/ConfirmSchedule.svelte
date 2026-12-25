<!--
  Asks before a schedule runs now, is turned on again or is deleted (R0.17).
  With a prod host the user types "prod" before it runs; the server checks
  it again.
-->
<script lang="ts">
  import Badge from '../components/Badge.svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import type { Confirm, Schedule } from './api';

  export type Action = 'run' | 'resume' | 'delete';

  interface Props {
    action: Action;
    schedule: Schedule;
    /** Does it; answers an error to show, or null. */
    send: (confirm: Confirm) => Promise<string | null>;
    onClose: () => void;
  }

  let { action, schedule, send, onClose }: Props = $props();

  let typed = $state('');
  let destroys = $state(false);
  let pending = $state(false);
  let error = $state('');

  const count = $derived(schedule.hosts.length === 1 ? '1 host' : `${schedule.hosts.length} hosts`);
  const prod = $derived(schedule.prod && action !== 'delete');
  const destructive = $derived(schedule.destructive && action !== 'delete');
  const ready = $derived((!prod || typed === 'prod') && (!destructive || destroys));
  const titles = $derived({ run: `Run ${schedule.name} now?`, resume: `Resume ${schedule.name}?`, delete: `Delete ${schedule.name}?` });
  const verbs = $derived({ run: `Run now on ${count}`, resume: 'Resume schedule', delete: 'Delete schedule' });

  async function go(event: SubmitEvent) {
    event.preventDefault();
    if (pending || !ready) return;
    pending = true;
    error = '';
    const err = await send({ environment: prod ? typed : '', destructive: destructive && destroys });
    pending = false;
    if (err) error = err;
  }
</script>

<Dialog title={titles[action]} onClose={() => !pending && onClose()}>
  <form class="lr-dialog__form" onsubmit={go}>
    {#if action === 'delete'}
      <p class="lr-dialog__body">It does not run again, and a run under way ends.</p>
    {:else if action === 'run'}
      <p class="lr-dialog__body">What was confirmed runs once, now, on {count}.{schedule.once && schedule.state === 'active' ? ' It still runs at its time, too.' : ''}</p>
    {:else}
      <p class="lr-dialog__body">It runs again at its times, on {count}.</p>
    {/if}
    {#if prod}
      <p class="lr-dialog__body">A host is in <EnvironmentTag environment="prod" />.</p>
      <Input label="Type prod to confirm" help="Type prod exactly." mono autocomplete="off" spellcheck={false} bind:value={typed} />
    {/if}
    {#if destructive}
      <p class="lr-dialog__body"><Badge status="crit" label="Destructive" /> The command matches a pattern that can destroy data or stop hosts.</p>
      <label class="small"><input type="checkbox" bind:checked={destroys} /> Run the destructive command</label>
    {/if}
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose} disabled={pending}>Cancel</Button>
      <Button type="submit" variant={action === 'delete' || prod || destructive ? 'danger' : 'primary'} disabled={pending || !ready}>
        {verbs[action]}
      </Button>
    </div>
  </form>
</Dialog>
