<!--
  Moving a folder or host. A keyboard move first picks the destination; every
  move that changes inherited settings then lists the changes before it is
  sent. A non-admin whose move would change a credential profile is told
  that only admins can make it and gets no Move button (T45); the server
  still decides.
-->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import type { MoveStep } from './move';
  import type { Row, TreeModel } from './tree-model.svelte';

  interface Props {
    model: TreeModel;
    row: Row;
    step: MoveStep;
    isAdmin: boolean;
    busy: boolean;
    onPick: (dest: string | null) => void;
    onConfirm: () => void;
    onClose: () => void;
  }

  let { model, row, step, isAdmin, busy, onPick, onConfirm, onClose }: Props = $props();

  const uid = $props.id();
  const isHost = $derived(row.kind === 'host');
  const kind = $derived(isHost ? 'host' : 'folder');

  /** Where the row can go, by path; '' is the top level or outside any folder. */
  const options = $derived.by(() => {
    const out: { value: string; label: string }[] = [];
    if (model.canMove(row, null)) out.push({ value: '', label: isHost ? 'Unfiled (no folder)' : 'Top level' });
    const folders = model.folders
      .filter((f) => model.canMove(row, f.id))
      .map((f) => ({ value: f.id, label: model.pathOf(f.id).join(' / ') }))
      .sort((a, b) => a.label.localeCompare(b.label, undefined, { sensitivity: 'base' }));
    return [...out, ...folders];
  });

  let choice = $state('');
  $effect.pre(() => {
    if (!options.some((o) => o.value === choice)) choice = options[0]?.value ?? '';
  });

  function destName(dest: string | null): string {
    if (dest) return model.pathOf(dest).join(' / ');
    return isHost ? 'Unfiled' : 'the top level';
  }

  const blocked = $derived(step.phase === 'preview' && !isAdmin && step.changes.some((c) => c.profile));

  const blockedBy = $derived.by(() => {
    const keys = step.phase === 'preview' ? step.changes.filter((c) => c.profile).map((c) => c.key) : [];
    const what = [];
    if (keys.some((k) => k !== 'bmc_actions')) what.push('the credential profile');
    if (keys.includes('bmc_actions')) what.push('whether BMC power actions are on');
    return what.join(' and ');
  });

  function pick(event: SubmitEvent) {
    event.preventDefault();
    if (options.length > 0 && !busy) onPick(choice === '' ? null : choice);
  }

  function confirm(event: SubmitEvent) {
    event.preventDefault();
    if (!blocked && !busy) onConfirm();
  }
</script>

{#if step.phase === 'pick'}
  <Dialog title="Move {kind} {row.label}" {onClose}>
    <form class="lr-dialog__form" onsubmit={pick}>
      {#if options.length === 0}
        <p class="lr-dialog__body">There is no other folder to move {row.label} to.</p>
      {:else}
        <div class="lr-field">
          <label class="lr-field__label" for="{uid}-dest">Move to</label>
          <select id="{uid}-dest" class="lr-input" bind:value={choice}>
            {#each options as o (o.value)}
              <option value={o.value}>{o.label}</option>
            {/each}
          </select>
        </div>
      {/if}
      <div class="lr-dialog__actions">
        <Button onclick={onClose} disabled={busy}>Cancel</Button>
        {#if options.length > 0}
          <Button type="submit" variant="primary" disabled={busy}>{busy ? 'Checking…' : 'Next'}</Button>
        {/if}
      </div>
    </form>
  </Dialog>
{:else}
  <Dialog title="Move {row.label} to {destName(step.dest)}?" {onClose}>
    <form class="lr-dialog__form" onsubmit={confirm}>
      {#if step.error}
        <p class="lr-field__error" role="alert">
          Could not check what this move changes: {step.error} This move may change the environment, the credential
          profiles {isHost ? 'this host uses' : 'the hosts in this folder use'}, and BMC power actions. The server still checks the move when
          it is sent{isAdmin ? '' : ', and refuses it if a credential profile or BMC power actions would change'}.
        </p>
      {:else}
        {#if step.stale}
          <p class="lr-dialog__notice" role="alert">
            The settings changed since this dialog opened. Check what the move changes now, then move again.
          </p>
        {/if}
        <p class="lr-dialog__body">Moving {row.label} to {destName(step.dest)} changes:</p>
        <ul class="lr-dialog__list">
          {#each step.changes as c (c.key)}
            <li>{c.label} <span class="lr-dialog__value">{c.from}</span> → <span class="lr-dialog__value">{c.to}</span></li>
          {/each}
        </ul>
      {/if}
      {#if blocked}
        <p class="lr-dialog__notice" role="alert">
          Only workspace admins can make this move, because it changes {blockedBy}
          for {isHost ? 'this host' : 'the hosts in this folder'}. Ask an admin to move it.
        </p>
      {/if}
      <div class="lr-dialog__actions">
        <Button onclick={onClose} disabled={busy}>{blocked ? 'Close' : 'Cancel'}</Button>
        {#if !blocked}
          <Button type="submit" variant="primary" disabled={busy}>
            {busy ? 'Moving…' : step.error ? `Move ${row.label} anyway` : `Move ${row.label}`}
          </Button>
        {/if}
      </div>
    </form>
  </Dialog>
{/if}
