<!--
  "Broadcast to…" (T9.4): choose the open terminals of this window, in one
  workspace, that will receive the same input. Prod hosts are listed first
  and join only after the user types prod. The server checks run_fleet and
  the confirmation again for every terminal.
-->
<script lang="ts">
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import LocalBadges from '../local/LocalBadges.svelte';
  import { prodFirst } from './multiexec.svelte';
  import type { Pane } from './tabs.svelte';

  interface Props {
    /** The connected terminal panes of this window. */
    panes: Pane[];
    /** Chosen to start with. */
    chosen: number[];
    /** Connected local terminals (R0.11): listed apart, never chosen to start with. */
    locals?: Pane[];
    onStart: (ids: number[], workspace: string, prodTyped: boolean) => void;
    onClose: () => void;
  }

  let { panes, chosen, locals = [], onStart, onClose }: Props = $props();

  // The workspace of the first pane chosen, or of the first pane: a group
  // holds one workspace's terminals.
  const workspace = $derived(panes.find((p) => chosen.includes(p.id))?.workspace ?? panes[0]?.workspace ?? '');
  const listed = $derived(prodFirst(panes.filter((p) => p.workspace === workspace)));
  // svelte-ignore state_referenced_locally
  let picked = $state<number[]>(chosen.filter((id) => !locals.some((p) => p.id === id)));
  let typed = $state('');

  const pickedPanes = $derived(listed.filter((p) => picked.includes(p.id)));
  const listedLocals = $derived(locals.filter((p) => p.workspace === workspace));
  const pickedLocals = $derived(listedLocals.filter((p) => picked.includes(p.id)));
  const total = $derived(pickedPanes.length + pickedLocals.length);
  const hasProd = $derived(pickedPanes.some((p) => p.environment === 'prod'));
  const confirmed = $derived(!hasProd || typed === 'prod');

  function toggle(id: number, on: boolean) {
    picked = on ? [...picked.filter((p) => p !== id), id] : picked.filter((p) => p !== id);
  }

  function start(e: SubmitEvent) {
    e.preventDefault();
    if (pickedPanes.length === 0 || !confirmed) return;
    onStart(
      [...pickedPanes, ...pickedLocals].map((p) => p.id),
      workspace,
      hasProd,
    );
  }
</script>

<Dialog title="Broadcast to terminals" {onClose}>
  <form class="picker" onsubmit={start}>
    <p class="lr-dialog__body">
      What you type in the broadcast bar goes to every terminal chosen here. Lines are stored in the audit log; send
      passwords with Send secret.
    </p>
    {#if listed.length === 0}
      <p class="small">No connected terminal in this window.</p>
    {:else}
      <fieldset>
        <legend class="label">Terminals</legend>
        <ul>
          {#each listed as p (p.id)}
            <li>
              <label>
                <input type="checkbox" checked={picked.includes(p.id)} onchange={(e) => toggle(p.id, e.currentTarget.checked)} />
                <span class="name">{p.hostName}</span>
                <EnvironmentTag environment={p.environment} />
                <span class="mono-small muted">{p.endpoint}</span>
              </label>
            </li>
          {/each}
        </ul>
      </fieldset>
    {/if}
    {#if listedLocals.length > 0 && listed.length > 0}
      <fieldset>
        <legend class="label">This computer</legend>
        <ul>
          {#each listedLocals as p (p.id)}
            <li>
              <label>
                <input type="checkbox" checked={picked.includes(p.id)} onchange={(e) => toggle(p.id, e.currentTarget.checked)} />
                <span class="name">{p.hostName}</span>
                <LocalBadges elevated={p.local?.elevated} />
              </label>
            </li>
          {/each}
        </ul>
      </fieldset>
    {/if}
    {#if hasProd}
      <Input
        label="Type prod to include production hosts"
        bind:value={typed}
        autocomplete="off"
        spellcheck="false"
        help="Input you broadcast reaches these production hosts."
      />
    {/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose}>Cancel</Button>
      <Button
        type="submit"
        variant={hasProd ? 'danger' : 'primary'}
        disabled={pickedPanes.length === 0 || !confirmed}
        disabledReason={pickedPanes.length === 0 ? (locals.length ? 'Choose at least one server terminal.' : 'Choose at least one terminal.') : 'Type prod first.'}
      >
        Broadcast to {total} terminal{total === 1 ? '' : 's'}
      </Button>
    </div>
  </form>
</Dialog>

<style>
  .picker {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  fieldset {
    margin: 0;
    padding: 0;
    border: none;
  }

  ul {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: var(--space-2) 0 0;
    padding: 0;
    list-style: none;
    max-height: 20rem;
    overflow-y: auto;
  }

  label {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    cursor: pointer;
  }

  .name {
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
