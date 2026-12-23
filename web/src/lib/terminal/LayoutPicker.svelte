<!--
  "Layout" (R0.10): 2, 4, 6 or 8 panes in a grid, filled with hosts chosen
  here, with panes already open (moved, still connected) or left empty. With
  only, it chooses one host for an empty pane.
-->
<script lang="ts">
  import { onMount } from 'svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import LocalBadges from '../local/LocalBadges.svelte';
  import { gridSizes, type GridSize } from './grid';
  import HostChooser from './HostChooser.svelte';
  import type { HostOption, PaneHosts } from './pane-hosts';
  import type { Pane } from './tabs.svelte';

  interface Props {
    hosts?: PaneHosts;
    /** Open panes that can move into the layout. */
    panes?: Pane[];
    /** The panes chosen to start with. */
    front?: number[];
    /** Choose one host only. */
    only?: boolean;
    onApply: (choice: { size: GridSize; hosts: string[]; panes: number[] }) => void;
    onClose: () => void;
  }

  let { hosts, panes = [], front = [], only = false, onApply, onClose }: Props = $props();

  type Source = 'hosts' | 'panes' | 'empty';
  const uid = $props.id();
  // svelte-ignore state_referenced_locally
  let source = $state<Source>(hosts ? 'hosts' : panes.length ? 'panes' : 'empty');
  let size = $state<GridSize>(4);
  let chosen = $state<string[]>([]);
  // svelte-ignore state_referenced_locally
  let moved = $state<number[]>(front.slice(0, 4));
  let list = $state<HostOption[] | null>(null);
  let complete = $state(true);

  const max = $derived(only ? 1 : size);
  const count = $derived(source === 'hosts' ? chosen.length : source === 'panes' ? moved.length : 0);
  const ready = $derived(source === 'empty' || (count > 0 && count <= max));

  onMount(async () => {
    const got = await hosts?.load();
    list = got?.hosts ?? [];
    complete = got?.complete ?? true;
  });

  function toggle(id: number, on: boolean) {
    moved = on ? [...moved.filter((p) => p !== id), id].slice(-size) : moved.filter((p) => p !== id);
  }

  function apply(e: SubmitEvent) {
    e.preventDefault();
    if (!ready) return;
    onApply({ size, hosts: source === 'hosts' ? chosen.slice(0, max) : [], panes: source === 'panes' ? moved.slice(0, max) : [] });
  }
</script>

<Dialog title={only ? 'Choose a host' : 'Layout'} {onClose}>
  <form class="layout" onsubmit={apply}>
    {#if !only}
      <fieldset>
        <legend class="label">Panes</legend>
        <div class="row">
          {#each gridSizes as n (n)}
            <label><input type="radio" name="{uid}-size" value={n} bind:group={size} />{n} panes</label>
          {/each}
        </div>
      </fieldset>
      <fieldset>
        <legend class="label">Fill with</legend>
        <div class="row">
          {#if hosts}<label><input type="radio" name="{uid}-source" value="hosts" bind:group={source} />Hosts</label>{/if}
          {#if panes.length}<label><input type="radio" name="{uid}-source" value="panes" bind:group={source} />Open panes</label>{/if}
          <label><input type="radio" name="{uid}-source" value="empty" bind:group={source} />Empty panes</label>
        </div>
      </fieldset>
    {/if}
    {#if source === 'hosts'}
      {#if list === null}
        <p class="small" role="status">Loading hosts…</p>
      {:else}
        {#if !complete}<p class="small">Not every host is listed here.</p>{/if}
        <HostChooser hosts={list} bind:chosen {max} />
      {/if}
    {:else if source === 'panes'}
      <ul aria-label="Open panes">
        {#each panes as p (p.id)}
          <li>
            <label>
              <input type="checkbox" checked={moved.includes(p.id)} onchange={(e) => toggle(p.id, e.currentTarget.checked)} />
              <span class="name">{p.hostName}{p.kind === 'sftp' ? ' (files)' : ''}</span>
              {#if p.kind === 'local'}
                <LocalBadges elevated={p.local?.elevated} />
              {:else}
                <EnvironmentTag environment={p.environment} />
                <span class="mono-small muted">{p.endpoint}</span>
              {/if}
            </label>
          </li>
        {/each}
      </ul>
    {/if}
    {#if !only && source !== 'empty' && count < size}
      <p class="small muted">Panes left over stay empty.</p>
    {/if}
    <div class="lr-dialog__actions">
      <Button onclick={onClose}>Cancel</Button>
      <Button type="submit" variant="primary" disabled={!ready} disabledReason="Choose at least one, and no more than the panes.">
        {only ? 'Open' : `Open ${size} panes`}
      </Button>
    </div>
  </form>
</Dialog>

<style>
  .layout {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
  }

  fieldset {
    margin: 0;
    padding: 0;
    border: none;
  }

  .row {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-3);
  }

  label {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    cursor: pointer;
  }

  ul {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: 0;
    padding: 0;
    list-style: none;
    max-height: 16rem;
    overflow-y: auto;
  }

  .name {
    color: var(--ink-100);
    overflow-wrap: anywhere;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
