<!--
  Saved layouts (T9.2d), above the tabs: Layouts opens the list of the
  user's layouts in this workspace, to save the current windows, restore,
  replace, rename, delete, or mark one to open at start. A restore opens
  every pane disconnected; on the web, each further window waits for its
  own click ("Open window 2 of 3"). Connect all lists the hosts first.
-->
<script lang="ts">
  import type { Snippet } from 'svelte';
  import EmptyState from '../components/EmptyState.svelte';
  import Bookmark from '@lucide/svelte/icons/bookmark';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import Input from '../components/Input.svelte';
  import ConnectAll from './ConnectAll.svelte';
  import MultiScreen from './MultiScreen.svelte';
  import type { PaneHosts } from './pane-hosts';
  import { maxLayouts, maxNameLength, validLayoutName, type LayoutSummary } from './layouts';
  import type { SavedLayouts } from './saved-layouts.svelte';
  import type { TerminalTabs } from './tabs.svelte';

  interface Props {
    layouts: SavedLayouts;
    workspace: string;
    tabs: TerminalTabs;
    /** Viewers can save and restore, but no pane of theirs connects. */
    canConnect: boolean;
    /** The hosts Multi-screen can open. */
    hosts?: PaneHosts;
    area?: HTMLElement;
    /** More buttons, at the end. */
    children?: Snippet;
  }

  let { layouts, workspace, tabs, canConnect, hosts, area, children }: Props = $props();

  let open = $state(false);
  let name = $state('');
  let error = $state('');
  /** The row being renamed or asked to delete. */
  let editing = $state<{ id: string; mode: 'rename' | 'delete'; name: string } | null>(null);

  const nameError = (n: string) => (validLayoutName(n) ? '' : `Give the layout a name of 1 to ${maxNameLength} characters, without spaces around it.`);

  async function show() {
    open = true;
    error = '';
    editing = null;
    // Late: an error from an action taken meanwhile stays.
    const err = await layouts.refresh(workspace);
    if (err) error = err;
  }

  async function run(act: () => Promise<string>, after?: () => void) {
    error = await act();
    if (!error) after?.();
  }

  function save(e: SubmitEvent) {
    e.preventDefault();
    const n = name.trim();
    error = nameError(n);
    if (!error) void run(() => layouts.save(workspace, n), () => (name = ''));
  }

  function rename(e: SubmitEvent, l: LayoutSummary) {
    e.preventDefault();
    const n = editing?.name.trim() ?? '';
    error = nameError(n);
    if (!error) void run(() => layouts.rename(workspace, l.id, n), () => (editing = null));
  }

  async function restore(l: LayoutSummary) {
    error = await layouts.restore(workspace, l.id);
    if (!error) open = false;
  }

  const full = $derived((layouts.list?.length ?? 0) >= maxLayouts);
</script>

<div class="bar small lr-toolbar">
  <MultiScreen {tabs} {hosts} {area} />
  <Button variant="ghost" title="Save the open terminals as a layout, or open one" onclick={() => void show()}>
    {#snippet icon()}<Bookmark />{/snippet}<span class="lr-toolbar__text">Saved layouts</span>
  </Button>
  {#if layouts.pending.length > 0}
    <span>The layout has more windows. Each opens with its own click.</span>
    <Button onclick={() => layouts.openNext()}>Open window {layouts.nextWindow} of {layouts.pendingTotal}</Button>
    <Button variant="ghost" onclick={() => layouts.skipPending()}>Skip</Button>
  {/if}
  {#if layouts.notice}<span role="status">{layouts.notice}</span>{/if}
  {#if canConnect}<ConnectAll {tabs} />{/if}
  {#if children}<span class="end">{@render children()}</span>{/if}
</div>

{#if open}
  <Dialog title="Saved layouts" wide onClose={() => (open = false)}>
    <p class="lr-dialog__body">
      A layout keeps your windows, tabs and panes in this workspace, for you only. Restoring one connects nothing: each pane
      waits for Connect.
    </p>
    <form class="save" onsubmit={save}>
      <Input label="Save the current windows as" bind:value={name} maxlength={maxNameLength} autocomplete="off" />
      <Button type="submit" variant="primary" disabled={layouts.busy || full} disabledReason="You have {maxLayouts} layouts. Delete one first.">
        Save
      </Button>
    </form>
    {#if error}<p class="lr-field__error" role="alert">{error}</p>{/if}

    {#if layouts.list === null}
      <p class="small muted" role="status">Loading layouts…</p>
    {:else if layouts.list.length === 0}
      <EmptyState icon={Bookmark} text="No saved layouts in this workspace.">Name the current windows above and choose Save.</EmptyState>
    {:else}
      <ul class="list">
        {#each layouts.list as l (l.id)}
          <li>
            {#if editing?.id === l.id && editing.mode === 'rename'}
              <form class="row" onsubmit={(e) => rename(e, l)}>
                <Input label="New name for {l.name}" bind:value={editing.name} maxlength={maxNameLength} autocomplete="off" />
                <Button type="submit" variant="primary" disabled={layouts.busy}>Rename</Button>
                <Button onclick={() => (editing = null)}>Cancel</Button>
              </form>
            {:else if editing?.id === l.id && editing.mode === 'delete'}
              <div class="row">
                <span class="name">Delete {l.name}? This cannot be undone.</span>
                <Button variant="danger" disabled={layouts.busy} onclick={() => run(() => layouts.remove(workspace, l.id), () => (editing = null))}>
                  Delete {l.name}
                </Button>
                <Button onclick={() => (editing = null)}>Cancel</Button>
              </div>
            {:else}
              <div class="row">
                <span class="name">{l.name}</span>
                <label class="start">
                  <input
                    type="checkbox"
                    checked={l.openAtStart}
                    disabled={layouts.busy}
                    onchange={(e) => run(() => layouts.setStart(workspace, l.id, e.currentTarget.checked))}
                  />
                  Open at start
                </label>
                <Button variant="primary" disabled={layouts.busy} onclick={() => void restore(l)}>Restore</Button>
                <Button
                  disabled={layouts.busy}
                  title="Save the current windows into this layout"
                  onclick={() => run(() => layouts.replace(workspace, l.id))}>Replace</Button
                >
                <Button variant="ghost" onclick={() => (editing = { id: l.id, mode: 'rename', name: l.name })}>Rename</Button>
                <Button variant="ghost" onclick={() => (editing = { id: l.id, mode: 'delete', name: l.name })}>Delete</Button>
              </div>
            {/if}
          </li>
        {/each}
      </ul>
    {/if}
    <div class="lr-dialog__actions">
      <Button onclick={() => (open = false)}>Close</Button>
    </div>
  </Dialog>
{/if}

<style>
  .bar {
    align-self: stretch;
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-2) var(--space-3);
    padding: var(--space-1) var(--space-3);
    background: var(--bg-100);
    border-bottom: 1px solid var(--border-100);
    color: var(--ink-100);
  }

  .end {
    margin-left: auto;
  }

  .save,
  .row {
    display: flex;
    flex-wrap: wrap;
    align-items: flex-end;
    gap: var(--space-2);
  }

  .save {
    margin-bottom: var(--space-3);
  }

  .list {
    display: flex;
    flex-direction: column;
    gap: var(--space-2);
    margin: var(--space-3) 0;
    padding: 0;
    list-style: none;
  }

  .row {
    align-items: center;
    padding: var(--space-2) 0;
    border-bottom: 1px solid var(--border-100);
  }

  .name {
    flex: 1;
    min-width: 0;
    overflow-wrap: anywhere;
  }

  .start {
    display: inline-flex;
    align-items: center;
    gap: var(--space-1);
  }

  .muted {
    color: var(--ink-200);
  }
</style>
