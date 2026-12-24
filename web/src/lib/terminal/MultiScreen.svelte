<!--
  "Multi-screen" (R0.10, one view since R0.13): 2, 4, 6 or 8 panes in a grid,
  filled in the order chosen with open terminals (moved, still connected) and
  hosts. The size follows the number chosen until the user picks one; panes
  left over stay empty and take a host later.
-->
<script lang="ts">
  import ArrowLeft from '@lucide/svelte/icons/arrow-left';
  import ArrowRight from '@lucide/svelte/icons/arrow-right';
  import LayoutDashboard from '@lucide/svelte/icons/layout-dashboard';
  import X from '@lucide/svelte/icons/x';
  import { tick } from 'svelte';
  import Button from '../components/Button.svelte';
  import Dialog from '../components/Dialog.svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import Input from '../components/Input.svelte';
  import LocalBadges from '../local/LocalBadges.svelte';
  import { columnsFor, gridSizes, type GridSize } from './grid';
  import type { HostOption, PaneHosts } from './pane-hosts';
  import { maxPanes, type GridItem, type Pane, type TerminalTabs } from './tabs.svelte';

  interface Props {
    tabs: TerminalTabs;
    /** Absent for a role that cannot connect. */
    hosts?: PaneHosts;
    /** The terminal area, for a grid that fits its shape. */
    area?: HTMLElement;
  }
  let { tabs, hosts, area }: Props = $props();

  type Choice = { key: string; name: string } & ({ pane: Pane } | { host: HostOption });
  const uid = $props.id();

  let open = $state(false);
  let chosen = $state.raw<Choice[]>([]);
  /** The size the user picked; null follows the number chosen. */
  let picked = $state<GridSize | null>(null);
  let list = $state.raw<HostOption[] | null>(null);
  let complete = $state(true);
  let query = $state('');
  let said = $state('');
  let slots = $state<HTMLElement>();

  const fitting = (n: number) => gridSizes.find((s) => s >= n) ?? 8;
  const size = $derived<GridSize>(picked !== null && picked >= chosen.length ? picked : fitting(chosen.length));
  const cols = $derived(columnsFor(size, area?.clientWidth ?? 0, area?.clientHeight ?? 0));

  const paneChoices = $derived<Choice[]>(
    tabs.panes.filter((p) => p.kind !== 'empty').map((pane) => ({ key: `p${pane.id}`, name: pane.hostName, pane })),
  );
  const q = $derived(query.trim().toLocaleLowerCase());
  const match = (c: Choice) => !q || c.name.toLocaleLowerCase().includes(q);
  const shownPanes = $derived(paneChoices.filter(match));
  const shownHosts = $derived(
    (list ?? []).map<Choice>((host) => ({ key: `h${host.id}`, name: host.name, host })).filter(match).slice(0, 200),
  );
  const at = (c: Choice) => chosen.findIndex((x) => x.key === c.key);

  async function show() {
    open = true;
    picked = null;
    query = said = '';
    const front = tabs.tabs.find((t) => t.id === tabs.active);
    const ids = new Set(front ? tabs.panesOf(front).map((p) => p.id) : []);
    chosen = paneChoices.filter((c) => 'pane' in c && ids.has(c.pane.id)).slice(0, maxPanes);
    list = hosts ? null : [];
    const got = await hosts?.load();
    if (!got) return;
    list = got.hosts;
    complete = got.complete;
  }

  function toggle(c: Choice, on: boolean) {
    if (!on) chosen = chosen.filter((x) => x.key !== c.key);
    else if (chosen.length < maxPanes && at(c) < 0) chosen = [...chosen, c];
    said = on ? `${c.name} is in pane ${at(c) + 1}.` : `${c.name} was taken out.`;
  }

  async function move(i: number, by: -1 | 1) {
    const to = i + by;
    if (to < 0 || to >= chosen.length) return;
    const next = [...chosen];
    [next[i], next[to]] = [next[to], next[i]];
    chosen = next;
    said = `${next[to].name} is in pane ${to + 1}.`;
    // The focus follows what moved, to a button that still does something.
    await tick();
    const side = to === 0 ? 1 : to === chosen.length - 1 ? -1 : by;
    slots?.querySelector<HTMLElement>(`[data-slot="${to}"] [data-by="${side}"]`)?.focus();
  }

  /** Hosts are read now; one that cannot open leaves its pane empty and says why. */
  async function apply(e: SubmitEvent) {
    e.preventDefault();
    const [choices, n, columns] = [chosen, size, cols];
    open = false;
    tabs.notice = '';
    const failed: string[] = [];
    const items = await Promise.all(
      choices.map(async (c): Promise<GridItem> => {
        if ('pane' in c) return { pane: c.pane.id };
        const target = await hosts!.target(c.host.id);
        if (typeof target !== 'string') return { target, kind: 'terminal' };
        failed.push(target);
        return null;
      }),
    );
    if (failed.length) tabs.notice = failed.join(' ');
    while (items.length < n) items.push(null);
    tabs.openGrid(items, columns);
  }
</script>

<Button variant="ghost" title="Show 2, 4, 6 or 8 terminals side by side" onclick={() => void show()}>
  {#snippet icon()}<LayoutDashboard />{/snippet}<span class="lr-toolbar__text">Multi-screen</span>
</Button>

{#snippet tags(c: Choice)}
  {#if 'host' in c}
    <EnvironmentTag environment={c.host.environment} />
  {:else if c.pane.kind === 'local'}
    <LocalBadges elevated={c.pane.local?.elevated} />
  {:else}
    <EnvironmentTag environment={c.pane.environment} />
  {/if}
{/snippet}

{#snippet group(title: string, choices: Choice[])}
  {#if choices.length > 0}
    <p class="label" id="{uid}-{title}">{title}</p>
    <ul class="list" aria-labelledby="{uid}-{title}">
      {#each choices as c (c.key)}
        {@const i = at(c)}
        <li>
          <label>
            <input
              type="checkbox"
              checked={i >= 0}
              disabled={i < 0 && chosen.length >= maxPanes}
              onchange={(e) => toggle(c, e.currentTarget.checked)}
            />
            <span class="name">{c.name}{'pane' in c && c.pane.kind === 'sftp' ? ' (files)' : 'pane' in c && c.pane.kind === 'tools' ? ' (server tools)' : ''}</span>
            {@render tags(c)}
            {#if i >= 0}<span class="small muted">pane {i + 1}</span>{/if}
          </label>
        </li>
      {/each}
    </ul>
  {/if}
{/snippet}

{#if open}
  <Dialog title="Multi-screen" wide onClose={() => (open = false)}>
    <form class="form" onsubmit={apply}>
      <fieldset class="sizes">
        <legend class="label">Panes</legend>
        {#each gridSizes as n (n)}
          <label class="size" class:on={size === n}>
            <input type="radio" name="{uid}-size" checked={size === n} disabled={n < chosen.length} onchange={() => (picked = n)} />
            {n} panes
          </label>
        {/each}
      </fieldset>
      <div class="columns">
        <div class="side" data-transient>
          <Input label="Find a terminal or host" type="search" bind:value={query} maxlength={64} />
          <div class="lists">
            {@render group('Open terminals', shownPanes)}
            {@render group('Hosts', shownHosts)}
            {#if list === null}
              <p class="small muted" role="status">Loading hosts…</p>
            {:else if shownPanes.length + shownHosts.length === 0}
              <p class="small muted">{q ? 'No match.' : 'No open terminal and no host with an SSH endpoint.'}</p>
            {/if}
          </div>
          {#if !complete}<p class="small muted">Not every host is listed here.</p>{/if}
        </div>
        <div class="side">
          <p class="label" id="{uid}-order">On screen, in this order</p>
          <ol class="grid cols-{cols}" aria-labelledby="{uid}-order" bind:this={slots}>
            {#each { length: size } as _, i (chosen[i]?.key ?? `empty${i}`)}
              {@const c = chosen[i]}
              <li class="slot" class:free={!c} data-slot={i}>
                <span class="small muted">{i + 1}</span>
                {#if c}
                  <span class="name small">{c.name}</span>
                  {@render tags(c)}
                  <span class="moves">
                    <button type="button" class="act" data-by="-1" disabled={i === 0} aria-label="Move {c.name} earlier" title="Earlier" onclick={() => void move(i, -1)}><ArrowLeft size={14} aria-hidden="true" /></button>
                    <button type="button" class="act" data-by="1" disabled={i === chosen.length - 1} aria-label="Move {c.name} later" title="Later" onclick={() => void move(i, 1)}><ArrowRight size={14} aria-hidden="true" /></button>
                    <button type="button" class="act" aria-label="Take {c.name} out" title="Take out" onclick={() => toggle(c, false)}><X size={14} aria-hidden="true" /></button>
                  </span>
                {:else}
                  <span class="small muted">Empty</span>
                {/if}
              </li>
            {/each}
          </ol>
          <p class="small muted">Open terminals move here and stay connected. An empty pane can take a host later.</p>
        </div>
      </div>
      <p class="lr-visually-hidden" role="status">{said}</p>
      <div class="lr-dialog__actions">
        <Button onclick={() => (open = false)}>Cancel</Button>
        <Button type="submit" variant="primary">Open {size} panes</Button>
      </div>
    </form>
  </Dialog>
{/if}

<style>
  .form,
  .side {
    display: flex;
    flex-direction: column;
    gap: var(--space-3);
    min-width: 0;
  }

  .sizes {
    display: flex;
    flex-wrap: wrap;
    gap: var(--space-2);
    margin: 0;
    padding: 0;
    border: none;
  }

  .size {
    padding: var(--space-1) var(--space-3);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
  }

  .size.on {
    background: var(--accent-subtle);
    font-weight: 600;
  }

  .columns {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(min(100%, 17rem), 1fr));
    gap: var(--space-4);
  }

  .lists {
    max-height: 18rem;
    overflow-y: auto;
  }

  label {
    display: flex;
    align-items: center;
    gap: var(--space-2);
    cursor: pointer;
  }

  p {
    margin: 0;
  }

  .list {
    display: flex;
    flex-direction: column;
    gap: var(--space-1);
    margin: var(--space-1) 0 var(--space-3);
    padding: 0;
    list-style: none;
  }

  .grid {
    display: grid;
    gap: var(--space-1);
    margin: 0;
    padding: 0;
    list-style: none;
  }

  .cols-1 {
    grid-template-columns: minmax(0, 1fr);
  }

  .cols-2 {
    grid-template-columns: repeat(2, minmax(0, 1fr));
  }

  .cols-3 {
    grid-template-columns: repeat(3, minmax(0, 1fr));
  }

  .cols-4 {
    grid-template-columns: repeat(4, minmax(0, 1fr));
  }

  .slot {
    display: flex;
    flex-direction: column;
    align-items: flex-start;
    gap: var(--space-1);
    min-height: 5rem;
    padding: var(--space-2);
    border: 1px solid var(--border-200);
    border-radius: var(--radius-md);
    background: var(--bg-000);
  }

  .free {
    border-style: dashed;
  }

  .moves {
    display: inline-flex;
    flex-wrap: wrap;
    margin-top: auto;
  }

  .act {
    display: inline-flex;
    padding: var(--space-1);
    border: none;
    border-radius: var(--radius-md);
    background: none;
    color: var(--ink-100);
    cursor: pointer;
  }

  .act:hover:not(:disabled) {
    background: var(--bg-200);
  }

  .act:disabled {
    opacity: 0.4;
    cursor: default;
  }

  .act:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }

  .name {
    color: var(--ink-100);
    overflow-wrap: anywhere;
    max-width: 100%;
  }

  .muted {
    color: var(--ink-200);
  }
</style>
