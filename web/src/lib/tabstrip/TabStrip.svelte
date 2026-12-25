<!--
  A row of tabs, shared by the terminals and the open host pages. Tabs first
  shrink to a least width, their names cut off; then arrows appear on the
  side that has more, and the wheel or touchpad moves the row. A list button
  opens every tab with a search field. The active tab is kept in sight. The
  consumer renders the tabs as list items: the tab's button first, names in
  .name, its close buttons after it (.extra for those a narrow tab drops).
-->
<script lang="ts">
  import ChevronLeft from '@lucide/svelte/icons/chevron-left';
  import ChevronRight from '@lucide/svelte/icons/chevron-right';
  import List from '@lucide/svelte/icons/list';
  import { onMount, tick, untrack, type Snippet } from 'svelte';
  import Button from '../components/Button.svelte';
  import { strip } from '../strip';
  import type { TabEntry } from './entries';
  import { isNarrow, sides, type Sides } from './geometry';
  import TabList from './TabList.svelte';

  interface Props {
    /** The list's accessible name. */
    label?: string;
    entries: TabEntry[];
    active: number | null;
    onPick: (id: number) => void;
    /** The tabs, as list items. */
    children: Snippet;
    /** What stays right after the row, such as the plus button. */
    after?: Snippet;
  }

  let { label, entries, active, onPick, children, after }: Props = $props();

  let root = $state<HTMLDivElement>();
  let row = $state<HTMLUListElement>();
  let more = $state<Sides>({ left: false, right: false });
  let listing = $state(false);

  /** Marks the tabs that are short of room, measured with every mark in full. */
  function narrow() {
    const items = [...row!.children] as HTMLElement[];
    for (const li of items) li.removeAttribute('data-narrow');
    const found = items.filter((li) => {
      const pick = li.querySelector<HTMLElement>('button');
      const names = [...li.querySelectorAll<HTMLElement>('.name')];
      const cap = parseFloat(names[0] ? getComputedStyle(names[0]).maxWidth : '') || Infinity;
      const fit = (el: HTMLElement) => ({ shown: el.clientWidth, full: el.scrollWidth });
      return !!pick && isNarrow(names.map(fit), fit(pick), cap);
    });
    for (const li of found) li.setAttribute('data-narrow', '');
  }

  function arrows() {
    if (!row || !root) return;
    const shown = [...root.querySelectorAll<HTMLElement>('[data-arrow]')];
    const spare = shown.reduce((n, el) => n + el.offsetWidth, 0);
    const next = sides(row.scrollLeft, row.clientWidth, row.scrollWidth, spare);
    // An arrow that goes away takes its focus to the other one, or the list.
    const focused = shown.find((el) => el.contains(document.activeElement))?.dataset.arrow as keyof Sides | undefined;
    more = next;
    if (focused && !next[focused]) {
      void tick().then(() => (root?.querySelector<HTMLElement>('[data-arrow] button') ?? root?.querySelector<HTMLElement>('[data-list] button'))?.focus());
    }
  }

  const reveal = () => row?.querySelector('[aria-current]')?.closest('li')?.scrollIntoView?.({ block: 'nearest', inline: 'nearest' });

  /** The active tab stays in sight until the user moves the row. */
  let follow = true;

  /** After the tabs or the width changed: the arrows first, as they take room. */
  async function measure() {
    if (!row) return;
    narrow();
    arrows();
    await tick();
    reveal();
    // Scrolling there may bring an arrow, which takes room from the row.
    arrows();
    await tick();
    reveal();
  }

  // The tab in front is in sight, however it came to the front.
  $effect(() => {
    void active;
    follow = true;
    untrack(() => void tick().then(measure));
  });

  onMount(() => {
    const size = typeof ResizeObserver === 'undefined' ? null : new ResizeObserver(() => void measure());
    size?.observe(root!);
    // Opened, closed or moved tabs bring the active one into sight; a new
    // mark inside a tab, which can make it wider, leaves the row where the user
    // scrolled it.
    const changes = new MutationObserver((list) => {
      if (follow || list.some((r) => r.target === row)) void measure();
      else {
        narrow();
        arrows();
      }
    });
    changes.observe(row!, { subtree: true, childList: true, characterData: true });
    return () => {
      size?.disconnect();
      changes.disconnect();
    };
  });

  const turn = (by: number) => {
    follow = false;
    row!.scrollLeft += by * row!.clientWidth * 0.8;
    arrows();
  };
</script>

<div class="lr-tabstrip" bind:this={root}>
  {#if more.left}
    <span class="side" data-arrow="left">
      <Button variant="ghost" aria-label="Scroll tabs left" title="Scroll tabs left" onclick={() => turn(-1)}>
        {#snippet icon()}<ChevronLeft />{/snippet}
      </Button>
    </span>
  {/if}
  <ul aria-label={label} bind:this={row} use:strip onscroll={arrows} onwheel={() => (follow = false)}>
    {@render children()}
  </ul>
  {#if more.right}
    <span class="side" data-arrow="right">
      <Button variant="ghost" aria-label="Scroll tabs right" title="Scroll tabs right" onclick={() => turn(1)}>
        {#snippet icon()}<ChevronRight />{/snippet}
      </Button>
    </span>
  {/if}
  {#if entries.length > 1}
    <span class="side" data-list>
      <Button variant="ghost" aria-label="List all tabs" title="List all tabs" aria-haspopup="dialog" onclick={() => (listing = true)}>
        {#snippet icon()}<List />{/snippet}
      </Button>
    </span>
  {/if}
  {@render after?.()}
</div>

{#if listing}
  <TabList {entries} {active} {onPick} onClose={() => (listing = false)} />
{/if}

<style>
  .lr-tabstrip {
    display: flex;
    flex: 0 1 auto;
    align-items: center;
    gap: var(--space-1);
    min-width: 0;
  }

  ul {
    display: flex;
    flex: 0 1 auto;
    min-width: 0;
    gap: var(--space-1);
    margin: 0;
    padding: 0;
    list-style: none;
    overflow-x: auto;
    scrollbar-width: none; /* strip.ts */
  }

  .side,
  .lr-tabstrip > :global(.lr-menubutton) {
    display: inline-flex;
    flex: none;
  }

  /* Tabs shrink down to this width, then the row scrolls. The active one keeps everything. */
  ul > :global(li) {
    flex: 0 1 auto;
    min-width: 9rem;
  }

  ul > :global(li.current) {
    flex-shrink: 0;
  }

  ul > :global(li > button:first-child) {
    flex: 1 1 auto;
    min-width: 0;
    overflow: hidden;
    white-space: nowrap;
  }

  ul > :global(li > button:not(:first-child)),
  ul :global(li > button > *) {
    flex: none;
  }

  ul :global(li > button > .name) {
    flex: 0 1 auto;
    min-width: 0;
    max-width: 16rem;
    overflow: hidden;
    text-overflow: ellipsis;
  }

  ul > :global(li[data-narrow]:not(.current):not(:focus-within) > .extra) {
    display: none;
  }
</style>
