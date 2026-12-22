<!-- Search in one terminal (R0.10): next, previous and a match count. -->
<script lang="ts">
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import ChevronUp from '@lucide/svelte/icons/chevron-up';
  import X from '@lucide/svelte/icons/x';
  import { onMount } from 'svelte';
  import Button from '../components/Button.svelte';
  import { maxMatches, type Match } from './search';

  interface Props {
    find: (query: string) => Match[];
    show: (match: Match) => void;
    onClose: () => void;
    /** Raised to take the keyboard again. */
    asked?: number;
  }

  let { find, show, onClose, asked = 0 }: Props = $props();

  const uid = $props.id();
  let query = $state('');
  let matches = $state.raw<Match[]>([]);
  let index = $state(0);
  let input = $state<HTMLInputElement>();

  onMount(() => input?.focus());
  $effect(() => {
    if (asked) input?.select();
  });

  /** Searches again (output may have arrived) and shows the match step away; the newest first. */
  function go(step: -1 | 0 | 1) {
    matches = find(query);
    const n = matches.length;
    if (n === 0) return;
    index = step === 0 ? n - 1 : (Math.min(index, n - 1) + step + n) % n;
    show(matches[index]);
  }

  function onKey(e: KeyboardEvent) {
    if (e.key === 'Enter') {
      e.preventDefault();
      go(e.shiftKey ? 1 : -1);
    } else if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      onClose();
    }
  }
</script>

<div class="search small" role="search">
  <label class="lr-visually-hidden" for="{uid}-q">Search in this terminal</label>
  <input
    id="{uid}-q"
    bind:this={input}
    class="lr-input"
    type="search"
    autocomplete="off"
    spellcheck="false"
    maxlength={256}
    placeholder="Search"
    bind:value={query}
    oninput={() => go(0)}
    onkeydown={onKey}
  />
  <span role="status">
    {#if query}{matches.length === 0 ? 'No match' : `${index + 1} of ${matches.length}${matches.length >= maxMatches ? '+' : ''}`}{/if}
  </span>
  <Button variant="ghost" aria-label="Previous match" title="Previous match (Enter)" onclick={() => go(-1)}>
    {#snippet icon()}<ChevronUp />{/snippet}
  </Button>
  <Button variant="ghost" aria-label="Next match" title="Next match (Shift+Enter)" onclick={() => go(1)}>
    {#snippet icon()}<ChevronDown />{/snippet}
  </Button>
  <Button variant="ghost" aria-label="Close search" title="Close search (Escape)" onclick={onClose}>
    {#snippet icon()}<X />{/snippet}
  </Button>
</div>

<style>
  .search {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: var(--space-1);
    padding: var(--space-1) var(--space-2);
    background: var(--bg-100);
    color: var(--ink-100);
    border-bottom: 1px solid var(--border-100);
  }

  input {
    flex: 1;
    min-width: 8rem;
  }
</style>
