<!--
  Every open tab in a list with a search field, built like the command
  palette: focus stays in the field; Up, Down, Home and End move the active
  option, Enter shows that tab, Escape closes and focus returns to where it
  was. Every name is rendered as text.
-->
<script lang="ts">
  import { onMount } from 'svelte';
  import EnvironmentTag from '../components/EnvironmentTag.svelte';
  import { matchTabs, type TabEntry } from './entries';

  interface Props {
    entries: TabEntry[];
    active: number | null;
    onPick: (id: number) => void;
    onClose: () => void;
  }

  let { entries, active, onPick, onClose }: Props = $props();

  const uid = $props.id();
  const listId = `${uid}-list`;
  const optionId = (i: number) => `${uid}-opt-${i}`;

  let text = $state('');
  let at = $state(0);
  let input = $state<HTMLInputElement>();
  const shown = $derived(matchTabs(entries, text));

  $effect(() => {
    document.getElementById(optionId(at))?.scrollIntoView?.({ block: 'nearest' });
  });

  onMount(() => {
    const before = document.activeElement as HTMLElement | null;
    at = Math.max(0, entries.findIndex((e) => e.id === active));
    input?.focus();
    return () => {
      if (before?.isConnected) before.focus();
    };
  });

  function pick(id: number) {
    onClose();
    onPick(id);
  }

  function keydown(event: KeyboardEvent) {
    const n = shown.length;
    switch (event.key) {
      case 'Escape':
        onClose();
        break;
      case 'Tab':
        // The search field is the only stop; the options are reached with the arrow keys.
        break;
      case 'ArrowDown':
        if (n) at = (at + 1) % n;
        break;
      case 'ArrowUp':
        if (n) at = (at - 1 + n) % n;
        break;
      case 'Home':
        at = 0;
        break;
      case 'End':
        at = Math.max(0, n - 1);
        break;
      case 'Enter':
        if (shown[at]) pick(shown[at].id);
        break;
      default:
        return;
    }
    event.preventDefault();
    event.stopPropagation();
  }
</script>

<div class="lr-backdrop" role="presentation" onmousedown={(e) => e.target === e.currentTarget && onClose()}>
  <div class="lr-palette" role="dialog" aria-modal="true" aria-label="All open tabs" tabindex="-1" onkeydown={keydown}>
    <label class="lr-visually-hidden" for="{uid}-input">Search open tabs</label>
    <input
      bind:this={input}
      bind:value={text}
      oninput={() => (at = 0)}
      id="{uid}-input"
      class="lr-input lr-palette__input"
      type="text"
      role="combobox"
      aria-expanded="true"
      aria-controls={listId}
      aria-autocomplete="list"
      aria-activedescendant={shown.length ? optionId(at) : undefined}
      autocomplete="off"
      spellcheck="false"
      placeholder="Search open tabs"
    />
    <ul id={listId} class="lr-palette__list" role="listbox" aria-label="Open tabs">
      {#each shown as e, i (e.id)}
        <!-- svelte-ignore a11y_click_events_have_key_events -->
        <li id={optionId(i)} class="lr-palette__option" role="option" aria-selected={i === at} onclick={() => pick(e.id)}>
          <span class="lr-palette__label">{e.label}</span>
          {#each e.environments ?? [] as env (env)}<EnvironmentTag environment={env} />{/each}
          {#if e.id === active}<span class="small">(shown)</span>{/if}
          <span class="lr-palette__detail">{e.detail ?? ''}</span>
        </li>
      {/each}
    </ul>
    <p class="lr-palette__status" role="status">{shown.length ? '' : 'No tab matches.'}</p>
  </div>
</div>
