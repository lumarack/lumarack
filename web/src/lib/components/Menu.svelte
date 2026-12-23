<!--
  An open menu at a point of the window (WAI-ARIA menu pattern): focus moves
  to the first item, arrows and Home and End move, a letter jumps to the next
  item starting with it, Escape and Tab close it and return focus, and a
  press outside closes it. The consumer renders it only while it is open.
  The position goes to the stylesheet through custom properties, which the
  CSP allows where inline styles are blocked.
-->
<script module lang="ts">
  import type { Component } from 'svelte';
  import type { Environment } from '../types';

  export interface MenuItem {
    id: string;
    label: string;
    /** Decoration only: the label alone names the item. */
    icon?: Component<{ 'aria-hidden'?: 'true' }>;
    /** Runs inside the click, so it may open a browser tab. */
    run?: () => void;
    /** A link instead of an action. */
    href?: string;
    /** Starts a new group: a line above the item. */
    separator?: boolean;
    danger?: boolean;
    /** For an item that names a host: its environment tag, always shown. */
    environment?: Environment | null;
    /** The page on screen: marked, and said to screen readers. */
    current?: boolean;
  }
</script>

<script lang="ts">
  import { onMount } from 'svelte';
  import Check from '@lucide/svelte/icons/check';
  import EnvironmentTag from './EnvironmentTag.svelte';

  interface Props {
    /** The menu's accessible name. */
    label: string;
    items: MenuItem[];
    /** Where the menu opens, in window coordinates. With right, x is its right edge. */
    at: { x: number; y: number; right?: boolean };
    onClose: () => void;
  }

  let { label, items, at, onClose }: Props = $props();

  let panel = $state<HTMLDivElement>();
  /** Where focus was when the menu opened. */
  let before: HTMLElement | null = null;

  const entries = () => [...(panel?.querySelectorAll<HTMLElement>('[role="menuitem"]') ?? [])];

  function close(restore = true) {
    if (restore && before?.isConnected) before.focus();
    onClose();
  }

  onMount(() => {
    before = document.activeElement as HTMLElement | null;
    const box = panel!.getBoundingClientRect();
    const fit = (v: number, size: number, room: number) => Math.max(0, Math.min(v, room - size));
    panel!.style.setProperty('--x', String(fit(at.right ? at.x - box.width : at.x, box.width, window.innerWidth)));
    panel!.style.setProperty('--y', String(fit(at.y, box.height, window.innerHeight)));
    entries()[0]?.focus();
    // The button that opened the menu closes it itself, on its own click.
    const opener = before?.hasAttribute('aria-haspopup') ? before : null;
    const outside = (e: Event) => {
      if (!panel?.contains(e.target as Node) && !opener?.contains(e.target as Node)) close(false);
    };
    const away = () => close();
    window.addEventListener('pointerdown', outside, true);
    window.addEventListener('resize', away);
    return () => {
      window.removeEventListener('pointerdown', outside, true);
      window.removeEventListener('resize', away);
    };
  });

  function choose(item: MenuItem) {
    // Focus returns first, so a dialog the item opens gives it back there.
    close();
    item.run?.();
  }

  function keydown(event: KeyboardEvent) {
    const list = entries();
    const i = list.indexOf(document.activeElement as HTMLElement);
    let to: HTMLElement | undefined;
    // The menu's keys never reach the tree or the window behind it.
    event.stopPropagation();
    if (event.key === 'Escape' || event.key === 'Tab') close();
    else if (event.key === 'ArrowDown') to = list[(i + 1) % list.length];
    else if (event.key === 'ArrowUp') to = list[(i - 1 + list.length) % list.length];
    else if (event.key === 'Home') to = list[0];
    else if (event.key === 'End') to = list[list.length - 1];
    else if (event.key === ' ') list[i]?.click();
    else if (event.key.length === 1 && !event.ctrlKey && !event.metaKey && !event.altKey) {
      const ch = event.key.toLocaleLowerCase();
      to = [...list.slice(i + 1), ...list.slice(0, i + 1)].find((el) => el.textContent?.trim().toLocaleLowerCase().startsWith(ch));
    } else return;
    event.preventDefault();
    to?.focus();
  }
</script>

<div bind:this={panel} class="lr-menu" role="menu" aria-label={label} tabindex="-1" onkeydown={keydown} oncontextmenu={(e) => e.preventDefault()}>
  {#each items as item (item.id)}
    {#if item.separator}<div class="lr-menu__separator" role="separator"></div>{/if}
    {#if item.href}
      <a class="lr-menu__item" role="menuitem" tabindex="-1" aria-current={item.current ? 'page' : undefined} href={item.href} onclick={() => choose(item)}>
        {@render body(item)}
      </a>
    {:else}
      <button type="button" class="lr-menu__item" class:lr-menu__item--danger={item.danger} role="menuitem" tabindex="-1" onclick={() => choose(item)}>
        {@render body(item)}
      </button>
    {/if}
  {/each}
</div>

{#snippet body(item: MenuItem)}
  {#if item.icon}<item.icon aria-hidden="true" />{/if}{item.label}
  {#if item.environment !== undefined}<EnvironmentTag environment={item.environment} />{/if}
  {#if item.current}<Check class="lr-menu__current" aria-hidden="true" />{/if}
{/snippet}
