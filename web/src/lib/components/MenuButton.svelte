<!--
  A button that opens a Menu below it. items is called each time the menu
  opens.
-->
<script lang="ts">
  import ChevronDown from '@lucide/svelte/icons/chevron-down';
  import type { Snippet } from 'svelte';
  import Menu, { type MenuItem } from './Menu.svelte';

  interface Props {
    /** The visible label, also the menu's name. */
    label: string;
    items: () => MenuItem[];
    variant?: 'primary' | 'secondary' | 'ghost';
    /** Lines the menu up with the button's right edge. */
    alignRight?: boolean;
    icon?: Snippet;
    /** Only the icon shows; the label is the button's name and tooltip. */
    iconOnly?: boolean;
  }

  let { label, items, variant = 'secondary', alignRight = false, icon, iconOnly = false }: Props = $props();

  let open = $state<{ at: { x: number; y: number; right: boolean }; items: MenuItem[] } | null>(null);

  function toggle(event: MouseEvent & { currentTarget: HTMLButtonElement }) {
    if (open) {
      open = null;
      return;
    }
    const box = event.currentTarget.getBoundingClientRect();
    event.currentTarget.focus();
    open = { at: { x: alignRight ? box.right : box.left, y: box.bottom, right: alignRight }, items: items() };
  }
</script>

<span class="lr-menubutton">
  <button
    type="button"
    class="lr-btn lr-btn--{variant}"
    aria-haspopup="menu"
    aria-expanded={!!open}
    aria-label={iconOnly ? label : undefined}
    title={iconOnly ? label : undefined}
    onclick={toggle}
    onkeydown={(e) => {
      if (e.key === 'ArrowDown' && !open) {
        e.preventDefault();
        e.currentTarget.click();
      }
    }}
  >
    {#if icon}{@render icon()}{/if}
    {#if !iconOnly}
      <span class="lr-menubutton__label">{label}</span>
      <ChevronDown aria-hidden="true" />
    {/if}
  </button>
  {#if open}<Menu {label} items={open.items} at={open.at} onClose={() => (open = null)} />{/if}
</span>
