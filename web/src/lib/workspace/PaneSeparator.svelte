<!--
  The line between a side pane and the tabs: dragged, or moved with the
  arrow keys (Home and End for the narrowest and widest), it sets the
  pane's width; Enter, or the button above it, hides and shows the pane.
  Both are remembered on this device like the theme.
-->
<script lang="ts">
  import PanelLeftClose from '@lucide/svelte/icons/panel-left-close';
  import PanelLeftOpen from '@lucide/svelte/icons/panel-left-open';
  import PanelRightClose from '@lucide/svelte/icons/panel-right-close';
  import PanelRightOpen from '@lucide/svelte/icons/panel-right-open';
  import { tick, untrack } from 'svelte';
  import { paneSizes, storedPaneWidth, storePaneWidth, type PaneSide } from '../shell';

  interface Props {
    /** The organization pane on the left, or the detail pane on the right. */
    side?: PaneSide;
    collapsed?: boolean;
    /** Hides or shows the pane; the owner remembers it. */
    onCollapsed: (collapsed: boolean) => void;
    /** Applies a width in pixels; the separator owns the value. */
    onWidth: (width: number) => void;
  }

  let { side = 'tree', collapsed = false, onCollapsed, onWidth }: Props = $props();

  const step = 16;
  const kind = untrack(() => side);
  const size = paneSizes[kind];
  const name = kind === 'tree' ? 'organization' : 'detail';
  /** Towards the right the left pane grows and the right one shrinks. */
  const grow = kind === 'tree' ? 1 : -1;
  const clamp = (w: number) => Math.round(Math.min(Math.max(w, size.min), size.max));

  let width = $state(storedPaneWidth(kind));
  /** The pointer's distance from the pane's edge while dragging. */
  let drag: { from: number; width: number } | null = null;
  let toggle = $state<HTMLButtonElement>();

  $effect(() => onWidth(width));

  const Icon = $derived(
    kind === 'tree' ? (collapsed ? PanelLeftOpen : PanelLeftClose) : collapsed ? PanelRightOpen : PanelRightClose,
  );

  function set(w: number) {
    width = clamp(w);
    storePaneWidth(width, kind);
  }

  async function flip() {
    onCollapsed(!collapsed);
    await tick();
    // The separator goes away with its pane.
    if (collapsed) toggle?.focus();
  }

  function down(event: PointerEvent & { currentTarget: HTMLElement }) {
    if (event.button !== 0) return;
    event.preventDefault();
    drag = { from: event.clientX, width };
    event.currentTarget.setPointerCapture?.(event.pointerId);
    event.currentTarget.focus();
  }

  function move(event: PointerEvent) {
    if (drag) width = clamp(drag.width + grow * (event.clientX - drag.from));
  }

  function up() {
    if (drag) storePaneWidth(width, kind);
    drag = null;
  }

  function keydown(event: KeyboardEvent) {
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    if (event.key === 'ArrowLeft') set(width - grow * step);
    else if (event.key === 'ArrowRight') set(width + grow * step);
    else if (event.key === 'Home') set(size.min);
    else if (event.key === 'End') set(size.max);
    else if (event.key === 'Enter') void flip();
    else return;
    event.preventDefault();
  }
</script>

<div class="gutter {kind}">
  <button
    bind:this={toggle}
    type="button"
    class="toggle"
    aria-expanded={!collapsed}
    aria-label="{collapsed ? 'Show' : 'Hide'} the {name} pane"
    title="{collapsed ? 'Show' : 'Hide'} the {name} pane"
    onclick={flip}
  >
    <Icon size={16} aria-hidden="true" />
  </button>
  {#if !collapsed}
    <!-- A focusable separator is a widget (WAI-ARIA window splitter). -->
    <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
    <div
      class="lr-separator"
      role="separator"
      tabindex="0"
      aria-label="Resize the {name} pane"
      aria-orientation="vertical"
      aria-valuenow={width}
      aria-valuemin={size.min}
      aria-valuemax={size.max}
      onpointerdown={down}
      onpointermove={move}
      onpointerup={up}
      onpointercancel={up}
      onlostpointercapture={up}
      ondblclick={() => set(size.initial)}
      onkeydown={keydown}
    ></div>
  {/if}
</div>

<style>
  .gutter {
    display: flex;
    flex-direction: column;
    align-items: center;
    min-height: 0;
    width: var(--space-6);
    background: var(--bg-100);
  }

  .gutter.detail {
    border-left: 1px solid var(--border-100);
  }

  .gutter .lr-separator {
    flex: 1;
  }

  .gutter.tree .lr-separator {
    align-self: flex-end;
  }

  .gutter.detail .lr-separator {
    align-self: flex-start;
    border: 0;
  }

  .toggle {
    display: inline-flex;
    flex: none;
    align-items: center;
    justify-content: center;
    width: var(--space-6);
    height: var(--space-8);
    padding: 0;
    border: 0;
    border-radius: var(--radius-sm);
    background: none;
    color: var(--ink-200);
    cursor: pointer;
  }

  .toggle:hover {
    background: var(--bg-200);
    color: var(--ink-100);
  }

  .toggle:focus-visible {
    outline: 2px solid var(--focus);
    outline-offset: -2px;
  }
</style>
