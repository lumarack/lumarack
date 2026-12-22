<!--
  The line between the left pane and the tabs: dragged, or moved with Left
  and Right (Home and End for the narrowest and widest), it sets the pane's
  width, which is remembered in this browser like the theme.
-->
<script lang="ts">
  import { clampPaneWidth, defaultPaneWidth, maxPaneWidth, minPaneWidth, storedPaneWidth, storePaneWidth } from '../shell';

  interface Props {
    /** Applies a width in pixels; the separator owns the value. */
    onWidth: (width: number) => void;
  }

  let { onWidth }: Props = $props();

  const step = 16;
  let width = $state(storedPaneWidth());
  /** The pointer's distance from the pane's edge while dragging. */
  let drag: { from: number; width: number } | null = null;

  $effect(() => onWidth(width));

  function set(w: number) {
    width = clampPaneWidth(w);
    storePaneWidth(width);
  }

  function down(event: PointerEvent & { currentTarget: HTMLElement }) {
    if (event.button !== 0) return;
    event.preventDefault();
    drag = { from: event.clientX, width };
    event.currentTarget.setPointerCapture?.(event.pointerId);
    event.currentTarget.focus();
  }

  function move(event: PointerEvent) {
    if (drag) width = clampPaneWidth(drag.width + event.clientX - drag.from);
  }

  function up() {
    if (drag) storePaneWidth(width);
    drag = null;
  }

  function keydown(event: KeyboardEvent) {
    if (event.altKey || event.ctrlKey || event.metaKey) return;
    if (event.key === 'ArrowLeft') set(width - step);
    else if (event.key === 'ArrowRight') set(width + step);
    else if (event.key === 'Home') set(minPaneWidth);
    else if (event.key === 'End') set(maxPaneWidth);
    else return;
    event.preventDefault();
  }
</script>

<!-- A focusable separator is a widget (WAI-ARIA window splitter). -->
<!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
<div
  class="lr-separator"
  role="separator"
  tabindex="0"
  aria-label="Resize the organization pane"
  aria-orientation="vertical"
  aria-valuenow={width}
  aria-valuemin={minPaneWidth}
  aria-valuemax={maxPaneWidth}
  onpointerdown={down}
  onpointermove={move}
  onpointerup={up}
  onpointercancel={up}
  onlostpointercapture={up}
  ondblclick={() => set(defaultPaneWidth)}
  onkeydown={keydown}
></div>
