// A row that scrolls sideways without a scrollbar: WebKitGTK draws its bar
// over the row, where it takes the clicks meant for tabs and buttons.
// Focus and the active entry come into view by themselves; the wheel moves
// the row.

/** Lets the wheel move a sideways row (a Svelte action). */
export function strip(node: HTMLElement) {
  const wheel = (e: WheelEvent) => {
    if (e.ctrlKey || e.shiftKey || e.deltaX !== 0 || node.scrollWidth <= node.clientWidth) return;
    e.preventDefault();
    node.scrollLeft += e.deltaMode === 1 ? e.deltaY * 20 : e.deltaY;
  };
  node.addEventListener('wheel', wheel, { passive: false });
  return { destroy: () => node.removeEventListener('wheel', wheel) };
}
