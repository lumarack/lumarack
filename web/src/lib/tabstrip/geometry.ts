// The arithmetic of a row of tabs, kept apart from the page so that it can
// be tested without a layout.

/** Which sides of a sideways row have more to see. */
export interface Sides {
  left: boolean;
  right: boolean;
}

/**
 * spare is the width the arrow buttons take now: a row that fits once they
 * are gone needs none. A pixel of rounding does not count.
 */
export function sides(scrollLeft: number, clientWidth: number, scrollWidth: number, spare = 0): Sides {
  if (scrollWidth <= clientWidth + spare + 1) return { left: false, right: false };
  return { left: scrollLeft > 1, right: scrollLeft + clientWidth < scrollWidth - 1 };
}

/** What is drawn of a text or a tab, and what it would need. */
export interface Fit {
  shown: number;
  full: number;
}

/**
 * Whether a tab is short of room: a name is cut off below the widest a name
 * is ever drawn (cap), or the marks themselves no longer fit.
 */
export function isNarrow(names: Fit[], tab: Fit, cap: number): boolean {
  return tab.full > tab.shown + 1 || names.some((n) => n.full > n.shown + 1 && n.shown < cap - 1);
}
