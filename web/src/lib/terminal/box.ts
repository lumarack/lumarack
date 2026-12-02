import type { Box } from './tabs.svelte';

/**
 * An attachment that puts a box (fractions of the tab's area) on an element
 * as the custom properties --x, --y, --w and --h, which the screen's CSS
 * turns into a position. It writes through the CSSOM, which the page CSP
 * (style-src 'self') allows; a style attribute would be blocked.
 */
export function boxVars(box: Box) {
  return (el: HTMLElement) => {
    el.style.setProperty('--x', String(box.x));
    el.style.setProperty('--y', String(box.y));
    el.style.setProperty('--w', String(box.w));
    el.style.setProperty('--h', String(box.h));
  };
}
