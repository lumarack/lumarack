// The statistics bar's size (R0.13): one compact line, or the roomier groups.
// Kept per device, like what the bar shows, because the server's stored
// settings take no key it does not know, and an older team server would
// refuse them all. Shared, so that Settings and the bar follow each other.
export const statsSizes = ['compact', 'comfortable'] as const;
export type StatsSize = (typeof statsSizes)[number];

export const statsSizeKey = 'lumarack-stats-size';

function read(): StatsSize {
  try {
    return localStorage.getItem(statsSizeKey) === 'comfortable' ? 'comfortable' : 'compact';
  } catch {
    return 'compact';
  }
}

let size = $state<StatsSize>(read());

export const statsSize = {
  get value() {
    return size;
  },
  set(next: StatsSize) {
    size = next;
    try {
      if (next === 'compact') localStorage.removeItem(statsSizeKey);
      else localStorage.setItem(statsSizeKey, next);
    } catch {
      // Kept for this page only.
    }
  },
};
