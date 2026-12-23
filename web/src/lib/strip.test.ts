import { describe, expect, it } from 'vitest';
import { strip } from './strip';

describe('strip', () => {
  it('moves the row with the wheel, and only when there is more to see', () => {
    const row = document.createElement('div');
    let width = 300;
    Object.defineProperties(row, { scrollWidth: { get: () => width }, clientWidth: { value: 100 } });
    const action = strip(row);
    const turn = (init: WheelEventInit) => {
      const e = new WheelEvent('wheel', { cancelable: true, ...init });
      row.dispatchEvent(e);
      return e.defaultPrevented;
    };
    expect(turn({ deltaY: 30 })).toBe(true);
    expect(row.scrollLeft).toBe(30);
    expect(turn({ deltaY: 2, deltaMode: 1 })).toBe(true);
    expect(row.scrollLeft).toBe(70);
    expect(turn({ deltaX: 5, deltaY: 1 })).toBe(false);
    expect(turn({ deltaY: 5, ctrlKey: true })).toBe(false);
    width = 100;
    expect(turn({ deltaY: 5 })).toBe(false);
    action.destroy();
    width = 300;
    expect(turn({ deltaY: 5 })).toBe(false);
  });
});
