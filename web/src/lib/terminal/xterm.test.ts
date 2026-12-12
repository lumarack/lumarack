import { describe, expect, it, vi } from 'vitest';

// xterm needs WebGL, which jsdom lacks: the classes are replaced, and the
// options the module passes are recorded.
const created = vi.hoisted(() => ({ options: [] as Record<string, unknown>[] }));

vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    options: Record<string, unknown>;
    cols = 80;
    rows = 24;
    constructor(options: Record<string, unknown>) {
      this.options = options;
      created.options.push(options);
    }
    loadAddon() {}
    open() {}
    buffer = { active: { getNullCell: () => ({}), type: 'normal' }, onBufferChange: () => ({ dispose() {} }) };
    onWriteParsed() {
      return { dispose() {} };
    }
    onResize() {
      return { dispose() {} };
    }
    write() {}
    onData() {}
    onBinary() {}
    attachCustomKeyEventHandler() {}
    paste() {}
    focus() {}
    dispose() {}
  },
}));
vi.mock('@xterm/addon-fit', () => ({ FitAddon: class { fit() {} } }));
vi.mock('@xterm/addon-webgl', () => ({ WebglAddon: class { onContextLoss() {} dispose() {} } }));
vi.mock('@xterm/xterm/css/xterm.css', () => ({}));

import { createXterm } from './xterm';

describe('createXterm', () => {
  it('turns xterm logging off, since its parser logs hold terminal output', async () => {
    await createXterm(document.createElement('div'));
    expect(created.options).toHaveLength(1);
    expect(created.options[0].logLevel).toBe('off');
    // Proposed API is on for highlighting's decorations only (T9.6).
    expect(created.options[0].allowProposedApi).toBe(true);
  });
});
