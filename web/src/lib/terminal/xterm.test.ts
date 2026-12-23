import { describe, expect, it, vi } from 'vitest';

// xterm needs WebGL, which jsdom lacks: the classes are replaced, and the
// options the module passes are recorded.
const created = vi.hoisted(() => ({ options: [] as Record<string, unknown>[], osc: new Map<number, (data: string) => boolean>() }));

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
    parser = { registerOscHandler: (id: number, f: (data: string) => boolean) => created.osc.set(id, f) };
    registerLinkProvider() {
      return { dispose() {} };
    }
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

  it('tells only a checked directory from OSC 7, and takes the sequence', async () => {
    const term = await createXterm(document.createElement('div'));
    const seen = vi.fn();
    term.onDirectory(seen);
    expect(created.osc.get(7)!('file://web-01/srv/a%20b')).toBe(true);
    expect(created.osc.get(7)!('javascript:alert(1)')).toBe(true);
    expect(seen.mock.calls).toEqual([['/srv/a b']]);
  });

  it('follows a link only on a Ctrl or Cmd click (T100)', async () => {
    const el = document.createElement('div');
    const term = await createXterm(el);
    const follow = vi.fn();
    term.onLink(follow);
    const handler = created.options.at(-1)!.linkHandler as {
      activate: (e: MouseEvent, url: string) => void;
      hover: () => void;
      leave: () => void;
      allowNonHttpProtocols?: boolean;
    };
    handler.activate(new MouseEvent('click'), 'https://example.com/');
    expect(follow).not.toHaveBeenCalled();
    handler.activate(new MouseEvent('click', { ctrlKey: true }), 'https://example.com/');
    expect(follow).toHaveBeenCalledWith('https://example.com/');
    handler.hover();
    expect(el.title).toContain('Ctrl+click');
    handler.leave();
    expect(el.title).toBe('');
    expect(handler.allowNonHttpProtocols).toBeFalsy();
  });
});
