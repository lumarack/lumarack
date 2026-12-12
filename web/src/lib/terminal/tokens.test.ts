import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

// The terminal's colours are design tokens (Decision 6), and every one used
// for text is readable on the terminal background in both themes.
interface Token {
  name: string;
  value: { light: string; dark: string };
}
const tokens: Token[] = JSON.parse(readFileSync(join(process.cwd(), '..', 'design', 'tokens.json'), 'utf8')).color.tokens;
const term = new Map(tokens.filter((t) => t.name.startsWith('terminal-')).map((t) => [t.name.slice('terminal-'.length), t.value]));

function luminance(hex: string): number {
  const c = [1, 3, 5].map((i) => parseInt(hex.slice(i, i + 2), 16) / 255);
  const [r, g, b] = c.map((v) => (v <= 0.03928 ? v / 12.92 : ((v + 0.055) / 1.055) ** 2.4));
  return 0.2126 * r + 0.7152 * g + 0.0722 * b;
}
const contrast = (a: string, b: string) => {
  const [x, y] = [luminance(a), luminance(b)].sort((p, q) => q - p);
  return (x + 0.05) / (y + 0.05);
};

const ansi = ['black', 'red', 'green', 'yellow', 'blue', 'magenta', 'cyan', 'white'];
const text = ['fg', 'cursor', ...ansi, ...ansi.map((c) => `bright-${c}`)];

describe('terminal tokens', () => {
  it('has the background, text, cursor, selection and 16 ANSI colours', () => {
    expect([...term.keys()].sort()).toEqual(['bg', 'selection', ...text].sort());
  });

  it.each(['light', 'dark'] as const)('keeps every text colour at 4.5:1 on the background (%s)', (theme) => {
    const bg = term.get('bg')![theme];
    for (const name of text) expect(contrast(term.get(name)![theme], bg), name).toBeGreaterThanOrEqual(4.5);
    expect(contrast(term.get('fg')![theme], term.get('selection')![theme])).toBeGreaterThanOrEqual(4.5);
  });
});

describe('broadcast token (T9.4)', () => {
  const all = new Map(tokens.map((t) => [t.name, t.value]));
  it.each(['light', 'dark'] as const)('reads as text on every surface it is used on (%s)', (theme) => {
    for (const bg of ['bg-000', 'bg-100', 'bg-200', 'terminal-bg']) {
      expect(contrast(all.get('broadcast')![theme], all.get(bg)![theme]), bg).toBeGreaterThanOrEqual(4.5);
    }
  });
});
