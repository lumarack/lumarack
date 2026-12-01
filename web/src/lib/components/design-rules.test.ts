import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';

// Components take every colour, size and spacing value from design/ through
// the lr-* classes; nothing is hard-coded in the components themselves.
// Vitest runs from web/.
const dir = join(process.cwd(), 'src', 'lib', 'components');
const components = readdirSync(dir).filter((f) => f.endsWith('.svelte'));

describe('design rules', () => {
  it('finds the components', () => {
    expect(components.length).toBeGreaterThanOrEqual(5);
  });

  it.each(components)('%s has no <style> block, inline style, hex colour or pixel value', (file) => {
    const source = readFileSync(join(dir, file), 'utf8');
    expect(source).not.toMatch(/<style[\s>]/);
    expect(source).not.toMatch(/\bstyle=/);
    expect(source).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
    expect(source).not.toMatch(/\b\d+(\.\d+)?px\b/);
  });
});

// Screens may lay out their panes in a <style> block, but colours come from
// tokens and nothing sets an inline style, which the page CSP would block.
const screensDir = join(process.cwd(), 'src', 'lib', 'workspace');
const screens = readdirSync(screensDir).filter((f) => f.endsWith('.svelte'));

describe('design rules for screens', () => {
  it.each(screens)('%s has no inline style or hex colour', (file) => {
    const source = readFileSync(join(screensDir, file), 'utf8');
    expect(source).not.toMatch(/style=/);
    expect(source).not.toMatch(/style:/);
    expect(source).not.toMatch(/#[0-9a-fA-F]{3,8}/);
  });
});
