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
    expect(source).not.toMatch(/\{@html/);
  });
});

// Screens may lay out their panes in a <style> block, but colours come from
// tokens and nothing sets an inline style, which the page CSP would block.
const screens = ['workspace', 'credentials', 'auth', 'terminal', 'redfish', 'discovery', 'importexport', 'admin', 'runs', 'members', 'macros', 'totp', 'remote', 'assistant', 'servertools', 'hostpage', 'recordings', 'workspace-settings', 'tabstrip', 'overview', 'alerts', 'schedules', 'runbooks', 'reports'].flatMap((d) =>
  readdirSync(join(process.cwd(), 'src', 'lib', d))
    .filter((f) => f.endsWith('.svelte'))
    .map((f) => join(d, f)),
);

describe('design rules for screens', () => {
  it.each(screens)('%s has no inline style or hex colour', (file) => {
    const source = readFileSync(join(process.cwd(), 'src', 'lib', file), 'utf8');
    expect(source).not.toMatch(/(^|[^-\w])style=/m);
    // A style: directive; CSS properties such as list-style: do not count.
    expect(source).not.toMatch(/(^|[^-\w])style:/m);
    // Names, notes and tags are user-controlled; server text is never HTML.
    expect(source).not.toMatch(/\{@html/);
    expect(source).not.toMatch(/#[0-9a-fA-F]{3,8}\b/);
  });

  it('uses only spaces that the design has', () => {
    const tokens = readFileSync(join(process.cwd(), '..', 'design', 'tokens.css'), 'utf8');
    const known = new Set([...tokens.matchAll(/(--space-\d+):/g)].map((m) => m[1]));
    const wrong = screens.flatMap((file) =>
      [...readFileSync(join(process.cwd(), 'src', 'lib', file), 'utf8').matchAll(/var\((--space-\d+)\)/g)].filter((m) => !known.has(m[1])).map((m) => `${file}: ${m[1]}`),
    );
    expect(wrong).toEqual([]);
  });
});
