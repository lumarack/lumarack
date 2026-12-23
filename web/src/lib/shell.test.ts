import { afterEach, describe, expect, it, vi } from 'vitest';
import { applyTheme, chooseTheme, currentScheme, toggleTheme } from './shell';

const system = (dark: boolean) => vi.stubGlobal('matchMedia', () => ({ matches: dark, addEventListener: () => {}, removeEventListener: () => {} }));

describe('the theme button (R0.13)', () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    localStorage.clear();
    delete document.documentElement.dataset.theme;
  });

  it.each(['midnight', 'contrast'] as const)('comes back to %s, not to the plain dark theme', (theme) => {
    system(false);
    chooseTheme('paper');
    chooseTheme(theme);
    expect(toggleTheme()).toBe('paper');
    expect(toggleTheme()).toBe(theme);
  });

  it('goes on following the system once it is back at what the system shows', () => {
    system(true);
    chooseTheme('system');
    expect(toggleTheme()).toBe('light');
    expect(currentScheme()).toBe('light');
    expect(toggleTheme()).toBe('system');
    expect(document.documentElement.dataset.theme).toBeUndefined();
  });

  it('keeps a theme picked by name when it equals the system, also after the server sends it again', () => {
    system(true);
    chooseTheme('dark');
    expect(toggleTheme()).toBe('light');
    applyTheme('light');
    expect(toggleTheme()).toBe('dark');
  });
});
