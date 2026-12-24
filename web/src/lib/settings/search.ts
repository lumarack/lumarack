// Search on the Settings page (R0.15). It works on what is on the page, so
// the sections of other components are covered without a second list of
// their texts. A section is a <section> or [data-settings-section]; a setting
// is each child of it but the heading, and each child of a
// [data-settings-group] in it. Nothing is removed: what does not match is
// hidden, so that typed input stays.

const sections = 'section, [data-settings-section]';
const mark = 'data-filtered';

function show(el: Element, on: boolean) {
  // Only what this search hid is shown again.
  if (on && el.hasAttribute(mark)) {
    el.removeAttribute(mark);
    el.removeAttribute('hidden');
  } else if (!on && !el.hasAttribute(mark)) {
    el.setAttribute(mark, '');
    el.setAttribute('hidden', '');
  }
}

/** Messages are not settings: they go only with their whole section. */
const isMessage = (el: Element) => el.matches('[role="status"], [role="alert"]');

function settingsIn(el: Element): Element[] {
  return [...el.children].flatMap((c) => {
    if (c.matches('h1, h2') || isMessage(c)) return [];
    return c.matches('[data-settings-group]') ? settingsIn(c) : [c];
  });
}

/**
 * Hides what does not hold every word of query, in its own text or its
 * section's title. Answers how many settings are left; null for no query.
 */
export function filterSettings(root: Element, query: string): number | null {
  const words = query.toLocaleLowerCase().split(/\s+/).filter(Boolean);
  const has = (text: string) => words.every((w) => text.includes(w));
  let found = 0;
  for (const section of root.querySelectorAll(sections)) {
    const title = (section.getAttribute('data-settings-section') ?? section.querySelector('h2')?.textContent ?? '').toLocaleLowerCase();
    const whole = has(title);
    let any = false;
    for (const item of settingsIn(section)) {
      const on = whole || has(`${title} ${(item.textContent ?? '').toLocaleLowerCase()}`);
      show(item, on);
      if (on) {
        any = true;
        found++;
      }
    }
    show(section, whole || any);
  }
  return words.length === 0 ? null : found;
}

/** The first control of the settings on screen, for ArrowDown from the search box. */
export function firstControl(root: Element): HTMLElement | undefined {
  return [...root.querySelectorAll<HTMLElement>('input, select, textarea, button, a[href]')].find(
    (el) => !!el.closest(sections) && !el.closest('[hidden]') && !el.matches(':disabled'),
  );
}
