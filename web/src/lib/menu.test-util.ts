// Opening the app's menus in a test, and the one exception to "no inline
// style": custom properties set from script, which the CSP allows.
import { fireEvent, screen, within } from '@testing-library/svelte';

/** Clicks the button that opens a menu (the menu carries its name). */
export async function openMenu(button: string) {
  await fireEvent.click(screen.getByRole('button', { name: button }));
  return screen.getByRole('menu', { name: button });
}

export async function chooseItem(button: string, item: string | RegExp) {
  const menu = await openMenu(button);
  await fireEvent.click(within(menu).getByRole('menuitem', { name: item }));
}

export const itemNames = (menu: HTMLElement) => within(menu).getAllByRole('menuitem').map((el) => el.textContent!.trim());

/**
 * The elements with a style attribute that is more than the custom
 * properties the pane width and an open menu's position set through CSSOM.
 */
export function inlineStyles(root: ParentNode): Element[] {
  return [...root.querySelectorAll<HTMLElement>('[style]')].filter((el) => {
    const allowed = el.matches('main.workspace') ? ['--tree-user', '--detail-user'] : el.matches('.lr-menu') ? ['--x', '--y'] : [];
    const set = [...el.style];
    return set.length === 0 || set.some((p) => !allowed.includes(p));
  });
}
