# Menu

A list of actions that opens from a button (`MenuButton`) or at a point (a row's menu). Styles: `lr-menu*` and `lr-menubutton*` in `components.css`.

- It follows the WAI-ARIA menu pattern: `role="menu"` with `menuitem` buttons or links. The button has `aria-haspopup="menu"` and `aria-expanded`.
- Keys: Up and Down move and wrap, Home and End jump, typing a letter moves to the next item, Escape closes and returns focus to where the menu was opened from, Tab closes. A click outside or a window resize closes it.
- Only actions the role may do are listed; an item is never shown disabled.
- An action that asks for more (a dialog) ends in "…". A destructive item is last, set apart by a separator and marked `danger`; it still asks before it acts.
- Name the button by what is inside ("Add", "Tools", the user's name). The label is visible text, not an icon alone, except for a row's "…" button and the plus button after the terminal tabs (`iconOnly`), which carry an accessible name and tooltip.
- An item that names a host carries its environment tag (`environment`), after the name.
- The position is set through CSSOM (`--x`, `--y`); the page's CSP blocks inline styles.
- Every item starts with its own 16px Lucide icon (`aria-hidden`), so the name stays the label alone.
