# Page header and empty state

Styles: `lr-page`, `lr-pagehead*` and `lr-empty*` in `components.css`. Components: `PageHeader` and `EmptyState`.

- Every page starts with a page header: its icon, its name, one line saying what it is for, then page-wide controls (the workspace picker), and the main action last, on the right. A page's name and icon are the ones in the top bar and the user menu (`web/src/lib/pages.ts`).
- A main action that submits a form stays with the form; the header does not repeat it.
- The Hosts page has no header: its three panes use the whole window.
- The pop-out window uses the compact header, to leave the room to terminals.
- A page's `<main>` has the class `lr-page`: its content keeps a readable width on the left (80rem; a page of forms narrows it with `--page-max`), the scroll bar stays at the window's edge and running text wraps at 48rem.
- An empty list says what is empty and what to do next, with a button where the role has one. Inside a page it is aligned left, with everything else; only a view that is empty as a whole (no host open, an empty pop-out) centres it.
- The top bar shows the page on screen (`lr-navlink` with `aria-current="page"`): a raised ground, a line below and full-strength text, so never colour alone. It holds the pages used every day (Hosts, Host status, Run command); the others are in **More**, in groups (R0.18). A page opened from a menu joins the bar while it is open and is marked in its menu too.
- The theme button names and shows the theme it switches to ("Switch to light theme", a sun). It goes between the user's last light and last dark theme.
