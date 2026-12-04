# Tree

The organization tree shows a workspace's folders, its hosts outside any folder ("Unfiled") and its smart folders, in the left pane.

- It follows the WAI-ARIA tree pattern: `role="tree"` with flat `treeitem` rows carrying `aria-level`, `aria-posinset`, `aria-setsize`, `aria-expanded` and, on rows that can be selected, `aria-selected`. One row holds the tab stop.
- Keys: Up and Down move, Right opens a folder or moves to its first child, Left closes it or moves to its parent, Home and End jump, Enter selects, typing a letter moves to the next name starting with it, F2 renames and Delete deletes (for roles that may).
- Rows are 32px tall. Depth indents by `space-4` per level through `[aria-level]` selectors (`lr-tree__item--deep` from level 12), because the page's CSP blocks inline styles.
- Hosts show their name in `mono-small` and always their environment tag. A host with a BMC endpoint in the Redfish status list shows a `StatusIndicator` between the two (T5.2a); one without shows nothing. Folders, groups and smart folders show a 16px Lucide icon in `ink-200`.
- The selected row uses `accent-subtle`; keyboard focus is the blue `focus` ring, so the two never look alike.
- Loading, empty and failed lists are rows of their own (`lr-tree__item--status`); a failed list says what failed and that Enter tries again.
- Moves (operators and admins): folders and hosts drag onto folders, hosts onto Unfiled, and folders onto the tree's free space (the top level). The row under the pointer that takes the drop is outlined dashed in `accent` on `accent-subtle` (`lr-tree__item--drop`); the free space gets the same outline (`lr-tree--drop`). A row that cannot take the drop (the item's own place, a folder itself or its subfolders) shows nothing and refuses it.
- Every drag has a keyboard equivalent: Ctrl+Shift+M on a row, or "Move to…" in the toolbar, opens a folder picker and then the same preview.
