# Dialog

A modal dialog for one decision: create, rename, confirm a delete. It is a `role="dialog"` panel with `aria-modal="true"`, labelled by its title, over a dimmed backdrop (`lr-backdrop`).

- Focus moves to the first field or button when it opens, Tab stays inside it, Escape closes it, and focus returns to where it was.
- The title says what will happen and names the target: "Delete folder Paris?". The confirming button repeats the target: "Delete Paris".
- Server errors are shown inside the dialog, under the field they concern; the dialog stays open so nothing typed is lost.
- The panel uses `bg-100`, `radius-lg` and `shadow-popover`, which is reserved for dialogs, menus and the command palette.
