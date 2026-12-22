# Dialog

A modal dialog for one decision: create, rename, confirm a delete. It is a `role="dialog"` panel with `aria-modal="true"`, labelled by its title, over a dimmed backdrop (`lr-backdrop`).

- Focus moves to the first field or button when it opens, stays inside when the content changes, Tab stays inside it, and focus returns to where it was when it closes.
- Every dialog has a close button ("Close dialog") in its title row. Escape works wherever focus is, except inside a terminal, which keeps its Escape. Nested dialogs close one at a time.
- A form the user has changed asks "Discard your changes?" before Escape or the close button throws it away. A Cancel or Back button is deliberate and does not ask. Search fields and typed confirmations (`data-transient`) do not count as changes.
- The title says what will happen and names the target: "Delete folder Paris?". The confirming button repeats the target: "Delete Paris".
- Server errors are shown inside the dialog, under the field they concern; the dialog stays open so nothing typed is lost.
- The panel uses `bg-100`, `radius-lg` and `shadow-popover`, which is reserved for dialogs, menus and the command palette.
- A list of what an action changes uses `lr-dialog__list`, with values in `lr-dialog__value`: "environment **staging** → **prod**".
- A form with several sections (the New host dialog) uses the wide variant, `lr-dialog--wide` (44rem), and stays one column below that width.
- When the action is not offered, `lr-dialog__notice` says why, in body text on `bg-200` with a `status-warn` edge, and the dialog has only a Close button: "Only workspace admins can make this move…".
