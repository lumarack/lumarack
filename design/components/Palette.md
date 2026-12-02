# Command palette

Ctrl+K (Cmd+K on macOS) opens the palette from anywhere in the workspace, unless another dialog is open. It reaches any host, folder, smart folder or action in two keystrokes: Ctrl+K, then Enter on the first match.

- It is a modal `role="dialog"` (`lr-backdrop`, `lr-palette`) with one search field (`role="combobox"`) and a `role="listbox"` of results in groups: Hosts, Folders, Smart folders, Actions. Focus stays in the field; the active option is `aria-activedescendant`.
- Keys: Up and Down move (wrapping), Home and End jump, Enter runs the active option, Escape closes and returns focus to where it was. Tab does not leave the dialog.
- Hosts are searched on the server by name (at most 20, after a short pause in typing); folders, smart folders and actions are matched in the browser. Enter pressed while hosts are still searched runs the first result once they arrive.
- Every host result shows its name in `mono-small`, its environment tag (or "no env") and its folder path in `ink-200`. Folders show their parent's path.
- The active option uses `accent-subtle` with the `focus` outline. The panel uses `shadow-popover`, like dialogs.
- Only actions the role can take are listed; the server still decides every write.
- A line under the list (`lr-palette__status`, a polite live region) says when hosts are being searched, when only the first 20 are shown, when the search failed, and when nothing matches.
