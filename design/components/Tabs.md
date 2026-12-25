# Terminal tabs

The strip above (or below) the terminals: one tab per terminal or files view, then a plus button.

- A tab is a real button. It shows the host names, every environment tag and short marks for Telnet, serial, VNC, this computer and recording (see [Badge](Badge.md)). Its own buttons (broadcast, move, close) sit beside it.
- **Many tabs** (the terminals and the open host pages share this): tabs first shrink, to 9rem at least, with names cut by an ellipsis and in full in the tooltip. The icon, the environment's edge and the close button stay. The active tab does not shrink. A narrow inactive tab may show the environment's letter and hides the broadcast and move buttons until it has focus. Then arrow buttons appear, only on a side that has more, and the wheel or touchpad moves the row. **List all tabs** opens a searchable list (Up, Down, Enter, Escape). The active tab is always scrolled into view. The plus button stays outside the row.
- **New tab** (plus, after the last tab) opens a [Menu](Menu.md): this computer's shells with the last used one first, then open, favourite and recent hosts with their environment tags, then "Other host…" (the command palette). On the desktop with local terminals off it offers "Turn on local terminals…"; the operating system's dialog answers. Each entry opens through the same checks as a normal open. The empty tab area has the same menu as a button on the desktop.
- **Tab menu** (right-click, Shift+F10 or the Menu key): Duplicate tab, Rename tab…, Split right, Split down, Move to new window, Close, Close other tabs. Only what can be done is listed.
- **Duplicate tab** (also Alt+Shift+D) opens new sessions to the same targets in the same layout. Nothing of the running session is copied. Serial panes are left out. A Telnet pane on prod asks for the host name again.
- **Rename** is a label of this window only. It stands before the host names, which stay, and never replaces a tag or badge.
