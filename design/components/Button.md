# Button

Buttons start an action; their label is a verb that says what will happen.

- **primary** (`accent` fill, `on-accent` text): the one main action of a view or dialog. One per view.
- **secondary** (`bg-100`, `border-200`): every other action.
- **ghost**: toolbar and row actions, usually icon plus label or icon-only with an accessible name.
- **danger** (`status-crit` fill, `on-status-crit` text): destructive actions that are already confirmed, such as "Power off db-prod-03" inside the confirmation dialog.

Include the count when an action affects several hosts: "Reboot 3 hosts". The consumer provides the label, an optional 16px Lucide icon, and `disabled` when the action is not allowed; disabled buttons explain why in a tooltip.
