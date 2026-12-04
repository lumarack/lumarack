# HostRow

One host in a table: name, environment, Redfish power, health, alerts, collection state and last poll (with a "stale" badge), and an address column only when the consumer gives one. A host without a BMC endpoint reads "No BMC"; one with several says "2 BMCs" and shows its worst.

- Rows are 36px. Hostnames and addresses use `mono-small`, so similar characters stay distinct.
- Hover uses `bg-200`; the selected row uses `accent-subtle`, the one amber element in the list.
- Status lives in Badges, never in the row's text or background colour.
- The last-poll time is always shown, so stale data is visible.

The consumer provides a `HostSummary`: the resolved environment and the worst status over the host's BMC endpoints. With `onSelect` the name is a button; the host shown in the detail panel is marked with `aria-current`. Every value is rendered as text.
