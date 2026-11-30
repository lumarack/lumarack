# HostRow

One host in a table: status, name, address, environment, power, health and last poll.

- Rows are 36px. Hostnames and addresses use `mono-small`, so similar characters stay distinct.
- Hover uses `bg-200`; the selected row uses `accent-subtle`, the one amber element in the list.
- Status lives in Badges, never in the row's text or background colour.
- The last-poll time is always shown, so stale data is visible.

The consumer provides the host's resolved settings (environment is inherited), the latest Redfish cache entry, and the selection state via `aria-selected`.
