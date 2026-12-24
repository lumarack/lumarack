# Lumarack

Lumarack is a self-hosted platform that reaches every layer of a server, from its management controller to its shell. This design system is the source of truth for its web interface, its desktop app (v1.1) and its public face (README, website).

The brand idea is in the logo: a dark rack in which one unit is lit. In the product, light means **the thing you are working on**. Everything else stays calm and quiet so that it stands out.

## Principles

- **Light marks focus.** Amber (`accent`) is reserved for what the user is acting on: the selected host, the primary action, the active tab. If two things on a screen are amber, one of them is wrong.
- **Dense but calm.** Operators look at hundreds of hosts. Rows are compact (14px text, 36px rows), but spacing follows the scale and nothing decorates.
- **Risk is always visible.** The environment of a host (prod, staging, lab) is shown wherever the host is, as a word plus a colour, never colour alone. One agreed exception (0.17): an inactive tab that is short of room shows the word's first letter; see [EnvironmentTag](components/EnvironmentTag.md).
- **State is honest.** Status shows what was last observed and when ("Polled 2 min ago"). Unknown is a state of its own (`status-unknown`), never shown as healthy.
- **Both themes are first-class.** Many operators work in dark rooms. Light and dark are designed together and checked together.

## Voice and copy

- Plain and precise, in the vocabulary of the people using it: host, BMC, power cycle, unseal, jump host.
- Sentence case everywhere: "Power on", "Add to folder", "Run on 12 hosts".
- Buttons are verbs that say what will happen, with the count when it matters: "Reboot 3 hosts", not "Confirm".
- Destructive confirmations name the target: "Type db-prod-03 to power it off."
- No exclamation marks, no jokes in errors, no "Oops". Errors say what failed and what to do next: "iLO login failed: the stored password was rejected. Update the credential profile DC1 iLO admin."
- Times are relative when recent ("2 min ago") and absolute in the audit log (`2026-11-30 14:02:11 UTC`).

## Colour

Two themes, `light` and `dark`, share every token name.

- **Surfaces:** `bg-000` is the app background, `bg-100` the panels and tables on it, `bg-200` hover and raised areas inside a panel. Panels are separated by `border-100` hairlines, not shadows. `shadow-popover` is only for menus, the command palette and dialogs.
- **Text:** `ink-100` for primary text, `ink-200` for everything secondary. Both pass 4.5:1 on every surface in both themes.
- **Amber:** `accent` for fills (primary button, lit unit, active tab marker) with `on-accent` text; `accent-text` when amber is the text itself (links, highlighted values); `accent-subtle` behind a selected row.
- **Focus:** `focus` is always blue, a 2px ring with a 2px offset, so keyboard focus is never confused with selection.
- **Environments:** `env-prod`, `env-staging`, `env-lab` colour the environment tag and the top edge of a tab. The word is always present.
- **Status:** `status-ok`, `status-warn`, `status-crit`, `status-unknown` colour a dot beside a text label. Status never recolours text or a whole row. `status-crit` also fills the danger button, with `on-status-crit` text.

Known limit: in the light theme `accent` is 2.95:1 on `bg-000`. It is fine as a fill under `on-accent` text, but small amber icons or lines on the background must use `accent-text` instead.

## Typography

- **Inter** (`sans`) for all interface text. Base size 14px (`body`).
- **Space Grotesk** (`display`) for page titles, the host name in the detail panel, and the wordmark. Never for body text or tables.
- **JetBrains Mono** (`mono`) for the terminal, commands and runbooks, and `mono-small` for hostnames, IP and MAC addresses and fingerprints in tables, so that similar characters (0/O, 1/l) are distinct.

All three fonts are under the SIL Open Font License and are included in `fonts/`. The product must serve them from its own binary: Lumarack makes no requests to font CDNs or any other outside service.

## Spacing and shape

- Spacing comes from the 4px scale: `space-1` (4) to `space-12` (48). Controls use `space-2` vertical and `space-3` horizontal padding; panels `space-4`.
- Corners: `radius-sm` for badges and tags, `radius-md` for buttons, inputs and tabs, `radius-lg` for panels and dialogs, `radius-full` for status dots.
- Table rows and controls are 36px tall in the web UI. Where touch matters (the desktop app on a tablet), controls grow to 44px.

## Iconography

- Lucide icons, outline style, 16px in tables and toolbars and 20px in navigation, stroke width as shipped.
- Icons take the colour of their text (`ink-100` or `ink-200`). Only status dots carry status colour.
- Icon-only buttons always carry an accessible name ("Open BMC panel").
- Host icons sit beside the environment tag and never replace it. System marks are two-letter monograms drawn for Lumarack; device kinds are Lucide icons (ISC). System names are trademarks of their owners. No vendor logos are used and nothing is fetched from the network.

## Logo

The logo files are in `assets/logo/` at the repository root: the lockup (mark and wordmark) and the mark for light and dark backgrounds, a single-colour mark, and the favicon.

- Use the light versions on `bg-000` / `bg-100` light, the dark versions on dark backgrounds.
- Keep clear space around the logo of at least the height of one rack unit in the mark.
- Below 32px, use the favicon, which simplifies the mark (no LED dots, thicker lines).
- Never recolour the lit unit to anything but `accent`, never add effects, never set the wordmark in another font.

## Components

The first components cover the v1.0 workspace: Button, Badge, EnvironmentTag, Input, HostRow and [Menu](components/Menu.md). Their styles are in `components.css` under the `lr-` prefix and use only the tokens above. Tables that sort (`lr-hosttable__sort`) put what needs a look first: failed services, then containers that are restarting, dead, unhealthy or exited with an error. [HostPage](components/HostPage.md) describes the page of one host.
