# StatusIndicator

A host's Redfish status in the tree: one 16px Lucide icon whose **shape** names the case, coloured by status, with the same words for screen readers (a `lr-visually-hidden` span, part of the row's accessible name) and pointer users (`title`). Colour never carries the meaning alone.

| Case | Icon | Colour | Words (example) |
|---|---|---|---|
| Collection failing | `plug-zap` | `status-crit` | "status unavailable: BMC refused the credential" |
| Health critical | `octagon-exclamation-point` | `status-crit` | "power on, health critical, 2 alerts" |
| Health warning | `triangle-exclamation-point` | `status-warn` | "power on, health warning, 1 alert" |
| Stale | `clock` | `status-unknown` | "power on, healthy, status from 14 min ago" |
| Not collected, or power unknown | `circle-question-mark` | `status-unknown` | "status not collected yet" |
| Power off | `power-off` | `status-unknown` | "power off, healthy" |
| Power on, healthy | `power` | `status-ok` | "power on, healthy" |

- A host with several BMC endpoints shows the worst of them, in the order above, and says "(worst of 2 BMCs)".
- A host with no BMC endpoint in the status list shows nothing; a missing row never reads as "off".
- It is not a live region: a refresh changes it silently.
- The words are the app's own; no BMC text appears in the tree.
