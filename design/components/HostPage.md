# Host page

Everything about one host in the full window (R0.16, `web/src/lib/hostpage/`).

- **Head:** the open hosts as tabs (`lr-tab` with the environment's top edge), then the host's name, its `EnvironmentTag`, login and address in `mono-small`, the system, the sudo state and the connection. The environment stays on screen in every section and at every width.
- **Sections:** a list of buttons with a 20px Lucide icon, the name, and a short note in `ink-200` ("1 failed", "12"). The current one has `accent-subtle` behind it and its icon in `accent-text`. Below 56rem the list becomes a row that scrolls.
- **Sudo:** a closed lock and "Sudo off", or an open lock, "Sudo on" and the time that is left. The open lock also marks the host's tab. A lock on a button means that the action needs root and asks for the password.
- **What cannot be done stays visible,** switched off, with the reason in words on the button and once below the list: "Needs root. A workspace admin has not allowed sudo on this host."
- **Confirming:** one dialog names host, object and command, and holds everything the change needs: the host's name on prod, a tick for a risk, the sudo password. The password field is empty again as soon as it is sent.
- **Figures:** a panel each, with the number in `heading-1` and a meter. The meter turns to `status-warn` when it needs attention; the words below say the same.
- **Power** is a menu in the head, always visible. What cannot be done is off, with its reason.
- **Security check:** one row for each question: a dot and a word (Passed, Problem, Could not be checked), the topic (the same for every answer), the answer in a sentence, and for a problem what it means and how to fix it. Problems first. Printing uses `lr-printsheet`.
- **Unknown is a state of its own.** What was not read is listed under "Not checked", never left out.
- **Sorting:** a column's name is a button with an arrow for the current order (`SortHeader`), and `aria-sort` on the header cell.

- **Side by side** (R0.18): two heads and two contents with a 4px line between them, one list of sections on the left. Each head keeps the host's name, environment and coloured edge above its own content, always. A note beside a section ("1 failed") is left out, since it would not say of which host. Below 68rem one host is shown, and the words say so.
- **Nothing open in Terminal or Files:** the section's name, one message in the middle and its button. No empty bars.

The pages **Host status**, **Alerts** and **Schedules** (R0.17) use the same rules: a state is always a word beside its dot, "Could not be checked" and "Not sure" are never shown as OK, times come with their age, and a pause is a notice at the top, not a small mark.
