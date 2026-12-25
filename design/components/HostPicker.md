# HostPicker

Choosing one or several hosts (R0.18, `web/src/lib/hosts/`). Every place that asks for hosts uses it, so that they are found in the same way everywhere.

- **The hosts are there at once,** before anything is typed. Typing narrows them by name, address, tag and folder; the field's placeholder says so.
- **A row** has the tick (for several), the host's icon, its name, its environment, the address that was searched for or else the SSH one, and its folder on the right.
- **Keyboard:** focus stays in the field. Down and Up move the marker (`focus`, 2px, inside), Enter takes the marked host. The marker shows only while the field has the focus.
- **What is chosen** stands above the field with its count and a way to remove each, also while the search shows other hosts.
- **"Select all shown (37)"** names the number and takes only what is listed.
- A host that cannot be taken stays in the list and says why in the place of its folder: "Allowed already".
