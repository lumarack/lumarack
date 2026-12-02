# Setting

One inheritable key (environment, credential profiles, jump host, SSH user and port, default tags) in the detail panel and its settings form.

- In the detail panel each key shows its value and where it comes from, as the server resolved it: "Set on this host", "Set on this folder", "From Frankfurt / DC1" (the folder path), or "Not set". The environment is shown as its `EnvironmentTag`. Credential profiles are shown by name only, "Unknown profile" when the profile no longer exists; nothing else about a profile appears here.
- In the form each key is a `fieldset` (`lr-setting`) with a "Set on this host/folder" checkbox (`lr-setting__toggle`) and the value's control below it, disabled on `bg-200` while the key is inherited. The help text says what the key inherits and from where.
- A control the role cannot use stays visible, disabled, with the reason as its description: "Only workspace admins can change credential profiles." Its value is sent back unchanged. The server still decides.
- Values compared character by character (SSH user, port, tags, addresses, fingerprints) use `mono-small` in the panel and `lr-input--mono` in forms.
