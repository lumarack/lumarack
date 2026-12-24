// Package servertools shows and changes what runs on a Linux host (R0.15,
// T184 to T188): its containers, systemd services, cron jobs and their logs.
//
// It runs nothing but the fixed scripts of sshx.RunTool, over a connection
// that sshx.Connect opened, and only when a user asked for it:
//
//   - The workspace's policy is off until an admin sets it to view or change.
//   - Viewing needs view_server_tools on the host, changing
//     change_server_tools, both asked for again at every step (T14).
//   - What needs root runs only for a root login or through "sudo -n", which
//     never asks for a password. Lumarack neither asks for one nor takes one.
//   - A value from the user or the host is checked against what it may hold,
//     goes to a script on its standard input, and never becomes part of one.
//   - What the host answers is parsed strictly, bounded, and cleaned of
//     escape sequences before anybody sees it.
//
// Audit: tools.policy, tools.session (start and end of a connection),
// tools.view for each tool looked at on it, tools.logs for each log opened,
// and tools.change twice for each change: before it runs, without which it
// does not, and with its result. No event holds output, a cron line or a
// search text.
package servertools
