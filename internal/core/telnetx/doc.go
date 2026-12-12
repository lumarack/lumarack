// Package telnetx opens Telnet terminals to hosts' Telnet targets (T9.7a;
// G3, G4, G7, G9, G11, T12, T13, T34, T77).
//
// Telnet is cleartext and has no device identity, so:
//
//   - It is off per workspace until a workspace admin sets the policy to on
//     (telnet.policy). While it is off, no target is created or changed and
//     nothing connects; existing targets stay listed.
//   - Targets live in their own table, telnet_endpoints, outside every
//     credential path. Only workspace admins (manage_workspace) create,
//     change and delete them: a target is a raw TCP path from the server's
//     network position. At most 4 per host.
//   - No stored credential is ever read or sent: the user types at the
//     device's prompt. Nothing here reads the vault, and no typed byte is
//     logged or audited.
//   - Without a jump host, the server resolves the target's name once,
//     refuses every resolved address that inventory.DeniedAddr refuses or
//     that is one of the server's own, and dials exactly a checked address,
//     so DNS rebinding cannot swap it. With a jump host, the connection is
//     a direct-tcpip channel through sshx's pinned chain
//     (sshx.DialThrough).
//   - Nothing connects while the vault is sealed, even without a jump host,
//     so that G9 stays one rule.
//
// Conn is a hand-written, bounded protocol client: ECHO and
// SUPPRESS-GO-AHEAD from the device, NAWS, TERMINAL-TYPE and
// SUPPRESS-GO-AHEAD for itself, everything else refused once; at most 256
// bytes of subnegotiation; output in chunks of at most 32 KiB.
//
// Audit: telnet.policy, telnet.target.create, .update and .delete,
// telnet.connect (refusals at most once per user, target and reason a
// minute) and telnet.session start and end with byte counts. Never
// content.
package telnetx
