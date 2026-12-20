// Package serialx opens serial consoles on ports of the computer the
// desktop app runs on (T10.5a; G4, G10, G11; T94, T66).
//
// The package is the policy around a per-OS Backend (internal/desktop):
//
//   - Ports come only from the Backend's enumeration. Ports hands the page
//     a list of {id, label}; the id is 128 random bits, valid until the next
//     enumeration, and Open takes only such an id. No path, device name or
//     glob from a caller is ever opened, and the label (not the device path)
//     is what is audited.
//   - Line settings come from fixed lists (Settings.Validate).
//   - At most MaxSessions sessions are open, one per port. The Backend opens
//     the port exclusively as well; a port another program holds is
//     ErrBusy, one the OS user may not open ErrPermission.
//   - Reads are in chunks of at most MaxChunk bytes and writes of at most
//     MaxWrite, so a device streaming without end cannot make a caller
//     buffer more than one chunk.
//   - BREAK is sent only with an explicit confirmation flag, for a fixed
//     250 ms, and is audited. A device's output and the bytes typed at it
//     are never audited or logged: only counts.
//   - Authorization is rbac's: Open and Ports need connect in the workspace
//     (and on the host when one is tied, through rbac.CheckHost).
//
// Audit: serial.session start and end (workspace, optional host, port
// label, settings, byte counts), serial.break, and serial.open refusals,
// each reason once a minute per user and workspace.
package serialx
