// Package macro stores macros and command snippets (T9.5a; G3, G4, G11,
// T12, T75).
//
// A macro is a named command body of at most 4 KiB and 20 lines, with up
// to 8 parameters written {{name}} in the body. A snippet is a macro
// without parameters. A macro is personal (owned by one user, seen only by
// them) or shared in its workspace (read by every member, written only by
// workspace admins; the HTTP layer checks the permission through
// rbac.Authorize before any method here runs).
//
// Expansion happens in the client: the server never fills in parameters
// and never sends a macro anywhere. What reaches a host is the final text
// the user saw, sent through the terminal, MultiExec or Run Command,
// which audit it with the macro's ID and revision (Check).
//
// Every query filters on the workspace, and personal rows also on their
// owner (T12). Every write is audited in the same transaction as
// macro.create, macro.update or macro.delete with the name, the scope, the
// revision and the SHA-256 of the old and new body; the body itself stays
// in the table, never in an event, and never in a log or an error. The
// previous 10 revisions of each shared macro are kept, so the hashes in
// the log can be matched to text.
//
// Macros are not a secret store: there is no vault field.
package macro
