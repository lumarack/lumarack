// Package prefs stores per-user preferences (T9.2 Decision 6): one row per
// user, key and workspace in user_prefs, or per user and key for a global
// preference. Keys come from a fixed list, each with its own validator and
// size bound, and every value is validated again when it is read.
//
// Only the user themself reads or writes their rows: every method takes
// the user's ID from the caller's session and filters on it and on the
// workspace (T12). No method reads another user's preferences.
//
// Preferences are personal view state, not one of G4's actions, so
// changes are not audited. No method logs or returns a stored value in an
// error.
//
// The first key is "layouts", the user's saved window layouts in one
// workspace (T9.2d): window, tab and pane arrangements that name hosts and
// endpoints by ID and hold no secret, ticket or terminal ID (T72). The
// "macros" key holds the user's macro state in one workspace (T9.5), and
// the global "highlight_rules" key their keyword highlighting rules
// (T9.6, T76): literal terms and colours from a fixed list. The
// "serial_ports" key holds the user's remembered serial ports in one
// workspace (T10.5): line settings and an optional host tie per port label.
package prefs
