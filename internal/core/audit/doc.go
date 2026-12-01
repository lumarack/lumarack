// Package audit writes the append-only, hash-chained event log of
// connections, power actions, credential access and administrative changes,
// and verifies the chain.
//
// Each event stores the hash of the previous one, so deleting or editing an
// event in the middle of the log breaks the chain and Verify reports it
// (T16). Someone with write access to the database can still truncate the
// end of the log or rewrite the whole chain (T17); the chain alone cannot
// detect that. This is an accepted v1.0 risk: the server logs the latest
// head periodically, and Verify checks heads copied from those log lines as
// anchors. Audit export (v1.1) is the full fix.
package audit
