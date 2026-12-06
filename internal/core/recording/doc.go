// Package recording records terminal sessions as asciinema v2 (.cast)
// files, encrypted at rest, and plays them back to the members allowed to
// read them (T8.D3; T66, T67).
//
// A workspace admin sets the workspace's policy: off (the default), prod
// (hosts whose resolved environment is prod) or all. A terminal that the
// policy covers is recorded from its first output: output and resizes
// only, never input. Each recording is a sealed stream (vault.SealedStream)
// under a random key that the vault stores as a bound secret, so the DEK
// wraps it. Its start and end are audited as ssh.recording; the end event
// carries the SHA-256 of the stored file, which every read checks. The
// package never imports net/http; internal/api serves it.
package recording
