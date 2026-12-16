// Package runbook stores and checks YAML runbooks (T10.2a): a closed schema
// of named steps (run a command, copy an attached file), with or without
// sudo, on a target set in rolling batches. It holds the strict parser and
// validator, the server-side quoting of parameters, the secret-looking
// guard, and the versioned, audited storage of runbooks and their files.
//
// Nothing here runs a runbook. A runbook only runs when a user with the
// fleet permission previews and starts it (T10.2b); saving never does.
package runbook
