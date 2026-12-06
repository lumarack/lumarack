//go:build !unix

package auditexport

import "os"

// openFlags on Windows: links and ACLs are the operator's to restrict
// (docs/CONFIGURATION.md).
const openFlags = os.O_WRONLY | os.O_APPEND | os.O_CREATE

// checkPlace does nothing on Windows, where the directory's ACL applies.
func checkPlace(string, os.FileInfo) error { return nil }
