//go:build !unix

package main

import "io/fs"

// ownedBySelf is always true where file ownership is an ACL matter
// (Windows); the operator restricts the directory's ACL.
func ownedBySelf(fs.FileInfo) bool { return true }

// foreignOwner is always false where ownership is an ACL matter (Windows).
func foreignOwner(fs.FileInfo) (uint32, bool) { return 0, false }
