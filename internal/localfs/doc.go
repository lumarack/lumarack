// Package localfs is this computer's side of the two-sided file view
// (R0.11, T126–T128). Only the desktop app imports it: a test checks that
// the server binary does not contain it.
//
// The page never names a path on this computer. The user opens a folder in
// the operating system's own dialog; after that the page names the folder
// by an ID and everything below it by a relative path, and every access
// goes through os.Root, which no "..", link or junction leaves.
package localfs
