package api

import (
	"context"
	"time"
)

// LocalFolder is a folder of this computer that the user opened. Path is
// for showing only: the page never sends one.
type LocalFolder struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Path string `json:"path"`
}

// LocalEntry is one file or folder below an opened folder.
type LocalEntry struct {
	Name     string    `json:"name"`
	Kind     string    `json:"kind"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
	Hidden   bool      `json:"hidden,omitempty"`
	Unsafe   bool      `json:"unsafe,omitempty"`
}

// LocalFiles is this computer's side of the file view (R0.11, T126). Only
// the desktop build serves it: its routes and handlers are in a file with
// the desktop build tag. Directories are relative to an opened folder.
type LocalFiles interface {
	transferFiles
	// Choose opens the operating system's folder dialog and opens what the
	// user picked. ok is false when they picked nothing.
	Choose(ctx context.Context, actorID string) (folder LocalFolder, ok bool, err error)
	Folders() []LocalFolder
	Remove(folder string)
	// CloseAll closes every folder: lock and quit.
	CloseAll()
	Entries(folder, dir string) (entries []LocalEntry, truncated bool, err error)
	Mkdir(ctx context.Context, folder, dir, name string) error
	Rename(folder, dir, name, to string) error
	// Delete is recorded, so it says who asks.
	Delete(ctx context.Context, actorID, folder, dir, name string, recursive bool) error
}
