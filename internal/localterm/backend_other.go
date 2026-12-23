//go:build desktop && !windows && !linux

package localterm

type noBackend struct{}

// NewBackend offers no shells: this platform has no local terminal yet.
func NewBackend(_ []string) Backend { return noBackend{} }

func (noBackend) Shells() ([]Shell, error) { return nil, nil }

func (noBackend) Elevated() bool { return false }

func (noBackend) Start(Shell, int, int, Setup) (Process, error) { return nil, ErrUnsupported }
