//go:build !windows && !linux

package desktop

// SystemKeychain returns a keychain that is never available: only the
// passphrase unlock is offered (the macOS Keychain needs cgo, T10.4c).
func SystemKeychain() Keychain { return noKeychain{} }

type noKeychain struct{}

func (noKeychain) Available() bool            { return false }
func (noKeychain) Get(string) ([]byte, error) { return nil, ErrKeychainUnavailable }
func (noKeychain) Set(string, []byte) error   { return ErrKeychainUnavailable }
func (noKeychain) Delete(string) error        { return ErrKeychainUnavailable }
