//go:build !windows

package desktop

// SystemKeychain returns a keychain that is never available: the desktop
// is Windows only in v1.1 (macOS and Linux in v1.3).
func SystemKeychain() Keychain { return noKeychain{} }

type noKeychain struct{}

func (noKeychain) Available() bool            { return false }
func (noKeychain) Get(string) ([]byte, error) { return nil, ErrKeychainUnavailable }
func (noKeychain) Set(string, []byte) error   { return ErrKeychainUnavailable }
func (noKeychain) Delete(string) error        { return ErrKeychainUnavailable }
