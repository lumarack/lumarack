//go:build windows

package desktop

import (
	"errors"
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows Credential Manager (T8.D1 Decision 6). The blob is protected by
// DPAPI under the user's logon secret; it never roams with a roaming
// profile (CRED_PERSIST_LOCAL_MACHINE).
const (
	credTypeGeneric         = 1
	credPersistLocalMachine = 2
	// credMaxBlob is CRED_MAX_CREDENTIAL_BLOB_SIZE; the key is 32 bytes.
	credMaxBlob = 5 * 512
)

var (
	advapi32       = windows.NewLazySystemDLL("advapi32.dll")
	procCredWrite  = advapi32.NewProc("CredWriteW")
	procCredRead   = advapi32.NewProc("CredReadW")
	procCredDelete = advapi32.NewProc("CredDeleteW")
	procCredFree   = advapi32.NewProc("CredFree")
)

// credential is CREDENTIALW.
type credential struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// credManager is the Credential Manager keychain.
type credManager struct{}

// SystemKeychain returns the Windows Credential Manager.
func SystemKeychain() Keychain { return credManager{} }

func (credManager) Available() bool {
	return procCredWrite.Find() == nil && procCredRead.Find() == nil &&
		procCredDelete.Find() == nil && procCredFree.Find() == nil
}

func (credManager) Set(target string, secret []byte) error {
	if len(secret) == 0 || len(secret) > credMaxBlob {
		return errors.New("keychain secret has an invalid size")
	}
	name, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return fmt.Errorf("keychain target: %w", err)
	}
	user, _ := windows.UTF16PtrFromString("lumarack")
	c := credential{
		Type:               credTypeGeneric,
		TargetName:         name,
		CredentialBlobSize: uint32(len(secret)), // #nosec G115 -- bounded by credMaxBlob above
		CredentialBlob:     &secret[0],
		Persist:            credPersistLocalMachine,
		UserName:           user,
	}
	if r, _, e := procCredWrite.Call(uintptr(unsafe.Pointer(&c)), 0); r == 0 { // #nosec G103 -- CREDENTIALW for CredWriteW
		return fmt.Errorf("CredWriteW: %w", e)
	}
	return nil
}

func (credManager) Get(target string) ([]byte, error) {
	name, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return nil, fmt.Errorf("keychain target: %w", err)
	}
	var c *credential
	// #nosec G103 -- CredReadW's target and out-pointer
	if r, _, e := procCredRead.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0,
		uintptr(unsafe.Pointer(&c))); r == 0 { // #nosec G103 -- see above
		if errors.Is(e, windows.ERROR_NOT_FOUND) {
			return nil, ErrNoKey
		}
		return nil, fmt.Errorf("CredReadW: %w", e)
	}
	defer func() { _, _, _ = procCredFree.Call(uintptr(unsafe.Pointer(c))) }() // #nosec G103 -- frees CredReadW's buffer
	if c.CredentialBlobSize == 0 || c.CredentialBlobSize > credMaxBlob || c.CredentialBlob == nil {
		return nil, ErrNoKey
	}
	blob := unsafe.Slice(c.CredentialBlob, c.CredentialBlobSize) // #nosec G103 -- size checked above
	out := make([]byte, len(blob))
	copy(out, blob)
	clear(blob) // the OS buffer is ours until CredFree
	return out, nil
}

func (credManager) Delete(target string) error {
	name, err := windows.UTF16PtrFromString(target)
	if err != nil {
		return fmt.Errorf("keychain target: %w", err)
	}
	if r, _, e := procCredDelete.Call(uintptr(unsafe.Pointer(name)), credTypeGeneric, 0); r == 0 { // #nosec G103 -- CredDeleteW's target
		if errors.Is(e, windows.ERROR_NOT_FOUND) {
			return nil
		}
		return fmt.Errorf("CredDeleteW: %w", e)
	}
	return nil
}
