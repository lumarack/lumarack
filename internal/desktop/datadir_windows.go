//go:build windows

package desktop

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// DefaultDataDir is %LOCALAPPDATA%\Lumarack. Local, not roaming: the
// database must not follow a roaming profile to other machines.
func DefaultDataDir() (string, error) {
	base, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return "", fmt.Errorf("finding %%LOCALAPPDATA%%: %w", err)
	}
	return filepath.Join(base, "Lumarack"), nil
}

func refuseReparse(path string) error {
	fi, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if d, ok := fi.Sys().(*syscall.Win32FileAttributeData); ok && d.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return ErrReparsePoint
	}
	if fi.Mode()&(os.ModeSymlink|os.ModeIrregular) != 0 {
		return ErrReparsePoint
	}
	return nil
}

// currentUserSID returns the SID of the process's user.
func currentUserSID() (*windows.SID, error) {
	u, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, fmt.Errorf("reading the process user: %w", err)
	}
	return u.User.Sid.Copy()
}

// privateSDDL is a protected DACL: full control for user and SYSTEM, for
// the directory and inherited by its files and subdirectories.
func privateSDDL(user *windows.SID) string {
	return "D:P(A;OICI;FA;;;" + user.String() + ")(A;OICI;FA;;;SY)"
}

// fileAllAccess is FILE_ALL_ACCESS, the "FA" of privateSDDL.
const fileAllAccess = 0x1F01FF

// createPrivate creates dir with the private DACL already in place, so no
// other user can open it between creation and restrict. An existing dir is
// left to restrict.
func createPrivate(dir string) error {
	user, err := currentUserSID()
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(privateSDDL(user))
	if err != nil {
		return fmt.Errorf("building the access list: %w", err)
	}
	p, err := windows.UTF16PtrFromString(dir)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa)) // #nosec G103 -- struct size for the Win32 call
	if err := windows.CreateDirectory(p, sa); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	return nil
}

// openNoFollow opens path itself, never a link's target, for reading its
// security information (and, with writeDAC, replacing its DACL).
func openNoFollow(path string, writeDAC bool) (windows.Handle, *windows.ByHandleFileInformation, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, nil, err
	}
	access := uint32(windows.READ_CONTROL)
	if writeDAC {
		access |= windows.WRITE_DAC
	}
	h, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE,
		nil, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS|windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return 0, nil, err
	}
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(h, &info); err != nil {
		_ = windows.CloseHandle(h)
		return 0, nil, err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		_ = windows.CloseHandle(h)
		return 0, nil, ErrReparsePoint
	}
	return h, &info, nil
}

// restrict refuses a directory that is a link or is owned by someone other
// than the user, SYSTEM or Administrators (the owner of files an elevated
// process creates), then replaces its DACL with the private one, all
// through one handle that does not follow links. SetSecurityInfo
// propagates the inheritable entries to the files already inside. If the
// DACL was not already the private one, checkTree then vets every entry.
func restrict(dir string) error {
	user, err := currentUserSID()
	if err != nil {
		return err
	}
	h, info, err := openNoFollow(dir, true)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 {
		return errors.New("is not a directory")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("reading the security information: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("reading the owner: %w", err)
	}
	if !trustedOwner(owner, user) {
		return errors.New("is owned by another user")
	}
	wasPrivate := isPrivate(sd, user)
	want, err := windows.SecurityDescriptorFromString(privateSDDL(user))
	if err != nil {
		return fmt.Errorf("building the access list: %w", err)
	}
	dacl, _, err := want.DACL()
	if err != nil {
		return fmt.Errorf("building the access list: %w", err)
	}
	if err := windows.SetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("setting the access list: %w", err)
	}
	if wasPrivate {
		// Nobody else could add an entry while the DACL was private.
		return nil
	}
	return checkTree(dir, user)
}

// isPrivate reports whether sd's DACL is exactly privateSDDL: protected,
// with full control for the user and SYSTEM and nothing else.
func isPrivate(sd *windows.SECURITY_DESCRIPTOR, user *windows.SID) bool {
	control, _, err := sd.Control()
	if err != nil || control&windows.SE_DACL_PROTECTED == 0 {
		return false
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil || dacl.AceCount != 2 {
		return false
	}
	var sawUser, sawSystem bool
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return false
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE || ace.Mask != fileAllAccess ||
			ace.Header.AceFlags != windows.OBJECT_INHERIT_ACE|windows.CONTAINER_INHERIT_ACE {
			return false
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- the SID follows the ACE header
		switch {
		case sid.Equals(user):
			sawUser = true
		case sid.IsWellKnown(windows.WinLocalSystemSid):
			sawSystem = true
		}
	}
	return sawUser && sawSystem
}

// checkTree vets every entry under dir, after its DACL was made private:
// none may be a link, be owned by another account, have another hard link
// (a file shared with a place outside the directory), or carry an explicit
// allow entry for another account, which propagation does not remove.
func checkTree(dir string, user *windows.SID) error {
	return filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == dir {
			return nil
		}
		if d.Type()&(os.ModeSymlink|os.ModeIrregular) != 0 {
			return fmt.Errorf("%s: %w", path, ErrReparsePoint)
		}
		if err := checkEntry(path, user); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		return nil
	})
}

func checkEntry(path string, user *windows.SID) error {
	h, info, err := openNoFollow(path, false)
	if err != nil {
		return err
	}
	defer func() { _ = windows.CloseHandle(h) }()
	if info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY == 0 && info.NumberOfLinks > 1 {
		return errors.New("has another hard link")
	}
	sd, err := windows.GetSecurityInfo(h, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("reading the security information: %w", err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("reading the owner: %w", err)
	}
	if !trustedOwner(owner, user) {
		return errors.New("is owned by another user")
	}
	dacl, _, err := sd.DACL()
	if err != nil || dacl == nil {
		return errors.New("has no access list, so everyone can open it")
	}
	for i := range uint32(dacl.AceCount) {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("reading the access list: %w", err)
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			continue
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) // #nosec G103 -- the SID follows the ACE header
			if !trustedOwner(sid, user) {
				return fmt.Errorf("grants access to another account (%s)", sid)
			}
		default:
			return fmt.Errorf("has an access entry of type %d", ace.Header.AceType)
		}
	}
	return nil
}

func trustedOwner(owner, user *windows.SID) bool {
	if owner.Equals(user) || owner.IsWellKnown(windows.WinLocalSystemSid) || owner.IsWellKnown(windows.WinBuiltinAdministratorsSid) {
		return true
	}
	return false
}
