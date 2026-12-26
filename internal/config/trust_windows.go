//go:build windows

package config

import (
	"errors"
	"fmt"
	"os"
	"unsafe"

	"golang.org/x/sys/windows"
)

// writeRights are the access rights that let a principal change the file's
// content, its permissions or its owner, or delete it to plant a replacement.
const writeRights = windows.FILE_WRITE_DATA | windows.FILE_APPEND_DATA |
	windows.WRITE_DAC | windows.WRITE_OWNER | windows.DELETE |
	windows.GENERIC_WRITE | windows.GENERIC_ALL

// checkTrusted is the Windows counterpart of the POSIX owner and mode check:
// the file must be owned by the current user (or SYSTEM/Administrators, who
// can rewrite any file anyway) and no other principal may write it. It reads
// the security descriptor from the open handle, so the checked file is the
// one that gets parsed.
func checkTrusted(path string, f *os.File, _ os.FileInfo) error {
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("refusing config %q: read owner and ACL: %w", path, err)
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return fmt.Errorf("refusing config %q: read owner: %w", path, err)
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		dacl, err = nil, nil
	}
	if err != nil {
		return fmt.Errorf("refusing config %q: read ACL: %w", path, err)
	}
	user, err := currentUserSID()
	if err != nil {
		return fmt.Errorf("refusing config %q: identify current user: %w", path, err)
	}
	return checkSecurity(path, owner, dacl, user)
}

func currentUserSID() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return tu.User.Sid.Copy()
}

func checkSecurity(path string, owner *windows.SID, dacl *windows.ACL, user *windows.SID) error {
	trusted := func(sid *windows.SID) bool {
		return sid.Equals(user) ||
			sid.IsWellKnown(windows.WinLocalSystemSid) ||
			sid.IsWellKnown(windows.WinBuiltinAdministratorsSid) ||
			sid.IsWellKnown(windows.WinCreatorOwnerRightsSid)
	}
	if owner == nil || !trusted(owner) {
		return fmt.Errorf("refusing config %q: owned by another user (%s)", path, sidName(owner))
	}
	if dacl == nil {
		return fmt.Errorf("refusing config %q: no ACL, so everyone can write it (run: icacls %q /reset)", path, path)
	}
	for i := uint32(0); i < uint32(dacl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, i, &ace); err != nil {
			return fmt.Errorf("refusing config %q: read ACL entry %d: %w", path, i, err)
		}
		if ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0 {
			continue
		}
		switch ace.Header.AceType {
		case windows.ACCESS_DENIED_ACE_TYPE:
			continue
		case windows.ACCESS_ALLOWED_ACE_TYPE:
		default:
			return fmt.Errorf("refusing config %q: unsupported ACL entry type %d (run: icacls %q /reset)", path, ace.Header.AceType, path)
		}
		if ace.Mask&writeRights == 0 {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)) //nolint:gosec // the SID starts at SidStart inside the ACE
		if !trusted(sid) {
			name := sidName(sid)
			return fmt.Errorf("refusing config %q: writable by %s (run: icacls %q /remove:g %q)", path, name, path, name)
		}
	}
	return nil
}

// sidName returns DOMAIN\name when the SID resolves, or its S-1-... form.
func sidName(sid *windows.SID) string {
	if sid == nil {
		return "unknown"
	}
	if account, domain, _, err := sid.LookupAccount(""); err == nil {
		if domain != "" {
			return domain + `\` + account
		}
		return account
	}
	return sid.String()
}
