//go:build windows

package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

func wellKnown(t *testing.T, kind windows.WELL_KNOWN_SID_TYPE) *windows.SID {
	t.Helper()
	sid, err := windows.CreateWellKnownSid(kind)
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

func grant(sid *windows.SID, mask windows.ACCESS_MASK, inheritance uint32) windows.EXPLICIT_ACCESS {
	return windows.EXPLICIT_ACCESS{
		AccessPermissions: mask,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       inheritance,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_UNKNOWN,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}
}

func buildACL(t *testing.T, entries ...windows.EXPLICIT_ACCESS) *windows.ACL {
	t.Helper()
	acl, err := windows.ACLFromEntries(entries, nil)
	if err != nil {
		t.Fatal(err)
	}
	return acl
}

func currentUser(t *testing.T) *windows.SID {
	t.Helper()
	sid, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	return sid
}

func writeConfig(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "lok.yaml")
	if err := os.WriteFile(path, []byte("keyring: false\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func trustedFile(t *testing.T, path string) error {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	return checkTrusted(path, f, info)
}

func TestCheckTrustedAcceptsFreshFileInUserProfile(t *testing.T) {
	if err := trustedFile(t, writeConfig(t)); err != nil {
		t.Fatalf("a new file in the user's temp dir must be trusted: %v", err)
	}
}

func TestCheckTrustedRejectsFileWritableByEveryone(t *testing.T) {
	path := writeConfig(t)
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	sd, err := windows.GetSecurityInfo(windows.Handle(f.Fd()), windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	current, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	everyone := wellKnown(t, windows.WinWorldSid)
	widened, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{grant(everyone, windows.GENERIC_WRITE, windows.NO_INHERITANCE)}, current)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, widened, nil); err != nil {
		t.Fatal(err)
	}

	err = trustedFile(t, path)
	if err == nil || !strings.Contains(err.Error(), "writable by") || !strings.Contains(err.Error(), "icacls") {
		t.Fatalf("expected refusal with an icacls hint, got %v", err)
	}
	if _, err := LoadDiscovered(path); err == nil {
		t.Fatal("LoadDiscovered accepted a lok.yaml writable by Everyone")
	}
	if _, err := Load(path); err != nil {
		t.Fatalf("an explicit -c path skips the trust check: %v", err)
	}
}

func TestCheckSecurityRules(t *testing.T) {
	user := currentUser(t)
	system := wellKnown(t, windows.WinLocalSystemSid)
	admins := wellKnown(t, windows.WinBuiltinAdministratorsSid)
	everyone := wellKnown(t, windows.WinWorldSid)
	other, err := windows.StringToSid("S-1-5-21-1000000000-2000000000-3000000000-1001")
	if err != nil {
		t.Fatal(err)
	}
	private := buildACL(t,
		grant(user, windows.GENERIC_ALL, windows.NO_INHERITANCE),
		grant(system, windows.GENERIC_ALL, windows.NO_INHERITANCE),
		grant(admins, windows.GENERIC_ALL, windows.NO_INHERITANCE),
	)

	cases := []struct {
		name    string
		owner   *windows.SID
		dacl    *windows.ACL
		wantErr string
	}{
		{"owned by user, private ACL", user, private, ""},
		{"owned by Administrators", admins, private, ""},
		{"owned by SYSTEM", system, private, ""},
		{"owned by another user", other, private, "owned by another user"},
		{"null DACL grants everyone full access", user, nil, "no ACL"},
		{"read-only grant to Everyone", user, buildACL(t, grant(user, windows.GENERIC_ALL, windows.NO_INHERITANCE), grant(everyone, windows.GENERIC_READ, windows.NO_INHERITANCE)), ""},
		{"inherit-only grant does not apply to the file", user, buildACL(t, grant(user, windows.GENERIC_ALL, windows.NO_INHERITANCE), grant(everyone, windows.GENERIC_ALL, windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT|windows.INHERIT_ONLY)), ""},
		{"append right for another user", user, buildACL(t, grant(user, windows.GENERIC_ALL, windows.NO_INHERITANCE), grant(other, windows.FILE_APPEND_DATA, windows.NO_INHERITANCE)), "writable by"},
		{"change-permissions right for Everyone", user, buildACL(t, grant(user, windows.GENERIC_ALL, windows.NO_INHERITANCE), grant(everyone, windows.WRITE_DAC, windows.NO_INHERITANCE)), "writable by"},
		{"full control for another user", user, buildACL(t, grant(user, windows.GENERIC_ALL, windows.NO_INHERITANCE), grant(other, windows.GENERIC_ALL, windows.NO_INHERITANCE)), "writable by"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := checkSecurity(`C:\proj\lok.yaml`, tc.owner, tc.dacl, user)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected refusal: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want error containing %q", err, tc.wantErr)
			}
		})
	}
}
