//go:build windows

// Package fssec applies owner-only filesystem permissions across Unix and Windows.
package fssec

import (
	"fmt"
	"os"

	"golang.org/x/sys/windows"
)

// RestrictOwnerOnly replaces path's Windows NTFS DACL with a protected DACL granting
// full access only to the current process user and Local SYSTEM.
func RestrictOwnerOnly(path string) error {
	if _, err := os.Lstat(path); err != nil {
		return err
	}
	tok, err := windows.OpenCurrentProcessToken()
	if err != nil {
		return fmt.Errorf("open process token: %w", err)
	}
	defer tok.Close()

	tu, err := tok.GetTokenUser()
	if err != nil {
		return fmt.Errorf("query token user: %w", err)
	}
	sddl := fmt.Sprintf("D:P(A;;FA;;;%s)(A;;FA;;;SY)", tu.User.Sid.String())
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("build security descriptor: %w", err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return fmt.Errorf("extract DACL: %w", err)
	}
	if err := windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil,
		nil,
		dacl,
		nil,
	); err != nil {
		return fmt.Errorf("set named security info: %w", err)
	}
	return nil
}
