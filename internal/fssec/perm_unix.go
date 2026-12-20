//go:build !windows

// Package fssec applies owner-only filesystem permissions across Unix and Windows.
package fssec

import "os"

// RestrictOwnerOnly restricts path to owner read/write (0600 on Unix).
func RestrictOwnerOnly(path string) error {
	return os.Chmod(path, 0o600)
}
