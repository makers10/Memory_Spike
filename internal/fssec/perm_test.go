package fssec_test

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/memory-spike/memguard/internal/fssec"
)

func TestRestrictOwnerOnly(t *testing.T) {
	p := filepath.Join(t.TempDir(), "secret.dat")
	if err := os.WriteFile(p, []byte("top-secret"), 0o644); err != nil {
		t.Fatalf("WriteFile: %v", err)
	}
	if err := fssec.RestrictOwnerOnly(p); err != nil {
		t.Fatalf("RestrictOwnerOnly: %v", err)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(p)
		if err != nil {
			t.Fatalf("Stat: %v", err)
		}
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("expected mode 0600, got %o", perm)
		}
	}
	// File must still be readable and writable by the owner.
	data, err := os.ReadFile(p)
	if err != nil || string(data) != "top-secret" {
		t.Fatalf("owner read failed after RestrictOwnerOnly: data=%q err=%v", string(data), err)
	}
}
