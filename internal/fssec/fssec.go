package fssec

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// EnsureOwnerOnlyDir creates dir if absent and enforces owner-only permissions (0700 on Unix, owner-only ACL on Windows).
func EnsureOwnerOnlyDir(path string) error {
	if err := os.MkdirAll(path, 0o700); err != nil {
		return fmt.Errorf("create owner-only directory: %w", err)
	}
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("expected directory, found file: %s", path)
	}
	if err := restrictPath(path, true); err != nil {
		return fmt.Errorf("secure directory permissions: %w", err)
	}
	return nil
}

// EnsureOwnerOnlyFile verifies path is a regular file and enforces owner-only permissions (0600 on Unix, owner-only ACL on Windows).
func EnsureOwnerOnlyFile(path string) error {
	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("stat file: %w", err)
	}
	if info.IsDir() {
		return fmt.Errorf("expected file, found directory: %s", path)
	}
	if err := restrictPath(path, false); err != nil {
		return fmt.Errorf("secure file permissions: %w", err)
	}
	return nil
}

// WriteFileOwnerOnly atomically writes data to path and enforces owner-only permissions.
func WriteFileOwnerOnly(path string, data []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create parent directory: %w", err)
	}

	tmp, err := os.CreateTemp(dir, ".tmp-owner-*")
	if err != nil {
		return fmt.Errorf("create temp file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		_ = tmp.Close()
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("rename temp file: %w", err)
	}
	cleanup = false

	if err := EnsureOwnerOnlyFile(path); err != nil {
		return err
	}
	return nil
}

// WindowsACLArgs builds the icacls argument list that disables inheritance and grants full control strictly to principal.
func WindowsACLArgs(path, principal string, isDir bool) []string {
	target := strings.TrimSpace(principal)
	if strings.HasPrefix(target, "S-") {
		target = "*" + target
	}
	perm := "F"
	if isDir {
		perm = "(OI)(CI)F"
	}
	return []string{path, "/inheritance:r", "/grant:r", target + ":" + perm}
}
