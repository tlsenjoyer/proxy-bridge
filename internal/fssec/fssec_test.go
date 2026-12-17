package fssec_test

import (
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"

	"github.com/tlsenjoyer/proxy-bridge/internal/fssec"
)

func TestWindowsACLArgs(t *testing.T) {
	dirArgs := fssec.WindowsACLArgs(`C:\Users\alice\state`, "S-1-5-21-1234-5678", true)
	wantDir := []string{`C:\Users\alice\state`, "/inheritance:r", "/grant:r", "*S-1-5-21-1234-5678:(OI)(CI)F"}
	if !reflect.DeepEqual(dirArgs, wantDir) {
		t.Fatalf("dir args = %v, want %v", dirArgs, wantDir)
	}

	fileArgs := fssec.WindowsACLArgs(`C:\Users\alice\config.yaml`, "S-1-5-21-1234-5678", false)
	wantFile := []string{`C:\Users\alice\config.yaml`, "/inheritance:r", "/grant:r", "*S-1-5-21-1234-5678:F"}
	if !reflect.DeepEqual(fileArgs, wantFile) {
		t.Fatalf("file args = %v, want %v", fileArgs, wantFile)
	}

	userArgs := fssec.WindowsACLArgs(`C:\Users\alice\config.yaml`, `PC\alice`, false)
	wantUser := []string{`C:\Users\alice\config.yaml`, "/inheritance:r", "/grant:r", `PC\alice:F`}
	if !reflect.DeepEqual(userArgs, wantUser) {
		t.Fatalf("user args = %v, want %v", userArgs, wantUser)
	}
}

func TestEnsureOwnerOnlyPermissions(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "state")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("mkdir: %v", err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatalf("chmod dir: %v", err)
	}

	if err := fssec.EnsureOwnerOnlyDir(dir); err != nil {
		t.Fatalf("EnsureOwnerOnlyDir: %v", err)
	}

	file := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(file, []byte("test: 1\n"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}
	if err := fssec.EnsureOwnerOnlyFile(file); err != nil {
		t.Fatalf("EnsureOwnerOnlyFile: %v", err)
	}

	atomicFile := filepath.Join(dir, "unit.service")
	if err := fssec.WriteFileOwnerOnly(atomicFile, []byte("[Unit]\n")); err != nil {
		t.Fatalf("WriteFileOwnerOnly: %v", err)
	}
	got, err := os.ReadFile(atomicFile)
	if err != nil {
		t.Fatalf("read atomic file: %v", err)
	}
	if string(got) != "[Unit]\n" {
		t.Fatalf("atomic file content = %q, want %q", string(got), "[Unit]\n")
	}

	if err := fssec.EnsureOwnerOnlyFile(dir); err == nil {
		t.Fatalf("expected error when calling EnsureOwnerOnlyFile on a directory")
	}

	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat dir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("dir perm = %04o, want 0700", perm)
		}
		for _, p := range []string{file, atomicFile} {
			info, err := os.Stat(p)
			if err != nil {
				t.Fatalf("stat %s: %v", p, err)
			}
			if perm := info.Mode().Perm(); perm != 0o600 {
				t.Fatalf("file %s perm = %04o, want 0600", p, perm)
			}
		}
		return
	}

	for _, p := range []string{dir, file, atomicFile} {
		out, err := exec.Command("icacls", p).CombinedOutput()
		if err != nil {
			t.Fatalf("icacls %s: %v\n%s", p, err, string(out))
		}
		lower := strings.ToLower(string(out))
		for _, forbidden := range []string{"everyone", `builtin\users`, "authenticated users"} {
			if strings.Contains(lower, forbidden) {
				t.Fatalf("ACL for %s still contains %q:\n%s", p, forbidden, string(out))
			}
		}
	}
}
