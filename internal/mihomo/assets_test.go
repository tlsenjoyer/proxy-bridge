package mihomo

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVerifyBinaryFile(t *testing.T) {
	badFile := filepath.Join(t.TempDir(), "fake-mihomo")
	if err := os.WriteFile(badFile, []byte("not-mihomo"), 0o755); err != nil {
		t.Fatalf("write fake file: %v", err)
	}
	if err := VerifyBinaryFile(runtime.GOOS, runtime.GOARCH, badFile); err == nil {
		t.Fatal("expected VerifyBinaryFile to reject mismatched SHA-256")
	}

	if _, err := LookupAsset("freebsd", "amd64"); err == nil {
		t.Fatal("expected LookupAsset to reject unsupported target")
	}

	if binPath := os.Getenv(EnvBinaryPath); binPath != "" {
		if err := VerifyBinaryFile(runtime.GOOS, runtime.GOARCH, binPath); err != nil {
			t.Fatalf("VerifyBinaryFile(%s, %s, %q) failed: %v", runtime.GOOS, runtime.GOARCH, binPath, err)
		}
	}
}
