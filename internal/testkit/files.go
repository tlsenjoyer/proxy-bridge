package testkit

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// ReserveLoopbackPorts returns n distinct 127.0.0.1 TCP ports that were free at the time of the call.
func ReserveLoopbackPorts(t testing.TB, n int) []int {
	t.Helper()
	lns := make([]net.Listener, 0, n)
	ports := make([]int, 0, n)
	defer func() {
		for _, l := range lns {
			_ = l.Close()
		}
	}()
	for i := 0; i < n; i++ {
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("reserve port: %v", err)
		}
		lns = append(lns, ln)
		ports = append(ports, ln.Addr().(*net.TCPAddr).Port)
	}
	return ports
}

// WriteFileAtomic replaces path with data the way Syncthing does: write a temp file in the same
// directory, then rename it over the target.
func WriteFileAtomic(t testing.TB, path string, data string) {
	t.Helper()
	tmp, err := os.CreateTemp(filepath.Dir(path), ".syncthing-test-*.tmp")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	tmpPath := tmp.Name()
	fail := func(what string, err error) {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
		t.Fatalf("%s: %v", what, err)
	}
	if _, err := tmp.WriteString(data); err != nil {
		fail("write temp file", err)
	}
	if err := tmp.Chmod(0o600); err != nil {
		fail("chmod temp file", err)
	}
	if err := tmp.Close(); err != nil {
		fail("close temp file", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		_ = os.Remove(tmpPath)
		t.Fatalf("rename temp file: %v", err)
	}
}
