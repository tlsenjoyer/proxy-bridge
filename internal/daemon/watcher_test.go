package daemon

import (
	"context"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"
)

func TestConfigWatcherAtomicRenameAndDirectWrite(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		errCh <- watchConfigDir(ctx, cfgPath, 40*time.Millisecond, ready, func() {
			calls.Add(1)
		})
	}()

	select {
	case <-ready:
	case err := <-errCh:
		t.Fatalf("watcher exited prematurely: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for watcher readiness")
	}

	// 1. Atomic temp-file write + rename (Syncthing style).
	tmpPath := filepath.Join(dir, ".syncthing.config.yaml.tmp")
	if err := os.WriteFile(tmpPath, []byte("v2"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpPath, cfgPath); err != nil {
		t.Fatal(err)
	}

	waitWatchCount(t, &calls, 1, 3*time.Second)

	// 2. Direct in-place write.
	if err := os.WriteFile(cfgPath, []byte("v3"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitWatchCount(t, &calls, 2, 3*time.Second)

	// 3. Remove and recreate.
	if err := os.Remove(cfgPath); err != nil {
		t.Fatal(err)
	}
	time.Sleep(10 * time.Millisecond)
	if err := os.WriteFile(cfgPath, []byte("v4"), 0o600); err != nil {
		t.Fatal(err)
	}
	waitWatchCount(t, &calls, 3, 3*time.Second)

	cancel()
	if err := <-errCh; err != nil {
		t.Fatalf("watcher returned unexpected error on cancel: %v", err)
	}
}

func TestConfigWatcherIgnoresSyncthingConflictAndUnrelatedFiles(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgPath, []byte("v1"), 0o600); err != nil {
		t.Fatal(err)
	}

	var calls atomic.Int32
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ready := make(chan struct{})
	errCh := make(chan error, 1)
	go func() {
		errCh <- watchConfigDir(ctx, cfgPath, 40*time.Millisecond, ready, func() {
			calls.Add(1)
		})
	}()

	select {
	case <-ready:
	case err := <-errCh:
		t.Fatalf("watcher exited prematurely: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for watcher readiness")
	}

	ignoredFiles := []string{
		"config.sync-conflict-20261217-120000-ABCDEFG.yaml",
		".syncthing.config.yaml.tmp",
		"~syncthing~config.yaml.tmp",
		"other.yaml",
		"notes.txt",
	}
	for _, name := range ignoredFiles {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("ignored"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("ignored-2"), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	time.Sleep(200 * time.Millisecond)
	if got := calls.Load(); got != 0 {
		t.Fatalf("expected 0 callbacks for ignored/conflict files, got %d", got)
	}
}

func waitWatchCount(t *testing.T, count *atomic.Int32, want int32, timeout time.Duration) {
	t.Helper()
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if count.Load() >= want {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for watch callback count >= %d (got %d)", want, count.Load())
}
