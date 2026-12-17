package daemon

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/fsnotify/fsnotify"
)

const defaultWatchDebounce = 80 * time.Millisecond

// watchConfigDir watches the parent directory of configPath so atomic Syncthing temp-file renames,
// direct writes, and remove/recreate cycles are observed cleanly while conflict copies and unrelated files are ignored.
func watchConfigDir(ctx context.Context, configPath string, debounce time.Duration, ready chan<- struct{}, onChange func()) error {
	if debounce <= 0 {
		debounce = defaultWatchDebounce
	}

	absPath, err := filepath.Abs(configPath)
	if err != nil {
		return fmt.Errorf("resolve config path: %w", err)
	}
	absPath = filepath.Clean(absPath)
	dir := filepath.Dir(absPath)
	targetBase := filepath.Base(absPath)

	watcher, err := fsnotify.NewWatcher()
	if err != nil {
		return fmt.Errorf("create directory watcher: %w", err)
	}
	defer func() { _ = watcher.Close() }()

	if err := watcher.Add(dir); err != nil {
		return fmt.Errorf("watch config directory %q: %w", dir, err)
	}
	if ready != nil {
		close(ready)
	}

	var timer *time.Timer
	var timerC <-chan time.Time
	stopTimer := func() {
		if timer == nil {
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timerC = nil
	}
	resetTimer := func() {
		if timer == nil {
			timer = time.NewTimer(debounce)
			timerC = timer.C
			return
		}
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(debounce)
		timerC = timer.C
	}
	defer stopTimer()

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-watcher.Events:
			if !ok {
				return nil
			}
			if ev.Op&(fsnotify.Create|fsnotify.Write|fsnotify.Rename|fsnotify.Remove) == 0 {
				continue
			}
			if !isTargetConfigEvent(ev.Name, targetBase) {
				continue
			}
			resetTimer()
		case <-timerC:
			timerC = nil
			if onChange != nil {
				onChange()
			}
		case _, ok := <-watcher.Errors:
			if !ok {
				return nil
			}
		}
	}
}

func isTargetConfigEvent(eventPath, targetBase string) bool {
	base := filepath.Base(eventPath)
	if isSyncthingIgnoredName(base) {
		return false
	}
	if runtime.GOOS == "windows" {
		return strings.EqualFold(base, targetBase)
	}
	return base == targetBase
}

func isSyncthingIgnoredName(base string) bool {
	lower := strings.ToLower(base)
	return strings.Contains(lower, ".sync-conflict-") ||
		strings.HasPrefix(lower, ".syncthing.") ||
		strings.HasPrefix(lower, "~syncthing~")
}

// readStableFile reads path with brief stabilization retries in case a writer or Syncthing
// is mid-swap or momentarily holding a lock on Windows.
func readStableFile(path string) ([]byte, error) {
	const attempts = 3
	var lastData []byte
	var lastErr error
	for i := 0; i < attempts; i++ {
		data, err := os.ReadFile(path)
		if err == nil && len(data) > 0 {
			return data, nil
		}
		lastData = data
		lastErr = err
		if i+1 < attempts {
			time.Sleep(40 * time.Millisecond)
		}
	}
	return lastData, lastErr
}
