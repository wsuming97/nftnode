package store

import (
	"fmt"
	"os"
	"path/filepath"
)

// LockPath returns the stable sidecar lockfile path for targetPath.
// Locking the sidecar instead of targetPath avoids inode drift across atomic os.Rename replacements.
func LockPath(targetPath string) string {
	return targetPath + ".lock"
}

// WithFileLock acquires an exclusive advisory OS file lock on LockPath(targetPath) (flock on Unix,
// LockFileEx on Windows), executes fn, and guarantees unlock before returning.
func WithFileLock(targetPath string, fn func() error) error {
	lockPath := LockPath(targetPath)
	dir := filepath.Dir(lockPath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create lock dir %s: %w", dir, err)
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("open lock file %s: %w", lockPath, err)
	}
	defer f.Close()

	if err := lockFileExclusive(f); err != nil {
		return fmt.Errorf("acquire lock %s: %w", lockPath, err)
	}
	defer func() {
		_ = unlockFile(f)
	}()

	return fn()
}
