package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
)

var syncDirFn = syncDir

// AtomicWriteFile writes data to path atomically via a temporary file in the same directory:
// 1. Create temp file in target directory (same filesystem for atomic rename).
// 2. Write all bytes + fsync temp file.
// 3. Preserve existing file mode/owner on Unix when preserveOwner is true (clamped for secrets),
//    or apply defaultPerm for new files.
// 4. Atomic os.Rename to target path + fsync parent directory (Unix).
func AtomicWriteFile(path string, data []byte, defaultPerm os.FileMode, preserveOwner bool) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return fmt.Errorf("create dir %s: %w", dir, err)
	}

	var existingInfo os.FileInfo
	if info, err := os.Stat(path); err == nil {
		existingInfo = info
	}

	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return fmt.Errorf("create temp file in %s: %w", dir, err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	perm := defaultPerm
	if existingInfo != nil {
		perm = clampExistingMode(existingInfo.Mode().Perm(), defaultPerm, preserveOwner)
	}
	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp file: %w", err)
	}
	if preserveOwner && existingInfo != nil {
		if err := preserveFileOwner(tmp, existingInfo); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("preserve owner: %w", err)
		}
	}

	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("rename %s -> %s: %w", tmpPath, path, err)
	}
	cleanup = false

	if err := syncDirFn(dir); err != nil {
		return fmt.Errorf("sync dir %s: %w", dir, err)
	}
	return nil
}

// clampExistingMode ensures sensitive files never become world-readable (other bits cleared
// when defaultPerm has no other-access bits), while preserving group read when preserveOwner
// is enabled for non-root service daemons (e.g., xray running as nobody/xray).
func clampExistingMode(existing, defaultPerm os.FileMode, preserveOwner bool) os.FileMode {
	if defaultPerm&0007 == 0 {
		// Sensitive file: strip world permissions.
		mode := existing &^ 0007
		if preserveOwner && mode&0040 != 0 {
			return mode | 0600
		}
		if mode&0600 == 0 {
			return defaultPerm
		}
		return mode & 0640
	}
	return defaultPerm
}

// SaveJSON marshals v with indentation and writes it atomically.
func SaveJSON(path string, v any, perm os.FileMode) error {
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	return AtomicWriteFile(path, data, perm, false)
}

// LoadJSON reads and unmarshals JSON from path into dst.
func LoadJSON(path string, dst any) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, dst)
}
