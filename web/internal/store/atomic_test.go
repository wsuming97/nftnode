package store

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestAtomicWriteFilePropagatesSyncDirError(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "rules.json")

	origSyncDir := syncDirFn
	defer func() { syncDirFn = origSyncDir }()
	sentinel := errors.New("simulated EIO on parent dir fsync")
	syncDirFn = func(string) error { return sentinel }

	err := AtomicWriteFile(target, []byte("[]"), 0600, false)
	if !errors.Is(err, sentinel) {
		t.Fatalf("expected syncDir error to propagate, got: %v", err)
	}
}

func TestHelperFileLockChild(t *testing.T) {
	lockTarget := os.Getenv("NFT_TEST_LOCK_TARGET")
	readyFile := os.Getenv("NFT_TEST_READY_FILE")
	logFile := os.Getenv("NFT_TEST_LOG_FILE")
	if lockTarget == "" || readyFile == "" || logFile == "" {
		return
	}
	if err := os.WriteFile(readyFile, []byte("ready"), 0600); err != nil {
		t.Fatal(err)
	}
	err := WithFileLock(lockTarget, func() error {
		enter := fmt.Sprintf("child-enter:%d\n", time.Now().UnixNano())
		time.Sleep(80 * time.Millisecond)
		exit := fmt.Sprintf("child-exit:%d\n", time.Now().UnixNano())
		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			return err
		}
		defer f.Close()
		_, err = f.WriteString(enter + exit)
		return err
	})
	if err != nil {
		t.Fatalf("child WithFileLock: %v", err)
	}
}

func TestWithFileLockCrossProcessExclusion(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "shared.json")
	readyFile := filepath.Join(dir, "child.ready")
	logFile := filepath.Join(dir, "events.log")

	childErr := make(chan error, 1)
	err := WithFileLock(target, func() error {
		cmd := exec.Command(os.Args[0], "-test.run=^TestHelperFileLockChild$")
		cmd.Env = append(os.Environ(),
			"NFT_TEST_LOCK_TARGET="+target,
			"NFT_TEST_READY_FILE="+readyFile,
			"NFT_TEST_LOG_FILE="+logFile,
		)
		if err := cmd.Start(); err != nil {
			return err
		}

		// Wait until child has started and is about to block on WithFileLock.
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			if _, serr := os.Stat(readyFile); serr == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		// Hold lock for 250ms while child waits.
		time.Sleep(250 * time.Millisecond)

		f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
		if err != nil {
			_ = cmd.Process.Kill()
			return err
		}
		_, werr := f.WriteString(fmt.Sprintf("parent-exit:%d\n", time.Now().UnixNano()))
		_ = f.Close()
		if werr != nil {
			_ = cmd.Process.Kill()
			return werr
		}

		go func() {
			childErr <- cmd.Wait()
		}()
		return nil
	})
	if err != nil {
		t.Fatalf("parent WithFileLock: %v", err)
	}
	if err := <-childErr; err != nil {
		t.Fatalf("child process failed: %v", err)
	}

	raw, err := os.ReadFile(logFile)
	if err != nil {
		t.Fatalf("read logFile: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 log lines, got %d: %q", len(lines), string(raw))
	}
	if !strings.HasPrefix(lines[0], "parent-exit:") ||
		!strings.HasPrefix(lines[1], "child-enter:") ||
		!strings.HasPrefix(lines[2], "child-exit:") {
		t.Fatalf("cross-process exclusion violated! order:\n%s", string(raw))
	}
}
