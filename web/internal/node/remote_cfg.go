package node

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"nftables-forward/web/internal/nft"
	"nftables-forward/web/internal/store"
)

// ValidateFunc runs pre-apply syntax/config validation against a temporary file path.
type ValidateFunc func(ctx context.Context, tmpPath string) error

// RemoteConfigApplier serializes service config mutations (backup -> validate -> atomic write ->
// restart with timeout -> multi-checkpoint health probe -> atomic rollback on failure).
type RemoteConfigApplier struct {
	mu              sync.Mutex
	runner          nft.CommandRunner
	validateTimeout time.Duration
	restartTimeout  time.Duration
	probeDelays     []time.Duration
}

func NewRemoteConfigApplier(runner nft.CommandRunner) *RemoteConfigApplier {
	if runner == nil {
		runner = nft.ExecRunner{}
	}
	return &RemoteConfigApplier{
		runner:          runner,
		validateTimeout: 10 * time.Second,
		restartTimeout:  15 * time.Second,
		probeDelays:     []time.Duration{400 * time.Millisecond, 700 * time.Millisecond, 900 * time.Millisecond},
	}
}

// SetProbeDelaysForTest overrides health-check polling delays for fast deterministic tests.
func (a *RemoteConfigApplier) SetProbeDelaysForTest(delays []time.Duration) {
	a.probeDelays = delays
}

func (a *RemoteConfigApplier) Lock()   { a.mu.Lock() }
func (a *RemoteConfigApplier) Unlock() { a.mu.Unlock() }

func (a *RemoteConfigApplier) restartAndVerify(ctx context.Context, service string) error {
	rctx, cancel := context.WithTimeout(ctx, a.restartTimeout)
	out, err := a.runner.CombinedOutput(rctx, "systemctl", "restart", service)
	cancel()
	if err != nil {
		return fmt.Errorf("restart 失败: %w (%s)", err, strings.TrimSpace(string(out)))
	}

	// Poll across multiple checkpoints to catch both slow startup and delayed crash loops.
	delays := a.probeDelays
	if len(delays) == 0 {
		delays = []time.Duration{400 * time.Millisecond}
	}
	for idx, d := range delays {
		select {
		case <-ctx.Done():
			return fmt.Errorf("探活被取消: %w", ctx.Err())
		case <-time.After(d):
		}
		pctx, pcancel := context.WithTimeout(ctx, 3*time.Second)
		_, perr := a.runner.CombinedOutput(pctx, "systemctl", "is-active", "--quiet", service)
		pcancel()
		if perr != nil {
			// On the very first checkpoint, allow brief activating window if more checkpoints remain.
			if idx == 0 && len(delays) > 1 {
				continue
			}
			return fmt.Errorf("%s 重启后未处于稳定 active 状态 (检查点 #%d)", service, idx+1)
		}
	}
	// Final confirmation after the full stabilization window.
	fctx, fcancel := context.WithTimeout(ctx, 3*time.Second)
	defer fcancel()
	if _, err := a.runner.CombinedOutput(fctx, "systemctl", "is-active", "--quiet", service); err != nil {
		return fmt.Errorf("%s 重启后最终探活失败", service)
	}
	return nil
}

// ConfigValidationError marks an error produced inside a ModifyAndApplyServiceConfig
// mutation callback as a client validation failure (mapped to HTTP 400).
type ConfigValidationError struct {
	Err error
}

func (e *ConfigValidationError) Error() string { return e.Err.Error() }
func (e *ConfigValidationError) Unwrap() error { return e.Err }

// ApplyServiceConfig atomically applies newData to path and restarts service under cross-process flock.
// Caller must hold a.Lock() (so read-modify-write-restart-rollback is fully serialized).
func (a *RemoteConfigApplier) ApplyServiceConfig(ctx context.Context, path string, newData []byte, service string, validate ValidateFunc) error {
	return store.WithFileLock(path, func() error {
		oldData, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("读取原配置失败: %w", err)
		}
		return a.applyServiceConfigWithOldDataLocked(ctx, path, oldData, newData, service, validate)
	})
}

// ModifyAndApplyServiceConfig acquires the cross-process file lock BEFORE reading path so the
// entire read-modify-validate-backup-write-restart-rollback cycle is atomic across Go and Shell processes.
func (a *RemoteConfigApplier) ModifyAndApplyServiceConfig(
	ctx context.Context,
	path string,
	service string,
	validate ValidateFunc,
	mutate func(current []byte) ([]byte, error),
) error {
	return store.WithFileLock(path, func() error {
		oldData, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("读取原配置失败: %w", err)
		}
		newData, err := mutate(oldData)
		if err != nil {
			return err
		}
		return a.applyServiceConfigWithOldDataLocked(ctx, path, oldData, newData, service, validate)
	})
}

func (a *RemoteConfigApplier) applyServiceConfigWithOldDataLocked(ctx context.Context, path string, oldData, newData []byte, service string, validate ValidateFunc) error {

	// 1. Pre-validate on a private 0600 temporary file without touching live config.
	if validate != nil {
		tmp, err := os.CreateTemp(filepath.Dir(path), ".cfg-validate-*")
		if err != nil {
			return fmt.Errorf("创建临时校验文件失败: %w", err)
		}
		tmpPath := tmp.Name()
		_ = tmp.Chmod(0600)
		_, werr := tmp.Write(newData)
		cerr := tmp.Close()
		if werr != nil || cerr != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("写入临时配置失败: %v / %v", werr, cerr)
		}
		vctx, vcancel := context.WithTimeout(ctx, a.validateTimeout)
		verr := validate(vctx, tmpPath)
		vcancel()
		_ = os.Remove(tmpPath)
		if verr != nil {
			return fmt.Errorf("配置校验未通过: %w", verr)
		}
	}

	// 2. Atomically persist private 0600 backup and verify write succeeded.
	if err := store.AtomicWriteFile(path+".bak", oldData, 0600, false); err != nil {
		return fmt.Errorf("写入备份配置失败: %w", err)
	}

	// 3. Atomically replace live config preserving owner/safe mode (never world-readable 0644).
	if err := store.AtomicWriteFile(path, newData, 0600, true); err != nil {
		// Ensure live file matches oldData if anything unexpected occurred.
		_ = store.AtomicWriteFile(path, oldData, 0600, true)
		return fmt.Errorf("写入配置失败（已保留原配置）: %w", err)
	}

	// 4. Restart and verify; rollback atomically on failure and report any rollback errors.
	if err := a.restartAndVerify(ctx, service); err != nil {
		if wbErr := store.AtomicWriteFile(path, oldData, 0600, true); wbErr != nil {
			return fmt.Errorf("%v；且回滚写回原配置失败: %v", err, wbErr)
		}
		if rbErr := a.restartAndVerify(ctx, service); rbErr != nil {
			return fmt.Errorf("%v；且回滚后服务仍异常: %v", err, rbErr)
		}
		return fmt.Errorf("%v，已回滚到原配置", err)
	}
	return nil
}

// XrayValidateFunc returns a ValidateFunc invoking `/usr/local/bin/xray run -test -config <tmp>`.
func (a *RemoteConfigApplier) XrayValidateFunc(xrayBin string) ValidateFunc {
	if xrayBin == "" {
		xrayBin = "/usr/local/bin/xray"
	}
	return func(ctx context.Context, tmpPath string) error {
		out, err := a.runner.CombinedOutput(ctx, xrayBin, "run", "-test", "-config", tmpPath)
		if err != nil {
			return fmt.Errorf("%s", strings.TrimSpace(string(out)))
		}
		return nil
	}
}
