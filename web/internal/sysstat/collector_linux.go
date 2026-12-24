//go:build linux

package sysstat

import (
	"os"
	"runtime"
	"syscall"
	"time"
)

func newPlatformCollector() *Collector {
	return &Collector{
		isLinux:           true,
		readFileFn:        os.ReadFile,
		diskFn:            readDiskStatsLinux,
		numCPUFn:          runtime.NumCPU,
		nowFn:             time.Now,
		minSampleInterval: 200 * time.Millisecond,
	}
}

func readDiskStatsLinux(path string) (total, used uint64, percent float64) {
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil || st.Bsize <= 0 {
		return 0, 0, 0
	}
	bsize := uint64(st.Bsize)
	total = st.Blocks * bsize
	if total == 0 {
		return 0, 0, 0
	}
	free := st.Bfree * bsize
	if free > total {
		free = total
	}
	used = total - free
	percent = round1(clampPct(float64(used) / float64(total) * 100.0))
	return total, used, percent
}
