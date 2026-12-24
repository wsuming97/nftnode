package sysstat

import (
	"math"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// NftablesStatus reports nftables service state inside /api/system/stats.
type NftablesStatus struct {
	Status  string `json:"status"`
	Running bool   `json:"running"`
}

// SystemStats is the JSON payload returned by GET /api/system/stats.
type SystemStats struct {
	CPUPercent    float64        `json:"cpu_percent"`
	MemPercent    float64        `json:"mem_percent"`
	MemTotal      uint64         `json:"mem_total"`
	MemUsed       uint64         `json:"mem_used"`
	DiskPercent   float64        `json:"disk_percent"`
	DiskTotal     uint64         `json:"disk_total"`
	DiskUsed      uint64         `json:"disk_used"`
	UptimeSeconds uint64         `json:"uptime_seconds"`
	RxBytesPerSec uint64         `json:"rx_bytes_per_sec"`
	TxBytesPerSec uint64         `json:"tx_bytes_per_sec"`
	NumCPU        int            `json:"num_cpu"`
	Load1         float64        `json:"load1"`
	Version       string         `json:"version"`
	OS            string         `json:"os"`
	Nftables      NftablesStatus `json:"nftables"`
}

// Collector reads host metrics from Linux /proc and statfs, gracefully degrading
// to zero numeric values on non-Linux operating systems.
type Collector struct {
	mu                sync.Mutex
	isLinux           bool
	readFileFn        func(string) ([]byte, error)
	diskFn            func(string) (uint64, uint64, float64)
	numCPUFn          func() int
	nowFn             func() time.Time
	minSampleInterval time.Duration

	prevCPUValid bool
	prevCPUIdle  uint64
	prevCPUTotal uint64
	lastCPUPct   float64

	prevNetValid bool
	prevRxBytes  uint64
	prevTxBytes  uint64
	prevNetTime  time.Time
	lastRxRate   uint64
	lastTxRate   uint64
}

func NewCollector() *Collector {
	c := newPlatformCollector()
	c.Warmup()
	return c
}

// Warmup captures initial CPU and network baselines on Linux so the first HTTP request
// immediately has a valid delta reference.
func (c *Collector) Warmup() {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.isLinux || c.readFileFn == nil {
		return
	}
	if data, err := c.readFileFn("/proc/stat"); err == nil {
		if idle, total, ok := ParseProcStatCPU(data); ok {
			c.prevCPUValid = true
			c.prevCPUIdle = idle
			c.prevCPUTotal = total
		}
	}
	if data, err := c.readFileFn("/proc/net/dev"); err == nil {
		if rx, tx, ok := ParseProcNetDev(data); ok {
			c.prevNetValid = true
			c.prevRxBytes = rx
			c.prevTxBytes = tx
			c.prevNetTime = c.nowFn()
		}
	}
}

// Collect returns a snapshot of local system stats (without Version/Nftables, filled by caller).
func (c *Collector) Collect() SystemStats {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.isLinux {
		return SystemStats{
			OS: runtime.GOOS + "/" + runtime.GOARCH,
		}
	}

	now := c.nowFn()
	var st SystemStats
	if c.numCPUFn != nil {
		st.NumCPU = c.numCPUFn()
	}

	// OS description
	st.OS = runtime.GOOS + "/" + runtime.GOARCH
	if data, err := c.readFileFn("/etc/os-release"); err == nil {
		if name := ParseOSRelease(data); name != "" {
			st.OS = name
		}
	}

	// CPU percentage (delta between samples)
	if data, err := c.readFileFn("/proc/stat"); err == nil {
		if idle, total, ok := ParseProcStatCPU(data); ok {
			if c.prevCPUValid && total > c.prevCPUTotal {
				c.lastCPUPct = CalcCPUPercent(c.prevCPUIdle, c.prevCPUTotal, idle, total)
				c.prevCPUIdle = idle
				c.prevCPUTotal = total
			} else if !c.prevCPUValid {
				c.prevCPUValid = true
				c.prevCPUIdle = idle
				c.prevCPUTotal = total
			}
		}
	}
	st.CPUPercent = c.lastCPUPct

	// Memory
	if data, err := c.readFileFn("/proc/meminfo"); err == nil {
		if total, used, pct, ok := ParseProcMeminfo(data); ok {
			st.MemTotal = total
			st.MemUsed = used
			st.MemPercent = pct
		}
	}

	// Disk (root filesystem)
	if c.diskFn != nil {
		st.DiskTotal, st.DiskUsed, st.DiskPercent = c.diskFn("/")
	}

	// Uptime
	if data, err := c.readFileFn("/proc/uptime"); err == nil {
		if up, ok := ParseProcUptime(data); ok {
			st.UptimeSeconds = up
		}
	}

	// Load average (1 min)
	if data, err := c.readFileFn("/proc/loadavg"); err == nil {
		if l1, ok := ParseProcLoadavg(data); ok {
			st.Load1 = l1
		}
	}

	// Network RX/TX rates (bytes/sec)
	if data, err := c.readFileFn("/proc/net/dev"); err == nil {
		if rx, tx, ok := ParseProcNetDev(data); ok {
			if c.prevNetValid {
				dt := now.Sub(c.prevNetTime)
				if dt >= c.minSampleInterval {
					c.lastRxRate, c.lastTxRate = CalcNetRate(c.prevRxBytes, c.prevTxBytes, rx, tx, dt)
					c.prevRxBytes = rx
					c.prevTxBytes = tx
					c.prevNetTime = now
				}
			} else {
				c.prevNetValid = true
				c.prevRxBytes = rx
				c.prevTxBytes = tx
				c.prevNetTime = now
			}
		}
	}
	st.RxBytesPerSec = c.lastRxRate
	st.TxBytesPerSec = c.lastTxRate

	return st
}

// ParseProcStatCPU parses the aggregate "cpu " line from /proc/stat.
func ParseProcStatCPU(data []byte) (idle, total uint64, ok bool) {
	for _, line := range strings.Split(string(data), "\n") {
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return 0, 0, false
		}
		// Standard fields after "cpu": user, nice, system, idle, iowait, irq, softirq, steal.
		// guest & guest_nice (indices 9,10) are already included in user/nice by the kernel.
		limit := len(fields)
		if limit > 9 {
			limit = 9
		}
		var vals [8]uint64
		for i := 1; i < limit; i++ {
			v, err := strconv.ParseUint(fields[i], 10, 64)
			if err != nil {
				return 0, 0, false
			}
			vals[i-1] = v
			total += v
		}
		idle = vals[3] + vals[4] // idle + iowait
		return idle, total, true
	}
	return 0, 0, false
}

// CalcCPUPercent computes rounded CPU busy percentage from two /proc/stat snapshots.
func CalcCPUPercent(prevIdle, prevTotal, curIdle, curTotal uint64) float64 {
	if curTotal <= prevTotal {
		return 0
	}
	dTotal := curTotal - prevTotal
	var dIdle uint64
	if curIdle >= prevIdle {
		dIdle = curIdle - prevIdle
	}
	if dIdle >= dTotal {
		return 0
	}
	pct := float64(dTotal-dIdle) / float64(dTotal) * 100.0
	return round1(clampPct(pct))
}

// ParseProcMeminfo extracts total bytes, used bytes, and usage percentage from /proc/meminfo.
func ParseProcMeminfo(data []byte) (totalBytes, usedBytes uint64, percent float64, ok bool) {
	var memTotal, memAvail, memFree, buffers, cached uint64
	var hasTotal, hasAvail bool

	for _, line := range strings.Split(string(data), "\n") {
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		key := strings.TrimSpace(line[:colon])
		fields := strings.Fields(line[colon+1:])
		if len(fields) == 0 {
			continue
		}
		valKB, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			continue
		}
		switch key {
		case "MemTotal":
			memTotal = valKB * 1024
			hasTotal = true
		case "MemAvailable":
			memAvail = valKB * 1024
			hasAvail = true
		case "MemFree":
			memFree = valKB * 1024
		case "Buffers":
			buffers = valKB * 1024
		case "Cached":
			cached = valKB * 1024
		}
	}
	if !hasTotal || memTotal == 0 {
		return 0, 0, 0, false
	}

	avail := memAvail
	if !hasAvail {
		avail = memFree + buffers + cached
	}
	if avail > memTotal {
		avail = memTotal
	}
	used := memTotal - avail
	pct := float64(used) / float64(memTotal) * 100.0
	return memTotal, used, round1(clampPct(pct)), true
}

// ParseProcUptime parses whole uptime seconds from /proc/uptime.
func ParseProcUptime(data []byte) (uint64, bool) {
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, false
	}
	secs, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(secs) || math.IsInf(secs, 0) || secs < 0 {
		return 0, false
	}
	return uint64(secs), true
}

// ParseProcLoadavg parses the 1-minute load average from /proc/loadavg.
func ParseProcLoadavg(data []byte) (float64, bool) {
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, false
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0, false
	}
	return math.Round(v*100) / 100, true
}

func isIgnoredNetIface(name string) bool {
	if name == "" || name == "lo" {
		return true
	}
	for _, prefix := range []string{"veth", "docker", "br-", "virbr"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// ParseProcNetDev sums RX and TX bytes across non-loopback, non-container-bridge interfaces.
func ParseProcNetDev(data []byte) (rxBytes, txBytes uint64, ok bool) {
	lines := strings.Split(string(data), "\n")
	if len(lines) < 3 {
		return 0, 0, false
	}
	parsedAny := false
	for _, line := range lines[2:] {
		colon := strings.IndexByte(line, ':')
		if colon < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:colon])
		if isIgnoredNetIface(iface) {
			continue
		}
		fields := strings.Fields(line[colon+1:])
		if len(fields) < 9 {
			continue
		}
		rx, err1 := strconv.ParseUint(fields[0], 10, 64)
		tx, err2 := strconv.ParseUint(fields[8], 10, 64)
		if err1 != nil || err2 != nil {
			continue
		}
		rxBytes += rx
		txBytes += tx
		parsedAny = true
	}
	return rxBytes, txBytes, parsedAny
}

// CalcNetRate computes bytes/sec safely, returning 0 on non-positive duration or counter wrap.
func CalcNetRate(prevRx, prevTx, curRx, curTx uint64, dt time.Duration) (rxRate, txRate uint64) {
	secs := dt.Seconds()
	if secs <= 0 {
		return 0, 0
	}
	if curRx >= prevRx {
		rxRate = uint64(float64(curRx-prevRx) / secs)
	}
	if curTx >= prevTx {
		txRate = uint64(float64(curTx-prevTx) / secs)
	}
	return rxRate, txRate
}

// ParseOSRelease extracts PRETTY_NAME (or NAME) from /etc/os-release.
func ParseOSRelease(data []byte) string {
	var fallback string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"'`)
		}
		if strings.HasPrefix(line, "NAME=") {
			fallback = strings.Trim(strings.TrimPrefix(line, "NAME="), `"'`)
		}
	}
	return fallback
}

func clampPct(v float64) float64 {
	if math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}

func round1(v float64) float64 {
	return math.Round(v*10) / 10
}
