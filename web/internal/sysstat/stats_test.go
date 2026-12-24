package sysstat

import (
	"errors"
	"runtime"
	"testing"
	"time"
)

func TestProcParsers(t *testing.T) {
	// /proc/stat
	stat1 := []byte("cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 50 0 25 400 25 0 0 0 0 0\n")
	stat2 := []byte("cpu  150 0 75 825 50 0 0 0 0 0\n")
	idle1, tot1, ok1 := ParseProcStatCPU(stat1)
	idle2, tot2, ok2 := ParseProcStatCPU(stat2)
	if !ok1 || !ok2 {
		t.Fatalf("ParseProcStatCPU failed: ok1=%v ok2=%v", ok1, ok2)
	}
	// Delta total = 100, delta idle = 25 -> 75.0%
	if pct := CalcCPUPercent(idle1, tot1, idle2, tot2); pct != 75.0 {
		t.Fatalf("expected CPU 75.0%%, got %.1f%%", pct)
	}

	// /proc/meminfo with MemAvailable
	memData := []byte("MemTotal:        4000000 kB\nMemFree:          500000 kB\nMemAvailable:    1000000 kB\n")
	total, used, pct, ok := ParseProcMeminfo(memData)
	if !ok || total != 4000000*1024 || used != 3000000*1024 || pct != 75.0 {
		t.Fatalf("ParseProcMeminfo unexpected: total=%d used=%d pct=%.1f ok=%v", total, used, pct, ok)
	}

	// /proc/meminfo fallback without MemAvailable
	memLegacy := []byte("MemTotal: 1000 kB\nMemFree: 200 kB\nBuffers: 100 kB\nCached: 300 kB\n")
	totalL, usedL, pctL, okL := ParseProcMeminfo(memLegacy)
	if !okL || totalL != 1000*1024 || usedL != 400*1024 || pctL != 40.0 {
		t.Fatalf("legacy ParseProcMeminfo unexpected: total=%d used=%d pct=%.1f ok=%v", totalL, usedL, pctL, okL)
	}

	// /proc/uptime & /proc/loadavg
	if up, ok := ParseProcUptime([]byte("123456.78 987654.32\n")); !ok || up != 123456 {
		t.Fatalf("ParseProcUptime: up=%d ok=%v", up, ok)
	}
	if l1, ok := ParseProcLoadavg([]byte("0.42 0.35 0.28 1/123 4567\n")); !ok || l1 != 0.42 {
		t.Fatalf("ParseProcLoadavg: l1=%.2f ok=%v", l1, ok)
	}

	// /proc/net/dev (ignores lo, docker0, veth*)
	netDev := []byte(`Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 9999999   100    0    0    0     0          0         0  9999999   100    0    0    0     0       0          0
docker0: 888888   100    0    0    0     0          0         0   888888   100    0    0    0     0       0          0
veth12a: 777777   100    0    0    0     0          0         0   777777   100    0    0    0     0       0          0
  eth0: 1000000    10    0    0    0     0          0         0  2000000    20    0    0    0     0       0          0
  ens3:  500000    10    0    0    0     0          0         0   250000    20    0    0    0     0       0          0
`)
	rx, tx, ok := ParseProcNetDev(netDev)
	if !ok || rx != 1500000 || tx != 2250000 {
		t.Fatalf("ParseProcNetDev: rx=%d tx=%d ok=%v", rx, tx, ok)
	}

	// Counter wrap / reset returns 0 rate instead of underflow.
	rxR, txR := CalcNetRate(1000, 2000, 500, 1000, 2*time.Second)
	if rxR != 0 || txR != 0 {
		t.Fatalf("expected 0 rate on counter reset, got rx=%d tx=%d", rxR, txR)
	}

	// /etc/os-release
	osRel := []byte("NAME=\"Debian GNU/Linux\"\nPRETTY_NAME=\"Debian GNU/Linux 12 (bookworm)\"\n")
	if got := ParseOSRelease(osRel); got != "Debian GNU/Linux 12 (bookworm)" {
		t.Fatalf("ParseOSRelease: got %q", got)
	}
}

func TestCollectorLinuxMockAndNonLinuxDegradation(t *testing.T) {
	// 1. Simulated Linux collector with advancing mock clock & proc files.
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	files := map[string][]byte{
		"/proc/stat":     []byte("cpu  100 0 100 800 0 0 0 0\n"),
		"/proc/meminfo":  []byte("MemTotal: 2000000 kB\nMemAvailable: 500000 kB\n"),
		"/proc/uptime":   []byte("3600.5 7200.0\n"),
		"/proc/loadavg":  []byte("1.25 1.10 0.90 2/100 500\n"),
		"/proc/net/dev":  []byte("h1\nh2\n  eth0: 10000 1 0 0 0 0 0 0 20000 1 0 0 0 0 0 0\n"),
		"/etc/os-release": []byte("PRETTY_NAME=\"Ubuntu 24.04 LTS\"\n"),
	}
	c := &Collector{
		isLinux: true,
		readFileFn: func(p string) ([]byte, error) {
			if d, ok := files[p]; ok {
				return d, nil
			}
			return nil, errors.New("not found")
		},
		diskFn:            func(string) (uint64, uint64, float64) { return 100000, 40000, 40.0 },
		numCPUFn:          func() int { return 4 },
		nowFn:             func() time.Time { return now },
		minSampleInterval: 200 * time.Millisecond,
	}
	c.Warmup()

	// Advance 2 seconds, CPU busy 50/100 = 50%, net +4000 rx (+2000 B/s), +6000 tx (+3000 B/s).
	now = now.Add(2 * time.Second)
	files["/proc/stat"] = []byte("cpu  130 0 120 850 0 0 0 0\n")
	files["/proc/net/dev"] = []byte("h1\nh2\n  eth0: 14000 1 0 0 0 0 0 0 26000 1 0 0 0 0 0 0\n")

	st := c.Collect()
	if st.CPUPercent != 50.0 {
		t.Errorf("CPUPercent = %.1f, want 50.0", st.CPUPercent)
	}
	if st.MemPercent != 75.0 || st.MemTotal != 2000000*1024 || st.MemUsed != 1500000*1024 {
		t.Errorf("unexpected Mem: %+v", st)
	}
	if st.DiskPercent != 40.0 || st.DiskTotal != 100000 || st.DiskUsed != 40000 {
		t.Errorf("unexpected Disk: %+v", st)
	}
	if st.UptimeSeconds != 3600 || st.Load1 != 1.25 || st.NumCPU != 4 {
		t.Errorf("unexpected Uptime/Load/CPU: %+v", st)
	}
	if st.RxBytesPerSec != 2000 || st.TxBytesPerSec != 3000 {
		t.Errorf("unexpected NetRate: rx=%d tx=%d", st.RxBytesPerSec, st.TxBytesPerSec)
	}
	if st.OS != "Ubuntu 24.04 LTS" {
		t.Errorf("OS = %q, want Ubuntu 24.04 LTS", st.OS)
	}

	// 2. Non-Linux degradation returns zero numeric values and does not panic/error.
	nonLinux := &Collector{isLinux: false, nowFn: time.Now}
	zero := nonLinux.Collect()
	if zero.CPUPercent != 0 || zero.MemPercent != 0 || zero.MemTotal != 0 || zero.DiskPercent != 0 ||
		zero.UptimeSeconds != 0 || zero.RxBytesPerSec != 0 || zero.TxBytesPerSec != 0 ||
		zero.NumCPU != 0 || zero.Load1 != 0 {
		t.Fatalf("non-Linux stats must be all zeros, got %+v", zero)
	}
	if zero.OS != runtime.GOOS+"/"+runtime.GOARCH {
		t.Fatalf("unexpected non-Linux OS: %q", zero.OS)
	}
}
