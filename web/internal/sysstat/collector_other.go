//go:build !linux

package sysstat

import "time"

func newPlatformCollector() *Collector {
	return &Collector{
		isLinux:           false,
		nowFn:             time.Now,
		minSampleInterval: 200 * time.Millisecond,
	}
}
