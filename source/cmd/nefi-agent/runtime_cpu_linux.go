package main

import (
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// Go 1.25 rounds a fractional cgroup quota up to at least two Ps. On
// small quotas the reader and sender can exhaust the period together.
// The dedicated body reader, however, benefits from running in parallel.
func configureCaptureProcs(bodyEnabled bool) {
	if bodyEnabled || runtime.GOMAXPROCS(0) != 2 || os.Getenv("GOMAXPROCS") != "" ||
		strings.Contains(os.Getenv("GODEBUG"), "containermaxprocs=0") {
		return
	}
	stat := cpuStatPath()
	if stat == "" {
		return
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(stat), "cpu.max"))
	if err != nil || !smallCPUQuota(string(data)) {
		return
	}
	runtime.GOMAXPROCS(1)
	log.Print("[cpu] primary ring only, CPU quota <= 500m: GOMAXPROCS=1")
}

func smallCPUQuota(cpuMax string) bool {
	fields := strings.Fields(cpuMax)
	if len(fields) != 2 {
		return false
	}
	quota, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil || quota == 0 {
		return false
	}
	period, err := strconv.ParseUint(fields[1], 10, 64)
	return err == nil && quota <= period/2
}
