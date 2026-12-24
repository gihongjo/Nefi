package ebpf

import (
	"errors"
	"fmt"
	"log"
	"os"
	"runtime"
	"strings"
	"syscall"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/features"
)

func logKernelCapabilities() {
	release, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		release = []byte("unknown")
	}
	// Diagnostic only: the actual map/program load decides compatibility.
	log.Printf("[BPF] kernel=%s arch=%s ringbuf=%s tracepoint=%s",
		strings.TrimSpace(string(release)), runtime.GOARCH,
		probeStatus(features.HaveMapType(ciliumebpf.RingBuf)),
		probeStatus(features.HaveProgramType(ciliumebpf.TracePoint)))
}

func probeStatus(err error) string {
	switch {
	case err == nil:
		return "supported"
	case errors.Is(err, ciliumebpf.ErrNotSupported):
		return "unsupported"
	case errors.Is(err, syscall.EPERM), errors.Is(err, syscall.EACCES):
		// EACCES can also indicate an invalid tracepoint context.
		return "denied"
	default:
		return "unknown"
	}
}

func loadError(probe string, err error) error {
	stage := "load"
	var verifier *ciliumebpf.VerifierError
	if errors.As(err, &verifier) {
		stage = "verifier"
	}
	return fmt.Errorf("BPF probe=%s stage=%s: %w", probe, stage, err)
}

// On success the verifier already checked every helper. Only pay for
// separate probes when diagnosing a failed main collection load.
func logTracepointHelpers() {
	for _, helper := range []asm.BuiltinFunc{
		asm.FnGetCurrentCgroupId, asm.FnProbeReadUser, asm.FnRingbufReserve, asm.FnRingbufSubmit,
	} {
		log.Printf("[BPF] tracepoint helper=%s status=%s", helper,
			probeStatus(features.HaveProgramHelper(ciliumebpf.TracePoint, helper)))
	}
}
