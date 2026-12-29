package main

import (
	"fmt"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
)

type counts struct {
	Send uint64 `json:"send_entries"`
	Recv uint64 `json:"recv_entries"`
}

type scope struct {
	Device uint64
	Inode  uint64
	TGID   uint32
}

// Keep ctx in R6 and the namespace-local TID at fp-8.
func scoped(s scope) asm.Instructions {
	return asm.Instructions{
		asm.Mov.Reg(asm.R6, asm.R1),
		asm.LoadImm(asm.R1, int64(s.Device), asm.DWord),
		asm.LoadImm(asm.R2, int64(s.Inode), asm.DWord),
		asm.Mov.Reg(asm.R3, asm.RFP),
		asm.Add.Imm(asm.R3, -8),
		asm.Mov.Imm(asm.R4, 8),
		asm.FnGetNsCurrentPidTgid.Call(),
		asm.JNE.Imm(asm.R0, 0, "exit"),
		asm.LoadMem(asm.R0, asm.RFP, -4, asm.Word),
		asm.JNE.Imm(asm.R0, int32(s.TGID), "exit"),
	}
}

// No payload, kernel pointer, FD, or endpoint is copied into a BPF map.
func cookieProgram(target string, direction int, s scope, mapFD int) *ebpf.ProgramSpec {
	return &ebpf.ProgramSpec{
		Name: "nefi_cookie", Type: ebpf.Tracing, AttachType: ebpf.AttachTraceFEntry,
		AttachTo: target, License: "GPL",
		Instructions: append(scoped(s),
			// BTF function argument 0 is the socket actually used by this I/O.
			asm.LoadMem(asm.R1, asm.R6, 0, asm.DWord),
			asm.FnGetSocketCookie.Call(),
			asm.StoreMem(asm.RFP, -16, asm.R0, asm.DWord),
			asm.LoadMapPtr(asm.R1, mapFD),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -16),
			asm.FnMapLookupElem.Call(),
			asm.JNE.Imm(asm.R0, 0, "count"),
			asm.StoreImm(asm.RFP, -32, 0, asm.DWord),
			asm.StoreImm(asm.RFP, -24, 0, asm.DWord),
			asm.LoadMapPtr(asm.R1, mapFD),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -16),
			asm.Mov.Reg(asm.R3, asm.RFP),
			asm.Add.Imm(asm.R3, -32),
			asm.Mov.Imm(asm.R4, 1), // BPF_NOEXIST: never reset concurrent counts.
			asm.FnMapUpdateElem.Call(),
			asm.LoadMapPtr(asm.R1, mapFD),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -16),
			asm.FnMapLookupElem.Call(),
			asm.JNE.Imm(asm.R0, 0, "count"),
			// Cookie 0 is reserved for missing identity or map admission failure.
			asm.StoreImm(asm.RFP, -16, 0, asm.DWord),
			asm.LoadMapPtr(asm.R1, mapFD),
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -16),
			asm.FnMapLookupElem.Call(),
			asm.JEq.Imm(asm.R0, 0, "exit"),
			asm.Add.Imm(asm.R0, int32(direction*8)).WithSymbol("count"),
			asm.Mov.Imm(asm.R1, 1),
			asm.StoreXAdd(asm.R0, asm.R1, asm.DWord),
			asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
			asm.Return(),
		),
	}
}

func compareCounts(actual, expected map[uint64]counts) error {
	if len(actual) != len(expected) {
		return fmt.Errorf("socket count: got %v want %v", actual, expected)
	}
	for cookie, want := range expected {
		if got, exists := actual[cookie]; !exists || got != want {
			return fmt.Errorf("cookie %d: got %+v (exists %t), want %+v", cookie, got, exists, want)
		}
	}
	return nil
}
