package ebpf

import (
	"debug/elf"
	"errors"
	"fmt"

	"golang.org/x/arch/x86/x86asm"
)

// A Go uretprobe can corrupt a moving goroutine stack. Place ordinary
// uprobes on verified RETs only. Never resynchronize after a decode error.
func returnOffsets(code []byte, base uint64, arch elf.Machine) ([]uint64, error) {
	var offsets []uint64
	switch arch {
	case elf.EM_X86_64:
		for i := 0; i < len(code); {
			inst, err := x86asm.Decode(code[i:], 64)
			if err != nil || inst.Op == 0 || inst.Len < 1 || inst.Len > len(code)-i {
				return nil, fmt.Errorf("invalid amd64 instruction at +%d", i)
			}
			if inst.Op == x86asm.RET {
				offsets = append(offsets, base+uint64(i))
			}
			i += inst.Len
		}
	case elf.EM_AARCH64:
		if base%4 != 0 || len(code)%4 != 0 {
			return nil, errors.New("misaligned arm64 function")
		}
		for i := 0; i < len(code); i += 4 {
			if string(code[i:i+4]) == "\xc0\x03\x5f\xd6" {
				offsets = append(offsets, base+uint64(i))
			}
		}
	default:
		return nil, fmt.Errorf("unsupported architecture: %v", arch)
	}
	if len(offsets) == 0 || len(offsets) > 64 {
		return nil, fmt.Errorf("unexpected number of RET instructions: %d", len(offsets))
	}
	return offsets, nil
}
