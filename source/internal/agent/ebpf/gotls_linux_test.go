package ebpf

import (
	"debug/elf"
	"slices"
	"testing"
)

func TestGoTLSReturnsOnlyAtInstructionBoundaries(t *testing.T) {
	for _, tc := range []struct {
		name string
		arch elf.Machine
		code []byte
		want []uint64
	}{
		{"amd64 operands", elf.EM_X86_64, []byte{0x48, 0x89, 0xc3, 0xc3, 0xb8, 0xc3, 0, 0, 0, 0xc3}, []uint64{103, 109}},
		{"amd64 no return", elf.EM_X86_64, []byte{0x48, 0x89, 0xc3}, nil},
		{"amd64 incomplete", elf.EM_X86_64, []byte{0xc3, 0xe8, 0xc3}, nil},
		{"arm64", elf.EM_AARCH64, []byte{0x1f, 0x20, 3, 0xd5, 0xc0, 3, 0x5f, 0xd6}, []uint64{104}},
		{"arm64 incomplete", elf.EM_AARCH64, []byte{0xc0, 3, 0x5f, 0xd6, 0}, nil},
		{"unsupported", elf.EM_386, []byte{0xc3}, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := returnOffsets(tc.code, 100, tc.arch)
			if (err != nil) != (tc.want == nil) || !slices.Equal(got, tc.want) {
				t.Fatalf("offsets=%v err=%v", got, err)
			}
		})
	}
}
