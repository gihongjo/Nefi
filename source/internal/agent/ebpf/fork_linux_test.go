package ebpf

import (
	"fmt"
	"strings"
	"testing"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
)

func TestForkRelocations(t *testing.T) {
	for _, layout := range []struct {
		name          string
		parent, child int16
	}{
		{"fixed_comm", 24, 44},
		{"data_loc_comm", 12, 20},
		{"different_padding", 16, 36},
	} {
		t.Run(layout.name, func(t *testing.T) {
			format := fmt.Sprintf(`field:pid_t parent_pid; offset:%d; size:4; signed:1;
				field:pid_t child_pid; offset:%d; size:4; signed:1;`, layout.parent, layout.child)
			target, err := forkTypesFromFormat([]byte(format))
			if err != nil {
				t.Fatal(err)
			}
			checkForkRelocations(t, target, layout.parent, layout.child)
		})
	}
}

// Exercise the committed objects, including the non-native architecture,
// without loading BPF programs or requiring a particular host kernel.
func checkForkRelocations(t *testing.T, target *btf.Spec, parent, child int16) {
	for _, arch := range []string{"x86", "arm64"} {
		for _, probe := range []string{"nefi", "ssl"} {
			file := probe + "trace_" + arch + "_bpfel.o"
			t.Run(file, func(t *testing.T) {
				spec, err := ciliumebpf.LoadCollectionSpec(file)
				if err != nil {
					t.Fatal(err)
				}
				name := "tp_sched_process_fork"
				if probe == "ssl" {
					name += "_ssl"
				}
				prog := spec.Programs[name]
				if prog == nil {
					t.Fatalf("missing %s", name)
				}
				var relos []*btf.CORERelocation
				var loads []*asm.Instruction
				for i := range prog.Instructions {
					ins := &prog.Instructions[i]
					if r := btf.CORERelocationMetadata(ins); r != nil {
						relos = append(relos, r)
						loads = append(loads, ins)
					}
				}
				fixups, err := btf.CORERelocate(relos, []*btf.Spec{target}, spec.ByteOrder, spec.Types.TypeID)
				if err != nil {
					t.Fatal(err)
				}
				// The local CO-RE projection contains just two consecutive ints.
				want := map[int16]int16{0: parent, 4: child}
				for i, ins := range loads {
					local := ins.Offset
					if err := fixups[i].Apply(ins); err != nil {
						t.Fatal(err)
					}
					if ins.OpCode != asm.LoadMemOp(asm.Word) || ins.Offset != want[local] {
						t.Fatalf("PID at local offset %d: got %v, want 32-bit load at %d", local, ins, want[local])
					}
					delete(want, local)
				}
				if len(want) != 0 {
					t.Fatalf("missing PID relocations: %v", want)
				}
			})
		}
	}
}

func TestForkFormatRejectsInvalidLayout(t *testing.T) {
	const format = "field:pid_t parent_pid; offset:12; size:4; signed:1;\nfield:pid_t child_pid; offset:20; size:4; signed:1;"
	for _, change := range [][2]string{
		{"child_pid", "other_pid"}, {"child_pid", "parent_pid"}, {"size:4", "size:8"},
		{"signed:1", "signed:0"}, {"20", "12"}, {"20", "21"}, {"20", "32768"}, {"12", "4"},
	} {
		bad := strings.Replace(format, change[0], change[1], 1)
		if _, err := forkTypesFromFormat([]byte(bad)); err == nil {
			t.Errorf("accepted invalid format: %s", bad)
		}
	}
}
