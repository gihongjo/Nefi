package ebpf

import (
	"errors"
	"io"
	"slices"
	"strings"
	"testing"

	ciliumebpf "github.com/cilium/ebpf"
	"github.com/cilium/ebpf/btf"
)

func TestUDPPeerLayout(t *testing.T) {
	word := &btf.Int{Size: 4}
	output := &btf.Pointer{Target: word}
	for _, tc := range []struct {
		args []btf.Type
		want int
	}{
		{[]btf.Type{word}, 4},
		{[]btf.Type{word, output}, 5},
		{[]btf.Type{word, word, output}, 6},
		{[]btf.Type{word, word}, 0},
		{[]btf.Type{word, &btf.Pointer{Target: &btf.Int{Size: 8}}}, 0},
		{[]btf.Type{output}, 0},
	} {
		p := &btf.FuncProto{Params: []btf.FuncParam{
			{Type: &btf.Pointer{Target: &btf.Struct{Name: "sock"}}},
			{Type: &btf.Pointer{Target: &btf.Struct{Name: "msghdr"}}},
			{Type: &btf.Int{Size: 8}},
		}}
		for _, typ := range tc.args {
			p.Params = append(p.Params, btf.FuncParam{Type: typ})
		}
		if got := udpPeerLayout(&btf.Func{Type: p}); got != tc.want {
			t.Fatalf("selected layout %d, want %d", got, tc.want)
		}
	}
}

// Run against both committed objects in unprivileged CI. The fixed and
// dynamic layouts must each select exactly one write path and account for
// every other hook in the object.
func TestCaptureCompatibilityMatrix(t *testing.T) {
	for _, arch := range []string{"x86", "arm64"} {
		spec, err := ciliumebpf.LoadCollectionSpec("nefitrace_" + arch + "_bpfel.o")
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct{ format, unused string }{
			{"field:const char * buf;", "raw_syscalls/sys_enter"},
			{"field:__data_loc char[] buf;", "syscalls/sys_enter_write"},
		} {
			t.Run(arch+"/"+tc.unused+"_unused", func(t *testing.T) {
				hooks := map[string]bool{tc.unused: true}
				for _, group := range captureGroups(writeHook([]byte(tc.format))) {
					for _, hook := range group.hooks {
						if hooks[hook] {
							t.Fatalf("duplicate or unused hook selected: %s", hook)
						}
						hooks[hook] = true
					}
				}
				if len(hooks) != 25 { // 24 active links + unused write variant
					t.Fatalf("unexpected tracepoint coverage: %d", len(hooks))
				}
				for hook := range hooks {
					if shared := sharedHook(hook); shared != "" {
						if !hooks[shared] {
							t.Fatalf("missing shared program for %s", hook)
						}
						delete(hooks, hook)
					}
				}
				tracing := slices.Clone(tcpPrograms[:])
				for _, f := range udpFamilies {
					for n := 4; n <= 6; n++ {
						tracing = append(tracing, f.group(n).hooks...)
					}
				}
				for _, name := range tracing {
					if p := spec.Programs[name]; p == nil || p.Type != ciliumebpf.Tracing {
						t.Fatalf("missing tracing hook %s", name)
					}
				}
				for _, p := range spec.Programs {
					if slices.Contains(tracing, p.Name) {
						continue
					}
					hook := strings.TrimPrefix(p.SectionName, "tracepoint/")
					if !hooks[hook] || p.Type != ciliumebpf.TracePoint {
						t.Fatalf("unexpected program %s", p.SectionName)
					}
					delete(hooks, hook)
				}
				if len(hooks) != 0 {
					t.Fatalf("missing hooks: %v", hooks)
				}
			})
		}
	}
}

type testClose func() error

func (c testClose) Close() error { return c() }

func TestCaptureGroupRollback(t *testing.T) {
	for _, write := range []string{"syscalls/sys_enter_write", "raw_syscalls/sys_enter"} {
		groups := append(captureGroups(write), captureGroup{"tcp", tcpPrograms[:]})
		for _, f := range udpFamilies {
			groups = append(groups, f.group(5))
		}
		for _, group := range groups {
			for _, fail := range group.hooks {
				t.Run(write+"/"+fail, func(t *testing.T) {
					var l Loader
					var active int
					// Simulate previous groups still tracing.
					l.links = append(l.links, testClose(func() error { t.Fatal("closed unrelated link"); return nil }))
					err := l.attachGroup(group, func(hook string) (io.Closer, error) {
						if hook == fail {
							return nil, errors.New("missing tracepoint")
						}
						active++
						return testClose(func() error { active--; return nil }), nil
					})
					if active != 0 || len(l.links) != 1 {
						t.Fatal("partial group still active")
					}
					switch group.name {
					case "readv/writev", "sendmsg/recvmsg", "sendto/recvfrom", "udp4", "udp6":
						if err != nil || !slices.Equal(l.UnavailableGroups(), []string{group.name}) {
							t.Fatalf("incorrect degradation: %v %v", l.UnavailableGroups(), err)
						}
					default:
						if err == nil || !strings.Contains(err.Error(), fail) {
							t.Fatalf("required hook failure not reported: %v", err)
						}
					}
				})
			}
		}
	}
}

func TestFailedDetachStopsCapture(t *testing.T) {
	var l Loader
	failed := errors.New("detach failed")
	err := l.attachGroup(captureGroup{"readv/writev", []string{"enter", "exit"}}, func(hook string) (io.Closer, error) {
		if hook == "enter" {
			return testClose(func() error { return failed }), nil
		}
		return nil, errors.New("attach failed")
	})
	if !errors.Is(err, failed) {
		t.Fatalf("unsafe partial group: %v", err)
	}
}
