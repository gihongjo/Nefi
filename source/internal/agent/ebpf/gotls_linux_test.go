package ebpf

import (
	"context"
	"debug/elf"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"
	"github.com/gihongjo/nefi/internal/agent/stream"
	"github.com/gihongjo/nefi/internal/model"
)

func liveGoTLS(t *testing.T, l *Loader, ssl *SSLLoader, paths string) {
	for _, path := range strings.Fields(paths) {
		if err := ssl.AttachGoTLS(path); err != nil {
			t.Fatal(err)
		}
		liveTLSClient(t, l, ssl, path, "1")
	}
}

// Exercise two fresh connections per client. Only allow the child after
// start, before it can open the first socket. Drain even the denied run.
func liveTLSClient(t *testing.T, l *Loader, ssl *SSLLoader, path, start string) {
	t.Helper()
	if err := l.ReplaceAllowedPIDs(nil); err != nil {
		t.Fatal(err)
	}
	if err := ssl.ReplaceAllowedPIDs(nil); err != nil {
		t.Fatal(err)
	}
	for _, allow := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, path)
		in, err := cmd.StdinPipe()
		if err != nil {
			t.Fatal(err)
		}
		if err = cmd.Start(); err != nil {
			t.Fatal(err)
		}
		pid := uint32(cmd.Process.Pid)
		if allow {
			if err = ssl.ReplaceAllowedPIDs([]uint32{pid}); err != nil {
				t.Fatal(err)
			}
		}
		if _, err = in.Write([]byte(start)); err != nil {
			t.Fatal(err)
		}
		in.Close()
		if err = cmd.Wait(); err != nil {
			t.Fatal(err)
		}
		if err = l.reader.Flush(); err != nil {
			t.Fatal(err)
		}
		l.reader.SetDeadline(time.Now().Add(3 * time.Second))
		var tracker stream.Tracker
		var previous uint64
		var rec EventRecord
		count := 0
		for {
			err = l.ReadInto(&rec)
			if errors.Is(err, ringbuf.ErrFlushed) {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			ev := &rec.Event
			if !allow || ev.PID != pid || ev.FD <= 2 || rec.TLS.Binding == 0 || rec.TLS.Ordinal != uint64(1+count%2) ||
				(rec.TLS.Binding != previous) != (count%2 == 0) || int(ev.Direction) != count%2 {
				t.Fatalf("%s: invalid caller, binding or ordinal at call %d", path, count)
			}
			previous = rec.TLS.Binding
			p, r := tracker.FeedTLS(ev, rec.TLS)
			if p != model.ProtoHTTP || r.First.Complete != (count%2 == 1) || r.First.Complete && (r.First.Code != 204 || r.First.Operation != "GET") {
				t.Fatalf("%s: wrong TLS result at call %d", path, count)
			}
			count++
		}
		if allow && count != 4 {
			t.Fatalf("%s: expected four successful TLS calls, got %d", path, count)
		}
		if err = ssl.ReplaceAllowedPIDs(nil); err != nil {
			t.Fatal(err)
		}
	}
}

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

func TestGoTLSRejectsShortTextAndUnknownBinary(t *testing.T) {
	path := filepath.Join(t.TempDir(), "short")
	if err := os.WriteFile(path, []byte{0x90, 0xc3}, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := findGoTLSOffsets(path); err == nil {
		t.Fatal("accepted non-Go executable")
	}
	for _, size := range []uint64{0, 3, 1<<20 + 1} {
		if got, err := findRetOffsets(path, 0, size, elf.EM_X86_64); err == nil || len(got) != 0 {
			t.Fatalf("accepted invalid text size %d", size)
		}
	}
}
