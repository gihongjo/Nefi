package ebpf

import (
	"debug/buildinfo"
	"debug/elf"
	"errors"
	"fmt"
	"go/version"
	"os"
	"runtime"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/arch/x86/x86asm"
)

type goTLSOffsets struct {
	read, write, close, tcpRead           uint64
	handshakes, readReturns, writeReturns []uint64
}

// The handshake cookie is an absolute method address. Never assume a PIE
// load bias or a struct layout for an unknown Go ABI.
func findGoTLSOffsets(path string) (goTLSOffsets, error) {
	var plan goTLSOffsets
	info, err := buildinfo.ReadFile(path)
	if err != nil {
		return plan, err
	}
	switch version.Lang(info.GoVersion) {
	case "go1.25", "go1.26", "go1.27":
	default:
		return plan, fmt.Errorf("unsupported Go TLS version %s", info.GoVersion)
	}
	f, err := elf.Open(path)
	if err != nil {
		return plan, err
	}
	defer f.Close()
	if f.Type != elf.ET_EXEC || !(runtime.GOARCH == "amd64" && f.Machine == elf.EM_X86_64 || runtime.GOARCH == "arm64" && f.Machine == elf.EM_AARCH64) {
		return plan, errors.New("Go TLS requires a native non-PIE executable")
	}
	syms, err := f.Symbols()
	if err != nil {
		return plan, fmt.Errorf("no symbol table: %w", err)
	}
	const prefix = "crypto/tls.(*Conn)."
	for _, sym := range syms {
		switch sym.Name {
		case prefix + "Read", prefix + "Write", prefix + "Close", prefix + "clientHandshake", prefix + "serverHandshake", "net.(*TCPConn).Read":
		default:
			continue
		}
		if elf.ST_TYPE(sym.Info) != elf.STT_FUNC || int(sym.Section) >= len(f.Sections) {
			return plan, fmt.Errorf("invalid Go TLS symbol %s", sym.Name)
		}
		section := f.Sections[sym.Section]
		if section.Flags&elf.SHF_EXECINSTR == 0 || sym.Value < section.Addr || sym.Size == 0 || sym.Size > section.Size || sym.Value-section.Addr > section.Size-sym.Size {
			return plan, fmt.Errorf("invalid text range for %s", sym.Name)
		}
		off, err := vaToFileOffset(f, sym.Value)
		if err != nil {
			return plan, err
		}
		switch sym.Name {
		case prefix + "Read":
			plan.read = off
			plan.readReturns, err = findRetOffsets(path, off, sym.Size, f.Machine)
		case prefix + "Write":
			plan.write = off
			plan.writeReturns, err = findRetOffsets(path, off, sym.Size, f.Machine)
		case prefix + "Close":
			plan.close = off
		case "net.(*TCPConn).Read":
			plan.tcpRead = sym.Value
		default:
			plan.handshakes = append(plan.handshakes, off)
		}
		if err != nil {
			return plan, fmt.Errorf("%s: %w", sym.Name, err)
		}
	}
	if plan.read == 0 || plan.write == 0 || plan.close == 0 || len(plan.handshakes) == 0 || plan.tcpRead == 0 {
		return plan, errors.New("required crypto/tls or TCP symbols not found")
	}
	return plan, nil
}

// Pin the same inode from ELF inspection through the final attachment.
// Different /proc aliases of one binary must not create duplicate probes.
func (s *SSLLoader) AttachGoTLS(path string) error {
	file, err := os.Open(path)
	if err != nil {
		return err
	}
	defer file.Close()
	pinned := fmt.Sprintf("/proc/self/fd/%d", file.Fd())
	id, err := openSSLIdentity(pinned)
	if err != nil {
		return err
	}
	key := fmt.Sprintf("%d:%d", id.device, id.inode)
	if !s.shouldAttemptGoTLS(key, time.Now()) {
		return nil
	}
	plan, err := findGoTLSOffsets(pinned)
	if err != nil {
		rec := s.markGoTLSFailed(key, classifySymbolError(err), err, time.Now())
		if !shouldLogAttachFailure(rec) {
			return nil
		}
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.goTLS.isAttached(key) {
		return nil
	}
	if err := s.attachGoTLSPlan(pinned, plan); err != nil {
		s.goTLS.markFailed(key, classifyAttachError(err), err, time.Now())
		return err
	}
	s.goTLS.markAttachedTarget(key, path, time.Now())
	return nil
}

func (s *SSLLoader) attachGoTLSPlan(path string, p goTLSOffsets) error {
	ex, err := link.OpenExecutable(path)
	if err != nil {
		return err
	}
	var links []link.Link
	// Bind new connections only after every entry, return and close is ready.
	for _, group := range []struct {
		program *ebpf.Program
		offsets []uint64
		cookie  uint64
	}{
		{s.objs.UprobeGoTlsClose, []uint64{p.close}, 0},
		{s.objs.UprobeGoTlsReadRet, p.readReturns, 0},
		{s.objs.UprobeGoTlsWriteRet, p.writeReturns, 0},
		{s.objs.UprobeGoTlsReadEntry, []uint64{p.read}, 0},
		{s.objs.UprobeGoTlsWriteEntry, []uint64{p.write}, 0},
		{s.objs.UprobeGoTlsHandshake, p.handshakes, p.tcpRead},
	} {
		for _, off := range group.offsets {
			l, err := ex.Uprobe("", group.program, &link.UprobeOptions{Address: off, Cookie: group.cookie})
			if err != nil {
				for _, ln := range links {
					ln.Close()
				}
				return fmt.Errorf("attach Go TLS probe: %w", err)
			}
			links = append(links, l)
		}
	}
	s.links = append(s.links, links...)
	return nil
}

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
