package main

import (
	"errors"
	"fmt"
	"runtime"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

// A diagnostic slot is armed by the fixture on a locked OS thread for exactly
// one read/write. It is not a wire format. No socket address or payload is kept.
type evidence struct {
	Cookie, EndCookie uint64
	SysRet            int64
	Begin, End        uint32
	TCPRet            int32
	Direction, Stage  uint32
	Completed         uint32
}

type ioStats struct {
	Positive int `json:"positive"`
	Bytes    int `json:"bytes"`
	EOF      int `json:"eof"`
	Negative int `json:"negative"`
	Rejected int `json:"rejected"`
}

const (
	send = 1
	recv = 2
)

// Use the actual kernel's member and return offsets, never the build host's.
func tcpLayout(spec *btf.Spec, target string) (int16, int16, error) {
	var fn *btf.Func
	if err := spec.TypeByName(target, &fn); err != nil {
		return 0, 0, err
	}
	proto, ok := btf.UnderlyingType(fn.Type).(*btf.FuncProto)
	if !ok || len(proto.Params) < 3 || len(proto.Params) > 12 {
		return 0, 0, fmt.Errorf("unsupported %s prototype", target)
	}
	ret, ok := btf.UnderlyingType(proto.Return).(*btf.Int)
	if !ok || ret.Size != 4 || ret.Encoding != btf.Signed {
		return 0, 0, fmt.Errorf("%s return is not signed int32", target)
	}
	ptr, ok := btf.UnderlyingType(proto.Params[0].Type).(*btf.Pointer)
	if !ok {
		return 0, 0, fmt.Errorf("%s lacks socket pointer", target)
	}
	sk, ok := btf.UnderlyingType(ptr.Target).(*btf.Struct)
	if !ok || sk.Name != "sock" {
		return 0, 0, fmt.Errorf("%s lacks struct sock", target)
	}
	for _, field := range sk.Members {
		if field.Name == "sk_disconnects" {
			i, ok := btf.UnderlyingType(field.Type).(*btf.Int)
			if ok && i.Size == 4 && field.BitfieldSize == 0 && field.Offset%32 == 0 && field.Offset.Bytes() < 32768 {
				return int16(field.Offset.Bytes()), int16(8 * len(proto.Params)), nil
			}
		}
	}
	return 0, 0, errors.New("no usable sk_disconnects in target BTF")
}

func lookupSlot(s scope, fd int) asm.Instructions {
	return append(scoped(s),
		asm.LoadMapPtr(asm.R1, fd),
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -8),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "exit"),
		asm.Mov.Reg(asm.R7, asm.R0),
		asm.LoadMem(asm.R8, asm.R7, int16(unsafe.Offsetof(evidence{}.Stage)), asm.Word),
	)
}

func finishSlot(ins asm.Instructions, stage int64) asm.Instructions {
	const off = int16(unsafe.Offsetof(evidence{}.Stage))
	return append(ins,
		asm.StoreImm(asm.R7, off, stage, asm.Word),
		asm.Ja.Label("exit"),
		asm.StoreImm(asm.R7, off, -1, asm.Word).WithSymbol("invalid"),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("exit"),
		asm.Return(),
	)
}

func tcpProgram(s scope, fd int, target string, direction int32, exit, repeat bool, dis, ret int16) *ebpf.ProgramSpec {
	const dir = int16(unsafe.Offsetof(evidence{}.Direction))
	p := &ebpf.ProgramSpec{Name: "nefi_io", Type: ebpf.Tracing, AttachTo: target,
		AttachType: ebpf.AttachTraceFEntry, License: "GPL"}
	ins := lookupSlot(s, fd)
	if exit {
		p.AttachType = ebpf.AttachTraceFExit
		ins = append(ins,
			asm.JNE.Imm(asm.R8, 1, "invalid"),
			asm.LoadMem(asm.R8, asm.R7, dir, asm.Word),
			asm.JNE.Imm(asm.R8, direction, "invalid"),
			asm.LoadMem(asm.R8, asm.R6, ret, asm.DWord),
			asm.StoreMem(asm.R7, int16(unsafe.Offsetof(evidence{}.TCPRet)), asm.R8, asm.Word))
	} else {
		ins = append(ins, asm.JNE.Imm(asm.R8, 0, "invalid"), asm.StoreImm(asm.R7, dir, int64(direction), asm.Word))
	}
	cookie, epoch, stage := int16(unsafe.Offsetof(evidence{}.Cookie)), int16(unsafe.Offsetof(evidence{}.Begin)), int64(1)
	if exit {
		cookie, epoch, stage = int16(unsafe.Offsetof(evidence{}.EndCookie)), int16(unsafe.Offsetof(evidence{}.End)), 2
	}
	ins = append(ins,
		asm.LoadMem(asm.R1, asm.R6, 0, asm.DWord),
		asm.LoadMem(asm.R8, asm.R1, dis, asm.Word),
		asm.StoreMem(asm.R7, epoch, asm.R8, asm.Word),
		asm.FnGetSocketCookie.Call(),
		asm.StoreMem(asm.R7, cookie, asm.R0, asm.DWord))
	if exit && repeat {
		// Cost mode: rearm inside the hook so the benchmark needs no extra
		// syscalls per I/O. Only the fixture's one locked thread owns this slot.
		const count = int16(unsafe.Offsetof(evidence{}.Completed))
		ins = append(ins,
			asm.LoadMem(asm.R8, asm.R7, count, asm.Word),
			asm.Add.Imm(asm.R8, 1),
			asm.StoreMem(asm.R7, count, asm.R8, asm.Word))
		stage = 0
	}
	p.Instructions = finishSlot(ins, stage)
	return p
}

// The first syscall exit after TCP fexit supplies signed long ret, without
// resolving the FD a second time. Ignore unrelated syscalls outside the pair.
func syscallProgram(s scope, fd int) *ebpf.ProgramSpec {
	ins := append(lookupSlot(s, fd),
		asm.JEq.Imm(asm.R8, 0, "exit"),
		asm.JEq.Imm(asm.R8, 3, "exit"),
		asm.JNE.Imm(asm.R8, 2, "invalid"),
		asm.LoadMem(asm.R8, asm.R6, 8, asm.DWord),
		asm.StoreMem(asm.R7, int16(unsafe.Offsetof(evidence{}.SysRet)), asm.R8, asm.DWord))
	return &ebpf.ProgramSpec{Name: "nefi_sysret", Type: ebpf.RawTracepoint, License: "GPL",
		Instructions: finishSlot(ins, 3)}
}

func runIdentity(s scope, mode string, r *result) error {
	cost := mode == "cost-test"
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return err
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{Name: "nefi_slots", Type: ebpf.Hash,
		KeySize: 4, ValueSize: uint32(unsafe.Sizeof(evidence{})), MaxEntries: 4})
	if err != nil {
		return err
	}
	defer m.Close()
	var programs []*ebpf.ProgramSpec
	for i, target := range []string{"tcp_sendmsg", "tcp_recvmsg"} {
		dis, ret, err := tcpLayout(spec, target)
		if err != nil {
			return err
		}
		for _, exit := range []bool{false, true} {
			programs = append(programs, tcpProgram(s, m.FD(), target, int32(i+1), exit, cost, dis, ret))
		}
	}
	if !cost {
		programs = append(programs, syscallProgram(s, m.FD()))
	}
	var loaded []*ebpf.Program
	for _, prog := range programs {
		name := prog.AttachType.String() + "/" + prog.AttachTo
		if prog.Type == ebpf.RawTracepoint {
			name = "raw/sys_exit"
		}
		p, err := ebpf.NewProgram(prog)
		if err != nil {
			return fmt.Errorf("load %s: %w", name, err)
		}
		defer p.Close()
		r.Loaded = append(r.Loaded, name)
		loaded = append(loaded, p)
	}
	if mode == "identity-load" {
		return nil
	}
	if cost {
		return measureCost(m, loaded, r)
	}
	for i, p := range loaded {
		name := r.Loaded[i]
		var l link.Link
		if p.Type() == ebpf.RawTracepoint {
			l, err = link.AttachRawTracepoint(link.RawTracepointOptions{Name: "sys_exit", Program: p})
		} else {
			l, err = link.AttachTracing(link.TracingOptions{Program: p})
		}
		if err != nil {
			return fmt.Errorf("attach %s: %w", name, err)
		}
		defer l.Close()
		r.Attached = append(r.Attached, name)
	}
	r.IO = &ioStats{}
	return identityTest(m, r)
}

var errCrossed = errors.New("disconnect during TCP I/O")

func (ev evidence) check(cookie uint64, direction uint32, ret int) error {
	if ev.Stage != 3 || cookie == 0 || ev.Cookie != cookie || ev.EndCookie != cookie ||
		ev.Direction != direction || ev.SysRet != int64(ret) || int(ev.TCPRet) != ret {
		return fmt.Errorf("inconsistent I/O: stage=%d direction=%d TCP=%d syscall=%d expected=%d stable=%t",
			ev.Stage, ev.Direction, ev.TCPRet, ev.SysRet, ret, ev.Begin == ev.End)
	}
	if ev.Begin != ev.End {
		return errCrossed
	}
	return nil
}

// The fixture obtains its expectation before issuing I/O, while the FD is
// still known to name the intended socket. A concurrent replacement is legal.
func observe(m *ebpf.Map, fd int, direction uint32, size, want int, armed chan<- uint32) (uint32, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	key := uint32(unix.Gettid())
	cookie, err := socketCookie(fd)
	if err != nil {
		return 0, err
	}
	if err := m.Update(key, evidence{}, ebpf.UpdateNoExist); err != nil {
		return 0, err
	}
	defer m.Delete(key)
	if armed != nil {
		armed <- key
	}
	b := make([]byte, size)
	var n int
	if direction == send {
		n, err = unix.Write(fd, b)
	} else {
		n, err = unix.Read(fd, b)
	}
	if err != nil {
		var errno unix.Errno
		if !errors.As(err, &errno) {
			return 0, err
		}
		n = -int(errno)
	}
	var ev evidence
	if err := m.Lookup(key, &ev); err != nil {
		return 0, err
	}
	if err := ev.check(cookie, direction, n); err != nil {
		return ev.Begin, err
	}
	if n != want {
		return 0, fmt.Errorf("fixture returned %d, expected %d", n, want)
	}
	return ev.Begin, nil
}

func (p *pair) reconnect() error {
	sa := unix.RawSockaddr{Family: unix.AF_UNSPEC}
	if _, _, errno := unix.Syscall(unix.SYS_CONNECT, uintptr(p.client),
		uintptr(unsafe.Pointer(&sa)), unsafe.Sizeof(sa)); errno != 0 {
		return errno
	}
	if _, err := unix.Getpeername(p.client); !errors.Is(err, unix.ENOTCONN) {
		return fmt.Errorf("expected disconnected socket: %v", err)
	}
	unix.Close(p.server)
	p.server = -1
	return p.connect()
}

func identityTest(m *ebpf.Map, r *result) error {
	p, err := newPair()
	if err != nil {
		return err
	}
	defer p.close()
	client, err := socketCookie(p.client)
	if err != nil {
		return err
	}
	server, err := socketCookie(p.server)
	if err != nil {
		return err
	}
	first, err := observedExchange(m, r.IO, p.client, p.server, 7)
	if err != nil {
		return err
	}
	addr, err := unix.Getsockname(p.listener)
	if err != nil {
		return err
	}
	if err = unix.Connect(p.client, addr); !errors.Is(err, unix.EISCONN) {
		return fmt.Errorf("expected EISCONN: %v", err)
	}
	repeated, err := observedExchange(m, r.IO, p.client, p.server, 9)
	if err != nil || first != repeated {
		return fmt.Errorf("duplicate connect changed identity or I/O failed: %v", err)
	}
	if err = p.reconnect(); err != nil {
		return err
	}
	if c, err := socketCookie(p.client); err != nil || c != client {
		return fmt.Errorf("client cookie not preserved across reconnect: %v", err)
	}
	if c, err := socketCookie(p.server); err != nil || c == server {
		return fmt.Errorf("expected new accepted socket: %v", err)
	}
	next, err := observedExchange(m, r.IO, p.client, p.server, 13)
	if err != nil || next == first {
		return fmt.Errorf("reconnect did not separate generations or I/O failed: %v", err)
	}
	r.Checks = append(r.Checks, "EISCONN stable; AF_UNSPEC reconnect to same listener preserves cookie and changes sk_disconnects")
	if err := unix.SetNonblock(p.client, true); err != nil {
		return err
	}
	if _, err := observe(m, p.client, recv, 8, -int(unix.EAGAIN), nil); err != nil {
		return err
	}
	r.IO.Negative++
	if err := unix.SetNonblock(p.client, false); err != nil {
		return err
	}
	if err := unix.Shutdown(p.server, unix.SHUT_WR); err != nil {
		return err
	}
	if _, err := observe(m, p.client, recv, 8, 0, nil); err != nil {
		return err
	}
	r.IO.EOF++
	r.Checks = append(r.Checks, "short reads, EAGAIN and EOF match signed TCP and syscall returns")
	if err := replacementTest(m, r); err != nil {
		return err
	}
	if err := p.reconnect(); err != nil {
		return err
	}
	err = duringRead(m, p.client, 0, p.reconnect)
	if !errors.Is(err, errCrossed) {
		return fmt.Errorf("expected generation change during blocked read: %v", err)
	}
	r.IO.Rejected++
	r.Checks = append(r.Checks, "blocked read spanning AF_UNSPEC rejected as ambiguous")
	return nil
}

func observedExchange(m *ebpf.Map, stats *ioStats, from, to, size int) (uint32, error) {
	generation, err := observe(m, from, send, size, size, nil)
	if err != nil {
		return 0, err
	}
	if _, err := observe(m, to, recv, size+64, size, nil); err != nil {
		return 0, err
	}
	stats.Positive += 2
	stats.Bytes += 2 * size
	return generation, nil
}

// Do not race the fixture against a guessed sleep. Only start the change once
// fentry has identified the actual socket, and always join before closing FDs.
func duringRead(m *ebpf.Map, fd, want int, change func() error) error {
	before, err := socketCookie(fd)
	if err != nil {
		return err
	}
	armed := make(chan uint32, 1)
	done := make(chan error, 1)
	go func() {
		defer close(done)
		_, err := observe(m, fd, recv, 64, want, armed)
		done <- err
	}()
	defer func() { <-done }()
	var key uint32
	select {
	case key = <-armed:
	case err := <-done:
		return fmt.Errorf("read ended before replacement: %v", err)
	case <-time.After(2 * time.Second):
		return errors.New("read not armed")
	}
	deadline := time.Now().Add(2 * time.Second)
	for {
		var ev evidence
		if err := m.Lookup(key, &ev); err != nil {
			return err
		}
		if ev.Stage == 1 && ev.Cookie == before && ev.Direction == recv {
			break
		}
		if time.Now().After(deadline) {
			return errors.New("missing live TCP read evidence")
		}
		time.Sleep(time.Millisecond)
	}
	if err := change(); err != nil {
		return fmt.Errorf("change during read: %w", err)
	}
	return <-done
}

func replacementTest(m *ebpf.Map, r *result) error {
	old, err := newPair()
	if err != nil {
		return err
	}
	defer old.close()
	alias, err := unix.Dup(old.client)
	if err != nil {
		return err
	}
	fresh, err := newPair()
	if err != nil {
		unix.Close(alias)
		return err
	}
	defer fresh.close()
	defer func() {
		if alias >= 0 {
			unix.Close(alias)
		}
	}()
	before, err := socketCookie(old.client)
	if err != nil {
		return err
	}
	after, err := socketCookie(fresh.client)
	if err != nil || before == after {
		return fmt.Errorf("replacement socket not distinct: %v", err)
	}
	err = duringRead(m, old.client, 17, func() error {
		if _, err := observedExchange(m, r.IO, alias, old.server, 11); err != nil {
			return err
		}
		if err := unix.Dup3(fresh.client, old.client, unix.O_CLOEXEC); err != nil {
			return err
		}
		if c, err := socketCookie(old.client); err != nil || c != after {
			return fmt.Errorf("unexpected replaced FD identity: %v", err)
		}
		if _, err := observedExchange(m, r.IO, old.client, fresh.server, 19); err != nil {
			return err
		}
		_, err := observe(m, old.server, send, 17, 17, nil)
		return err
	})
	if err != nil {
		return err
	}
	r.IO.Positive += 2
	r.IO.Bytes += 34
	r.Checks = append(r.Checks, "concurrent duplex; dup3 replacement during read retains original TCP and syscall attribution")
	if err := unix.Dup2(alias, old.client); err != nil {
		return err
	}
	if c, err := socketCookie(old.client); err != nil || c != before {
		return fmt.Errorf("unexpected dup2 identity: %v", err)
	}
	if _, err := observedExchange(m, r.IO, old.client, old.server, 23); err != nil {
		return err
	}
	if err := unix.Close(alias); err != nil {
		return err
	}
	alias = -1
	fd := old.client
	old.client = -1
	if err := unix.Close(fd); err != nil {
		return err
	}
	// Never overwrite an arbitrary FD that another thread may have opened.
	reused, err := unix.FcntlInt(uintptr(fresh.client), unix.F_DUPFD_CLOEXEC, fd)
	if err != nil {
		return err
	}
	defer unix.Close(reused)
	if reused != fd {
		return errors.New("fixture failed to reuse closed FD")
	}
	if _, err := observedExchange(m, r.IO, reused, fresh.server, 29); err != nil {
		return err
	}
	r.Checks = append(r.Checks, "dup2 alias and close/reuse of identical FD distinguish sockets")
	return nil
}
