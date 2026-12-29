//go:build linux

// A standalone capability experiment, not a product capture implementation.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"runtime"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"
	"golang.org/x/sys/unix"
)

const maxSockets = 16

type result struct {
	Kernel   string            `json:"kernel"`
	Arch     string            `json:"arch"`
	Mode     string            `json:"mode"`
	Loaded   []string          `json:"loaded"`
	Attached []string          `json:"attached"`
	Checks   []string          `json:"checks"`
	Counts   map[string]counts `json:"counts,omitempty"`
	IO       *ioStats          `json:"io,omitempty"`
	Cost     *costResult       `json:"cost,omitempty"`
	MapTrial *mapTrial         `json:"map_trial,omitempty"`
	Error    string            `json:"error,omitempty"`
	Verifier string            `json:"verifier,omitempty"`
}

func main() {
	// A locked goroutine exiting on Go's initial thread parks it rather
	// than destroying it. Keep that thread out of the thread-exit fixture.
	if os.Getenv("NEFI_MAP") != "" {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
	}
	mode := flag.String("mode", "load", "load, self-test, identity-load, identity-test, cost-test, map-test or control (only test modes attach)")
	flag.Parse()
	r := result{Arch: runtime.GOARCH, Mode: *mode}
	var uname unix.Utsname
	if err := unix.Uname(&uname); err == nil {
		r.Kernel = unix.ByteSliceToString(uname.Release[:])
	}
	err := run(*mode, &r)
	if err != nil {
		r.Error = err.Error()
		var verifier *ebpf.VerifierError
		if errors.As(err, &verifier) {
			r.Verifier = fmt.Sprintf("%+v", verifier)
		}
	}
	if encodeErr := json.NewEncoder(os.Stdout).Encode(r); encodeErr != nil {
		fmt.Fprintln(os.Stderr, encodeErr)
		os.Exit(1)
	}
	if err != nil {
		os.Exit(1)
	}
}

func run(mode string, r *result) error {
	if mode == "control" {
		p, err := newPair()
		if err != nil {
			return err
		}
		defer p.close()
		return exchange(p.client, p.server)
	}
	if mode != "load" && mode != "self-test" && mode != "identity-load" && mode != "identity-test" && mode != "cost-test" && mode != "map-test" {
		return fmt.Errorf("invalid mode %q", mode)
	}
	var ns unix.Stat_t
	if err := unix.Stat("/proc/self/ns/pid", &ns); err != nil {
		return fmt.Errorf("PID namespace: %w", err)
	}
	s := scope{Device: ns.Dev, Inode: ns.Ino, TGID: uint32(os.Getpid())}
	if mode == "map-test" {
		return runMapTrial(s, r)
	}
	if mode == "identity-load" || mode == "identity-test" || mode == "cost-test" {
		return runIdentity(s, mode, r)
	}
	m, err := ebpf.NewMap(&ebpf.MapSpec{
		Name: "nefi_cookie", Type: ebpf.Hash, KeySize: 8, ValueSize: 16, MaxEntries: maxSockets,
	})
	if err != nil {
		return fmt.Errorf("create bounded observation map: %w", err)
	}
	defer m.Close()
	if err := m.Put(uint64(0), counts{}); err != nil {
		return err
	}
	var programs []*ebpf.Program
	defer func() {
		for _, p := range programs {
			p.Close()
		}
	}()
	for i, target := range []string{"tcp_sendmsg", "tcp_recvmsg"} {
		p, err := ebpf.NewProgram(cookieProgram(target, i, s, m.FD()))
		if err != nil {
			return fmt.Errorf("load %s: %w", target, err)
		}
		programs = append(programs, p)
		r.Loaded = append(r.Loaded, target)
	}
	if mode == "load" {
		return nil
	}
	var links []link.Link
	defer func() {
		for _, l := range links {
			l.Close()
		}
	}()
	for _, p := range programs {
		l, err := link.AttachTracing(link.TracingOptions{Program: p})
		if err != nil {
			return fmt.Errorf("attach: %w", err)
		}
		links = append(links, l)
		r.Attached = append(r.Attached, p.String())
	}
	return selfTest(m, r)
}

type pair struct{ client, server, listener int }

func newPair() (p pair, err error) {
	p = pair{-1, -1, -1}
	p.listener, err = unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return p, err
	}
	defer func() {
		if err != nil {
			p.close()
		}
	}()
	if err = unix.Bind(p.listener, &unix.SockaddrInet4{Addr: [4]byte{127, 0, 0, 1}}); err != nil {
		return p, err
	}
	if err = unix.Listen(p.listener, 1); err != nil {
		return p, err
	}
	if p.client, err = unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0); err != nil {
		return p, err
	}
	err = p.connect()
	return p, err
}

func (p *pair) connect() error {
	address, err := unix.Getsockname(p.listener)
	if err != nil {
		return err
	}
	if err = unix.Connect(p.client, address); err != nil {
		return err
	}
	if p.server, _, err = unix.Accept4(p.listener, unix.SOCK_CLOEXEC); err != nil {
		return err
	}
	for _, fd := range []int{p.client, p.server} {
		if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_RCVTIMEO, &unix.Timeval{Sec: 5}); err != nil {
			return err
		}
		if err = unix.SetsockoptTimeval(fd, unix.SOL_SOCKET, unix.SO_SNDTIMEO, &unix.Timeval{Sec: 5}); err != nil {
			return err
		}
	}
	return nil
}

func (p *pair) close() {
	for _, fd := range []int{p.client, p.server, p.listener} {
		if fd >= 0 {
			unix.Close(fd)
		}
	}
	p.client, p.server, p.listener = -1, -1, -1
}

func socketCookie(fd int) (uint64, error) {
	c, err := unix.GetsockoptUint64(fd, unix.SOL_SOCKET, unix.SO_COOKIE)
	if err != nil {
		return 0, err
	}
	if c == 0 {
		return 0, errors.New("SO_COOKIE returned zero")
	}
	return c, nil
}

func exchange(sender, receiver int) error {
	if n, err := unix.Write(sender, []byte{42}); err != nil || n != 1 {
		return fmt.Errorf("write: n=%d err=%v", n, err)
	}
	var b [1]byte
	if n, err := unix.Read(receiver, b[:]); err != nil || n != 1 || b[0] != 42 {
		return fmt.Errorf("read: n=%d byte=%d err=%v", n, b[0], err)
	}
	return nil
}

func selfTest(m *ebpf.Map, r *result) error {
	old, err := newPair()
	if err != nil {
		return err
	}
	defer old.close()
	// Exercise helper-generated cookies before SO_COOKIE can initialize them.
	if err := exchange(old.client, old.server); err != nil {
		return err
	}
	oldCookie, err := socketCookie(old.client)
	if err != nil {
		return err
	}
	serverCookie, err := socketCookie(old.server)
	if err != nil {
		return err
	}
	if oldCookie == serverCookie {
		return errors.New("distinct sockets shared a cookie")
	}
	alias, err := unix.FcntlInt(uintptr(old.client), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer unix.Close(alias)
	aliasCookie, err := socketCookie(alias)
	if err != nil || aliasCookie != oldCookie {
		return fmt.Errorf("dup did not preserve cookie: %v", err)
	}
	if err := exchange(alias, old.server); err != nil {
		return err
	}
	r.Checks = append(r.Checks, "dup preserves userspace SO_COOKIE identity")

	fresh, err := newPair()
	if err != nil {
		return err
	}
	defer fresh.close()
	freshCookie, err := socketCookie(fresh.client)
	if err != nil {
		return err
	}
	freshServerCookie, err := socketCookie(fresh.server)
	if err != nil {
		return err
	}
	if freshCookie == oldCookie || freshCookie == serverCookie || freshCookie == freshServerCookie || freshServerCookie == oldCookie || freshServerCookie == serverCookie {
		return errors.New("new socket reused a live socket cookie")
	}
	// A blocking read has already acquired the old socket when its FD is replaced.
	done := make(chan error, 1)
	go func(fd int) {
		var b [1]byte
		n, err := unix.Read(fd, b[:])
		if err == nil && (n != 1 || b[0] != 42) {
			err = fmt.Errorf("old in-flight read: n=%d byte=%d", n, b[0])
		}
		done <- err
	}(old.client)
	// Poll BPF entry evidence, not a sleep that merely assumes the read started.
	if err := waitRecv(m, oldCookie); err != nil {
		return err
	}
	if err := unix.Dup3(fresh.client, old.client, unix.O_CLOEXEC); err != nil {
		return err
	}
	replacedCookie, err := socketCookie(old.client)
	if err != nil || replacedCookie != freshCookie {
		return fmt.Errorf("dup3 replacement identity: %v", err)
	}
	if n, err := unix.Write(old.server, []byte{42}); err != nil || n != 1 {
		return fmt.Errorf("release old read: n=%d err=%v", n, err)
	}
	select {
	case err := <-done:
		if err != nil {
			return fmt.Errorf("old in-flight read: %w", err)
		}
	case <-time.After(6 * time.Second):
		return errors.New("old read did not finish")
	}
	if err := exchange(old.client, fresh.server); err != nil {
		return err
	}
	if err := exchange(alias, old.server); err != nil {
		return err
	}
	r.Checks = append(r.Checks, "dup3 FD replacement separates sockets; in-flight read remains on old socket")

	// Exercise an unrelated TGID in the same PID namespace before checking
	// exact map contents. It must complete its own TCP exchange invisibly.
	if err := exec.Command("/proc/self/exe", "-mode", "control").Run(); err != nil {
		return fmt.Errorf("excluded TGID fixture: %w", err)
	}
	expected := map[uint64]counts{
		0: {}, oldCookie: {Send: 3, Recv: 1}, serverCookie: {Send: 1, Recv: 3},
		freshCookie: {Send: 1}, freshServerCookie: {Recv: 1},
	}
	actual := make(map[uint64]counts)
	var cookie uint64
	var c counts
	it := m.Iterate()
	for it.Next(&cookie, &c) {
		actual[cookie] = c
	}
	if err := it.Err(); err != nil {
		return err
	}
	if err := compareCounts(actual, expected); err != nil {
		return err
	}
	r.Counts = make(map[string]counts, len(actual))
	for cookie, c := range actual {
		r.Counts[fmt.Sprint(cookie)] = c
	}
	r.Checks = append(r.Checks, "I/O helper agrees with SO_COOKIE; exact directional entry counts; no zero/unknown cookie or extra socket")
	r.Checks = append(r.Checks, "child TGID excluded in same PID namespace")
	return nil
}

func waitRecv(m *ebpf.Map, cookie uint64) error {
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		var c counts
		if err := m.Lookup(cookie, &c); err != nil {
			return err
		}
		if c.Recv == 1 {
			return nil
		}
		time.Sleep(time.Millisecond)
	}
	return errors.New("no BPF evidence of blocked receive entry")
}
