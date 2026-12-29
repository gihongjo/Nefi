//go:build linux

package main

import (
	"bytes"
	"testing"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

func TestInvalidModeDoesNotLoad(t *testing.T) {
	r := &result{}
	if err := run("invalid", r); err == nil || len(r.Loaded) != 0 || len(r.Attached) != 0 {
		t.Fatalf("invalid mode must fail before BPF access: %+v, %v", r, err)
	}
}

// These tests need no BPF privileges and do not prove tracing capability.
func TestLoopbackFixtureAndFDAlias(t *testing.T) {
	p, err := newPair()
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	if err := exchange(p.client, p.server); err != nil {
		t.Fatal(err)
	}
	if err := exchange(p.server, p.client); err != nil {
		t.Fatal(err)
	}
	c, err := socketCookie(p.client)
	if err != nil {
		t.Fatal(err)
	}
	alias, err := unix.FcntlInt(uintptr(p.client), unix.F_DUPFD_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(alias)
	aliasCookie, err := socketCookie(alias)
	if err != nil || aliasCookie != c {
		t.Fatalf("alias cookie = %d, want %d: %v", aliasCookie, c, err)
	}
	p.close()
	p.close() // Closing the fixture twice must not close unrelated future FDs.
	if stillLive, err := socketCookie(alias); err != nil || stillLive != c {
		t.Fatalf("alias lost after original FD close: %d, %v", stillLive, err)
	}
}

func TestReconnectRequiresMoreThanSocketCookie(t *testing.T) {
	p, err := newPair()
	if err != nil {
		t.Fatal(err)
	}
	defer p.close()
	client, err := socketCookie(p.client)
	if err != nil {
		t.Fatal(err)
	}
	server, err := socketCookie(p.server)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.reconnect(); err != nil {
		t.Fatal(err)
	}
	if got, err := socketCookie(p.client); err != nil || got != client {
		t.Fatalf("reconnect did not preserve client socket: %v", err)
	}
	if got, err := socketCookie(p.server); err != nil || got == server {
		t.Fatalf("reconnect did not create a new accepted socket: %v", err)
	}
	if err := exchange(p.client, p.server); err != nil {
		t.Fatal(err)
	}
}

func TestEvidenceRejectsUncertainIO(t *testing.T) {
	valid := evidence{Cookie: 42, EndCookie: 42, Begin: 2, End: 2, Direction: recv, TCPRet: -11, SysRet: -11, Stage: 3}
	if err := valid.check(42, recv, -11); err != nil {
		t.Fatal(err)
	}
	for scenario, damage := range map[string]func(*evidence){
		"entry after replacement": func(e *evidence) { e.Cookie++ },
		"exit after replacement":  func(e *evidence) { e.EndCookie++ },
		"disconnect during read":  func(e *evidence) { e.End++ },
		"wrong direction":         func(e *evidence) { e.Direction = send },
		"missing syscall":         func(e *evidence) { e.Stage = 2 },
		"unsigned errno":          func(e *evidence) { e.SysRet = int64(uint32(e.TCPRet)) },
		"wrong TCP return":        func(e *evidence) { e.TCPRet = 0 },
	} {
		ev := valid
		damage(&ev)
		if ev.check(42, recv, -11) == nil {
			t.Errorf("accepted %s", scenario)
		}
	}
}

func TestLayoutFollowsTargetBTF(t *testing.T) {
	i := &btf.Int{Name: "int", Size: 4, Encoding: btf.Signed}
	sk := &btf.Struct{Name: "sock", Size: 400, Members: []btf.Member{
		{Name: "sk_disconnects", Type: i, Offset: 284 * 8},
	}}
	for _, n := range []int{4, 6} {
		params := make([]btf.FuncParam, n)
		params[0].Type = &btf.Pointer{Target: sk}
		for j := 1; j < n; j++ {
			params[j].Type = i
		}
		fn := &btf.Func{Name: "tcp_recvmsg", Type: &btf.FuncProto{Return: i, Params: params}}
		builder, err := btf.NewBuilder([]btf.Type{fn})
		if err != nil {
			t.Fatal(err)
		}
		data, err := builder.Marshal(nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		spec, err := btf.LoadSpecFromReader(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		dis, ret, err := tcpLayout(spec, fn.Name)
		if err != nil || dis != 284 || ret != int16(8*n) {
			t.Fatalf("params=%d: dis=%d ret=%d err=%v", n, dis, ret, err)
		}
	}
}
