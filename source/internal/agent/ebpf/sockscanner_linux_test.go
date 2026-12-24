//go:build linux

package ebpf

import (
	"net"
	"os"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

func TestFDRemoteEndpointLoopback(t *testing.T) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	client, err := net.DialTimeout("tcp4", listener.Addr().String(), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()
	conn, err := server.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	want := client.LocalAddr().(*net.TCPAddr)
	// Each repetition opens a new socket in the same process. Start with
	// a cold snapshot, then check the cached result for that socket.
	var cache inodeCache
	if err := conn.Control(func(fd uintptr) {
		for range 2 {
			got, ok := cache.remoteEndpoint(uint32(os.Getpid()), uint32(fd))
			if !ok || got.AddressString() != want.IP.String() || int(got.RemotePort) != want.Port {
				t.Errorf("unexpected loopback endpoint: %v, found=%v", got, ok)
			}
		}
	}); err != nil {
		t.Fatal(err)
	}
}

func TestInodeCacheReclaimsExitedPIDs(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		// These PIDs are above Linux PID_MAX_LIMIT; no live /proc data.
		var c inodeCache
		const first = 1 << 30
		for pid := uint32(first); pid < first+1000; pid++ {
			c.lookup(pid)
		}
		time.Sleep(inodeCacheTTL / 2)
		const recent = first + 1000
		c.lookup(recent)
		time.Sleep(inodeCacheTTL / 2)
		synctest.Wait()
		c.mu.Lock()
		_, ok := c.byPID[recent]
		count := len(c.byPID)
		c.mu.Unlock()
		if !ok || count != 1 {
			t.Fatalf("expected only the live snapshot, got %d entries", count)
		}
		time.Sleep(inodeCacheTTL)
		synctest.Wait()
		c.mu.Lock()
		defer c.mu.Unlock()
		if c.byPID != nil {
			t.Fatal("idle cache retained PID table")
		}
	})
}

func TestParseTCPConnFieldsIPv4(t *testing.T) {
	fields := strings.Fields("0: 14C1640A:9F4A 6B57FE0A:2328 01 00000000:00000000 02:000002A1 00000000 65532 0 246872822 2 ffff89109f6e1a40 20 4 28 10 -1")

	inode, ci, ok := parseTCPConnFields(fields, false)
	if !ok {
		t.Fatalf("expected IPv4 tcp line to parse")
	}
	if inode != 246872822 {
		t.Fatalf("inode = %d, want 246872822", inode)
	}
	if ci.LocalPort != 40778 || ci.RemotePort != 9000 {
		t.Fatalf("ports = local:%d remote:%d, want local:40778 remote:9000", ci.LocalPort, ci.RemotePort)
	}
	if ci.RemoteIP != 0x0afe576b {
		t.Fatalf("remote ip = %#x, want 0x0afe576b", ci.RemoteIP)
	}
	if ci.RemoteFamily != 2 || ci.RemoteAddressString() != "10.254.87.107" {
		t.Fatalf("remote address = family:%d addr:%q", ci.RemoteFamily, ci.RemoteAddressString())
	}
}

func TestParseTCPConnFieldsIPv4MappedTCP6(t *testing.T) {
	fields := strings.Fields("2: 0000000000000000FFFF000011C1640A:2328 0000000000000000FFFF000014C1640A:9F4A 01 00000000:00000000 02:000002A8 00000000 0 0 246874473 2 ffff89111796a600 22 4 29 10 -1")

	inode, ci, ok := parseTCPConnFields(fields, true)
	if !ok {
		t.Fatalf("expected IPv4-mapped tcp6 line to parse")
	}
	if inode != 246874473 {
		t.Fatalf("inode = %d, want 246874473", inode)
	}
	if ci.LocalPort != 9000 || ci.RemotePort != 40778 {
		t.Fatalf("ports = local:%d remote:%d, want local:9000 remote:40778", ci.LocalPort, ci.RemotePort)
	}
	if ci.RemoteIP != 0x0a64c114 {
		t.Fatalf("remote ip = %#x, want 0x0a64c114", ci.RemoteIP)
	}
	if ci.RemoteFamily != 2 || ci.RemoteAddressString() != "10.100.193.20" {
		t.Fatalf("mapped remote address = family:%d addr:%q", ci.RemoteFamily, ci.RemoteAddressString())
	}
}

func TestParseTCPConnFieldsNativeIPv6(t *testing.T) {
	fields := strings.Fields("0: 00000000000000000000000001000000:1F90 B80D0120000000000000000017000000:9F4A 01 00000000:00000000 00:00000000 00000000 0 0 123 1 ffff 0 0 0 0 0")

	inode, ci, ok := parseTCPConnFields(fields, true)
	if !ok {
		t.Fatalf("expected native IPv6 tcp6 line to parse")
	}
	if inode != 123 || ci.RemoteIP != 0 || ci.RemoteFamily != 10 {
		t.Fatalf("native IPv6 fields = inode:%d ipv4:%#x family:%d", inode, ci.RemoteIP, ci.RemoteFamily)
	}
	if got := ci.RemoteAddressString(); got != "2001:db8::17" {
		t.Fatalf("native IPv6 address = %q, want 2001:db8::17", got)
	}
}
