//go:build nefi_diagnostic

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"syscall"
	"testing"
	"time"
)

// Endpoint observations are independent of strace. Each call is small and
// serialized here; a retry hidden inside net.Conn.Write must fail the strict
// comparison rather than being asserted to be a single kernel operation.
type oracleSocket struct {
	net.Conn
	inode uint64
	ops   *[][2]int64
}

func (s oracleSocket) Read(p []byte) (int, error) {
	n, err := s.Conn.Read(p)
	if n > 0 {
		*s.ops = append(*s.ops, [2]int64{int64(s.inode), -int64(n)})
	}
	return n, err
}

func (s oracleSocket) Write(p []byte) (int, error) {
	n, err := s.Conn.Write(p)
	if n > 0 {
		*s.ops = append(*s.ops, [2]int64{int64(s.inode), int64(n)})
	}
	return n, err
}

func oracleInode(t *testing.T, c net.Conn) uint64 {
	t.Helper()
	raw, err := c.(*net.TCPConn).SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var st syscall.Stat_t
	var statErr error
	if err := raw.Control(func(fd uintptr) { statErr = syscall.Fstat(int(fd), &st) }); err != nil {
		t.Fatal(err)
	}
	if statErr != nil || st.Ino == 0 {
		t.Fatalf("socket stat: %v inode=%d", statErr, st.Ino)
	}
	return st.Ino
}

func TestHTTPOracle(t *testing.T) {
	mode := os.Getenv("NEFI_ORACLE")
	if mode == "" {
		t.Skip()
	}
	type record struct {
		Name           string
		Client, Server uint64
		Ops            [][2]int64
	}
	var records []record
	start := time.Now()
	for _, tc := range httpTruthCases() {
		rec := record{Name: tc.name}
		transfer := httpTruthTransfer
		if mode == "record" {
			sockets := make(map[net.Conn]oracleSocket)
			transfer = func(from, to net.Conn, chunks []string) (*bufio.Reader, error) {
				if len(sockets) == 0 {
					rec.Client, rec.Server = oracleInode(t, from), oracleInode(t, to)
					sockets[from] = oracleSocket{from, rec.Client, &rec.Ops}
					sockets[to] = oracleSocket{to, rec.Server, &rec.Ops}
				}
				return httpTruthTransfer(sockets[from], sockets[to], chunks)
			}
		}
		if _, err := runHTTPGroundTruth(tc, transfer); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		records = append(records, rec)
	}
	out, err := json.Marshal(struct {
		ElapsedUS int64
		Records   []record
	}{time.Since(start).Microseconds(), records})
	if err != nil {
		t.Fatal(err)
	}
	fmt.Printf("ORACLE %s\n", out)
}
