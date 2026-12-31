//go:build linux

package ebpf

import (
	"encoding/binary"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
)

func liveOpenSSLClient(t *testing.T, l *Loader, ssl *SSLLoader, path string) {
	if err := ssl.AttachOpenSSL(path); err != nil {
		t.Fatal(err)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "GET" || r.URL.Path != "/test" {
			t.Error("unexpected loopback request")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer server.Close()
	port := server.Listener.Addr().(*net.TCPAddr).Port
	liveTLSClient(t, l, ssl, path, strconv.Itoa(port)+"\n")
}

func TestSSLConnInfoMapMatchesMainTraceObject(t *testing.T) {
	mainSpec, err := loadNefiTrace()
	if err != nil {
		t.Fatalf("load main trace spec: %v", err)
	}
	sslSpec, err := loadSslTrace()
	if err != nil {
		t.Fatalf("load SSL trace spec: %v", err)
	}

	mainMap := mainSpec.Maps["conn_info"]
	sslMap := sslSpec.Maps["conn_info"]
	if mainMap == nil || sslMap == nil {
		t.Fatalf("conn_info specs: main=%v ssl=%v", mainMap != nil, sslMap != nil)
	}
	if mainMap.Type != sslMap.Type ||
		mainMap.KeySize != sslMap.KeySize ||
		mainMap.ValueSize != sslMap.ValueSize ||
		mainMap.MaxEntries != sslMap.MaxEntries ||
		mainMap.Flags != sslMap.Flags {
		t.Fatalf("conn_info map mismatch: main=%+v ssl=%+v", mainMap, sslMap)
	}
	if got := uint32(binary.Size(connInfoT{})); mainMap.ValueSize != got || got != 24 {
		t.Fatalf("conn_info value size = BPF:%d Go:%d, want 24", mainMap.ValueSize, got)
	}
}

func TestOpenSSLIdentityDeduplicatesProcRootAliases(t *testing.T) {
	dir := t.TempDir()
	libssl := filepath.Join(dir, "libssl.so.3")
	alias := filepath.Join(dir, "libssl-alias.so.3")
	other := filepath.Join(dir, "libssl-other.so.3")
	if err := os.WriteFile(libssl, []byte("same-object"), 0o600); err != nil {
		t.Fatalf("write libssl fixture: %v", err)
	}
	if err := os.Link(libssl, alias); err != nil {
		t.Fatalf("link libssl alias: %v", err)
	}
	if err := os.WriteFile(other, []byte("same-object"), 0o600); err != nil {
		t.Fatalf("write distinct libssl fixture: %v", err)
	}

	identity, err := openSSLIdentity(libssl)
	if err != nil {
		t.Fatalf("identity: %v", err)
	}
	aliasIdentity, err := openSSLIdentity(alias)
	if err != nil {
		t.Fatalf("alias identity: %v", err)
	}
	otherIdentity, err := openSSLIdentity(other)
	if err != nil {
		t.Fatalf("other identity: %v", err)
	}
	if identity != aliasIdentity {
		t.Fatalf("hard-link identities differ: original=%+v alias=%+v", identity, aliasIdentity)
	}
	if identity == otherIdentity {
		t.Fatalf("distinct files share identity: original=%+v other=%+v", identity, otherIdentity)
	}
}
