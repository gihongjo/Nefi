package model

import (
	"net/netip"
	"strings"
)

const (
	AddressFamilyIPv4 uint8 = 2
	AddressFamilyIPv6 uint8 = 10
)

// IPv4Address converts the legacy host-order uint32 representation to its
// canonical dotted-decimal form. Zero remains the unknown-address sentinel.
func IPv4Address(ip uint32) string {
	if ip == 0 {
		return ""
	}
	return netip.AddrFrom4([4]byte{
		byte(ip >> 24),
		byte(ip >> 16),
		byte(ip >> 8),
		byte(ip),
	}).String()
}

// CanonicalRemoteAddress prefers a validated dual-stack address and falls
// back to the legacy IPv4 field. Zones, unspecified addresses, and native
// IPv6 link-local addresses without a scope ID are not stable topology
// identifiers, so they are rejected.
func CanonicalRemoteAddress(remoteAddr string, remoteIP uint32) string {
	if raw := strings.TrimSpace(remoteAddr); raw != "" {
		if addr, err := netip.ParseAddr(raw); err == nil && addr.Zone() == "" {
			addr = addr.Unmap()
			if usableRemoteAddress(addr) {
				return addr.String()
			}
		}
	}
	return IPv4Address(remoteIP)
}

// AddressFromBytes converts the BPF address-family representation to a
// canonical string and preserves legacy IPv4 fallback behavior.
func AddressFromBytes(family uint8, raw [16]byte, remoteIP uint32) string {
	_, canonical := remoteAddressFields(family, raw, remoteIP)
	return canonical
}

// RemoteAddressFields returns both transport fields from the same binary
// address. In particular, a native IPv6 address clears any stale IPv4 value.
func (e *DataEvent) RemoteAddressFields() (uint32, string) {
	return remoteAddressFields(e.RemoteFamily, e.RemoteAddr, e.RemoteIP)
}

func remoteAddressFields(family uint8, raw [16]byte, remoteIP uint32) (uint32, string) {
	var addr netip.Addr
	switch family {
	case AddressFamilyIPv4:
		addr = netip.AddrFrom4([4]byte(raw[:4]))
	case AddressFamilyIPv6:
		addr = netip.AddrFrom16(raw).Unmap()
	}
	if !usableRemoteAddress(addr) {
		return remoteIP, IPv4Address(remoteIP)
	}
	if addr.Is4() {
		return ipv4Number(addr.As4()), addr.String()
	}
	return 0, addr.String()
}

func ipv4Number(v4 [4]byte) uint32 {
	return uint32(v4[0])<<24 | uint32(v4[1])<<16 | uint32(v4[2])<<8 | uint32(v4[3])
}

func usableRemoteAddress(addr netip.Addr) bool {
	if !addr.IsValid() || addr.IsUnspecified() {
		return false
	}
	// sockaddr_in6 scope IDs are intentionally not part of the topology schema.
	// Reject native IPv6 link-local addresses instead of merging endpoints from
	// different interfaces under the same textual ID.
	return !addr.Is6() || (!addr.IsLinkLocalUnicast() && !addr.IsLinkLocalMulticast())
}

// AddressFields converts a validated address into the packed BPF fields. The
// returned IPv4 integer is zero for native IPv6 addresses.
func AddressFields(remoteAddr string, remoteIP uint32) (family uint8, raw [16]byte, legacyIPv4 uint32, canonical string) {
	canonical = CanonicalRemoteAddress(remoteAddr, remoteIP)
	if canonical == "" {
		return 0, raw, 0, ""
	}
	addr, err := netip.ParseAddr(canonical)
	if err != nil {
		return 0, raw, 0, ""
	}
	family, raw, legacyIPv4, _ = PackRemoteAddress(addr)
	return family, raw, legacyIPv4, canonical
}

// PackRemoteAddress validates binary addresses without formatting and
// reparsing a string for every socket in a network namespace.
func PackRemoteAddress(addr netip.Addr) (family uint8, raw [16]byte, legacyIPv4 uint32, ok bool) {
	if addr.Zone() != "" {
		return 0, raw, 0, false
	}
	addr = addr.Unmap()
	if !usableRemoteAddress(addr) {
		return 0, raw, 0, false
	}
	if addr.Is4() {
		v4 := addr.As4()
		copy(raw[:4], v4[:])
		legacyIPv4 = ipv4Number(v4)
		return AddressFamilyIPv4, raw, legacyIPv4, true
	}
	return AddressFamilyIPv6, addr.As16(), 0, true
}
