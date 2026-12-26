// Package model은 BPF 커널 코드와 Go 유저스페이스 사이에서 공유되는
// 데이터 구조를 정의한다.
//
// 역할:
//
//	BPF 프로그램(nefi_trace.c, ssl_trace.c)이 커널에서 캡처한 이벤트를
//	ringbuf에 바이너리로 써 넣으면, Go에서 그 바이너리를 이 구조체로
//	그대로 읽어낸다.
//
// 중요 제약:
//
//	DataEvent 구조체의 필드 순서와 크기는 C의 data_event_t와 정확히 일치해야 한다.
//	한 바이트라도 어긋나면 모든 필드가 잘못된 값으로 읽힌다.
//
// 흐름:
//
//	커널 BPF → 기본 ringbuf에 data_event_t(64~4160 bytes) 저장
//	→ loader.go가 binary.LittleEndian으로 읽음
//	→ DataEvent 구조체로 변환
//	→ main.go에서 출력
package model

import "encoding/binary"

const MaxMsgSize = 4096

const (
	NodeEndpointNamespace = "node"

	EndpointKindWorkload   = "workload"
	EndpointKindService    = "service"
	EndpointKindNode       = "node"
	EndpointKindLoopback   = "loopback"
	EndpointKindExternalIP = "external_ip"
	EndpointKindExternal   = "external"
)

// Protocol matches the BPF enum protocol_t (Pixie-compatible numbering).
type Protocol uint8

const (
	ProtoUnknown    Protocol = 0
	ProtoHTTP       Protocol = 1
	ProtoHTTP2      Protocol = 2
	ProtoMySQL      Protocol = 3
	ProtoCQL        Protocol = 4
	ProtoPgSQL      Protocol = 5
	ProtoDNS        Protocol = 6
	ProtoRedis      Protocol = 7
	ProtoNATS       Protocol = 8
	ProtoMongo      Protocol = 9
	ProtoKafka      Protocol = 10
	ProtoMux        Protocol = 11
	ProtoAMQP       Protocol = 12
	ProtoTLS        Protocol = 13
	ProtoGRPCHeader Protocol = 14 // Go gRPC uprobe로 캡처된 decoded 헤더 이벤트
)

var protoNames = [15]string{
	"UNKNOWN", "HTTP", "HTTP2", "MySQL",
	"CQL", "PgSQL", "DNS", "Redis",
	"NATS", "Mongo", "Kafka", "Mux",
	"AMQP", "TLS", "GRPC_HDR",
}

func (p Protocol) String() string {
	if int(p) < len(protoNames) {
		return protoNames[p]
	}
	return "UNKNOWN"
}

// MsgType matches the BPF enum msg_type_t.
type MsgType uint8

const (
	MsgUnknown  MsgType = 0
	MsgRequest  MsgType = 1
	MsgResponse MsgType = 2
)

func (m MsgType) String() string {
	switch m {
	case MsgRequest:
		return "REQ"
	case MsgResponse:
		return "RES"
	default:
		return "UNK"
	}
}

// DataEvent matches the packed BPF struct data_event_t.
// Field order and sizes must exactly match the C definition.
//
// C layout (packed, 4160 bytes maximum; the ring omits the unused Msg tail):
//
//	u64 timestamp_ns  u32 pid  u32 fd  u32 msg_size
//	u8 direction  u8 protocol  u8 msg_type  char comm[16]
//	u32 remote_ip  u16 remote_port  u16 capture
//	u8 remote_family  u8 remote_addr[16]  char msg[4096]
type DataEvent struct {
	TimestampNs  uint64
	PID          uint32
	FD           uint32
	MsgSize      uint32
	Direction    uint8 // 0 = send, 1 = recv
	Protocol     Protocol
	MsgType      MsgType
	Comm         [16]byte
	RemoteIP     uint32 // host byte order; 0 if unknown
	RemotePort   uint16 // host byte order; 0 if unknown
	Capture      uint16
	RemoteFamily uint8
	RemoteAddr   [16]byte // network byte order; first 4 bytes for IPv4
	Msg          [MaxMsgSize]byte
}

// CommString returns the process name with null bytes trimmed.
func (e *DataEvent) CommString() string {
	for i, b := range e.Comm {
		if b == 0 {
			return string(e.Comm[:i])
		}
	}
	return string(e.Comm[:])
}

const (
	CaptureInline uint16 = iota
	CaptureOmitted
	CaptureBodyID
)

const (
	CaptureHTTPHeader uint16 = 0x8000
	HTTPHeaderLimit          = 256
)

// RecordBytes is the tail length on the main ring, not the I/O size.
func RecordBytes(size uint32, capture uint16) uint32 {
	switch capture {
	case CaptureInline:
		return min(size, MaxMsgSize)
	case CaptureBodyID:
		return 8
	default:
		if capture >= CaptureHTTPHeader+4 && capture <= CaptureHTTPHeader+HTTPHeaderLimit {
			return uint32(capture - CaptureHTTPHeader)
		}
		return 0
	}
}

// BodyID links a detached continuation to the optional, best-effort ring.
func (e *DataEvent) BodyID() (uint64, bool) {
	if e.Capture != CaptureBodyID {
		return 0, false
	}
	return binary.LittleEndian.Uint64(e.Msg[:]), true
}

// Payload never exposes a correlation ID or a previous record's bytes.
func (e *DataEvent) Payload() []byte {
	if e.Capture == CaptureBodyID || e.Capture == CaptureOmitted {
		return nil
	}
	return e.Msg[:RecordBytes(e.MsgSize, e.Capture)]
}

// DirectionString returns "SEND" or "RECV".
func (e *DataEvent) DirectionString() string {
	if e.Direction == 0 {
		return "SEND >>>"
	}
	return "RECV <<<"
}

// RemoteIPString returns the remote IP as a dotted-decimal string.
// RemoteIP is stored in host byte order after bpf_ntohl conversion,
// so the most-significant byte is the first octet.
func (e *DataEvent) RemoteIPString() string {
	return IPv4Address(e.RemoteIP)
}

// RemoteAddressString returns the canonical dual-stack remote address.
func (e *DataEvent) RemoteAddressString() string {
	return AddressFromBytes(e.RemoteFamily, e.RemoteAddr, e.RemoteIP)
}

// SetRemoteAddress updates both the dual-stack fields and legacy IPv4 field.
func (e *DataEvent) SetRemoteAddress(address string) bool {
	family, raw, legacy, canonical := AddressFields(address, e.RemoteIP)
	if canonical == "" {
		return false
	}
	e.RemoteFamily = family
	e.RemoteAddr = raw
	e.RemoteIP = legacy
	return true
}
