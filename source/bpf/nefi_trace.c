// SPDX-License-Identifier: GPL-2.0
//
// nefi_trace.c — libbpf/CO-RE socket data capture
// Traces socket I/O via syscall tracepoints and captures payload.
// Protocol detection ported from Pixie's protocol_inference.h.

#include <linux/bpf.h>
#include <linux/errno.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include "include/nefi_kernel.h"

// byte order helpers — bpf_endian.h가 없는 환경을 위한 fallback
// __builtin_bswap*는 clang이 항상 인라인으로 처리하므로 BPF verifier 거부 없음
#ifndef bpf_ntohl
#define bpf_ntohl(x) __builtin_bswap32(x)
#define bpf_ntohs(x) __builtin_bswap16(x)
#define bpf_htonl(x) __builtin_bswap32(x)
#define bpf_htons(x) __builtin_bswap16(x)
#endif

typedef unsigned char  u8;
typedef unsigned short u16;
typedef unsigned int   u32;
typedef unsigned long long u64;
typedef long long      s64;
typedef int            s32;
typedef signed char    s8;
typedef short          s16;

#define MAX_MSG_SIZE 4096
#define PROBE_BUF_SIZE 64
#define SPLIT_BODY_CAPTURE_SIZE (PROBE_BUF_SIZE - 4)
#include "include/nefi_capture.h"
#define AF_INET 2
#define AF_INET6 10

#define PROTOCOL_ENABLE_MASK_KEY        0
#define MYSQL_DEFAULT_PORT              3306

// ─── Network address structs ────────────────────────────────────

struct sockaddr_in {
	u16 sin_family;
	u16 sin_port;   // network byte order
	u32 sin_addr;   // network byte order
	u8  sin_zero[8];
};

struct sockaddr_in6 {
	u16 sin6_family;
	u16 sin6_port;
	u32 sin6_flowinfo;
	u8  sin6_addr[16];
	u32 sin6_scope_id;
};

// ─── Protocol & message type enums (Pixie-compatible) ───────────

enum protocol_t {
	PROTO_UNKNOWN = 0,
	PROTO_HTTP    = 1,
	PROTO_HTTP2   = 2,
	PROTO_MYSQL   = 3,
	PROTO_CQL     = 4,
	PROTO_PGSQL   = 5,
	PROTO_DNS     = 6,
	PROTO_REDIS   = 7,
	PROTO_NATS    = 8,
	PROTO_MONGO   = 9,
	PROTO_KAFKA   = 10,
	PROTO_MUX     = 11,
	PROTO_AMQP    = 12,
	PROTO_TLS     = 13,
};

enum msg_type_t {
	MSG_UNKNOWN  = 0,
	MSG_REQUEST  = 1,
	MSG_RESPONSE = 2,
};

// ─── Data structures ────────────────────────────────────────────

struct data_event_t {
	u64  timestamp_ns;
	u32  pid;
	u32  fd;
	u32  msg_size;
	u8   direction; // 0 = send, 1 = recv
	u8   protocol;
	u8   msg_type;  // 0 = unknown, 1 = request, 2 = response
	char comm[16];
	u32  remote_ip;   // host byte order (bpf_ntohl applied)
	u16  remote_port; // host byte order (bpf_ntohs applied)
	u16  capture; // offset 45: inline, continuation, or flagged HTTP header length
	u8   remote_family; // AF_INET / AF_INET6; 0 if unknown
	u8   remote_addr[16]; // network byte order; first 4 bytes for AF_INET
	char msg[MAX_MSG_SIZE];
} __attribute__((packed));

_Static_assert(sizeof(struct data_event_t) == 4160, "data_event_t size must match Go DataEvent binary layout");
_Static_assert(__builtin_offsetof(struct data_event_t, timestamp_ns) == 0, "data_event_t.timestamp_ns offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, direction) == 20, "data_event_t.direction offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, comm) == 23, "data_event_t.comm offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, remote_ip) == 39, "data_event_t.remote_ip offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, remote_family) == 47, "data_event_t.remote_family offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, remote_addr) == 48, "data_event_t.remote_addr offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, msg) == 64, "data_event_t.msg offset changed");

// Local to the syscall producer. TLS and decoded gRPC retain their legacy ABI.
struct tcp_proof {
	u64 cookie;
	u64 sent;
	u64 received;
	u32 generation;
	u32 advanced;
};

struct args_t {
	u64 buf; // userspace buffer pointer
	u64 body; // optional second vector after a 4-byte prefix
	u32 fd;
	u32 segment_len; // length of body, or of first vector if unsplit
	struct tcp_proof tcp;
};

// Per-connection remote endpoint info (populated on accept/connect).
struct conn_info_t {
	u32 remote_ip;   // host byte order
	u16 remote_port; // host byte order
	u8  remote_family;
	u8  remote_addr[16];
	u8  _pad;
};

static __always_inline int read_conn_info(u64 addr_ptr, struct conn_info_t *ci)
{
	if (!addr_ptr || !ci)
		return 0;

	u16 family = 0;
	if (bpf_probe_read_user(&family, sizeof(family), (void *)addr_ptr) < 0)
		return 0;

	if (family == AF_INET) {
		struct sockaddr_in sa = {};
		if (bpf_probe_read_user(&sa, sizeof(sa), (void *)addr_ptr) < 0)
			return 0;
		ci->remote_ip = bpf_ntohl(sa.sin_addr);
		ci->remote_port = bpf_ntohs(sa.sin_port);
		ci->remote_family = AF_INET;
		ci->remote_addr[0] = (u8)(ci->remote_ip >> 24);
		ci->remote_addr[1] = (u8)(ci->remote_ip >> 16);
		ci->remote_addr[2] = (u8)(ci->remote_ip >> 8);
		ci->remote_addr[3] = (u8)ci->remote_ip;
		return 1;
	}
	if (family == AF_INET6) {
		struct sockaddr_in6 sa6 = {};
		if (bpf_probe_read_user(&sa6, sizeof(sa6), (void *)addr_ptr) < 0)
			return 0;
		ci->remote_port = bpf_ntohs(sa6.sin6_port);
		ci->remote_family = AF_INET6;
		__builtin_memcpy(ci->remote_addr, sa6.sin6_addr, sizeof(ci->remote_addr));
		return 1;
	}
	return 0;
}

// Saved sockaddr pointer across accept4/accept enter→exit.
struct accept_args_t {
	u64 sockaddr_ptr;
};

// Per-connection state for stateful protocol detection (MySQL, Kafka).
struct conn_state_t {
	u8   protocol;
	u32  prev_count;
	char prev_buf[4];
};

// ─── BPF Maps ───────────────────────────────────────────────────

struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024); // 4 MB
} events SEC(".maps");
#define TCP_ENVELOPE
#include "include/nefi_ring.h"
#include "include/nefi_http_body.h"

#include "include/nefi_stats.h"
_Static_assert(PROTO_TLS + 1 == IO_PROTOCOLS, "update socket protocol counters");

struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, u64);
} protocol_enable_mask SEC(".maps");

// Allowlist capacity is a ceiling, not the typical number of targets.
// Allocate entries only for targets currently on the list.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 131072);
	__type(key, u32);  // host PID
	__type(value, u8);
} allowed_pids SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 131072);
	__type(key, u64);  // current cgroup id
	__type(value, u8);
} allowed_cgroups SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, u64);  // pid<<32 | fd
	__type(value, u8);
} socket_fds SEC(".maps");

// Only live syscalls need storage. Keep independent directional limits so
// blocked reads cannot consume the space reserved for writes and vice versa.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, u64); // pid_tgid
	__type(value, struct args_t);
} active_send_args SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, u64);
	__type(value, struct args_t);
} active_recv_args SEC(".maps");

#include "include/nefi_tcp.h"

static __always_inline void track_io_args(void *map, u64 id, struct args_t *args)
{
	long err = bpf_map_update_elem(map, &id, args, BPF_ANY);
	if (!err)
		return;

	// A failed replacement must never let sys_exit use a stale user buffer.
	bpf_map_delete_elem(map, &id);
	struct event_stats_t *stats = cpu_stats();
	if (!stats)
		return;
	if (err == -E2BIG)
		stats->args_full++;
	else if (err == -ENOMEM)
		stats->args_nomem++;
	else
		stats->args_other++;
}

// Connection state map for stateful protocol detection.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, u64);  // pid<<32 | fd
	__type(value, struct conn_state_t);
} conn_state SEC(".maps");

// Remote endpoint info per connection.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, u64);  // pid<<32 | fd
	__type(value, struct conn_info_t);
} conn_info SEC(".maps");

// Saves sockaddr pointer from accept4/accept enter for use in exit.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, u64);  // pid_tgid
	__type(value, struct accept_args_t);
} active_accept_args SEC(".maps");

static __always_inline int is_allowed_pid(u32 pid)
{
	u8 *allowed = bpf_map_lookup_elem(&allowed_pids, &pid);
	return allowed && *allowed;
}

static __always_inline int is_allowed_cgroup(void)
{
	u64 cgroup_id = bpf_get_current_cgroup_id();
	u8 *allowed = bpf_map_lookup_elem(&allowed_cgroups, &cgroup_id);
	return allowed && *allowed;
}

static __always_inline int is_allowed_target(u32 pid)
{
	if (is_allowed_pid(pid))
		return 1;
	return is_allowed_cgroup();
}

static __always_inline void allow_pid(u32 pid)
{
	u8 value = 1;
	bpf_map_update_elem(&allowed_pids, &pid, &value, BPF_ANY);
}

// Protocol zero is never enabled. Reserve its bit for inline debug capture.
#define HTTP_FORCE_INLINE 1ULL
static __always_inline u64 enabled_protocol_mask(void)
{
	u32 key = PROTOCOL_ENABLE_MASK_KEY;
	u64 *mask = bpf_map_lookup_elem(&protocol_enable_mask, &key);
	return mask ? *mask : 0;
}

static __always_inline int protocol_enabled(u64 mask, u8 protocol)
{
	if (protocol >= 64)
		return 0;
	return (mask & (1ULL << protocol)) != 0;
}

static __always_inline int protocol_pins_connection(u8 protocol)
{
	// TLS handshake frames are an observation path, not a stable semantic
	// protocol for the fd. If pinned, a MySQL 8.x auth handshake can lock the
	// connection as TLS and hide later plaintext COM_QUERY packets.
	return protocol != PROTO_UNKNOWN && protocol != PROTO_TLS;
}

static __always_inline int should_fallback_to_mysql_port(u64 enabled_mask,
							 struct conn_info_t *ci,
							 u8 protocol)
{
	if (!protocol_enabled(enabled_mask, PROTO_MYSQL))
		return 0;
	if (protocol != PROTO_UNKNOWN && protocol != PROTO_TLS)
		return 0;
	if (!ci)
		return 0;
	return ci->remote_port == MYSQL_DEFAULT_PORT;
}

static __always_inline void capture_iov_args(struct args_t *a, u64 iov_ptr,
					     u64 iov_count, u32 fd)
{
	u64 buf = 0;
	u64 len = 0;
	bpf_probe_read_user(&buf, sizeof(buf), (void *)iov_ptr);
	bpf_probe_read_user(&len, sizeof(len), (void *)(iov_ptr + 8));

	if (!len || !buf)
		return;
	a->buf = buf;
	a->segment_len = len > 0xffffffffULL ? 0xffffffffU : (u32)len;
	a->fd = fd;

	if (iov_count <= 1 || len != 4)
		return;

	u64 next_iov = iov_ptr + 16;
	u64 body = 0;
	u64 body_len = 0;
	bpf_probe_read_user(&body, sizeof(body), (void *)next_iov);
	bpf_probe_read_user(&body_len, sizeof(body_len), (void *)(next_iov + 8));
	if (!body || body_len == 0)
		return;
	if (body_len > SPLIT_BODY_CAPTURE_SIZE)
		body_len = SPLIT_BODY_CAPTURE_SIZE;

	// Save pointers only. For readv/recvmsg, both buffers are populated on exit.
	a->body = body;
	a->segment_len = (u32)body_len;
}

static __always_inline u32 split_body_capture_len(struct args_t *a, u32 total)
{
	if (total <= 4 || !a->body)
		return 0;

	u32 body = total - 4;
	if (body > a->segment_len)
		body = a->segment_len;
	if (body > SPLIT_BODY_CAPTURE_SIZE)
		body = SPLIT_BODY_CAPTURE_SIZE;
	body &= (PROBE_BUF_SIZE - 1);
	return body;
}

static __always_inline u32 conn_state_split_body_capture_len(struct conn_state_t *cs,
							    u8 protocol,
							    u32 body_len)
{
	if (!cs || cs->prev_count != 4 || body_len == 0)
		return 0;

	u32 expected = 0;
	if (protocol == PROTO_MYSQL) {
		expected = (u32)(u8)cs->prev_buf[0] |
			   ((u32)(u8)cs->prev_buf[1] << 8) |
			   ((u32)(u8)cs->prev_buf[2] << 16);
	} else if (protocol == PROTO_KAFKA) {
		expected = ((u32)(u8)cs->prev_buf[0] << 24) |
			   ((u32)(u8)cs->prev_buf[1] << 16) |
			   ((u32)(u8)cs->prev_buf[2] << 8) |
			   (u32)(u8)cs->prev_buf[3];
		if (expected == 0)
			return 0;
	} else {
		return 0;
	}

	if (expected != body_len)
		return 0;
	if (body_len > SPLIT_BODY_CAPTURE_SIZE)
		body_len = SPLIT_BODY_CAPTURE_SIZE;
	body_len &= (PROBE_BUF_SIZE - 1);
	return body_len;
}

// ─── Helpers (ported from Pixie bpf_tools/utils.h) ──────────────

static __always_inline s32 read_big_endian_s32(const char *buf)
{
	return ((s32)(u8)buf[0] << 24) | ((s32)(u8)buf[1] << 16) |
	       ((s32)(u8)buf[2] << 8)  | (s32)(u8)buf[3];
}

static __always_inline s16 read_big_endian_s16(const char *buf)
{
	return ((s16)(u8)buf[0] << 8) | (s16)(u8)buf[1];
}

// ─── Protocol detection (ported from Pixie protocol_inference.h) ─

// HTTP/2
// 감지 조건:
//   1. HTTP/2 connection preface: "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n" (클라이언트 → 서버)
//   2. HTTP/2 프레임 헤더: [Length(3)] [Type(1)] [Flags(1)] [StreamID(4)]
//      - Type 0=DATA, 1=HEADERS, 4=SETTINGS (유효 범위 0-9)
//      - Length ≤ 16384 (디폴트 max frame size)
//      - HEADERS/DATA 프레임의 stream_id > 0
// conn_state에 PROTO_HTTP2가 저장되면 이후 프레임은 추론 없이 통과한다.
static __noinline u8 infer_http2(const char *buf, u32 count)
{
	if (count < 9)
		return MSG_UNKNOWN;

	// HTTP/2 connection preface (클라이언트 전송)
	if (buf[0] == 'P' && buf[1] == 'R' && buf[2] == 'I' && buf[3] == ' ')
		return MSG_REQUEST;

	// HTTP/2 frame heuristic
	u8 ftype = (u8)buf[3];
	if (ftype > 9)
		return MSG_UNKNOWN;

	u32 length = ((u32)(u8)buf[0] << 16) | ((u32)(u8)buf[1] << 8) | (u8)buf[2];
	if (length > 16384)
		return MSG_UNKNOWN;

	// HEADERS(1) 또는 DATA(0) 프레임: stream_id > 0 이어야 함
	if (ftype == 0 || ftype == 1) {
		u32 sid = ((u32)(u8)buf[5] << 24) | ((u32)(u8)buf[6] << 16) |
		          ((u32)(u8)buf[7] << 8)  | (u8)buf[8];
		sid &= 0x7FFFFFFF;
		if (sid == 0)
			return MSG_UNKNOWN;
		// 홀수 stream_id = 클라이언트 개시 (요청), 짝수 = 서버 개시 (응답)
		return (sid & 1) ? MSG_REQUEST : MSG_RESPONSE;
	}

	// SETTINGS(4): stream_id=0, 서버/클라이언트 모두 보낼 수 있음
	if (ftype == 4) {
		u32 sid = ((u32)(u8)buf[5] << 24) | ((u32)(u8)buf[6] << 16) |
		          ((u32)(u8)buf[7] << 8)  | (u8)buf[8];
		sid &= 0x7FFFFFFF;
		if (sid == 0)
			return MSG_REQUEST; // 연결 초기 SETTINGS
	}

	return MSG_UNKNOWN;
}

// HTTP (Pixie: infer_http_message)
static __noinline u8 infer_http(const char *buf, u32 count)
{
	if (count < 16)
		return MSG_UNKNOWN;

	// Response: HTTP/...
	if (buf[0] == 'H' && buf[1] == 'T' && buf[2] == 'T' && buf[3] == 'P')
		return MSG_RESPONSE;
	// GET
	if (buf[0] == 'G' && buf[1] == 'E' && buf[2] == 'T')
		return MSG_REQUEST;
	// HEAD
	if (buf[0] == 'H' && buf[1] == 'E' && buf[2] == 'A' && buf[3] == 'D')
		return MSG_REQUEST;
	// POST
	if (buf[0] == 'P' && buf[1] == 'O' && buf[2] == 'S' && buf[3] == 'T')
		return MSG_REQUEST;
	// PUT
	if (buf[0] == 'P' && buf[1] == 'U' && buf[2] == 'T')
		return MSG_REQUEST;
	// DELETE
	if (count >= 16 && buf[0] == 'D' && buf[1] == 'E' && buf[2] == 'L' &&
	    buf[3] == 'E' && buf[4] == 'T' && buf[5] == 'E')
		return MSG_REQUEST;
	// PATCH
	if (buf[0] == 'P' && buf[1] == 'A' && buf[2] == 'T' && buf[3] == 'C' &&
	    buf[4] == 'H')
		return MSG_REQUEST;
	// OPTIONS
	if (count >= 16 && buf[0] == 'O' && buf[1] == 'P' && buf[2] == 'T')
		return MSG_REQUEST;
	// CONNECT
	if (count >= 16 && buf[0] == 'C' && buf[1] == 'O' && buf[2] == 'N' &&
	    buf[3] == 'N')
		return MSG_REQUEST;

	return MSG_UNKNOWN;
}

// TLS (Pixie: infer_tls_message)
static __noinline u8 infer_tls(const char *buf, u32 count)
{
	if (count < 6)
		return MSG_UNKNOWN;

	u8 content_type = (u8)buf[0];
	if (content_type != 0x16) // Handshake
		return MSG_UNKNOWN;

	u16 version = ((u16)(u8)buf[1] << 8) | (u8)buf[2];
	if (version < 0x0300 || version > 0x0304)
		return MSG_UNKNOWN;

	u8 handshake_type = (u8)buf[5];
	if (handshake_type == 2)
		return MSG_RESPONSE; // ServerHello
	if (handshake_type == 1)
		return MSG_REQUEST; // ClientHello

	return MSG_UNKNOWN;
}

// CQL / Cassandra (Pixie: infer_cql_message)
static __noinline u8 infer_cql(const char *buf, u32 count)
{
	if (count < 9)
		return MSG_UNKNOWN;

	u8 request = ((u8)buf[0] & 0x80) == 0x00;
	u8 version = (u8)buf[0] & 0x7f;
	u8 flags   = (u8)buf[1];
	u8 opcode  = (u8)buf[4];

	if (version < 3 || version > 5)
		return MSG_UNKNOWN;
	if ((flags & 0xf0) != 0)
		return MSG_UNKNOWN;

	s32 length = read_big_endian_s32(buf + 5);
	if (length > 10000)
		return MSG_UNKNOWN;

	// Metadata parser supports QUERY/PREPARE/EXECUTE/BATCH requests.
	if (opcode == 0x07 || opcode == 0x09 ||
	    opcode == 0x0a || opcode == 0x0d)
		return request ? MSG_REQUEST : MSG_UNKNOWN;

	// Metadata parser supports ERROR/RESULT responses.
	if (opcode == 0x00 || opcode == 0x08)
		return !request ? MSG_RESPONSE : MSG_UNKNOWN;

	return MSG_UNKNOWN;
}

// MongoDB (Pixie: infer_mongo_message)
static __noinline u8 infer_mongo(const char *buf, u32 count)
{
	if (count < 16)
		return MSG_UNKNOWN;

	s32 msg_len    = (s32)((u32)(u8)buf[0] | ((u32)(u8)buf[1] << 8) |
	                 ((u32)(u8)buf[2] << 16) | ((u32)(u8)buf[3] << 24));
	s32 request_id = (s32)((u32)(u8)buf[4] | ((u32)(u8)buf[5] << 8) |
	                 ((u32)(u8)buf[6] << 16) | ((u32)(u8)buf[7] << 24));
	s32 response_to = (s32)((u32)(u8)buf[8] | ((u32)(u8)buf[9] << 8) |
	                  ((u32)(u8)buf[10] << 16) | ((u32)(u8)buf[11] << 24));
	s32 opcode     = (s32)((u32)(u8)buf[12] | ((u32)(u8)buf[13] << 8) |
	                 ((u32)(u8)buf[14] << 16) | ((u32)(u8)buf[15] << 24));

	if (msg_len < 16)
		return MSG_UNKNOWN;
	if (msg_len > 48000000)
		return MSG_UNKNOWN;
	if (request_id < 0)
		return MSG_UNKNOWN;
	if (response_to < 0)
		return MSG_UNKNOWN;

	// Supported request opcodes: OP_QUERY(2004), OP_MSG(2013).
	// Legacy write/get-more/kill-cursor opcodes and OP_COMPRESSED are not
	// parsed by the metadata-only Mongo parser, so leave them to TCP fallback.
	if (opcode == 2004 || opcode == 2013) {
		if (response_to == 0)
			return MSG_REQUEST;
	}

	// Response inference is enabled only when Mongo tracing itself is enabled.
	// Require a non-zero responseTo plus common response opcodes to reduce
	// cross-protocol false positives.
	if (response_to != 0 && (opcode == 1 || opcode == 2013))
		return MSG_RESPONSE;

	return MSG_UNKNOWN;
}

// PostgreSQL (Pixie: infer_pgsql_message)
static __noinline u8 infer_pgsql(const char *buf, u32 count)
{
	// Metadata parser supports simple query messages only.
	if (count >= 5 && (u8)buf[0] == 'Q') {
		s32 len = read_big_endian_s32(buf + 1);
		if (len >= 8 && len <= 30000)
			return MSG_REQUEST;
	}

	return MSG_UNKNOWN;
}

// MySQL (Pixie: infer_mysql_message — with conn_state for split reads)
static __noinline u8 infer_mysql(const char *buf, u32 count,
				 struct conn_state_t *cs)
{
	u8 use_prev = 0;
	if (cs && cs->prev_count == 4) {
		u32 expected = (u32)(u8)cs->prev_buf[0] |
			       ((u32)(u8)cs->prev_buf[1] << 8) |
			       ((u32)(u8)cs->prev_buf[2] << 16);
		if (expected == count)
			use_prev = 1;
	}

	u32 total = use_prev ? count + 4 : count;
	if (total < 5)
		return MSG_UNKNOWN;

	u32 len;
	u8 seq, com;

	if (use_prev) {
		len = (u32)(u8)cs->prev_buf[0] |
		      ((u32)(u8)cs->prev_buf[1] << 8) |
		      ((u32)(u8)cs->prev_buf[2] << 16);
		seq = (u8)cs->prev_buf[3];
		com = (u8)buf[0];
	} else {
		len = (u32)(u8)buf[0] | ((u32)(u8)buf[1] << 8) |
		      ((u32)(u8)buf[2] << 16);
		seq = (u8)buf[3];
		com = (u8)buf[4];
	}

	if (seq != 0)
		return MSG_UNKNOWN;
	if (len == 0 || len > 10000)
		return MSG_UNKNOWN;

	// Metadata parser supports COM_QUERY(0x03) and COM_STMT_PREPARE(0x16).
	if (com == 0x03 || com == 0x16)
		return MSG_REQUEST;

	return MSG_UNKNOWN;
}

// Kafka (Pixie: infer_kafka_message — with conn_state for split reads)
#define KAFKA_MAX_API_VERSION 16

static __noinline u8 infer_kafka(const char *buf, u32 count,
				 struct conn_state_t *cs)
{
	u8 use_prev = 0;
	if (cs && cs->prev_count == 4) {
		s32 expected = read_big_endian_s32(cs->prev_buf);
		if (expected > 0 && (u32)expected == count)
			use_prev = 1;
	}

	u32 total = use_prev ? count + 4 : count;
	if (total < 12)
		return MSG_UNKNOWN;

	s32 msg_size;
	const char *req_buf;

	if (use_prev) {
		msg_size = (s32)total;
		req_buf = buf;
	} else {
		msg_size = read_big_endian_s32(buf) + 4;
		req_buf = buf + 4;
	}

	if (msg_size < 0 || (u32)msg_size != total)
		return MSG_UNKNOWN;

	s16 api_key = read_big_endian_s16(req_buf);
	s16 api_ver = read_big_endian_s16(req_buf + 2);
	s32 corr_id = read_big_endian_s32(req_buf + 4);

	if (api_key < 0 || api_key > 62)
		return MSG_UNKNOWN;
	if (api_ver < 0 || api_ver > KAFKA_MAX_API_VERSION)
		return MSG_UNKNOWN;
	if (corr_id < 0)
		return MSG_UNKNOWN;

	// Metadata parser currently supports semantic Produce/Fetch traffic only.
	if (api_key != 0 && api_key != 1)
		return MSG_UNKNOWN;

	return MSG_REQUEST;
}

// AMQP (Pixie: infer_amqp_message)
static __noinline u8 infer_amqp(const char *buf, u32 count)
{
	if (count < 11)
		return MSG_UNKNOWN;

	u8 frame_type = (u8)buf[0];
	if (frame_type != 1) // Method frame
		return MSG_UNKNOWN;

	s16 class_id  = read_big_endian_s16(buf + 7);
	s16 method_id = read_big_endian_s16(buf + 9);

	// Connection.Close
	if (class_id == 10 && method_id == 50)
		return MSG_RESPONSE;
	// Channel.Close
	if (class_id == 20 && method_id == 40)
		return MSG_RESPONSE;
	// Basic.Publish / Basic.Return / Basic.Deliver / Basic.Ack / Basic.Nack
	if (class_id == 60 && method_id == 40)
		return MSG_REQUEST;
	if (class_id == 60 && method_id == 50)
		return MSG_RESPONSE;
	if (class_id == 60 && method_id == 60)
		return MSG_RESPONSE;
	if (class_id == 60 && method_id == 80)
		return MSG_RESPONSE;
	if (class_id == 60 && method_id == 120)
		return MSG_RESPONSE;
	// Confirm.Select / Confirm.SelectOk
	if (class_id == 85 && method_id == 10)
		return MSG_REQUEST;
	if (class_id == 85 && method_id == 11)
		return MSG_RESPONSE;

	return MSG_UNKNOWN;
}

// DNS (Pixie: infer_dns_message)
static __noinline u8 infer_dns(const char *buf, u32 count)
{
	if (count < 12 || count > 512)
		return MSG_UNKNOWN;

	u16 flags       = ((u16)(u8)buf[2] << 8) | (u8)buf[3];
	u16 num_questions = ((u16)(u8)buf[4] << 8) | (u8)buf[5];
	u16 num_answers = ((u16)(u8)buf[6] << 8) | (u8)buf[7];
	u16 num_auth    = ((u16)(u8)buf[8] << 8) | (u8)buf[9];
	u16 num_addl    = ((u16)(u8)buf[10] << 8) | (u8)buf[11];

	u8 qr     = (flags >> 15) & 0x1;
	u8 opcode = (flags >> 11) & 0xf;
	u8 zero   = (flags >> 6) & 0x1;

	if (zero != 0)
		return MSG_UNKNOWN;
	if (opcode != 0)
		return MSG_UNKNOWN;
	if (num_questions == 0 || num_questions > 10)
		return MSG_UNKNOWN;

	u32 num_rr = num_questions + num_answers + num_auth + num_addl;
	if (num_rr > 25)
		return MSG_UNKNOWN;

	return qr == 0 ? MSG_REQUEST : MSG_RESPONSE;
}

// Redis (Pixie: is_redis_message)
static __noinline u8 infer_redis(const char *buf, u32 count)
{
	if (count < 3 || count > PROBE_BUF_SIZE)
		return MSG_UNKNOWN;

	u8 first = (u8)buf[0];
	if (first != '+' && first != '-' && first != ':' &&
	    first != '$' && first != '*')
		return MSG_UNKNOWN;

	// Verify \r\n terminal sequence (bound index for verifier)
	u32 idx = (count - 2) & (PROBE_BUF_SIZE - 1);
	if ((u8)buf[idx] != '\r' || (u8)buf[idx + 1] != '\n')
		return MSG_UNKNOWN;

	// Redis can't distinguish request/response without parsing
	return MSG_REQUEST; // placeholder — direction tells the real story
}

// NATS (Pixie: infer_nats_message)
static __noinline u8 infer_nats(const char *buf, u32 count)
{
	if (count < 3 || count > PROBE_BUF_SIZE)
		return MSG_UNKNOWN;

	// Verify \r\n terminal sequence (bound index for verifier)
	u32 idx = (count - 2) & (PROBE_BUF_SIZE - 1);
	if ((u8)buf[idx] != '\r' || (u8)buf[idx + 1] != '\n')
		return MSG_UNKNOWN;

	// Client commands parsed into metadata.
	if (buf[0] == 'S' && buf[1] == 'U' && buf[2] == 'B')
		return MSG_REQUEST;
	if (buf[0] == 'P' && buf[1] == 'U' && buf[2] == 'B')
		return MSG_REQUEST;

	// Server commands parsed into metadata.
	if (buf[0] == 'M' && buf[1] == 'S' && buf[2] == 'G')
		return MSG_RESPONSE;
	if (count >= 4 && buf[0] == '-' && buf[1] == 'E' &&
	    buf[2] == 'R' && buf[3] == 'R')
		return MSG_RESPONSE;

	return MSG_UNKNOWN;
}

// Mux (Pixie: infer_mux_message)
static __noinline u8 infer_mux(const char *buf, u32 count)
{
	if (count < 8)
		return MSG_UNKNOWN;

	s32 type_and_tag = read_big_endian_s32(buf + 4);
	s8 mtype = (s8)((type_and_tag >> 24) & 0xff);
	u32 tag = type_and_tag & 0xffffff;

	u8 result;
	switch (mtype) {
	case 2:   // Tdispatch
	case 68:  // Tinit
	case 127: // RerrOld
		result = MSG_REQUEST;
		break;
	case -2:   // Rdispatch
	case -68:  // Rinit
	case -128: // Rerr
		result = MSG_RESPONSE;
		break;
	default:
		return MSG_UNKNOWN;
	}

	if (tag < 1 || tag > ((1 << 23) - 1))
		return MSG_UNKNOWN;

	// Tinit/Rinit: verify "mux-framer" string at offset 14
	if (mtype == 68 || mtype == -68) {
		if (count < 24)
			return MSG_UNKNOWN;
		if (buf[14] != 'm' || buf[15] != 'u' || buf[16] != 'x' ||
		    buf[17] != '-' || buf[18] != 'f' || buf[19] != 'r' ||
		    buf[20] != 'a' || buf[21] != 'm' || buf[22] != 'e' ||
		    buf[23] != 'r')
			return MSG_UNKNOWN;
	}

	// Tdispatch: verify "com.twitter" context key at offset 12
	if (mtype == 2) {
		if (count < 23)
			return MSG_UNKNOWN;
		if (buf[12] != 'c' || buf[13] != 'o' || buf[14] != 'm' ||
		    buf[15] != '.' || buf[16] != 't' || buf[17] != 'w' ||
		    buf[18] != 'i' || buf[19] != 't' || buf[20] != 't' ||
		    buf[21] != 'e' || buf[22] != 'r')
			return MSG_UNKNOWN;
	}

	// Rdispatch: verify reply status
	if (mtype == -2) {
		u8 status = (u8)buf[8];
		if (status > 2) // 0=Ok, 1=Error, 2=Nack
			return MSG_UNKNOWN;
	}

	return result;
}

// ─── Master protocol inference (Pixie infer_protocol order) ─────

struct infer_result_t {
	u8 protocol;
	u8 msg_type;
};

// Only at TCP byte zero: recognize setup before the first semantic command.
// Kafka's declared size is the frame length, not the current syscall size.
static __noinline u8 infer_setup(const char *b, u32 n, u64 mask)
{
	// NATS starts with a server INFO, often longer than the probe window.
	if (protocol_enabled(mask, PROTO_NATS) && n >= 6 &&
	    read_big_endian_s32(b) == 0x494e464f && b[4] == ' ' && b[5] == '{')
		return PROTO_NATS;
	// Native CQL clients negotiate OPTIONS/STARTUP before the first query.
	if (protocol_enabled(mask, PROTO_CQL) && n >= 9 &&
	    (b[0] == 3 || b[0] == 4) && !b[1] && (u8)b[2] < 128) {
		u32 size = read_big_endian_s32(b + 5);
		if ((b[4] == 5 && !size) || (b[4] == 1 && size >= 2 && size <= 8183))
			return PROTO_CQL;
	}
	if (protocol_enabled(mask, PROTO_MYSQL) && n >= 6 && (u8)b[0] >= 32 &&
	    !b[1] && !b[2] && !b[3] && b[4] == 10 && b[5] >= '0' && b[5] <= '9')
		return PROTO_MYSQL;
	if (protocol_enabled(mask, PROTO_PGSQL) &&
	    ((n >= 9 && read_big_endian_s32(b) >= 9 && read_big_endian_s32(b) <= 8192 &&
	      read_big_endian_s32(b + 4) == 196608 && b[8] >= 'a' && b[8] <= 'z') ||
	     (n >= 5 && b[0] == 'P' && read_big_endian_s32(b + 1) >= 8 &&
	      read_big_endian_s32(b + 1) < 8192)))
		return PROTO_PGSQL;
	if (protocol_enabled(mask, PROTO_AMQP) && n >= 8 &&
	    read_big_endian_s32(b) == 0x414d5150 && read_big_endian_s32(b + 4) == 0x00000901)
		return PROTO_AMQP;
	if (protocol_enabled(mask, PROTO_KAFKA) && n >= 12 &&
	    read_big_endian_s32(b) >= 10 && read_big_endian_s32(b) <= 8188 &&
	    !b[4] && (b[5] == 0 || b[5] == 1 || b[5] == 18 || b[5] == 3) &&
	    !b[6] && (u8)b[7] <= KAFKA_MAX_API_VERSION && read_big_endian_s32(b + 8) >= 0)
		return PROTO_KAFKA;
	return PROTO_UNKNOWN;
}

static __always_inline struct infer_result_t infer_protocol(
	const char *buf, u32 count, struct conn_state_t *cs, u64 enabled_mask)
{
	struct infer_result_t r = {PROTO_UNKNOWN, MSG_UNKNOWN};
	u8 t;

	// Order matches Pixie: TLS → HTTP/2 → HTTP → CQL → Mongo → PgSQL →
	//                      MySQL → Mux → Kafka → DNS → AMQP → Redis → NATS
	// HTTP/2를 HTTP보다 먼저 시도한다: "PRI " 는 HTTP 패턴과 겹치지 않으나
	// 프레임 휴리스틱이 HTTP 응답("HTTP/")과 충돌할 수 있어 순서가 중요하다.

	if (protocol_enabled(enabled_mask, PROTO_TLS) &&
	    (t = infer_tls(buf, count)) != MSG_UNKNOWN) {
		r.protocol = PROTO_TLS; r.msg_type = t; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_HTTP2) &&
	    (t = infer_http2(buf, count)) != MSG_UNKNOWN) {
		r.protocol = PROTO_HTTP2; r.msg_type = t; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_HTTP) &&
	    (t = infer_http(buf, count)) != MSG_UNKNOWN) {
		r.protocol = PROTO_HTTP; r.msg_type = t; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_CQL) &&
	    (t = infer_cql(buf, count)) != MSG_UNKNOWN) {
		r.protocol = PROTO_CQL; r.msg_type = t; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_MONGO) &&
	    (t = infer_mongo(buf, count)) != MSG_UNKNOWN) {
		r.protocol = PROTO_MONGO; r.msg_type = t; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_PGSQL) &&
	    (t = infer_pgsql(buf, count)) != MSG_UNKNOWN) {
		r.protocol = PROTO_PGSQL; r.msg_type = t; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_MYSQL) &&
	    (t = infer_mysql(buf, count, cs)) != MSG_UNKNOWN) {
		r.protocol = PROTO_MYSQL; r.msg_type = t; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_MUX) &&
	    (t = infer_mux(buf, count)) != MSG_UNKNOWN) {
		r.protocol = PROTO_MUX; r.msg_type = t; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_KAFKA) &&
	    (t = infer_kafka(buf, count, cs)) != MSG_UNKNOWN) {
		r.protocol = PROTO_KAFKA; r.msg_type = t; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_DNS) &&
	    (t = infer_dns(buf, count)) != MSG_UNKNOWN) {
		r.protocol = PROTO_DNS; r.msg_type = t; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_AMQP) &&
	    (t = infer_amqp(buf, count)) != MSG_UNKNOWN) {
		r.protocol = PROTO_AMQP; r.msg_type = t; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_REDIS) &&
	    infer_redis(buf, count) != MSG_UNKNOWN) {
		r.protocol = PROTO_REDIS; r.msg_type = MSG_UNKNOWN; return r;
	}
	if (protocol_enabled(enabled_mask, PROTO_NATS) &&
	    (t = infer_nats(buf, count)) != MSG_UNKNOWN) {
		r.protocol = PROTO_NATS; r.msg_type = t; return r;
	}

	return r;
}

// ─── Emit helper ────────────────────────────────────────────────

static __always_inline int emit_event(struct args_t *a, long bytes, u8 direction)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	u64 conn_key = ((u64)pid << 32) | (u32)a->fd;
	// Count even disabled and unclassified protocols; never count uprobes.
	struct event_stats_t *stats = cpu_stats();
	if (stats) {
		stats->traffic[direction].calls++;
		stats->traffic[direction].bytes += bytes;
	}
	u64 proto_mask = enabled_protocol_mask();
	if (proto_mask == 0)
		return 0;

	// ── Phase 1: protocol inference on a small stack buffer ──
	// Only populate the larger scratch record after protocol filtering.
	// A vector syscall returns a total across discontiguous buffers.
	const u64 io_bytes = bytes;
	if (!a->body && a->segment_len && bytes > a->segment_len)
		bytes = a->segment_len;
	char probe[PROBE_BUF_SIZE];
	__builtin_memset(probe, 0, PROBE_BUF_SIZE);
	u32 probe_len = (u32)bytes;
	if (probe_len >= PROBE_BUF_SIZE)
		probe_len = PROBE_BUF_SIZE - 1;
	probe_len &= (PROBE_BUF_SIZE - 1); // verifier: prove max 63
	u32 split_body_len = split_body_capture_len(a, (u32)bytes);
	long probe_status = -1;
	if (split_body_len) {
		bpf_probe_read_user(probe, 4, (void *)a->buf);
		probe_len = 4 + split_body_len;
#pragma unroll
		for (int i = 0; i < SPLIT_BODY_CAPTURE_SIZE; i++) {
			if (i < split_body_len)
				bpf_probe_read_user(&probe[4 + i], 1,
						    (void *)(a->body + i));
		}
	} else {
		probe_status = bpf_probe_read_user(probe, capture_size(bytes, PROBE_BUF_SIZE), (void *)a->buf);
	}

	struct conn_state_t *cs = bpf_map_lookup_elem(&conn_state, &conn_key);
	struct conn_info_t *ci = bpf_map_lookup_elem(&conn_info, &conn_key);

	u8 proto;
	u8 mtype;

	if (cs && cs->protocol != PROTO_UNKNOWN) {
		proto = cs->protocol;
		mtype = MSG_UNKNOWN;
	} else {
		struct infer_result_t r = infer_protocol(probe, probe_len, cs, proto_mask);
		// The first fragment may be shorter than the normal inference window.
		if ((proto_mask & TCP_TRACK) && a->tcp.cookie && !a->tcp.sent && !a->tcp.received &&
		    !probe_status) {
			u8 setup = infer_setup(probe, probe_len, proto_mask);
			if (setup != PROTO_UNKNOWN)
				r.protocol = setup;
			else if (r.protocol == PROTO_UNKNOWN && protocol_enabled(proto_mask, PROTO_HTTP) && http_start(probe))
				r.protocol = PROTO_HTTP;
			else if (r.protocol == PROTO_UNKNOWN && protocol_enabled(proto_mask, PROTO_REDIS) && probe[0] == '*' &&
				 probe_len >= 2 && probe[1] >= '1' && probe[1] <= '9')
				r.protocol = PROTO_REDIS;
		}
		proto = r.protocol;
		mtype = r.msg_type;

		if (protocol_pins_connection(r.protocol)) {
			struct conn_state_t new_cs = {};
			new_cs.protocol = r.protocol;
			bpf_map_update_elem(&conn_state, &conn_key, &new_cs, BPF_ANY);
		}
	}

	// A tracked parser needs each original syscall exactly once. Never fold
	// an earlier 4-byte header into the current byte range.
	u32 state_split_body_len = (proto_mask & TCP_TRACK) ? 0 :
		conn_state_split_body_capture_len(cs, proto, (u32)bytes);
	char state_prefix[4] = {};
	if (cs && state_split_body_len > 0) {
		state_prefix[0] = cs->prev_buf[0];
		state_prefix[1] = cs->prev_buf[1];
		state_prefix[2] = cs->prev_buf[2];
		state_prefix[3] = cs->prev_buf[3];
	}

	// Save prev_buf for MySQL/Kafka split-read detection. Keep doing this
	// after a connection is pinned, because long-lived clients can split every
	// packet as 4-byte header syscall followed by body syscall.
	u8 saved_split_header = 0;
	if (!(proto_mask & TCP_TRACK) && probe_len == 4 &&
	    ((proto == PROTO_MYSQL || proto == PROTO_KAFKA) ||
	     (cs == 0 && (protocol_enabled(proto_mask, PROTO_MYSQL) ||
			  protocol_enabled(proto_mask, PROTO_KAFKA))))) {
		struct conn_state_t new_cs = {};
		if (protocol_pins_connection(proto))
			new_cs.protocol = proto;
		new_cs.prev_count = 4;
		new_cs.prev_buf[0] = probe[0];
		new_cs.prev_buf[1] = probe[1];
		new_cs.prev_buf[2] = probe[2];
		new_cs.prev_buf[3] = probe[3];
		bpf_map_update_elem(&conn_state, &conn_key, &new_cs, BPF_ANY);
		saved_split_header = 1;
	} else if (cs && protocol_pins_connection(proto)) {
		struct conn_state_t new_cs = {};
		new_cs.protocol = proto;
		new_cs.prev_count = 0;
		bpf_map_update_elem(&conn_state, &conn_key, &new_cs, BPF_ANY);
	} else if (cs) {
		bpf_map_delete_elem(&conn_state, &conn_key);
	}

	// Header-only MySQL/Kafka split events only prime conn_state. They cannot
	// produce semantic metadata by themselves, so avoid ringbuf pressure and
	// userspace filtered-event noise.
	if (saved_split_header)
		return 0;

	if (should_fallback_to_mysql_port(proto_mask, ci, proto)) {
		proto = PROTO_MYSQL;
		mtype = MSG_UNKNOWN;
	}

	if (proto == PROTO_UNKNOWN)
		return 0;
	if (!protocol_enabled(proto_mask, proto))
		return 0;

	// ── Phase 2: build the captured prefix and publish it atomically ──
	struct data_event_t *event = begin_event();
	if (!event) {
		count_io(proto, direction, io_bytes, -1);
		return 0;
	}

	event->timestamp_ns = bpf_ktime_get_ns();
	event->pid       = pid;
	event->fd        = a->fd;
	event->direction = direction;
	u32 msg_size = (u32)bytes;
	if (split_body_len)
		msg_size = 4 + split_body_len;
	else if (state_split_body_len > 0)
		msg_size = 4 + state_split_body_len;
	event->msg_size  = msg_size;
	event->protocol  = proto;
	event->msg_type  = mtype;
	bpf_get_current_comm(&event->comm, sizeof(event->comm));

	if (ci) {
		event->remote_ip   = ci->remote_ip;
		event->remote_port = ci->remote_port;
		event->remote_family = ci->remote_family;
		__builtin_memcpy(event->remote_addr, ci->remote_addr, sizeof(event->remote_addr));
	} else {
		event->remote_ip   = 0;
		event->remote_port = 0;
		event->remote_family = 0;
		__builtin_memset(event->remote_addr, 0, sizeof(event->remote_addr));
	}
	event->capture = 0;
	if (proto_mask & TCP_TRACK) {
		struct tcp_proof *proof = event_proof(event);
		*proof = a->tcp;
		// High bit: the payload cannot be used as a contiguous stream segment.
		proof->advanced = (u32)io_bytes;
		if (!a->tcp.cookie || a->tcp.advanced != io_bytes || split_body_len ||
		    state_split_body_len || bytes != io_bytes)
			proof->advanced |= 0x80000000U;
		event->direction |= 0x80;
	}

	long ret;
	if (proto == PROTO_HTTP && bytes >= MAX_MSG_SIZE && !a->segment_len &&
	    !(proto_mask & HTTP_FORCE_INLINE) && !probe_status) {
		if (http_start(probe)) {
			u32 end = short_http_header(event, a->buf);
			if (end >= 4 && end <= HTTP_HEADER_LIMIT) {
				event->capture = HTTP_HEADER_FLAG | end;
				ret = submit_record(event, __builtin_offsetof(struct data_event_t, msg) + end);
				goto submitted;
			}
		} else if (mtype == MSG_UNKNOWN) {
			ret = output_continuation(event, a->buf);
			goto submitted;
		}
	}
	if (split_body_len) {
		__builtin_memcpy(event->msg, probe, PROBE_BUF_SIZE);
	} else if (state_split_body_len > 0) {
		event->msg[0] = state_prefix[0];
		event->msg[1] = state_prefix[1];
		event->msg[2] = state_prefix[2];
		event->msg[3] = state_prefix[3];
#pragma unroll
		for (int i = 0; i < SPLIT_BODY_CAPTURE_SIZE; i++) {
			if (i < state_split_body_len)
				bpf_probe_read_user(&event->msg[4 + i], 1,
						    (void *)(a->buf + i));
		}
	} else {
		if (bpf_probe_read_user(&event->msg, capture_size(bytes, MAX_MSG_SIZE), (void *)a->buf)
		    && (proto_mask & TCP_TRACK))
			event_proof(event)->advanced |= 0x80000000U;
	}

	ret = output_event(event);
submitted:
	count_io(proto, direction, io_bytes, ret);
	return 0;
}

// ─── Track short-lived child processes ──────────────────────────

SEC("tracepoint/sched/sched_process_fork")
int tp_sched_process_fork(struct trace_event_raw_sched_process_fork *ctx)
{
	u32 parent_pid = (u32)ctx->parent_pid;
	u32 child_pid = (u32)ctx->child_pid;

	if (child_pid == 0)
		return 0;

	if (is_allowed_target(parent_pid))
		allow_pid(child_pid);

	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int tp_sched_process_exit(void *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;

	bpf_map_delete_elem(&allowed_pids, &pid);
	return 0;
}

// ─── Track socket FDs via connect / accept ──────────────────────

SEC("tracepoint/syscalls/sys_enter_connect")
int tp_sys_enter_connect(struct trace_event_raw_sys_enter *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	int fd  = (int)ctx->args[0];

	u64 key = ((u64)pid << 32) | (u32)fd;
	u8 val  = 1;
	bpf_map_update_elem(&socket_fds, &key, &val, BPF_ANY);

	// Extract a dual-stack remote endpoint.
	u64 addr_ptr = ctx->args[1];
	if (addr_ptr) {
		struct conn_info_t ci = {};
		if (read_conn_info(addr_ptr, &ci))
			bpf_map_update_elem(&conn_info, &key, &ci, BPF_ANY);
	}
	return 0;
}

// accept4 enter: save sockaddr pointer for exit handler.
SEC("tracepoint/syscalls/sys_enter_accept4")
int tp_sys_enter_accept4(struct trace_event_raw_sys_enter *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	struct accept_args_t a = {};
	a.sockaddr_ptr = ctx->args[1]; // struct sockaddr *addr (output param)
	bpf_map_update_elem(&active_accept_args, &id, &a, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_accept4")
int tp_sys_exit_accept4(struct trace_event_raw_sys_exit *ctx)
{
	long fd = ctx->ret;
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;

	if (!is_allowed_target(pid)) {
		bpf_map_delete_elem(&active_accept_args, &id);
		return 0;
	}

	if (fd < 0) {
		bpf_map_delete_elem(&active_accept_args, &id);
		return 0;
	}

	u64 key = ((u64)pid << 32) | (u32)fd;
	u8 val  = 1;
	bpf_map_update_elem(&socket_fds, &key, &val, BPF_ANY);

	// Read remote addr written by kernel into the sockaddr output param.
	struct accept_args_t *aa = bpf_map_lookup_elem(&active_accept_args, &id);
	if (aa && aa->sockaddr_ptr) {
		struct conn_info_t ci = {};
		if (read_conn_info(aa->sockaddr_ptr, &ci))
			bpf_map_update_elem(&conn_info, &key, &ci, BPF_ANY);
	}
	bpf_map_delete_elem(&active_accept_args, &id);
	return 0;
}

// accept (legacy syscall) — some JVM versions use accept() instead of accept4()
SEC("tracepoint/syscalls/sys_enter_accept")
int tp_sys_enter_accept(struct trace_event_raw_sys_enter *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	struct accept_args_t a = {};
	a.sockaddr_ptr = ctx->args[1];
	bpf_map_update_elem(&active_accept_args, &id, &a, BPF_ANY);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_accept")
int tp_sys_exit_accept(struct trace_event_raw_sys_exit *ctx)
{
	long fd = ctx->ret;
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;

	if (!is_allowed_target(pid)) {
		bpf_map_delete_elem(&active_accept_args, &id);
		return 0;
	}

	if (fd < 0) {
		bpf_map_delete_elem(&active_accept_args, &id);
		return 0;
	}

	u64 key = ((u64)pid << 32) | (u32)fd;
	u8 val  = 1;
	bpf_map_update_elem(&socket_fds, &key, &val, BPF_ANY);

	struct accept_args_t *aa = bpf_map_lookup_elem(&active_accept_args, &id);
	if (aa && aa->sockaddr_ptr) {
		struct conn_info_t ci = {};
		if (read_conn_info(aa->sockaddr_ptr, &ci))
			bpf_map_update_elem(&conn_info, &key, &ci, BPF_ANY);
	}
	bpf_map_delete_elem(&active_accept_args, &id);
	return 0;
}

// ─── write (socket only) ────────────────────────────────────────

static __always_inline int enter_write(struct trace_event_raw_sys_enter *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	int fd  = (int)ctx->args[0];

	if (fd <= 2)
		return 0;

	u64 sock_key = ((u64)pid << 32) | (u32)fd;
	if (!bpf_map_lookup_elem(&socket_fds, &sock_key))
		return 0;

	struct args_t a = {};
	a.buf = ctx->args[1];
	a.fd  = (u32)fd;
	track_io_args(&active_send_args, id, &a);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_write")
int tp_sys_enter_write(struct trace_event_raw_sys_enter *ctx)
{
	return enter_write(ctx);
}

// On kernels with a dynamic write buffer the loader selects this hook
// instead of sys_enter_write, which can silently miss writes.
SEC("tracepoint/raw_syscalls/sys_enter")
int tp_raw_enter_write(struct trace_event_raw_sys_enter *ctx)
{
	// Use the target syscall ABI, not the build host's asm/unistd.h.
#if defined(__TARGET_ARCH_x86)
	const long nr_write = 1;
#elif defined(__TARGET_ARCH_arm64)
	const long nr_write = 64;
#else
#error "Missing target write syscall number"
#endif
	if (ctx->id != nr_write)
		return 0;
	return enter_write(ctx);
}

SEC("tracepoint/syscalls/sys_exit_write")
int tp_sys_exit_write(struct trace_event_raw_sys_exit *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct args_t *a = bpf_map_lookup_elem(&active_send_args, &id);
	if (!a)
		return 0;

	if (is_allowed_target(pid)) {
		long ret = ctx->ret;
		if (ret > 0)
			emit_event(a, ret, 0);
	}

	bpf_map_delete_elem(&active_send_args, &id);
	return 0;
}

// ─── read (socket only) ─────────────────────────────────────────

SEC("tracepoint/syscalls/sys_enter_read")
int tp_sys_enter_read(struct trace_event_raw_sys_enter *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	int fd  = (int)ctx->args[0];

	if (fd <= 2)
		return 0;

	u64 sock_key = ((u64)pid << 32) | (u32)fd;
	if (!bpf_map_lookup_elem(&socket_fds, &sock_key))
		return 0;

	struct args_t a = {};
	a.buf = ctx->args[1];
	a.fd  = (u32)fd;
	track_io_args(&active_recv_args, id, &a);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_read")
int tp_sys_exit_read(struct trace_event_raw_sys_exit *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct args_t *a = bpf_map_lookup_elem(&active_recv_args, &id);
	if (!a)
		return 0;

	if (is_allowed_target(pid)) {
		long ret = ctx->ret;
		if (ret > 0)
			emit_event(a, ret, 1);
	}

	bpf_map_delete_elem(&active_recv_args, &id);
	return 0;
}

// ─── sendto ─────────────────────────────────────────────────────

SEC("tracepoint/syscalls/sys_enter_sendto")
int tp_sys_enter_sendto(struct trace_event_raw_sys_enter *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	int fd  = (int)ctx->args[0];

	u64 sock_key = ((u64)pid << 32) | (u32)fd;
	u8 val = 1;
	bpf_map_update_elem(&socket_fds, &sock_key, &val, BPF_ANY);

	struct args_t a = {};
	a.buf = ctx->args[1];
	a.fd  = (u32)fd;
	track_io_args(&active_send_args, id, &a);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_sendto")
int tp_sys_exit_sendto(struct trace_event_raw_sys_exit *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct args_t *a = bpf_map_lookup_elem(&active_send_args, &id);
	if (!a)
		return 0;

	if (is_allowed_target(pid)) {
		long ret = ctx->ret;
		if (ret > 0)
			emit_event(a, ret, 0);
	}

	bpf_map_delete_elem(&active_send_args, &id);
	return 0;
}

// ─── sendmsg ────────────────────────────────────────────────────
// libcurl and some runtimes use sendmsg() instead of write()/sendto().
// We capture msg_iov[0].iov_base from struct msghdr.

SEC("tracepoint/syscalls/sys_enter_sendmsg")
int tp_sys_enter_sendmsg(struct trace_event_raw_sys_enter *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	int fd  = (int)ctx->args[0];

	if (fd <= 2)
		return 0;

	u64 sock_key = ((u64)pid << 32) | (u32)fd;
	if (!bpf_map_lookup_elem(&socket_fds, &sock_key))
		return 0;

	u64 msghdr_ptr = ctx->args[1];
	u64 iov_ptr    = 0;
	bpf_probe_read_user(&iov_ptr, sizeof(iov_ptr),
	                    (void *)(msghdr_ptr + 16));
	if (!iov_ptr)
		return 0;

	u64 iov_count = 0;
	bpf_probe_read_user(&iov_count, sizeof(iov_count),
	                    (void *)(msghdr_ptr + 24));

	struct args_t a = {};
	capture_iov_args(&a, iov_ptr, iov_count, (u32)fd);
	if (!a.buf)
		return 0;
	track_io_args(&active_send_args, id, &a);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_sendmsg")
int tp_sys_exit_sendmsg(struct trace_event_raw_sys_exit *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct args_t *a = bpf_map_lookup_elem(&active_send_args, &id);
	if (!a)
		return 0;

	if (is_allowed_target(pid)) {
		long ret = ctx->ret;
		if (ret > 0)
			emit_event(a, ret, 0);
	}

	bpf_map_delete_elem(&active_send_args, &id);
	return 0;
}

// ─── recvfrom ───────────────────────────────────────────────────

SEC("tracepoint/syscalls/sys_enter_recvfrom")
int tp_sys_enter_recvfrom(struct trace_event_raw_sys_enter *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	int fd  = (int)ctx->args[0];

	u64 sock_key = ((u64)pid << 32) | (u32)fd;
	u8 val = 1;
	bpf_map_update_elem(&socket_fds, &sock_key, &val, BPF_ANY);

	struct args_t a = {};
	a.buf = ctx->args[1];
	a.fd  = (u32)fd;
	track_io_args(&active_recv_args, id, &a);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_recvfrom")
int tp_sys_exit_recvfrom(struct trace_event_raw_sys_exit *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct args_t *a = bpf_map_lookup_elem(&active_recv_args, &id);
	if (!a)
		return 0;

	if (is_allowed_target(pid)) {
		long ret = ctx->ret;
		if (ret > 0)
			emit_event(a, ret, 1);
	}

	bpf_map_delete_elem(&active_recv_args, &id);
	return 0;
}

// ─── recvmsg ─────────────────────────────────────────────────────
// Java NIO (Tomcat/Spring Boot) may use recvmsg() instead of read()
// for reading from accepted sockets. struct msghdr layout (64-bit):
//   offset  0: void *msg_name   (8 bytes)
//   offset  8: int   msg_namelen (4 bytes) + 4 bytes padding
//   offset 16: struct iovec *msg_iov (8 bytes)  ← we need this
//   offset 24: size_t msg_iovlen
// struct iovec layout:
//   offset 0: void *iov_base (8 bytes)  ← actual buffer pointer
//   offset 8: size_t iov_len

SEC("tracepoint/syscalls/sys_enter_recvmsg")
int tp_sys_enter_recvmsg(struct trace_event_raw_sys_enter *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	int fd  = (int)ctx->args[0];

	if (fd <= 2)
		return 0;

	u64 sock_key = ((u64)pid << 32) | (u32)fd;
	if (!bpf_map_lookup_elem(&socket_fds, &sock_key))
		return 0;

	// Read msg_iov pointer from msghdr at offset 16.
	u64 msghdr_ptr = ctx->args[1];
	u64 iov_ptr    = 0;
	bpf_probe_read_user(&iov_ptr, sizeof(iov_ptr),
	                    (void *)(msghdr_ptr + 16));
	if (!iov_ptr)
		return 0;

	u64 iov_count = 0;
	bpf_probe_read_user(&iov_count, sizeof(iov_count),
	                    (void *)(msghdr_ptr + 24));

	struct args_t a = {};
	capture_iov_args(&a, iov_ptr, iov_count, (u32)fd);
	if (!a.buf)
		return 0;
	track_io_args(&active_recv_args, id, &a);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_recvmsg")
int tp_sys_exit_recvmsg(struct trace_event_raw_sys_exit *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct args_t *a = bpf_map_lookup_elem(&active_recv_args, &id);
	if (!a)
		return 0;

	if (is_allowed_target(pid)) {
		long ret = ctx->ret;
		if (ret > 0)
			emit_event(a, ret, 1);
	}

	bpf_map_delete_elem(&active_recv_args, &id);
	return 0;
}

// ─── writev ─────────────────────────────────────────────────────
// Some clients use writev() for protocol header/body splits. If iovec[0] is
// a 4-byte protocol header, emit_event reconstructs header+iovec[1] payload.

SEC("tracepoint/syscalls/sys_enter_writev")
int tp_sys_enter_writev(struct trace_event_raw_sys_enter *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	int fd  = (int)ctx->args[0];

	if (fd <= 2)
		return 0;

	u64 sock_key = ((u64)pid << 32) | (u32)fd;
	if (!bpf_map_lookup_elem(&socket_fds, &sock_key))
		return 0;

	struct args_t a = {};
	capture_iov_args(&a, ctx->args[1], ctx->args[2], (u32)fd);
	if (!a.buf)
		return 0;
	track_io_args(&active_send_args, id, &a);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_writev")
int tp_sys_exit_writev(struct trace_event_raw_sys_exit *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct args_t *a = bpf_map_lookup_elem(&active_send_args, &id);
	if (!a)
		return 0;

	if (is_allowed_target(pid)) {
		long ret = ctx->ret;
		if (ret > 0)
			emit_event(a, ret, 0);
	}

	bpf_map_delete_elem(&active_send_args, &id);
	return 0;
}

// ─── readv ───────────────────────────────────────────────────────
// Java NIO may use readv() (scatter-gather read) for socket I/O.
// Apply the same 4-byte header split handling as writev().

SEC("tracepoint/syscalls/sys_enter_readv")
int tp_sys_enter_readv(struct trace_event_raw_sys_enter *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	int fd  = (int)ctx->args[0];

	if (fd <= 2)
		return 0;

	u64 sock_key = ((u64)pid << 32) | (u32)fd;
	if (!bpf_map_lookup_elem(&socket_fds, &sock_key))
		return 0;

	struct args_t a = {};
	capture_iov_args(&a, ctx->args[1], ctx->args[2], (u32)fd);
	if (!a.buf)
		return 0;
	track_io_args(&active_recv_args, id, &a);
	return 0;
}

SEC("tracepoint/syscalls/sys_exit_readv")
int tp_sys_exit_readv(struct trace_event_raw_sys_exit *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct args_t *a = bpf_map_lookup_elem(&active_recv_args, &id);
	if (!a)
		return 0;

	if (is_allowed_target(pid)) {
		long ret = ctx->ret;
		if (ret > 0)
			emit_event(a, ret, 1);
	}

	bpf_map_delete_elem(&active_recv_args, &id);
	return 0;
}

// ─── close (cleanup) ────────────────────────────────────────────

SEC("tracepoint/syscalls/sys_enter_close")
int tp_sys_enter_close(struct trace_event_raw_sys_enter *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	int fd  = (int)ctx->args[0];

	u64 key = ((u64)pid << 32) | (u32)fd;
	bpf_map_delete_elem(&socket_fds, &key);
	bpf_map_delete_elem(&conn_state, &key);
	bpf_map_delete_elem(&conn_info, &key);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
