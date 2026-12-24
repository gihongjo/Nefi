// SPDX-License-Identifier: GPL-2.0
//
// grpc_trace.c — Go gRPC HTTP/2 헤더 uprobe (Pixie 방식)
//
// HPACK 디코딩 없이 Go 런타임이 이미 디코딩한 헤더를 직접 읽는다.
// ssl_trace.c와 마찬가지로 공유 ring buffer(events)를 사용한다.
//
// 후킹 함수:
//   google.golang.org/grpc/internal/transport.(*loopyWriter).writeHeader
//     → 클라이언트가 요청 HEADERS 전송, 서버가 응답 HEADERS trailer 전송
//
//   google.golang.org/grpc/internal/transport.(*http2Client).operateHeaders
//     → 클라이언트가 서버 응답 HEADERS 수신
//
//   google.golang.org/grpc/internal/transport.(*http2Server).operateHeaders
//     → 서버가 클라이언트 요청 HEADERS 수신
//
// 이벤트 형식 (data_event_t 재사용):
//   protocol  = 14 (PROTO_GRPC_HEADER)
//   fd        = stream_id (HTTP/2 stream ID)
//   direction = 0(send/writeHeader), 1(recv/operateHeaders)
//   msg_type  = end_stream ? 1 : 0
//   msg       = "name\0value" (null-terminated name + null + value)
//
// hpack.HeaderField 메모리 레이아웃 (Go 1.17+, 64-bit):
//   offset  0: Name.ptr  (8 bytes, *byte)
//   offset  8: Name.len  (8 bytes, int64)
//   offset 16: Value.ptr (8 bytes, *byte)
//   offset 24: Value.len (8 bytes, int64)
//   offset 32: Sensitive (1 byte, bool) + 7 bytes padding
//   Total: 40 bytes
//
// MetaHeadersFrame 메모리 레이아웃:
//   offset  0: *HeadersFrame  (8 bytes, pointer)
//   offset  8: Fields.ptr     (8 bytes, pointer to []HeaderField)
//   offset 16: Fields.len     (8 bytes, int64)
//   offset 24: Fields.cap     (8 bytes, int64)
//   offset 32: Truncated      (1 byte, bool)
//
// FrameHeader 메모리 레이아웃:
//   offset 0: valid    (1 byte)
//   offset 1: Type     (1 byte)
//   offset 2: Flags    (1 byte)  ← END_STREAM = 0x1
//   offset 3: padding  (1 byte)
//   offset 4: Length   (4 bytes)
//   offset 8: StreamID (4 bytes)

#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>

typedef unsigned char       u8;
typedef unsigned short      u16;
typedef unsigned int        u32;
typedef unsigned long long  u64;
typedef signed long long    s64;

#if defined(__TARGET_ARCH_x86)
struct pt_regs {
	long r15, r14, r13, r12, rbp, rbx;
	long r11, r10, r9, r8;
	long rax, rcx, rdx, rsi, rdi, orig_rax;
	long rip, cs, eflags, rsp, ss;
};
#else
struct user_pt_regs {
	u64 regs[31];
	u64 sp;
	u64 pc;
	u64 pstate;
};
#endif

// ─── 상수 ────────────────────────────────────────────────────────

#define MAX_MSG_SIZE     4096
#define PROTO_GRPC_HDR   14    // grpc header 이벤트 식별자
#define MSG_UNKNOWN      0
#define MAX_HEADER_COUNT 32    // 한 프레임당 최대 헤더 수 (BPF verifier 제한)

// hpack.HeaderField 레이아웃 오프셋
#define HF_NAME_PTR_OFF   0
#define HF_NAME_LEN_OFF   8
#define HF_VALUE_PTR_OFF  16
#define HF_VALUE_LEN_OFF  24
#define HF_SIZE           40   // sizeof(hpack.HeaderField)

// MetaHeadersFrame 레이아웃 오프셋
#define META_HDRS_FRAME_PTR_OFF    0   // *HeadersFrame
#define META_HDRS_FIELDS_PTR_OFF   8   // Fields.ptr
#define META_HDRS_FIELDS_LEN_OFF   16  // Fields.len

// FrameHeader 레이아웃 오프셋 (HeadersFrame 내 맨 앞에 embedded)
#define FHDR_FLAGS_OFF    2   // Flags (uint8)
#define FHDR_STREAMID_OFF 8   // StreamID (uint32)

// END_STREAM 플래그
#define FLAG_END_STREAM   0x1

// 헤더 이름 최대 길이
#define NAME_MAX         64
#define HEADER_VALUE_MAX 512
#define VALUE_MAX        (MAX_MSG_SIZE - NAME_MAX - 2)  // name\0value\0

#define EVENT_STAT_MAIN_SUBMITTED       0
#define EVENT_STAT_MAIN_RESERVE_FAILED  1
#define EVENT_STAT_GRPC_SUBMITTED       2
#define EVENT_STAT_GRPC_RESERVE_FAILED  3
#define EVENT_STAT_SSL_SUBMITTED        4
#define EVENT_STAT_SSL_RESERVE_FAILED   5
#define EVENT_STAT_MAX                  6

// ─── data_event_t ─────────────────────────────────────────────────
// ssl_trace.c / nefi_trace.c와 동일한 packed 레이아웃

struct data_event_t {
	u64  timestamp_ns;
	u32  pid;
	u32  fd;        // PROTO_GRPC_HDR 이벤트에서는 stream_id
	u32  msg_size;
	u8   direction; // 0=send(writeHeader), 1=recv(operateHeaders)
	u8   protocol;  // 14 = PROTO_GRPC_HDR
	u8   msg_type;  // end_stream ? 1 : 0
	char comm[16];
	u32  remote_ip;   // 0 for uprobe events (not available)
	u16  remote_port; // 0 for uprobe events (not available)
	u16  _pad;
	u8   remote_family;
	u8   remote_addr[16];
	char msg[MAX_MSG_SIZE]; // "name\0value\0"
} __attribute__((packed));

_Static_assert(sizeof(struct data_event_t) == 4160, "data_event_t size must match Go DataEvent binary layout");
_Static_assert(__builtin_offsetof(struct data_event_t, timestamp_ns) == 0, "data_event_t.timestamp_ns offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, direction) == 20, "data_event_t.direction offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, comm) == 23, "data_event_t.comm offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, remote_ip) == 39, "data_event_t.remote_ip offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, remote_family) == 47, "data_event_t.remote_family offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, remote_addr) == 48, "data_event_t.remote_addr offset changed");
_Static_assert(__builtin_offsetof(struct data_event_t, msg) == 64, "data_event_t.msg offset changed");

// ─── BPF Maps ─────────────────────────────────────────────────────

// events: MapReplacements로 nefi_trace의 ring buffer와 교체됨
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024);
} events SEC(".maps");
#include "include/nefi_ring.h"

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, EVENT_STAT_MAX);
	__type(key, u32);
	__type(value, u64);
} event_stats SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__uint(max_entries, 131072);
	__type(key, u32);  // host PID
	__type(value, u8);
} allowed_pids SEC(".maps");

static __always_inline int is_allowed_pid(u32 pid)
{
	u8 *allowed = bpf_map_lookup_elem(&allowed_pids, &pid);
	return allowed && *allowed;
}

static __always_inline void inc_event_stat(u32 key)
{
	u64 *value = bpf_map_lookup_elem(&event_stats, &key);
	if (value)
		(*value)++;
}

// ─── Go Register ABI 헬퍼 ─────────────────────────────────────────
//
// Go 1.17+ arm64: 정수/포인터 인자는 X0-X8 (C ABI와 동일)
// Go 1.17+ amd64: AX, BX, CX, DI, SI, R8, R9, R10, R11

#if defined(__TARGET_ARCH_x86)
  // amd64 Go ABI: AX=arg0(receiver), BX=arg1, CX=arg2, DI=arg3, SI=arg4, R8=arg5
  #define GO_REG0(ctx)  ((ctx)->rax)
  #define GO_REG1(ctx)  ((ctx)->rbx)
  #define GO_REG2(ctx)  ((ctx)->rcx)
  #define GO_REG3(ctx)  ((ctx)->rdi)
  #define GO_REG4(ctx)  ((ctx)->rsi)
  #define GO_REG5(ctx)  ((ctx)->r8)
#else
  // arm64: PT_REGS_PARMn은 X(n-1)에 매핑
  #define GO_REG0(ctx)  PT_REGS_PARM1(ctx)  // X0
  #define GO_REG1(ctx)  PT_REGS_PARM2(ctx)  // X1
  #define GO_REG2(ctx)  PT_REGS_PARM3(ctx)  // X2
  #define GO_REG3(ctx)  PT_REGS_PARM4(ctx)  // X3
  #define GO_REG4(ctx)  PT_REGS_PARM5(ctx)  // X4
  #define GO_REG5(ctx)  PT_REGS_PARM6(ctx)  // X5
#endif

// ─── 헬퍼: 단일 헤더 이벤트 emit ─────────────────────────────────

static __always_inline int emit_header_event(u32 pid, u32 stream_id,
                                              u8 direction, u8 end_stream,
                                              const char *name, s64 name_len,
                                              const char *value, s64 value_len)
{
	if (!is_allowed_pid(pid))
		return 0;

	struct data_event_t *ev = begin_event();
	if (!ev) {
		inc_event_stat(EVENT_STAT_GRPC_RESERVE_FAILED);
		return 0;
	}

	ev->timestamp_ns = bpf_ktime_get_ns();
	ev->pid          = pid;
	ev->fd           = stream_id;
	ev->direction    = direction;
	ev->protocol     = PROTO_GRPC_HDR;
	ev->msg_type     = end_stream ? 1 : 0;
	bpf_get_current_comm(&ev->comm, sizeof(ev->comm));
	ev->remote_ip    = 0;
	ev->remote_port  = 0;
	ev->_pad         = 0;
	ev->remote_family = 0;
	__builtin_memset(ev->remote_addr, 0, sizeof(ev->remote_addr));

	// msg = name\0value\0
	// BPF verifier를 통과하려면 경계 체크가 필요
	u32 n_len = (u32)name_len;
	if (n_len >= NAME_MAX)
		n_len = NAME_MAX - 1;

	u32 v_len = (u32)value_len;
	if (v_len > HEADER_VALUE_MAX)
		v_len = HEADER_VALUE_MAX;

	// name 복사 (최대 NAME_MAX-1)
	n_len &= (NAME_MAX - 1);
	bpf_probe_read_user(ev->msg, n_len, name);
	ev->msg[n_len] = '\0';

	// value 복사 (name\0 다음 위치에)
	u32 v_off = n_len + 1;
	if (v_off < MAX_MSG_SIZE) {
		u32 max_v_len = MAX_MSG_SIZE - v_off - 1;
		if (v_len > max_v_len)
			v_len = max_v_len;
		bpf_probe_read_user(ev->msg + v_off, v_len, value);
		ev->msg[v_off + v_len] = '\0';
	}

	ev->msg_size = v_off + v_len + 1;

	if (output_event(ev))
		inc_event_stat(EVENT_STAT_GRPC_RESERVE_FAILED);
	else
		inc_event_stat(EVENT_STAT_GRPC_SUBMITTED);
	return 0;
}

// ─── 헬퍼: hf 슬라이스에서 관심 헤더만 emit ──────────────────────
//
// 관심 헤더: ":path", "grpc-status"
// nefi는 Linux 5.8+를 요구하므로 bounded loop verifier를 사용할 수 있다.
// #pragma unroll은 이 루프에서 instruction/stack 비용을 키우고 clang warning을 만든다.

static __always_inline void submit_headers_from_slice(u32 pid, u32 stream_id,
                                                       u8 direction, u8 end_stream,
                                                       u64 fields_ptr, s64 fields_len)
{
	if (!is_allowed_pid(pid))
		return;

	if (fields_len <= 0)
		return;
	if (fields_len > MAX_HEADER_COUNT)
		fields_len = MAX_HEADER_COUNT;

	for (int i = 0; i < MAX_HEADER_COUNT; i++) {
		if (i >= fields_len)
			break;

		u64 hf_ptr = fields_ptr + (u64)(i * HF_SIZE);

		// name gostring 읽기
		u64 name_ptr = 0;
		s64 name_len = 0;
		bpf_probe_read_user(&name_ptr, sizeof(name_ptr), (void *)(hf_ptr + HF_NAME_PTR_OFF));
		bpf_probe_read_user(&name_len, sizeof(name_len), (void *)(hf_ptr + HF_NAME_LEN_OFF));

		if (name_ptr == 0 || name_len <= 0 || name_len > 32)
			continue;

		// 헤더 이름 읽기 (최대 32 bytes)
		char hname[32] = {};
		s64 read_len = name_len < 32 ? name_len : 31;
		read_len &= 31;
		bpf_probe_read_user(hname, (u32)read_len, (void *)name_ptr);

		// 관심 헤더 필터링: :path 또는 grpc-status
		int is_path   = (hname[0] == ':' && hname[1] == 'p' &&
		                 hname[2] == 'a' && hname[3] == 't' && hname[4] == 'h');
		int is_status = (hname[0] == 'g' && hname[1] == 'r' &&
		                 hname[2] == 'p' && hname[3] == 'c' && hname[4] == '-' &&
		                 hname[5] == 's' && hname[6] == 't');

		if (!is_path && !is_status)
			continue;

		// value gostring 읽기
		u64 value_ptr = 0;
		s64 value_len = 0;
		bpf_probe_read_user(&value_ptr, sizeof(value_ptr), (void *)(hf_ptr + HF_VALUE_PTR_OFF));
		bpf_probe_read_user(&value_len, sizeof(value_len), (void *)(hf_ptr + HF_VALUE_LEN_OFF));

		if (value_ptr == 0 || value_len < 0 || value_len > 512)
			continue;

		emit_header_event(pid, stream_id, direction, end_stream,
		                  (const char *)name_ptr, name_len,
		                  (const char *)value_ptr, value_len);
	}
}

// ─── 헬퍼: MetaHeadersFrame에서 헤더 추출 ───────────────────────
//
// frame_ptr → *MetaHeadersFrame
// Fields: offset 8 (slice: ptr+len)
// *HeadersFrame: offset 0 → FrameHeader.Flags(offset 2), FrameHeader.StreamID(offset 8)

static __always_inline void process_meta_headers_frame(struct pt_regs *ctx,
                                                        u32 pid, u64 frame_ptr,
                                                        u8 direction)
{
	if (!is_allowed_pid(pid))
		return;

	if (!frame_ptr)
		return;

	// HeadersFrame 포인터 읽기 (MetaHeadersFrame.HeadersFrame, offset 0)
	u64 hframe_ptr = 0;
	bpf_probe_read_user(&hframe_ptr, sizeof(hframe_ptr),
	                    (void *)(frame_ptr + META_HDRS_FRAME_PTR_OFF));
	if (!hframe_ptr)
		return;

	// FrameHeader.Flags (offset 2)
	u8 flags = 0;
	bpf_probe_read_user(&flags, sizeof(flags),
	                    (void *)(hframe_ptr + FHDR_FLAGS_OFF));
	u8 end_stream = (flags & FLAG_END_STREAM) ? 1 : 0;

	// FrameHeader.StreamID (offset 8)
	u32 stream_id = 0;
	bpf_probe_read_user(&stream_id, sizeof(stream_id),
	                    (void *)(hframe_ptr + FHDR_STREAMID_OFF));
	if (!stream_id)
		return;

	// Fields slice (MetaHeadersFrame offset 8: ptr, offset 16: len)
	u64 fields_ptr = 0;
	s64 fields_len = 0;
	bpf_probe_read_user(&fields_ptr, sizeof(fields_ptr),
	                    (void *)(frame_ptr + META_HDRS_FIELDS_PTR_OFF));
	bpf_probe_read_user(&fields_len, sizeof(fields_len),
	                    (void *)(frame_ptr + META_HDRS_FIELDS_LEN_OFF));

	if (!fields_ptr || fields_len <= 0)
		return;

	submit_headers_from_slice(pid, stream_id, direction, end_stream,
	                          fields_ptr, fields_len);
}

// ═══════════════════════════════════════════════════════════════════
// Probe 1: (*loopyWriter).writeHeader
//
// 시그니처:
//   func (l *loopyWriter) writeHeader(streamID uint32, endStream bool,
//                                     hf []hpack.HeaderField, onWrite func())
//
// Go arm64 Register ABI:
//   X0 = l        (*loopyWriter, receiver)
//   X1 = streamID (uint32)
//   X2 = endStream (bool)
//   X3 = hf.ptr  (pointer to []HeaderField)
//   X4 = hf.len  (int)
//   X5 = hf.cap  (int)
//   X6 = onWrite.type
//   X7 = onWrite.ptr
//
// Go amd64 Register ABI:
//   AX = l
//   BX = streamID
//   CX = endStream
//   DI = hf.ptr
//   SI = hf.len
//   R8 = hf.cap
// ═══════════════════════════════════════════════════════════════════

SEC("uprobe/loopy_writer_write_header")
int probe_loopy_writer_write_header(struct pt_regs *ctx)
{
	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = (u32)(id >> 32);
	if (!is_allowed_pid(pid))
		return 0;

	u32 stream_id  = (u32)GO_REG1(ctx);
	u8  end_stream = (u8)GO_REG2(ctx);
	u64 hf_ptr     = (u64)GO_REG3(ctx);
	s64 hf_len     = (s64)GO_REG4(ctx);

	if (!stream_id || !hf_ptr || hf_len <= 0)
		return 0;

	// writeHeader는 헤더를 전송하는 방향 → direction=0 (send)
	submit_headers_from_slice(pid, stream_id, 0, end_stream, hf_ptr, hf_len);
	return 0;
}

// ═══════════════════════════════════════════════════════════════════
// Probe 2: (*http2Client).operateHeaders
//
// 시그니처:
//   func (t *http2Client) operateHeaders(frame *http2.MetaHeadersFrame)
//
// Go arm64: X0=t, X1=frame
// Go amd64: AX=t, BX=frame
// ═══════════════════════════════════════════════════════════════════

SEC("uprobe/http2_client_operate_headers")
int probe_http2_client_operate_headers(struct pt_regs *ctx)
{
	u64 id       = bpf_get_current_pid_tgid();
	u32 pid      = (u32)(id >> 32);
	if (!is_allowed_pid(pid))
		return 0;

	u64 frame_ptr = (u64)GO_REG1(ctx);  // *MetaHeadersFrame

	// operateHeaders는 서버 응답을 수신 → direction=1 (recv)
	process_meta_headers_frame(ctx, pid, frame_ptr, 1);
	return 0;
}

// ═══════════════════════════════════════════════════════════════════
// Probe 3: (*http2Server).operateHeaders
//
// 시그니처:
//   func (t *http2Server) operateHeaders(frame *http2.MetaHeadersFrame,
//                                        handle func(*Stream),
//                                        traceCtx context.Context)
//
// Go arm64: X0=t, X1=frame
// ═══════════════════════════════════════════════════════════════════

SEC("uprobe/http2_server_operate_headers")
int probe_http2_server_operate_headers(struct pt_regs *ctx)
{
	u64 id        = bpf_get_current_pid_tgid();
	u32 pid       = (u32)(id >> 32);
	if (!is_allowed_pid(pid))
		return 0;

	u64 frame_ptr = (u64)GO_REG1(ctx);  // *MetaHeadersFrame

	// operateHeaders는 클라이언트 요청을 수신 → direction=1 (recv)
	process_meta_headers_frame(ctx, pid, frame_ptr, 1);
	return 0;
}

char _license[] SEC("license") = "GPL";
