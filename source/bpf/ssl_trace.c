// SPDX-License-Identifier: GPL-2.0
//
// ssl_trace.c — libbpf/CO-RE SSL/TLS uprobe
// Captures plaintext before encryption (SSL_write, go_tls_write)
// and after decryption (SSL_read, go_tls_read).
//
// The `events` ring buffer is replaced at load time by the shared map
// from nefi_trace via cilium/ebpf MapReplacements so all events flow
// into the same reader loop in main.go.

#include <linux/bpf.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include "include/nefi_kernel.h"

typedef unsigned char       u8;
typedef unsigned short      u16;
typedef unsigned int        u32;
typedef unsigned long long  u64;

// bpf_helper_defs.h only forward-declares struct pt_regs / user_pt_regs.
// Provide the full definitions per target arch so PT_REGS_* macros work
// without vmlinux.h. Do NOT include linux/ptrace.h — on an arm64 build
// host it would define the arm64 struct pt_regs, clobbering the x86 layout.
#if defined(__TARGET_ARCH_x86)
// libbpf bpf_tracing.h x86 macros reference short field names
// (ax, bx, si, di …) — match that layout here.
struct pt_regs {
	long r15, r14, r13, r12, rbp, rbx;
	long r11, r10, r9, r8;
	long rax, rcx, rdx, rsi, rdi, orig_rax;
	long rip, cs, eflags, rsp, ss;
};
#else
// arm64: bpf_tracing.h casts pt_regs → struct user_pt_regs
struct user_pt_regs {
	u64 regs[31];
	u64 sp;
	u64 pc;
	u64 pstate;
};
#endif

#define AF_INET 2
#define AF_INET6 10
struct sockaddr_in {
	u16 sin_family;
	u16 sin_port;
	u32 sin_addr;
	char pad[8];
};

struct sockaddr_in6 {
	u16 sin6_family;
	u16 sin6_port;
	u32 sin6_flowinfo;
	u8 sin6_addr[16];
	u32 sin6_scope_id;
};

#define MAX_MSG_SIZE 4096
#include "include/nefi_capture.h"

// Protocol / message-type constants — must match nefi_trace.c and model/events.go
#define PROTO_TLS    13
#define MSG_UNKNOWN  0
#define MSG_REQUEST  1
#define MSG_RESPONSE 2


// ─── data_event_t: exact same packed layout as nefi_trace.c ─────
// Total size: 8+4+4+4+1+1+1+16+4+2+2+1+16+4096 = 4160 bytes

struct data_event_t {
	u64  timestamp_ns;
	u32  pid;
	u32  fd;       // 0 for uprobe-captured events (FD unknown)
	u32  msg_size;
	u8   direction; // 0 = send, 1 = recv
	u8   protocol;
	u8   msg_type;  // 0 = unknown, 1 = request, 2 = response
	char comm[16];
	u32  remote_ip;   // 0 for uprobe events (not available)
	u16  remote_port; // 0 for uprobe events (not available)
	u16  _pad;
	u8   remote_family;
	u8   remote_addr[16];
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

// ─── Saved-argument struct ───────────────────────────────────────

struct ssl_buf_args_t {
	u64 buf; // userspace buffer pointer saved at uprobe entry
	u64 ssl;
	u64 binding;
	u32 fd;
	u32 _pad;
};

struct ssl_syscall_fd_t {
	u32 fd;
	u8 seen;
	u8 mismatched;
	u16 _pad;
};

struct ssl_pid_socket_t {
	u32 fd;
	u8 seen;
	u8 ambiguous;
	u16 _pad;
};

struct ssl_conn_key_t {
	u32 pid;
	u32 _pad;
	u64 ssl;
};

struct ssl_binding_t {
	u64 generation;
	u64 ordinal;
	u32 fd;
	u32 _pad;
};

struct ssl_set_fd_args_t {
	u64 ssl;
	u32 fd;
	u32 _pad;
};

// Must remain map-compatible with nefi_trace.c. The SSL object reuses the
// main tracepoint object's map so endpoint data is stamped before close(2).
struct conn_info_t {
	u32 remote_ip;
	u16 remote_port;
	u8 remote_family;
	u8 remote_addr[16];
	u8 _pad;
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

// ─── BPF Maps ───────────────────────────────────────────────────

// events: replaced at load time with nefi_trace's ring buffer
// (cilium/ebpf CollectionOptions.MapReplacements{"events": sharedMap})
struct {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 4 * 1024 * 1024); // 4 MB placeholder
} events SEC(".maps");
#define TLS_ENVELOPE
#include "include/nefi_ring.h"

#include "include/nefi_stats.h"

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, u64);  // pid<<32 | fd
	__type(value, struct conn_info_t);
} conn_info SEC(".maps");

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

// Marks short-lived child processes inherited from an explicitly allowed
// parent. Unlike scanner-added PIDs, these processes are observed from fork and
// may safely use the single-observed-socket custom BIO fallback.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 65536);
	__type(key, u32);
	__type(value, u8);
} inherited_allowed_pids SEC(".maps");

// OpenSSL: buf pointer saved between SSL_write entry and ret
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, u64);  // pid_tgid
	__type(value, struct ssl_buf_args_t);
} active_ssl_write_args SEC(".maps");

// OpenSSL: buf pointer saved between SSL_read entry and ret
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, u64);
	__type(value, struct ssl_buf_args_t);
} active_ssl_read_args SEC(".maps");

// OpenSSL exposes the socket descriptor through SSL_set_fd(). Track it by
// process and SSL* so plaintext events can be joined with /proc/<pid>/fd.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, struct ssl_conn_key_t);
	__type(value, struct ssl_binding_t);
} ssl_conn_fds SEC(".maps");

// TLS-private client endpoint cache. Unlike the main conn_info map, entries
// survive close(2); every new connect clears/overwrites its pid/fd key, and PID
// reconciliation plus LRU eviction bound stale state.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, u64);  // pid<<32 | fd
	__type(value, struct conn_info_t);
} ssl_conn_endpoints SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, u64);
	__type(value, struct ssl_set_fd_args_t);
} active_ssl_set_fd_args SEC(".maps");

// OpenSSL custom BIOs do not expose a socket through SSL_set_fd. While an
// allowed SSL_read/SSL_write call is active, socket-only syscalls on the same
// thread can provide the fd. More than one distinct fd is ambiguous and is
// deliberately rejected.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, u64);
	__type(value, struct ssl_syscall_fd_t);
} active_ssl_syscall_fds SEC(".maps");

// Short-lived processes spawned after the cgroup allowlist is active may use
// a custom BIO that performs socket I/O outside SSL_read/SSL_write. Keep a
// fail-closed process-local fallback only while exactly one distinct connected
// IPv4 socket has been observed. Explicitly PID-allowed long-lived processes
// never use this fallback because they may have sockets predating this map.
struct {
	__uint(type, BPF_MAP_TYPE_LRU_HASH);
	__uint(max_entries, 8192);
	__type(key, u32);
	__type(value, struct ssl_pid_socket_t);
} ssl_cgroup_child_sockets SEC(".maps");

// Go TLS: slice data pointer saved between Read entry and ret uprobe.
// Write does not need a map — the full buffer is available at entry.
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8192);
	__type(key, u64);
	__type(value, struct ssl_buf_args_t);
} active_go_tls_read_args SEC(".maps");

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

static __always_inline int is_inherited_allowed_pid(u32 pid)
{
	u8 *allowed = bpf_map_lookup_elem(&inherited_allowed_pids, &pid);
	return allowed && *allowed;
}

static __always_inline int is_allowed_target(u32 pid)
{
	if (is_allowed_pid(pid))
		return 1;
	return is_allowed_cgroup();
}

static __always_inline void count_ssl(long ret)
{
	struct event_stats_t *stats = cpu_stats();
	if (stats)
		count_submission(&stats->ssl, ret);
}

// ─── Go register-ABI macros ──────────────────────────────────────
//
// Go amd64 ABI (register-based, Go 1.17+):
//   integer/pointer args: AX, BX, CX, DI, SI, R8, R9, R10, R11
//   integer/pointer rets: AX, BX, CX
//
// Go arm64 ABI:
//   same integer arg registers as C ABI: R0-R8
//   → PT_REGS_PARM1/2/3 and PT_REGS_RC work directly
//
// For crypto/tls.(*Conn).Write(b []byte) (int, error):
//   arg0 = receiver *Conn
//   arg1 = b.data  (slice pointer we want)
//   arg2 = b.len
//   ret0 = n (bytes written/read)
//   ret1 = error.type
//   ret2 = error.value

#if defined(__TARGET_ARCH_x86)
  // amd64: Go ABI uses AX/BX/CX/DI for first 4 integer args
  #define GO_ARG1(ctx)  ((ctx)->rbx)  // b.data (2nd arg after receiver)
  #define GO_ARG2(ctx)  ((ctx)->rcx)  // b.len  (3rd arg)
  #define GO_RC0(ctx)   ((ctx)->rax)  // return n
#else
  // arm64 (and others): Go ABI coincides with C ABI for these positions
  #define GO_ARG1(ctx)  PT_REGS_PARM2(ctx)  // b.data
  #define GO_ARG2(ctx)  PT_REGS_PARM3(ctx)  // b.len
  #define GO_RC0(ctx)   PT_REGS_RC(ctx)     // return n
#endif

// ─── Emit helper ─────────────────────────────────────────────────

static __always_inline u32 ssl_fd(u32 pid, struct ssl_buf_args_t *a)
{
	struct ssl_conn_key_t key = {
		.pid = pid,
		.ssl = a->ssl,
	};
	struct ssl_binding_t *binding = bpf_map_lookup_elem(&ssl_conn_fds, &key);
	if (binding) {
		a->binding = binding->generation;
		return binding->fd;
	}
	if (is_allowed_pid(pid) && !is_inherited_allowed_pid(pid))
		return 0;
	struct ssl_pid_socket_t *socket = bpf_map_lookup_elem(&ssl_cgroup_child_sockets, &pid);
	if (socket && socket->seen && !socket->ambiguous && socket->fd > 2)
		return socket->fd;
	return 0;
}

static __always_inline void cache_ssl_fd(u32 pid, u64 ssl, u32 fd)
{
	if (!ssl || fd <= 2)
		return;
	struct ssl_conn_key_t key = {
		.pid = pid,
		.ssl = ssl,
	};
	struct ssl_binding_t binding = {.generation = bpf_ktime_get_ns(), .fd = fd};
	bpf_map_update_elem(&ssl_conn_fds, &key, &binding, BPF_ANY);
}

static __always_inline void start_ssl_syscall_fd_discovery(u64 id, u32 fd)
{
	if (fd > 2)
		return;
	struct ssl_syscall_fd_t state = {};
	bpf_map_update_elem(&active_ssl_syscall_fds, &id, &state, BPF_ANY);
}

static __always_inline u32 finish_ssl_syscall_fd_discovery(
	u64 id, u32 pid, u64 ssl, u32 current_fd)
{
	u32 fd = current_fd;
	if (fd <= 2) {
		struct ssl_syscall_fd_t *state = bpf_map_lookup_elem(&active_ssl_syscall_fds, &id);
		if (state && state->seen && !state->mismatched && state->fd > 2) {
			fd = state->fd;
			cache_ssl_fd(pid, ssl, fd);
		}
	}
	bpf_map_delete_elem(&active_ssl_syscall_fds, &id);
	return fd;
}

static __always_inline void record_ssl_syscall_fd(u64 id, int fd)
{
	if (fd <= 2)
		return;
	struct ssl_syscall_fd_t *state = bpf_map_lookup_elem(&active_ssl_syscall_fds, &id);
	if (!state)
		return;
	if (!state->seen) {
		state->fd = (u32)fd;
		state->seen = 1;
	} else if (state->fd != (u32)fd) {
		state->mismatched = 1;
	}
}

static __always_inline int emit_ssl_event(u64 buf_addr, long bytes, u8 direction, u32 fd,
					  struct ssl_buf_args_t *args)
{
	if (bytes <= 0)
		return 0;

	u64 id  = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	// An OpenSSL binding counts successful plaintext calls, not TCP bytes.
	// Advance before output so a lost record breaks the next correlation.
	u64 generation = 0, ordinal = 0;
	if (args) {
		struct ssl_conn_key_t key = {.pid = pid, .ssl = args->ssl};
		struct ssl_binding_t *v = bpf_map_lookup_elem(&ssl_conn_fds, &key);
		if (v && v->fd == fd) {
			if (args->binding && args->binding != v->generation)
				return 0;
			generation = v->generation;
			__sync_fetch_and_add(&v->ordinal, 1);
			ordinal = v->ordinal;
		} else if (args->binding) {
			return 0;
		}
	}
	struct data_event_t *event = begin_event();
	if (!event) {
		count_ssl(-1);
		return 0;
	}

	event->timestamp_ns = bpf_ktime_get_ns();
	event->pid          = pid;
	event->fd           = fd;
	event->direction    = direction;
	event->msg_size     = (u32)bytes;
	event->protocol     = PROTO_TLS;
	u64 conn_key = ((u64)pid << 32) | fd;
	struct conn_info_t *ci = 0;
	// The private cache is sourced from connect(), so only use it for a local
	// client's received response. Server responses continue to rely on accept
	// data in the shared conn_info map.
	if (direction == 1)
		ci = bpf_map_lookup_elem(&ssl_conn_endpoints, &conn_key);
	if (!ci)
		ci = bpf_map_lookup_elem(&conn_info, &conn_key);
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
	event->_pad         = 0;
	// direction=0 (send) → request; direction=1 (recv) → response
	event->msg_type     = (direction == 0) ? MSG_REQUEST : MSG_RESPONSE;
	bpf_get_current_comm(&event->comm, sizeof(event->comm));

	if (bpf_probe_read_user(&event->msg, capture_size(bytes, MAX_MSG_SIZE), (void *)buf_addr))
		return 0;

	if (generation) {
		struct tls_record *rec = (void *)event - __builtin_offsetof(struct tls_record, event);
		rec->magic = 0xff4e454649000002ULL;
		rec->binding = generation;
		rec->ordinal = ordinal;
		u32 size = event->msg_size;
		if (size > MAX_MSG_SIZE)
			size = MAX_MSG_SIZE;
		count_ssl(bpf_ringbuf_output(&events, rec, __builtin_offsetof(struct tls_record, event.msg) + size, 0));
	} else {
		count_ssl(output_event(event));
	}
	return 0;
}

// SSL_set_fd records the public SSL* -> socket descriptor relationship. The
// map is updated only when OpenSSL reports success and is removed on SSL_free.
SEC("uprobe/SSL_set_fd")
int uprobe_ssl_set_fd_entry(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	struct ssl_set_fd_args_t args = {
		.ssl = PT_REGS_PARM1(ctx),
		.fd = (u32)PT_REGS_PARM2(ctx),
	};
	bpf_map_update_elem(&active_ssl_set_fd_args, &id, &args, BPF_ANY);
	return 0;
}

SEC("uretprobe/SSL_set_fd")
int uretprobe_ssl_set_fd(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct ssl_set_fd_args_t *args = bpf_map_lookup_elem(&active_ssl_set_fd_args, &id);
	if (args && PT_REGS_RC(ctx) == 1 && is_allowed_target(pid))
		cache_ssl_fd(pid, args->ssl, args->fd);
	bpf_map_delete_elem(&active_ssl_set_fd_args, &id);
	return 0;
}

static __always_inline void invalidate_ssl_fd(u32 pid, u64 ssl)
{
	struct ssl_conn_key_t key = {
		.pid = pid,
		.ssl = ssl,
	};
	bpf_map_delete_elem(&ssl_conn_fds, &key);
}

// SSL_set0_rbio/SSL_set0_wbio can replace a custom BIO while reusing SSL*.
// Invalidate a previously learned fd and discover the new socket on the next
// SSL_read/SSL_write call.
SEC("uprobe/SSL_set0_rbio")
int uprobe_ssl_set0_rbio(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	if (is_allowed_target(id >> 32))
		invalidate_ssl_fd(id >> 32, PT_REGS_PARM1(ctx));
	return 0;
}

SEC("uprobe/SSL_set0_wbio")
int uprobe_ssl_set0_wbio(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	if (is_allowed_target(id >> 32))
		invalidate_ssl_fd(id >> 32, PT_REGS_PARM1(ctx));
	return 0;
}

SEC("uprobe/SSL_free")
int uprobe_ssl_free(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	struct ssl_conn_key_t key = {
		.pid = id >> 32,
		.ssl = PT_REGS_PARM1(ctx),
	};
	bpf_map_delete_elem(&ssl_conn_fds, &key);
	bpf_map_delete_elem(&active_ssl_syscall_fds, &id);
	return 0;
}

// ─── OpenSSL: SSL_write ──────────────────────────────────────────
// Signature: int SSL_write(SSL *ssl, const void *buf, int num)
//   PARM1 = ssl (used to recover fd)
//   PARM2 = buf (plaintext to encrypt)
//   PARM3 = num
//   RC    = bytes written (on ret)

SEC("uprobe/SSL_write")
int uprobe_ssl_write_entry(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	struct ssl_buf_args_t a = {};
	a.buf = PT_REGS_PARM2(ctx);
	a.ssl = PT_REGS_PARM1(ctx);
	a.fd = ssl_fd(pid, &a);
	start_ssl_syscall_fd_discovery(id, a.fd);
	bpf_map_update_elem(&active_ssl_write_args, &id, &a, BPF_ANY);
	return 0;
}

SEC("uretprobe/SSL_write")
int uretprobe_ssl_write(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct ssl_buf_args_t *a = bpf_map_lookup_elem(&active_ssl_write_args, &id);
	if (a && is_allowed_target(pid)) {
		u32 fd = finish_ssl_syscall_fd_discovery(id, pid, a->ssl, a->fd);
		if (fd > 2)
			emit_ssl_event(a->buf, (int)PT_REGS_RC(ctx), 0, fd, a);
	} else {
		bpf_map_delete_elem(&active_ssl_syscall_fds, &id);
	}
	bpf_map_delete_elem(&active_ssl_write_args, &id);
	return 0;
}

// ─── OpenSSL: SSL_read ───────────────────────────────────────────
// Signature: int SSL_read(SSL *s, void *buf, int num)
//   PARM1 = ssl (used to recover fd)
//   PARM2 = buf (decrypted data destination)
//   RC    = bytes read (on ret)

SEC("uprobe/SSL_read")
int uprobe_ssl_read_entry(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	struct ssl_buf_args_t a = {};
	a.buf = PT_REGS_PARM2(ctx);
	a.ssl = PT_REGS_PARM1(ctx);
	a.fd = ssl_fd(pid, &a);
	start_ssl_syscall_fd_discovery(id, a.fd);
	bpf_map_update_elem(&active_ssl_read_args, &id, &a, BPF_ANY);
	return 0;
}

SEC("uretprobe/SSL_read")
int uretprobe_ssl_read(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct ssl_buf_args_t *a = bpf_map_lookup_elem(&active_ssl_read_args, &id);
	if (a && is_allowed_target(pid)) {
		u32 fd = finish_ssl_syscall_fd_discovery(id, pid, a->ssl, a->fd);
		if (fd > 2)
			emit_ssl_event(a->buf, (int)PT_REGS_RC(ctx), 1, fd, a);
	} else {
		bpf_map_delete_elem(&active_ssl_syscall_fds, &id);
	}
	bpf_map_delete_elem(&active_ssl_read_args, &id);
	return 0;
}

// Socket-specific syscalls can safely provide fd evidence for custom BIOs.
// Plain read/write/readv/writev are deliberately excluded because they may
// refer to regular files during an SSL call and are not socket-identifiable
// from a portable syscall tracepoint alone.
SEC("tracepoint/syscalls/sys_enter_connect")
int tp_sys_enter_ssl_connect(struct trace_event_raw_sys_enter *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	int fd = (int)ctx->args[0];
	u64 addr = ctx->args[1];
	if (fd <= 2)
		return 0;
	u64 conn_key = ((u64)pid << 32) | (u32)fd;
	bpf_map_delete_elem(&ssl_conn_endpoints, &conn_key);
	if (!addr)
		return 0;

	struct conn_info_t endpoint = {};
	if (!read_conn_info(addr, &endpoint))
		return 0;
	bpf_map_update_elem(&ssl_conn_endpoints, &conn_key, &endpoint, BPF_ANY);

	if (is_inherited_allowed_pid(pid) || (!is_allowed_pid(pid) && is_allowed_cgroup())) {
		struct ssl_pid_socket_t *state = bpf_map_lookup_elem(&ssl_cgroup_child_sockets, &pid);
		if (!state) {
			struct ssl_pid_socket_t initial = {
				.fd = (u32)fd,
				.seen = 1,
			};
			bpf_map_update_elem(&ssl_cgroup_child_sockets, &pid, &initial, BPF_NOEXIST);
			state = bpf_map_lookup_elem(&ssl_cgroup_child_sockets, &pid);
		}
		if (state && state->fd != (u32)fd) {
			state->ambiguous = 1;
		}
	}
	return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int tp_sched_process_fork_ssl(struct trace_event_raw_sched_process_fork *ctx)
{
	u32 parent_pid = (u32)ctx->parent_pid;
	u32 child_pid = (u32)ctx->child_pid;
	if (!child_pid || !is_allowed_target(parent_pid))
		return 0;
	u8 value = 1;
	bpf_map_update_elem(&allowed_pids, &child_pid, &value, BPF_ANY);
	bpf_map_update_elem(&inherited_allowed_pids, &child_pid, &value, BPF_ANY);
	return 0;
}

SEC("tracepoint/sched/sched_process_exit")
int tp_sched_process_exit_ssl(void *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if ((u32)id != pid)
		return 0;
	struct ssl_pid_socket_t *state = bpf_map_lookup_elem(&ssl_cgroup_child_sockets, &pid);
	if (state && state->seen) {
		u64 conn_key = ((u64)pid << 32) | state->fd;
		bpf_map_delete_elem(&ssl_conn_endpoints, &conn_key);
	}
	bpf_map_delete_elem(&ssl_cgroup_child_sockets, &pid);
	bpf_map_delete_elem(&inherited_allowed_pids, &pid);
	bpf_map_delete_elem(&allowed_pids, &pid);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_sendto")
int tp_sys_enter_ssl_sendto(struct trace_event_raw_sys_enter *ctx)
{
	record_ssl_syscall_fd(bpf_get_current_pid_tgid(), (int)ctx->args[0]);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_sendmsg")
int tp_sys_enter_ssl_sendmsg(struct trace_event_raw_sys_enter *ctx)
{
	record_ssl_syscall_fd(bpf_get_current_pid_tgid(), (int)ctx->args[0]);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_recvfrom")
int tp_sys_enter_ssl_recvfrom(struct trace_event_raw_sys_enter *ctx)
{
	record_ssl_syscall_fd(bpf_get_current_pid_tgid(), (int)ctx->args[0]);
	return 0;
}

SEC("tracepoint/syscalls/sys_enter_recvmsg")
int tp_sys_enter_ssl_recvmsg(struct trace_event_raw_sys_enter *ctx)
{
	record_ssl_syscall_fd(bpf_get_current_pid_tgid(), (int)ctx->args[0]);
	return 0;
}

// ─── Go TLS: crypto/tls.(*Conn).Write ───────────────────────────
// Signature (Go register ABI): func (c *Conn) Write(b []byte) (int, error)
//   GO_ARG1 = b.data (slice data pointer — the plaintext bytes)
//   GO_ARG2 = b.len
//
// Write의 경우 plaintext 버퍼와 길이가 entry 시점에 이미 레지스터에 있으므로
// uretprobe 없이 entry probe에서 즉시 emit한다.

SEC("uprobe/go_tls_write")
int uprobe_go_tls_write_entry(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	u64 buf = GO_ARG1(ctx);
	long len = (long)GO_ARG2(ctx);
	emit_ssl_event(buf, len, 0, 0, 0);
	return 0;
}

// ─── Go TLS: crypto/tls.(*Conn).Read ────────────────────────────
// Signature (Go register ABI): func (c *Conn) Read(b []byte) (int, error)
//   GO_ARG1 = b.data (slice data pointer — buffer for decrypted bytes)
//   GO_RC0  = n (bytes read, at return)
//
// Read는 실제 읽은 바이트 수(n)가 리턴값이므로 두 단계로 처리한다:
//   entry: 버퍼 포인터를 맵에 저장
//   ret  : RET 명령어에 직접 부착한 uprobe에서 n을 읽고 emit
//          (uretprobe 대신 uprobe를 RET 오프셋에 직접 부착 — Go copystack 크래시 방지)

SEC("uprobe/go_tls_read")
int uprobe_go_tls_read_entry(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	if (!is_allowed_target(pid))
		return 0;

	struct ssl_buf_args_t a = {};
	a.buf = GO_ARG1(ctx);
	bpf_map_update_elem(&active_go_tls_read_args, &id, &a, BPF_ANY);
	return 0;
}

// uprobe/go_tls_read_ret: RET 명령어 위치에 직접 부착되는 probe.
// uretprobe와 달리 스택의 리턴 주소를 교체하지 않으므로 Go 런타임과 충돌하지 않는다.
SEC("uprobe/go_tls_read_ret")
int uprobe_go_tls_read_ret(struct pt_regs *ctx)
{
	u64 id = bpf_get_current_pid_tgid();
	u32 pid = id >> 32;
	struct ssl_buf_args_t *a = bpf_map_lookup_elem(&active_go_tls_read_args, &id);
	if (a && is_allowed_target(pid))
		emit_ssl_event(a->buf, GO_RC0(ctx), 1, 0, 0);
	bpf_map_delete_elem(&active_go_tls_read_args, &id);
	return 0;
}

char LICENSE[] SEC("license") = "GPL";
