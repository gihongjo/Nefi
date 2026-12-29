// SPDX-License-Identifier: GPL-2.0
// Isolated syscall-map experiment. No user buffers, addresses or FDs are read.
#include <linux/bpf.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>

const volatile __u64 ns_dev, ns_ino;
const volatile __u32 target;
const volatile __u32 calls[8]; // send and receive alternate, from target Go ABI
const volatile __u32 identify;

struct pt_regs {
#ifdef __TARGET_ARCH_x86
	unsigned long orig_ax;
#else
	int syscallno;
#endif
} __attribute__((preserve_access_index));
struct sock { int sk_disconnects; } __attribute__((preserve_access_index));

struct pending {
	__u64 reserved[3]; // same footprint as args_t, no payload access
#ifndef SPLIT
	__u64 cookie;
	__u32 generation;
	__u16 op;
	__u16 stage;
#endif
};

#define PENDING(name) struct { \
	__uint(type, BPF_MAP_TYPE_HASH); \
	__uint(max_entries, 65536); \
	__type(key, __u64); \
	__type(value, struct pending); \
} name SEC(".maps")
PENDING(active);
#ifdef SPLIT
PENDING(receiving);
#endif

// Only the fixture's explicitly registered threads have a report slot.
struct report {
	__u64 completed, bytes, rejected, full, nonpositive, cookie;
	__s64 ret;
	__u32 generation, op;
};
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 32);
	__type(key, __u64);
	__type(value, struct report);
} reports SEC(".maps");

static __always_inline __u64 scoped(void)
{
	struct bpf_pidns_info ns = {};
	if (bpf_get_ns_current_pid_tgid(ns_dev, ns_ino, &ns, sizeof(ns)) || ns.tgid != target)
		return 0;
	return ((__u64)ns.tgid << 32) | ns.pid;
}

static __always_inline int operation(__u32 nr)
{
#pragma unroll
	for (int i = 0; i < 8; i++)
		if (nr == calls[i])
			return i + 1;
	return 0;
}

SEC("raw_tp/sys_enter")
int begin(struct bpf_raw_tracepoint_args *ctx)
{
	int op = operation(ctx->args[1]);
	if (!op)
		return 0;
	__u64 id = scoped();
	if (!id)
		return 0;
	struct report *r = bpf_map_lookup_elem(&reports, &id);
	if (!r)
		return 0;
#ifdef METER
	r->op = op;
#else
	struct pending p = {};
#ifdef SPLIT
	void *map = (op & 1) ? (void *)&active : (void *)&receiving;
#else
	void *map = &active;
	p.op = op;
#endif
	if (bpf_map_update_elem(map, &id, &p, BPF_ANY)) {
		// Failed replacement must not leave an old entry consumable.
		bpf_map_delete_elem(map, &id);
		r->full++;
	}
#endif
	return 0;
}

#ifndef SPLIT
static __always_inline int bind_socket(struct sock *sk, int send, int exit)
{
	__u64 id = scoped();
	if (!id)
		return 0;
	struct pending *p = bpf_map_lookup_elem(&active, &id);
	if (!p)
		return 0;
	__u32 generation = sk->sk_disconnects;
	__u64 cookie = bpf_get_socket_cookie(sk);
	if ((p->op & 1) != send || p->stage != exit || !cookie) {
		p->stage = 3;
	} else if (!exit) {
		p->generation = generation;
		p->cookie = cookie;
		p->stage = 1;
	} else {
		p->stage = (generation == p->generation && cookie == p->cookie) ? 2 : 3;
	}
	return 0;
}
SEC("fentry/tcp_sendmsg") int send_begin(__u64 *ctx) { return bind_socket((void *)ctx[0], 1, 0); }
SEC("fexit/tcp_sendmsg") int send_end(__u64 *ctx) { return bind_socket((void *)ctx[0], 1, 1); }
SEC("fentry/tcp_recvmsg") int recv_begin(__u64 *ctx) { return bind_socket((void *)ctx[0], 0, 0); }
SEC("fexit/tcp_recvmsg") int recv_end(__u64 *ctx) { return bind_socket((void *)ctx[0], 0, 1); }
#endif

SEC("raw_tp/sys_exit")
int finish(struct bpf_raw_tracepoint_args *ctx)
{
	__u64 id = scoped();
	if (!id)
		return 0;
	struct report *r = bpf_map_lookup_elem(&reports, &id);
	if (!r)
		return 0;
	struct pt_regs *regs = (void *)ctx->args[0];
#ifdef __TARGET_ARCH_x86
	int op = operation(BPF_CORE_READ(regs, orig_ax));
#else
	int op = operation(BPF_CORE_READ(regs, syscallno));
#endif
	if (!op)
		return 0;
#ifndef METER
#ifdef SPLIT
	void *map = (op & 1) ? (void *)&active : (void *)&receiving;
#else
	void *map = &active;
#endif
	struct pending *p = bpf_map_lookup_elem(map, &id);
	if (!p)
		return 0;
#endif
	long ret = ctx->args[1];
	r->ret = ret;
	r->op = op;
#ifndef SPLIT
	if (p->op != op || (identify && p->stage != 2)) {
		r->rejected++;
		goto out;
	}
	r->cookie = p->cookie;
	r->generation = p->generation;
#endif
	if (ret > 0) {
		r->completed++;
		r->bytes += ret;
	} else {
		r->nonpositive++;
	}
#ifndef SPLIT
out:
#endif
#ifndef METER
	bpf_map_delete_elem(map, &id);
#endif
	return 0;
}

SEC("raw_tp/sched_process_exit")
int cleanup(void *ctx)
{
	__u64 id = scoped();
	if (id) {
		bpf_map_delete_elem(&active, &id);
#ifdef SPLIT
		bpf_map_delete_elem(&receiving, &id);
#endif
	}
	return 0;
}
char LICENSE[] SEC("license") = "GPL";
