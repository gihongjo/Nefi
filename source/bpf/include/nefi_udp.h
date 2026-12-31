// SPDX-License-Identifier: GPL-2.0
// msg_name is a kernel sockaddr on entry to send and on return from recv.
// Read it while the kernel owns it, never guess the peer from an unbound FD.
struct msghdr {
	void *msg_name;
	int msg_namelen;
} __attribute__((preserve_access_index));

static __always_inline int bind_udp(u64 *ctx, int send, int addr_arg)
{
	struct sock *sk = (void *)ctx[0];
	struct msghdr *msg = (void *)ctx[1];
	u64 id = bpf_get_current_pid_tgid();
	struct args_t *a = send ? bpf_map_lookup_elem(&active_send_args, &id)
				: bpf_map_lookup_elem(&active_recv_args, &id);
	if (!a)
		return 0;
	a->udp_cookie = bpf_get_socket_cookie(sk);
	struct conn_info_t peer = {};
	void *name = BPF_CORE_READ(msg, msg_name);
	if (name) {
		// With a separate addr_len output, inet_recvmsg updates msg_namelen
		// only after this fexit. The loader chooses the ABI from kernel BTF.
		int n = 0;
		if (!addr_arg)
			n = BPF_CORE_READ(msg, msg_namelen);
		else if (bpf_probe_read_kernel(&n, sizeof(n), (void *)ctx[addr_arg]))
			return 0;
		u16 family;
		if (n < 2 || bpf_probe_read_kernel(&family, sizeof(family), name))
			return 0;
		if (family == AF_INET && n >= (int)sizeof(struct sockaddr_in)) {
			struct sockaddr_in addr;
			if (bpf_probe_read_kernel(&addr, sizeof(addr), name))
				return 0;
			peer.remote_port = bpf_ntohs(addr.sin_port);
			__builtin_memcpy(peer.remote_addr, &addr.sin_addr, 4);
		} else if (family == AF_INET6 && n >= (int)sizeof(struct sockaddr_in6)) {
			struct sockaddr_in6 addr;
			if (bpf_probe_read_kernel(&addr, sizeof(addr), name))
				return 0;
			peer.remote_port = bpf_ntohs(addr.sin6_port);
			__builtin_memcpy(peer.remote_addr, addr.sin6_addr, 16);
		} else {
			return 0;
		}
		peer.remote_family = family;
	} else {
		peer.remote_family = BPF_CORE_READ(sk, __sk_common.skc_family);
		peer.remote_port = bpf_ntohs(BPF_CORE_READ(sk, __sk_common.skc_dport));
		if (peer.remote_family == AF_INET) {
			u32 addr = BPF_CORE_READ(sk, __sk_common.skc_daddr);
			__builtin_memcpy(peer.remote_addr, &addr, 4);
		} else if (peer.remote_family == AF_INET6) {
			if (bpf_core_read(peer.remote_addr, 16, &sk->__sk_common.skc_v6_daddr))
				return 0;
		}
	}
	if (peer.remote_family == AF_INET) {
		u32 addr;
		__builtin_memcpy(&addr, peer.remote_addr, 4);
		peer.remote_ip = bpf_ntohl(addr);
	}
	if (peer.remote_port)
		a->udp_peer = peer;
	return 0;
}

#define UDP_HOOKS(prefix, target) \
SEC("fentry/" target "_sendmsg") int prefix##_tx(u64 *ctx) { return bind_udp(ctx, 1, 0); } \
SEC("fexit/" target "_recvmsg") int prefix##_rx4(u64 *ctx) { return bind_udp(ctx, 0, 0); } \
SEC("fexit/" target "_recvmsg") int prefix##_rx5(u64 *ctx) { return bind_udp(ctx, 0, 4); } \
SEC("fexit/" target "_recvmsg") int prefix##_rx6(u64 *ctx) { return bind_udp(ctx, 0, 5); }

UDP_HOOKS(udp, "udp")
UDP_HOOKS(udp6, "udpv6")
