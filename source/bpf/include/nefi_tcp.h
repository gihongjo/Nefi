// SPDX-License-Identifier: GPL-2.0
// Never look up the FD at return. Bind only an already admitted syscall.
#define TCP_TRACK (1ULL << 63)
#define TCP_ENTERED 0xffffffffU
#define TCP_AMBIGUOUS 0xfffffffeU
struct sock_common {
	u8 skc_state;
	u16 skc_family, skc_dport;
	u32 skc_daddr;
	struct { u8 bytes[16]; } skc_v6_daddr;
} __attribute__((preserve_access_index));
struct sock {
	struct sock_common __sk_common;
	int sk_disconnects;
} __attribute__((preserve_access_index));
struct tcp_sock {
	u64 bytes_sent, bytes_received;
	u32 write_seq, snd_nxt, copied_seq, rcv_nxt;
} __attribute__((preserve_access_index));

// Include queued writes and exclude unread bytes. Retransmissions or unstable
// samples can cause a conservative discontinuity, never infer order by time.
static __always_inline int tcp_position(struct tcp_sock *tp, int send, u64 *out)
{
	u64 total;
	u32 head, tail;
	if (send) {
		if (BPF_CORE_READ_INTO(&total, tp, bytes_sent) ||
		    BPF_CORE_READ_INTO(&head, tp, write_seq) ||
		    BPF_CORE_READ_INTO(&tail, tp, snd_nxt))
			return -1;
		*out = total + (u32)(head - tail);
	} else {
		if (BPF_CORE_READ_INTO(&total, tp, bytes_received) ||
		    BPF_CORE_READ_INTO(&head, tp, rcv_nxt) ||
		    BPF_CORE_READ_INTO(&tail, tp, copied_seq) || total < (u32)(head - tail))
			return -1;
		*out = total - (u32)(head - tail);
		// tcp_recvmsg_locked consumes a queued FIN by incrementing
		// copied_seq once, without returning a user byte. Only discount it
		// after the receive queue is drained in TCP_CLOSE_WAIT.
		if (head == tail && *out && BPF_CORE_READ((struct sock *)tp, __sk_common.skc_state) == 8)
			(*out)--;
	}
	return 0;
}

static __always_inline int bind_tcp(struct sock *sk, int send, int exit)
{
	u64 id = bpf_get_current_pid_tgid();
	struct args_t *a = send ? bpf_map_lookup_elem(&active_send_args, &id)
				: bpf_map_lookup_elem(&active_recv_args, &id);
	if (!a)
		return 0;
	struct tcp_proof *p = &a->tcp;
	u32 stage = p->advanced;
	p->advanced = TCP_AMBIGUOUS;
	u64 cookie = bpf_get_socket_cookie(sk);
	u32 generation = sk->sk_disconnects;
	u64 pos = 0;
	if (!cookie || tcp_position((void *)sk, send, &pos))
		return 0;
	if (!exit) {
		if (stage)
			return 0;
		p->cookie = cookie;
		p->generation = generation;
		if (send)
			p->sent = pos;
		else
			p->received = pos;
		p->advanced = TCP_ENTERED;
		return 0;
	}
	if (stage != TCP_ENTERED || cookie != p->cookie || generation != p->generation)
		return 0;
	u64 other = 0;
	if (tcp_position((void *)sk, !send, &other))
		return 0;
	u64 start = send ? p->sent : p->received;
	if (send)
		p->received = other;
	else
		p->sent = other;
	if (pos > start && pos - start <= 0x7fffffff)
		p->advanced = pos - start;
	return 0;
}
SEC("fentry/tcp_sendmsg") int tcp_tx_begin(u64 *ctx) { return bind_tcp((void *)ctx[0], 1, 0); }
SEC("fexit/tcp_sendmsg") int tcp_tx_end(u64 *ctx) { return bind_tcp((void *)ctx[0], 1, 1); }
SEC("fentry/tcp_recvmsg") int tcp_rx_begin(u64 *ctx) { return bind_tcp((void *)ctx[0], 0, 0); }
SEC("fexit/tcp_recvmsg") int tcp_rx_end(u64 *ctx) { return bind_tcp((void *)ctx[0], 0, 1); }
