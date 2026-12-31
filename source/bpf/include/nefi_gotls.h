// SPDX-License-Identifier: GPL-2.0
// Only standard Go 1.25–1.27 linux/amd64 and linux/arm64 executables with
// verified method symbols. Bind at the handshake, never at a midstream read.
struct go_stack { u64 lo, hi; };

static __always_inline void bind_lazy_call(struct go_call_key *k, u64 conn,
					  struct ssl_binding_t *binding)
{
	struct go_call *call = bpf_map_lookup_elem(&active_go_tls_calls, k);
	if (call && call->args.ssl == conn) {
		call->args.binding = binding->generation;
		call->args.fd = binding->fd;
	}
}

SEC("uprobe/go_tls_handshake")
int uprobe_go_tls_handshake(struct pt_regs *ctx)
{
	u32 pid = bpf_get_current_pid_tgid() >> 32;
	u64 conn = GO_RC0(ctx); // receiver in the first integer argument register
	if (!is_allowed_target(pid) || !conn)
		return 0;
	struct ssl_conn_key_t key = {.pid = pid, .go = 1, .ssl = conn};
	bpf_map_delete_elem(&ssl_conn_fds, &key);

	// tls.Conn.conn is a net.Conn interface. Its third method (Read) must
	// point to this executable's exact *net.TCPConn.Read wrapper. Reject
	// wrappers, pipes and other transports before following the data word.
	u64 iface[2], method, netfd, fd;
	u64 expected = bpf_get_attach_cookie(ctx);
	if (!expected || bpf_probe_read_user(iface, sizeof(iface), (void *)conn) ||
	    bpf_probe_read_user(&method, 8, (void *)(iface[0] + 24 + 2*8)) ||
	    method != expected ||
	    bpf_probe_read_user(&netfd, 8, (void *)iface[1]) ||
	    bpf_probe_read_user(&fd, 8, (void *)(netfd + 16)) || fd <= 2 || fd > 0x7fffffff)
		return 0;
	// TCPConn.conn.fd -> netFD.pfd.Sysfd. Never use the pointer as a wire ID.
	struct ssl_binding_t binding = {.generation = bpf_ktime_get_ns(), .fd = (u32)fd};
	if (bpf_map_update_elem(&ssl_conn_fds, &key, &binding, BPF_ANY))
		return 0;
	// The first Read or Write may itself start the handshake.
	struct go_call_key k = {.g = GO_G(ctx), .pid = pid};
	bind_lazy_call(&k, conn, &binding);
	k.read = 1;
	bind_lazy_call(&k, conn, &binding);
	return 0;
}

SEC("uprobe/go_tls_close")
int uprobe_go_tls_close(struct pt_regs *ctx)
{
	u32 pid = bpf_get_current_pid_tgid() >> 32;
	struct ssl_conn_key_t key = {.pid = pid, .go = 1, .ssl = GO_RC0(ctx)};
	if (is_allowed_target(pid))
		bpf_map_delete_elem(&ssl_conn_fds, &key);
	return 0;
}

static __always_inline int go_tls_enter(struct pt_regs *ctx, u32 read)
{
	u32 pid = bpf_get_current_pid_tgid() >> 32;
	if (!is_allowed_target(pid))
		return 0;
	struct go_call_key k = {.g = GO_G(ctx), .pid = pid, .read = read};
	struct ssl_conn_key_t key = {.pid = pid, .go = 1, .ssl = GO_RC0(ctx)};
	struct go_call call = {.args = {.ssl = key.ssl, .go = 1, .buf = GO_ARG1(ctx)},
			       .size = GO_ARG2(ctx)};
	struct ssl_binding_t *v = bpf_map_lookup_elem(&ssl_conn_fds, &key);
	if (v) {
		call.args.binding = v->generation;
		call.args.fd = v->fd;
	}
	// Go may copy a goroutine stack while a call is suspended.
	struct go_stack stack;
	if (bpf_probe_read_user(&stack, sizeof(stack), (void *)k.g))
		goto lost;
	if (call.args.buf >= stack.lo && call.args.buf < stack.hi)
		call.stack_offset = stack.hi - call.args.buf;
	if (!bpf_map_update_elem(&active_go_tls_calls, &k, &call, BPF_ANY))
		return 0;
lost:
	bpf_map_delete_elem(&active_go_tls_calls, &k);
	bpf_map_delete_elem(&ssl_conn_fds, &key);
	return 0;
}

static __always_inline int go_tls_exit(struct pt_regs *ctx, u32 read)
{
	struct go_call_key k = {.g = GO_G(ctx), .pid = bpf_get_current_pid_tgid() >> 32, .read = read};
	struct go_call *saved = bpf_map_lookup_elem(&active_go_tls_calls, &k);
	if (!saved)
		return 0;
	struct go_call call = *saved;
	bpf_map_delete_elem(&active_go_tls_calls, &k);
	long n = GO_RC0(ctx);
	if (n <= 0 || !call.args.binding)
		return 0;
	if ((u64)n > call.size)
		goto lost;
	if (call.stack_offset) {
		struct go_stack stack;
		if (bpf_probe_read_user(&stack, sizeof(stack), (void *)k.g) ||
		    stack.hi <= stack.lo || call.stack_offset > stack.hi - stack.lo ||
		    (u64)n > call.stack_offset)
			goto lost;
		call.args.buf = stack.hi - call.stack_offset;
	}
	return emit_ssl_event(call.args.buf, n, read, call.args.fd, &call.args);
lost:;
	struct ssl_conn_key_t key = {.pid = k.pid, .go = 1, .ssl = call.args.ssl};
	bpf_map_delete_elem(&ssl_conn_fds, &key);
	return 0;
}

SEC("uprobe/go_tls_write")
int uprobe_go_tls_write_entry(struct pt_regs *ctx) { return go_tls_enter(ctx, 0); }
SEC("uprobe/go_tls_write_ret")
int uprobe_go_tls_write_ret(struct pt_regs *ctx) { return go_tls_exit(ctx, 0); }
SEC("uprobe/go_tls_read")
int uprobe_go_tls_read_entry(struct pt_regs *ctx) { return go_tls_enter(ctx, 1); }
SEC("uprobe/go_tls_read_ret")
int uprobe_go_tls_read_ret(struct pt_regs *ctx) { return go_tls_exit(ctx, 1); }
