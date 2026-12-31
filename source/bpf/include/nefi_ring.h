// SPDX-License-Identifier: GPL-2.0
// Non-sleepable syscall and uprobe programs each use one scratch slot per
// CPU per collection. No pointer escapes the invocation. ringbuf_output
// copies exactly the initialized prefix; reserve would require a constant.
#ifdef TLS_ENVELOPE
struct tls_record {
	u64 magic;
	u64 binding;
	u64 ordinal;
	struct data_event_t event;
};
#endif
#ifdef TCP_ENVELOPE
struct tcp_record {
	u64 magic;
	struct tcp_proof proof;
	struct data_event_t event;
};
static __always_inline struct tcp_record *tcp_record_of(struct data_event_t *event)
{
	return (void *)event - __builtin_offsetof(struct tcp_record, event);
}
static __always_inline struct tcp_proof *event_proof(struct data_event_t *event)
{
	return &tcp_record_of(event)->proof;
}
#endif

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
#ifdef TCP_ENVELOPE
	__uint(value_size, sizeof(struct tcp_record));
#elif defined(TLS_ENVELOPE)
	__uint(value_size, sizeof(struct tls_record));
#else
	__uint(value_size, sizeof(struct data_event_t));
#endif
} event_scratch SEC(".maps");

static __always_inline struct data_event_t *begin_event(void)
{
	u32 zero = 0;
#ifdef TCP_ENVELOPE
	struct tcp_record *rec = bpf_map_lookup_elem(&event_scratch, &zero);
	return rec ? &rec->event : 0;
#elif defined(TLS_ENVELOPE)
	struct tls_record *rec = bpf_map_lookup_elem(&event_scratch, &zero);
	return rec ? &rec->event : 0;
#else
	return bpf_map_lookup_elem(&event_scratch, &zero);
#endif
}

static __always_inline long submit_record(struct data_event_t *event, u32 len)
{
#ifdef TCP_ENVELOPE
	if (event->direction & 0x80) {
		struct tcp_record *rec = tcp_record_of(event);
		rec->magic = event->direction & 0x40 ? 0xff4e454649000003ULL : 0xff4e454649000001ULL;
		event->direction &= 1;
		return bpf_ringbuf_output(&events, rec, __builtin_offsetof(struct tcp_record, event) + len, 0);
	}
#endif
	return bpf_ringbuf_output(&events, event, len, 0);
}

static __always_inline long output_event(struct data_event_t *event)
{
	u32 size = event->msg_size;
	if (size > MAX_MSG_SIZE)
		size = MAX_MSG_SIZE;
	return submit_record(event, __builtin_offsetof(struct data_event_t, msg) + size);
}
