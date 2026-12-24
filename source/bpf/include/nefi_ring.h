// SPDX-License-Identifier: GPL-2.0
// Non-sleepable syscall and uprobe programs each use one scratch slot per
// CPU per collection. No pointer escapes the invocation. ringbuf_output
// copies exactly the initialized prefix; reserve would require a constant.
struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__uint(value_size, sizeof(struct data_event_t));
} event_scratch SEC(".maps");

static __always_inline struct data_event_t *begin_event(void)
{
	u32 zero = 0;
	return bpf_map_lookup_elem(&event_scratch, &zero);
}

static __always_inline long output_event(struct data_event_t *event)
{
	u32 size = event->msg_size;
	if (size > MAX_MSG_SIZE)
		size = MAX_MSG_SIZE;
	return bpf_ringbuf_output(&events, event,
		__builtin_offsetof(struct data_event_t, msg) + size, 0);
}
