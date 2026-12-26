// SPDX-License-Identifier: GPL-2.0
// Only called for large, contiguous I/O on an already pinned HTTP socket.
// Keep every prefix understood by httpparse.Parse, including TRACE. This is
// deliberately independent of the looser initial protocol inference.
static __always_inline int http_prefix(const char *p, const char *s, int n)
{
	// Clang may lower __builtin_memcmp to an unavailable libc call.
#pragma unroll
	for (int i = 0; i < n; i++)
		if (p[i] != s[i])
			return 0;
	return 1;
}

static __always_inline int http_start(const char *p)
{
#define START(s) http_prefix(p, s, sizeof(s) - 1)
	return START("HTTP/") || START("GET ") || START("POST ") || START("PUT ") ||
	       START("DELETE ") || START("PATCH ") || START("HEAD ") ||
	       START("OPTIONS ") || START("CONNECT ") || START("TRACE ");
#undef START
}

struct body_ring {
	__uint(type, BPF_MAP_TYPE_RINGBUF);
	__uint(max_entries, 65536);
};

// Empty when disabled. The loader supplies the actual inner ring at startup.
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY_OF_MAPS);
	__uint(max_entries, 1);
	__type(key, u32);
	__array(values, struct body_ring);
} body_rings SEC(".maps");

struct body_stats_t {
	u64 sequence;
	u64 omitted;
	u64 submitted;
	u64 dropped;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct body_stats_t);
} body_stats SEC(".maps");

struct body_record {
	u64 id;
	char bytes[MAX_MSG_SIZE];
};

// Only shorten a record if the entire CRLF terminator is present in the
// same prefix we will submit. Never interpret a partial header as complete.
#define HTTP_HEADER_LIMIT 256
#define HTTP_HEADER_FLAG 0x8000
static __noinline u32 short_http_header(struct data_event_t *event, u64 buf)
{
	u32 key = 0;
	if (bpf_map_lookup_elem(&body_rings, &key))
		return 0;
	if (bpf_probe_read_user(event->msg, HTTP_HEADER_LIMIT, (void *)buf))
		return 0;
	u32 window = 0;
#pragma clang loop unroll(disable)
	for (u32 i = 0; i < HTTP_HEADER_LIMIT; i++) {
		window = (window << 8) | (u8)event->msg[i];
		if (window == 0x0d0a0d0a)
			return i + 1;
	}
	return 0;
}

// Return the status of the primary submission only. Never reserve a body
// before its metadata has been committed, or copy into a full ring.
static __always_inline long output_continuation(struct data_event_t *event, u64 buf)
{
	u32 key = 0;
	struct body_stats_t *stats = bpf_map_lookup_elem(&body_stats, &key);
	void *ring = bpf_map_lookup_elem(&body_rings, &key);
	const u32 header = __builtin_offsetof(struct data_event_t, msg);
	if (!ring || !stats) {
		event->capture = 1;
		long ret = bpf_ringbuf_output(&events, event, header, 0);
		if (!ret && stats)
			stats->omitted++;
		return ret;
	}

	// Non-sleepable tracepoints: 16 CPU bits and 48 bits per CPU per load.
	u64 id = ((u64)bpf_get_smp_processor_id() << 48) |
		 (++stats->sequence & 0xffffffffffffULL);
	event->capture = 2;
	__builtin_memcpy(event->msg, &id, sizeof(id));
	if (bpf_ringbuf_output(&events, event, header + sizeof(id), 0))
		return -1;

	struct body_record *rec = bpf_ringbuf_reserve(ring, sizeof(*rec), 0);
	if (!rec) {
		stats->dropped++;
		return 0;
	}
	rec->id = id;
	if (bpf_probe_read_user(rec->bytes, MAX_MSG_SIZE, (void *)buf)) {
		bpf_ringbuf_discard(rec, 0);
		stats->dropped++;
		return 0;
	}
	bpf_ringbuf_submit(rec, 0);
	stats->submitted++;
	return 0;
}
