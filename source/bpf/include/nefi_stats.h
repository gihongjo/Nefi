// SPDX-License-Identifier: GPL-2.0
// All three collections share this single per-CPU value. Uprobes observe
// plaintext / decoded headers, not additional socket I/O.
struct submit_counts_t {
	u64 submitted;
	u64 failed;
};

struct io_counts_t {
	struct submit_counts_t events;
	u64 bytes;
	u64 failed_bytes;
};

#define IO_PROTOCOLS 14
struct event_stats_t {
	struct {
		u64 calls;
		u64 bytes;
	} traffic[2];
	struct io_counts_t io[IO_PROTOCOLS][2];
	struct submit_counts_t grpc;
	struct submit_counts_t ssl;
	// Syscall entry failures precede both protocol detection and ring output.
	u64 args_full;
	u64 args_nomem;
	u64 args_other;
};

struct {
	__uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
	__uint(max_entries, 1);
	__type(key, u32);
	__type(value, struct event_stats_t);
} event_stats SEC(".maps");

static __always_inline struct event_stats_t *cpu_stats(void)
{
	u32 zero = 0;
	return bpf_map_lookup_elem(&event_stats, &zero);
}

static __always_inline void count_submission(struct submit_counts_t *s, long ret)
{
	if (ret)
		s->failed++;
	else
		s->submitted++;
}

static __always_inline void count_io(u8 proto, u8 direction, u64 bytes, long ret)
{
	struct event_stats_t *stats = cpu_stats();
	// Keep the range test on the very register used for indexing. Clang
	// otherwise hoists the scaled offset above the test on some exit hooks.
	volatile u32 slot = proto;
	u32 index = slot;
	if (!stats || index >= IO_PROTOCOLS || direction > 1)
		return;
	struct io_counts_t *s = &stats->io[index][direction];
	count_submission(&s->events, ret);
	s->bytes += bytes;
	if (ret)
		s->failed_bytes += bytes;
}
