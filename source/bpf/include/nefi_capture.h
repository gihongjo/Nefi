// Called only for positive I/O sizes. Both limits are powers of two.
// Keep the zero-based index visible to the verifier: clang can otherwise
// fold the mask and increment back into an unbounded helper argument.
static __always_inline u32 capture_size(u32 bytes, u32 limit)
{
	volatile u32 last_byte = bytes - 1;
	u32 last = last_byte;
	if (last >= limit)
		last = limit - 1;
	return (last & (limit - 1)) + 1;
}
