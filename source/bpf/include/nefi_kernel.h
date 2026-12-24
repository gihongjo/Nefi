// SPDX-License-Identifier: GPL-2.0
#ifndef NEFI_KERNEL_H
#define NEFI_KERNEL_H

// The comm fields may be fixed arrays or __data_loc strings. Relocate
// direct context loads by field name; never infer PID offsets from comm.
struct trace_event_raw_sched_process_fork {
	int parent_pid;
	int child_pid;
} __attribute__((preserve_access_index));

// Per-syscall tracepoints use native 64-bit slots on x86_64 and arm64.
// Their event-specific arguments are not the raw_syscalls BTF context.
struct trace_event_raw_sys_enter {
	unsigned short common_type;
	unsigned char  common_flags;
	unsigned char  common_preempt_count;
	int            common_pid;
	long           id;
	unsigned long  args[6];
};

struct trace_event_raw_sys_exit {
	unsigned short common_type;
	unsigned char  common_flags;
	unsigned char  common_preempt_count;
	int            common_pid;
	long           id;
	long           ret;
};

#endif
