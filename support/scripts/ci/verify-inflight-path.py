#!/usr/bin/env python3
"""Reproduce the pending-map A/B trial in disposable copies of the measured source."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess as sp
import tempfile
from types import SimpleNamespace


ROOT = Path(__file__).resolve().parents[3]
BASE = "ae33e5a87c8b04af05dac696db058b71aa1e3d37"
TRIAL_SHA = "e9794c12e6f0a42cb98e13c7dc8ea5fe20ffd79f15520ea86fdb1671915c9084"


def candidate(src):
    # Reserve identity space without changing the event ABI or adding TCP hooks.
    i = src.index("};", src.index("struct args_t {"))
    src = src[:i] + "\tu64 reserved_cookie;\n\tu32 reserved_generation;\n\tu32 operation;\n" + src[i:]
    i = src.index("struct {", src.index("} socket_fds SEC"))
    j = src.index("// Connection state map", i)
    src = src[:i] + '''_Static_assert(sizeof(struct args_t) == 40, "inflight test value");
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 131072);
	__uint(map_flags, BPF_F_NO_PREALLOC);
	__type(key, u64);
	__type(value, struct args_t);
} active_io_args SEC(".maps");

static __always_inline void remember(u64 id, struct args_t *a, u32 op)
{
	a->operation = op;
	if (bpf_map_update_elem(&active_io_args, &id, a, BPF_ANY))
		bpf_map_delete_elem(&active_io_args, &id);
}

''' + src[j:]
    src = src.replace("bpf_map_delete_elem(&allowed_pids, &pid);",
                      "bpf_map_delete_elem(&active_io_args, &id);\n\tbpf_map_delete_elem(&allowed_pids, &pid);", 1)
    src = re.sub(r"bpf_map_update_elem\(&active_(send|recv)_args, &id, &a, BPF_ANY\);",
                 "remember(id, &a, (u32)ctx->id);", src)
    src = re.sub(r"active_(send|recv)_args", "active_io_args", src)
    src = src.replace("if (is_allowed_target(pid)) {\n\t\tlong ret = ctx->ret;",
                      "if (a->operation == (u32)ctx->id && is_allowed_target(pid)) {\n\t\tlong ret = ctx->ret;")
    if hashlib.sha256(src.encode()).hexdigest() != TRIAL_SHA:
        raise RuntimeError("unexpected candidate source")
    return src


def allocation_only(src):
    i = src.index("struct {", src.index("} socket_fds SEC"))
    j = src.index("// Connection state map", i)
    region, count = re.subn(r"__uint\(max_entries, 65536\);",
                            r"\g<0>\n\t__uint(map_flags, BPF_F_NO_PREALLOC);", src[i:j])
    if count != 2:
        raise RuntimeError("expected both directional argument maps")
    return src[:i] + region + src[j:]


def prepare(tmp, variant):
    work = tmp / variant
    work.mkdir()
    sp.run(["tar", "-xf", tmp / "source.tar", "-C", work], check=True)
    if variant != "base":
        path = work / "source/bpf/nefi_trace.c"
        transform = {"trial": candidate, "dynamic": allocation_only}[variant]
        path.write_text(transform(path.read_text()))
    sp.run(["go", "run", "github.com/cilium/ebpf/cmd/bpf2go", "-no-strip", "-go-package", "ebpf",
            "-target", "amd64", "-cc", os.environ.get("CLANG", "clang"), "-cflags", "-O2 -g -Wall",
            "nefiTrace", "../../../bpf/nefi_trace.c"], cwd=work / "source/internal/agent/ebpf",
           stdout=sp.DEVNULL, check=True)
    return runpy.run_path(str(work / "support/scripts/ci/diagnose-capture.py"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--reverse", action="store_true", help="BAAB instead of ABBA")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--allocation-only", action="store_true", help="B keeps both original 24-byte argument maps")
    mode.add_argument("--checkout", action="store_true", help="compare embedded baseline objects with this checkout")
    args = parser.parse_args()
    info = json.loads(sp.check_output(["kubectl", "--context", args.context, "get", "node", args.node, "-o", "json"]))
    host = info["status"]["nodeInfo"]
    if (host["operatingSystem"] != "linux" or host["architecture"] != "amd64" or info["spec"].get("unschedulable")
            or not any(c["type"] == "Ready" and c["status"] == "True" for c in info["status"]["conditions"])):
        parser.error("requires a Ready, schedulable Linux amd64 node")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        sp.run(["git", "archive", "-o", tmp / "source.tar", BASE, "source", "go.work",
                "support/scripts/ci/diagnose-capture.py"], cwd=ROOT, check=True)
        if args.checkout:
            b = "final"
            script = "support/scripts/ci/diagnose-capture.py"
            sp.run(["tar", "-xf", tmp / "source.tar", "-C", tmp], check=True)
            tools = {"base": runpy.run_path(str(tmp / script)), b: runpy.run_path(str(ROOT / script))}
        else:
            b = "dynamic" if args.allocation_only else "trial"
            tools = {variant: prepare(tmp, variant) for variant in ("base", b)}
        a, b = (b, "base") if args.reverse else ("base", b)
        for index, variant in enumerate((a, b, b, a)):
            tool = tools[variant]
            profiles = tool["profiles"]
            cases = profiles("steady", 2) * (10 if args.checkout else 5) + profiles("children", 1)[:1] * 5
            if args.checkout:
                cases += profiles("long-paced", 1) * 5
            cases += profiles("long-burst", 1)[1:] * 10
            options = SimpleNamespace(context=args.context, node=args.node, cpu=500, procs=None,
                                      body_mode="off", ring_mib=0, profile=variant+str(index))
            tool["run"](options, cases)
            if args.checkout:
                # The loader sets the protocol mask once per Pod from its first case.
                tool["run"](options, profiles("long-dns-paced", 1) * 5)


if __name__ == "__main__":
    main()
