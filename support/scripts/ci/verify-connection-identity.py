#!/usr/bin/env python3
"""Run the standalone socket identity probe on explicitly selected Linux nodes."""

import argparse
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[3]
PROBE = ROOT / "support/tools/connection-lifecycle"


def check_result(row, mode, host, variant=None, cost=False):
    hooks = {"load": 2, "self-test": 2, "identity-load": 5, "identity-test": 5, "cost-test": 4,
             "map-test": 7 if variant and variant.endswith("bound") else 3}[mode]
    if (row.get("error") or row["mode"] != mode or row["kernel"] != host["kernelVersion"]
            or row["arch"] != host["architecture"] or len(set(row["loaded"])) != hooks
            or len(row["attached"] or []) != (hooks if mode.endswith("-test") else 0)
            or (mode.endswith("-test") and not row["checks"])):
        raise RuntimeError("incomplete or inconsistent evidence")
    if mode == "identity-test" and row["io"] != dict(positive=16, bytes=256, eof=1, negative=1, rejected=1):
        raise RuntimeError("incomplete read/write matrix")
    if mode == "map-test":
        t = row["map_trial"]
        if t["variant"] != variant or t["Idle"] <= 0:
            raise RuntimeError("unexpected map trial")
        if cost:
            if t["CPU"] <= 0 or t["IO"] != 40000 or t["Bytes"] != t["IO"]:
                raise RuntimeError("invalid CPU trial")
            if variant == "meter" and t["BareCPU"] <= 0:
                raise RuntimeError("missing uninstrumented trial")
        else:
            split = variant in ("split", "dynamic")
            faults = 0 if split else 5 if variant.endswith("bound") else 3
            blocked = 1 if split else 0 if variant.startswith("lazy") else 2
            if ((t["IO"], t["Bytes"], t["Rejected"], t["Recovered"]) != (8, 140, 2, 2)
                    or t.get("Faults", 0) != faults or t["Blocked"] != blocked
                    or not t["Idle"] <= t["Half"] <= t["Full"]):
                raise RuntimeError("incomplete map scenario")
    if mode == "cost-test":
        cost = row["cost"]
        cpu = cost["process_cpu_ns"]
        if (cost["io_per_window"] <= 0 or min(cpu[k] for k in ("before", "attached", "after")) <= 0
                or min(cost["map_memlock_bytes"][k] for k in ("24", "32", "40")) <= 0):
            raise RuntimeError("incomplete cost window")


def build_maps(tmp, arch):
    target = "x86" if arch == "amd64" else arch
    flags = [os.environ.get("CLANG", "clang"), "-target", "bpfel", "-O2", "-g", "-Wall", "-Werror",
             "-D__TARGET_ARCH_" + target, "-c", PROBE / "inflight.bpf.c"]
    objects = {}
    for name, extra in (("single.o", []), ("split.o", ["-DSPLIT"]), ("meter.o", ["-DSPLIT", "-DMETER"])):
        out = Path(tmp) / name
        sp.run(flags + extra + ["-o", out], check=True)
        objects[name] = out.read_bytes()
    return objects


def run_node(k, template, node, args):
    info = json.loads(sp.check_output(k + ["get", "node", node, "-o", "json"]))
    host = info["status"]["nodeInfo"]
    arch = host["architecture"]
    if (host["operatingSystem"] != "linux" or arch not in ("amd64", "arm64")
            or info["spec"].get("unschedulable")
            or not any(c["type"] == "Ready" and c["status"] == "True"
                       for c in info["status"]["conditions"])):
        raise RuntimeError(f"{node}: require a Ready, schedulable Linux amd64/arm64 node")
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "probe"
        sp.run(["go", "build", "-o", binary, PROBE / "probe.go", PROBE / "main_linux.go",
                PROBE / "identity_linux.go", PROBE / "cost_linux.go", PROBE / "inflight_linux.go"],
               cwd=ROOT, env=dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH=arch), check=True)
        data = binary.read_bytes()
        objects = build_maps(tmp, arch) if args.maps else {}
    image = next(c["image"] for c in template["containers"] if c["name"] == "nefi-agent")
    deadline = 180 + (args.count * len(args.maps) if args.maps else 0)
    container = dict(name="probe", image=image, command=["sleep", str(deadline)],
                     # Keep Go's SIGURG preemption from interrupting the one-shot blocking reads.
                     env=[dict(name="GODEBUG", value="asyncpreemptoff=1"), dict(name="GOMAXPROCS", value="1")],
                     securityContext=dict(runAsUser=0, readOnlyRootFilesystem=True,
                                          capabilities={"drop": ["ALL"], "add": ["BPF", "PERFMON"]},
                                          seccompProfile={"type": "Unconfined"}),
                     resources={"requests": {"cpu": "50m", "memory": "32Mi"},
                                "limits": {"cpu": "500m", "memory": "256Mi"}},
                     volumeMounts=[dict(name="work", mountPath="/work")])
    spec = dict(nodeSelector={"kubernetes.io/hostname": info["metadata"]["labels"]["kubernetes.io/hostname"]},
                restartPolicy="Never", activeDeadlineSeconds=deadline, terminationGracePeriodSeconds=1,
                automountServiceAccountToken=False, enableServiceLinks=False,
                imagePullSecrets=template.get("imagePullSecrets", []),
                volumes=[dict(name="work", emptyDir={"sizeLimit": "32Mi"})], containers=[container])
    manifest = dict(apiVersion="v1", kind="Pod", metadata=dict(generateName="nefi-identity-"), spec=spec)
    pod = sp.check_output(k + ["create", "-f", "-", "-o", "name"],
                          input=json.dumps(manifest), text=True).strip()
    try:
        sp.run(k + ["wait", "--for=condition=Ready", pod, "--timeout=60s"], check=True, stdout=sys.stderr)
        if sp.check_output(k + ["get", pod, "-o", "jsonpath={.spec.nodeName}"], text=True) != node:
            raise RuntimeError("unexpected placement")
        sp.run(k + ["exec", "-i", pod, "--", "sh", "-ec", "cat >/work/probe\nchmod 700 /work/probe"],
               input=data, check=True)
        for name, obj in objects.items():
            sp.run(k + ["exec", "-i", pod, "--", "sh", "-ec", "cat >/work/" + name], input=obj, check=True)
        modes = ["load", "identity-load"] + (["self-test", "identity-test"] if args.attach else [])
        if args.cost:
            modes = ["cost-test"]
        for iteration in range(args.count):
            if args.maps:
                variants = args.maps if iteration % 2 == 0 else args.maps[::-1]
                trials = [("map-test", v) for v in variants]
            else:
                trials = [(mode, None) for mode in modes]
            for mode, variant in trials:
                env = ["env", "NEFI_MAP=" + variant, f"NEFI_MAP_COST={int(args.cost)}"] if variant else []
                cmd = k + ["exec", pod, "--"] + env + ["/work/probe", "-mode", mode]
                result = sp.run(cmd, stdout=sp.PIPE, timeout=25)
                row = json.loads(result.stdout)
                print(json.dumps(dict(node=node, iteration=iteration + 1, **row)), flush=True)
                result.check_returncode()
                check_result(row, mode, host, variant, args.cost)
    finally:
        sp.run(k + ["delete", pod, "--ignore-not-found", "--timeout=45s"], stdout=sys.stderr, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--nodes", nargs="+", required=True)
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--attach", action="store_true", help="also attach temporary hooks and run loopback I/O")
    parser.add_argument("--cost", action="store_true", help="only run paired CPU/map measurements (requires --attach)")
    parser.add_argument("--maps", nargs="+", choices=("meter", "split", "dynamic", "shared", "lazy", "bound", "lazy-bound"),
                        help="compare pending syscall map layouts (requires --attach and clang)")
    args = parser.parse_args()
    if (args.cost or args.maps) and not args.attach:
        parser.error("--cost and --maps require --attach")
    if args.maps and (len(set(args.maps)) != len(args.maps) or ("meter" in args.maps and not args.cost)):
        parser.error("use distinct variants and only request meter with --cost")
    if not 1 <= args.count <= 20:
        parser.error("count must be 1..20")
    k = ["kubectl", "--context", args.context, "-n", "nefi"]
    ds = json.loads(sp.check_output(k + ["get", "ds", "nefi-agent", "-o", "json"]))
    for node in args.nodes:
        run_node(k, ds["spec"]["template"]["spec"], node, args)


if __name__ == "__main__":
    main()
