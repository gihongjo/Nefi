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


def check_result(row, mode, host):
    hooks = {"load": 2, "self-test": 2, "identity-load": 5, "identity-test": 5, "cost-test": 4}[mode]
    if (row.get("error") or row["mode"] != mode or row["kernel"] != host["kernelVersion"]
            or row["arch"] != host["architecture"] or len(set(row["loaded"])) != hooks
            or len(row["attached"] or []) != (hooks if mode.endswith("-test") else 0)
            or (mode.endswith("-test") and not row["checks"])):
        raise RuntimeError("incomplete or inconsistent evidence")
    if mode == "identity-test" and row["io"] != dict(positive=16, bytes=256, eof=1, negative=1, rejected=1):
        raise RuntimeError("incomplete read/write matrix")
    if mode == "cost-test":
        cost = row["cost"]
        cpu = cost["process_cpu_ns"]
        if (cost["io_per_window"] <= 0 or min(cpu[k] for k in ("before", "attached", "after")) <= 0
                or min(cost["map_memlock_bytes"][k] for k in ("24", "32", "40")) <= 0):
            raise RuntimeError("incomplete cost window")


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
                PROBE / "identity_linux.go", PROBE / "cost_linux.go"],
               cwd=ROOT, env=dict(os.environ, CGO_ENABLED="0", GOOS="linux", GOARCH=arch), check=True)
        data = binary.read_bytes()
    image = next(c["image"] for c in template["containers"] if c["name"] == "nefi-agent")
    container = dict(name="probe", image=image, command=["sleep", "180"],
                     # Keep Go's SIGURG preemption from interrupting the one-shot blocking reads.
                     env=[dict(name="GODEBUG", value="asyncpreemptoff=1"), dict(name="GOMAXPROCS", value="1")],
                     securityContext=dict(runAsUser=0, readOnlyRootFilesystem=True,
                                          capabilities={"drop": ["ALL"], "add": ["BPF", "PERFMON"]},
                                          seccompProfile={"type": "Unconfined"}),
                     resources={"requests": {"cpu": "50m", "memory": "32Mi"},
                                "limits": {"cpu": "500m", "memory": "256Mi"}},
                     volumeMounts=[dict(name="work", mountPath="/work")])
    spec = dict(nodeSelector={"kubernetes.io/hostname": info["metadata"]["labels"]["kubernetes.io/hostname"]},
                restartPolicy="Never", activeDeadlineSeconds=180, terminationGracePeriodSeconds=1,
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
        modes = ["load", "identity-load"] + (["self-test", "identity-test"] if args.attach else [])
        if args.cost:
            modes = ["cost-test"]
        for mode in modes:
            for iteration in range(args.count):
                cmd = k + ["exec", pod, "--", "/work/probe", "-mode", mode]
                result = sp.run(cmd, stdout=sp.PIPE, timeout=25)
                row = json.loads(result.stdout)
                print(json.dumps(dict(node=node, iteration=iteration + 1, **row)), flush=True)
                result.check_returncode()
                check_result(row, mode, host)
    finally:
        sp.run(k + ["delete", pod, "--ignore-not-found", "--timeout=45s"], stdout=sys.stderr, check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--nodes", nargs="+", required=True)
    parser.add_argument("--count", type=int, default=5)
    parser.add_argument("--attach", action="store_true", help="also attach temporary hooks and run loopback I/O")
    parser.add_argument("--cost", action="store_true", help="only run paired CPU/map measurements (requires --attach)")
    args = parser.parse_args()
    if args.cost and not args.attach:
        parser.error("--cost requires --attach")
    if not 1 <= args.count <= 20:
        parser.error("count must be 1..20")
    k = ["kubectl", "--context", args.context, "-n", "nefi"]
    ds = json.loads(sp.check_output(k + ["get", "ds", "nefi-agent", "-o", "json"]))
    for node in args.nodes:
        run_node(k, ds["spec"]["template"]["spec"], node, args)


if __name__ == "__main__":
    main()
