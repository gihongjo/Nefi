#!/usr/bin/env python3
"""Phase 1: check a synthetic HTTP fixture against child-only strace in disposable Pods."""

import argparse
import io
import json
import os
from pathlib import Path
import platform
import re
import shutil
import statistics
import subprocess as sp
import tarfile
import tempfile


ROOT = Path(__file__).resolve().parents[3]
CASES = ["sequential", "split-request", "split-response", "pipeline",
         "merged-requests", "merged-responses", "early-hints"]
TRACE = """./loader --library-path . ./strace -q -f -ttt -T -s 0 -y -e signal=none \
-e trace=connect,accept4,read,write,readv,writev,sendto,recvfrom,sendmsg,recvmsg,close -o trace"""


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def bundle(diagnostic=False):
    # Use the local strace's own runtime, not the target image's libc.
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "oracle"
        src = ROOT / "source/cmd/nefi-agent"
        sources = (["-tags=nefi_diagnostic", src] if diagnostic else
                   [src / "http_ground_truth_linux_test.go", src / "http_oracle_linux_test.go"])
        sp.run(["go", "test", "-c", "-o", binary, *sources], cwd=ROOT, env=dict(os.environ, CGO_ENABLED="0"),
               check=True)
        tracer = shutil.which("strace")
        if not tracer:
            raise RuntimeError("strace not installed")
        deps = sp.check_output(["ldd", tracer], text=True)
        data = io.BytesIO()
        with tarfile.open(fileobj=data, mode="w:gz", dereference=True) as archive:
            archive.add(binary, "oracle")
            archive.add(tracer, "strace")
            for lib in re.findall(r"(/\S+) \(0x", deps):
                name = Path(lib).name
                archive.add(lib, "loader" if name.startswith("ld-linux") else name)
        return data.getvalue()


def parse_trace(lines, retries=None):
    # Only this sequential fixture. Track each thread's split strace lines,
    # but pair both ends by socket inode, not thread or reused descriptor.
    pending, events = {}, []
    for line in lines:
        tid, timestamp, call = line.split(maxsplit=2)
        require(tid.isdigit() and float(timestamp) > 0, "missing trace prefix")
        if call.endswith("<unfinished ...>"):
            require(tid not in pending, "nested unfinished syscall")
            pending[tid] = call.split("<unfinished")[0].rstrip()
            continue
        if call.startswith("<... "):
            prefix = pending.pop(tid)
            require(call.startswith("<... " + prefix.split("(")[0] + " resumed>"), "wrong resume")
            call = prefix + call.split("resumed>", 1)[1]
        if "<socket:[" not in call:
            require(not call.startswith(("connect(", "accept4(")), "missing socket ID")
            continue
        op = call.split("(")[0]
        match = re.search(r"\)\s+= (-?\d+).* <\d+\.\d+>$", call)
        require(match, "incomplete socket syscall")
        n = int(match[1])
        sockets = re.findall(r"<socket:\[(\d+)\]>", call)
        inode = int(sockets[-1])
        if (retries is not None and n == -1 and "EAGAIN" in call
                and op in ("read", "write", "accept4")):
            retries[op] += 1
            continue
        if op == "connect":
            require(n == 0 or (n == -1 and "EINPROGRESS" in call), "connect failed")
            events.append((inode, "client"))
        elif op == "accept4":
            require(n >= 0 and len(sockets) == 2, "accept failed")
            events.append((inode, "server"))
        elif op == "close":
            require(n == 0, "close failed")
            events.append((inode, "close"))
        else:
            require(op in ("read", "write") and n > 0, "unexpected I/O, error or EOF")
            events.append((inode, n if op == "write" else -n))
    require(not pending, f"unfinished calls: {len(pending)}, "
            f"socket calls: {sum('<socket:[' in p for p in pending.values())}")
    require(lines and lines[-1].endswith("+++ exited with 0 +++"), "missing final exit")
    return events


def validate(records, events):
    expected, sockets = [], set()
    for row in records:
        c, s = row["Client"], row["Server"]
        require(c != s and not {c, s} & sockets, "ambiguous socket")
        sockets.update((c, s))
        expected.extend([(c, "client"), (s, "server")])
        expected.extend(map(tuple, row["Ops"]))
        expected.extend([(s, "close"), (c, "close")])
    # Ignore only closes of unrelated sockets (Go capability probes and listeners).
    actual = [(sid, op) for sid, op in events if op != "close" or sid in sockets]
    require(actual == expected, "socket lifetime, direction, order or return size mismatch")


def check_faults(records, events, lines):
    try:
        parse_trace(lines[:next(i for i, s in enumerate(lines) if "+++ exited" in s)])
    except ValueError:
        pass
    else:
        raise ValueError("accepted trace without exit records")
    i = next(i for i, (_, op) in enumerate(events) if isinstance(op, int))
    sid, n = events[i]
    for replacement in ([], [events[i]] * 2, [(sid, -n)], [(sid, n + 1)],
                        [(records[0]["Server"], n)]):
        try:
            validate(records, events[:i] + replacement + events[i+1:])
        except ValueError:
            continue
        raise ValueError("accepted damaged trace")


def measure(exec_cmd, mode):
    # CPU includes child, tracer and process startup; elapsed is timed inside Go.
    cmd = f"""cd /work
    read key before < /sys/fs/cgroup/cpu.stat
    test "$key" = usage_usec
    export NEFI_ORACLE={"bare" if mode == "bare" else "record"}
    {TRACE if mode == "trace" else ""} ./oracle -test.run '^TestHTTPOracle$'
    read key after < /sys/fs/cgroup/cpu.stat
    echo CPU $((after-before))
    {"cat trace" if mode == "trace" else ":"}
    """
    lines = sp.check_output(exec_cmd + [cmd], text=True, timeout=30).splitlines()
    require(lines[0].startswith("ORACLE ") and lines[1] == "PASS" and
            lines[2].startswith("CPU "), "incomplete run")
    data = json.loads(lines[0][7:])
    records = data["Records"]
    require([r["Name"] for r in records] == CASES, "incomplete scenario matrix")
    if mode == "trace":
        events = parse_trace(lines[3:])
        validate(records, events)
        check_faults(records, events, lines[3:])
    shapes = []
    if mode != "bare":
        for row in records:
            c, s = row["Client"], row["Server"]
            ops = row["Ops"]
            for src, dst, size in [(c, s, 82), (s, c, 154 if row["Name"] == "early-hints" else 108)]:
                sent = sum(n for sid, n in ops if sid == src and n > 0)
                recv = sum(-n for sid, n in ops if sid == dst and n < 0)
                require(sent == recv == size, "endpoint byte mismatch")
            shapes.append([("C" if sid == c else "S") + str(n) for sid, n in ops])
    return data["ElapsedUS"], int(lines[2].split()[1]), shapes


def worker(k, node, template, data, count):
    state = json.loads(sp.check_output(k + ["get", "node", node, "-o", "json"]))
    info = state["status"]["nodeInfo"]
    require(not state["spec"].get("unschedulable") and any(
        c["type"] == "Ready" and c["status"] == "True" for c in state["status"]["conditions"]),
        "worker not ready or cordoned")
    require(info["architecture"] == "amd64" and platform.machine() == "x86_64", "requires amd64")
    image = next(c["image"] for c in template["containers"] if c["name"] == "nefi-agent")
    pod = {
        "apiVersion": "v1", "kind": "Pod", "metadata": {"generateName": "nefi-oracle-"},
        "spec": {
            "nodeName": node, "restartPolicy": "Never", "activeDeadlineSeconds": 240,
            "terminationGracePeriodSeconds": 1, "automountServiceAccountToken": False,
            "enableServiceLinks": False, "imagePullSecrets": template.get("imagePullSecrets", []),
            "securityContext": {"runAsNonRoot": True, "runAsUser": 65534, "runAsGroup": 65534,
                                "fsGroup": 65534, "seccompProfile": {"type": "RuntimeDefault"}},
            "volumes": [{"name": "work", "emptyDir": {"sizeLimit": "64Mi"}}],
            "containers": [{
                "name": "oracle", "image": image, "command": ["sleep", "235"],
                "securityContext": {"capabilities": {"drop": ["ALL"]},
                                    "allowPrivilegeEscalation": False, "readOnlyRootFilesystem": True},
                "resources": {"requests": {"cpu": "50m", "memory": "32Mi"},
                              "limits": {"cpu": "1", "memory": "128Mi"}},
                "volumeMounts": [{"name": "work", "mountPath": "/work"}],
            }],
        },
    }
    name = sp.check_output(k + ["create", "-f", "-", "-o", "name"], text=True, input=json.dumps(pod)).strip()
    try:
        sp.run(k + ["wait", "--for=condition=Ready", name, "--timeout=60s"], check=True)
        sp.run(k + ["exec", "-i", name, "--", "tar", "xzf", "-", "-C", "/work"], input=data, check=True)
        run = k + ["exec", name, "--", "sh", "-ec"]
        sp.run(run + [f"cd /work; ./loader --library-path . ./strace -V | head -1; "
                      f"./oracle -test.run '^TestHTTPGroundTruthRejectsBadEvidence$' -test.count={count}"],
               check=True)
        samples = {mode: [] for mode in ("bare", "record", "trace")}
        shapes = None
        io_count = 0
        for i in range(count):
            for mode in (samples if i % 2 == 0 else reversed(samples)):
                elapsed, cpu, ops = measure(run, mode)
                samples[mode].append((elapsed, cpu))
                if mode != "bare":
                    require(shapes is None or shapes == ops, "I/O shape changed")
                    shapes = ops
                if mode == "trace":
                    io_count += sum(map(len, ops))
        print(json.dumps(dict(node=node, kernel=info["kernelVersion"], samples_us=samples,
                              traced_io=io_count, shapes=dict(zip(CASES, shapes)),
                              median_us={mode: [statistics.median(x) for x in zip(*rows)]
                                         for mode, rows in samples.items()})), flush=True)
    finally:
        sp.run(k + ["delete", name, "--ignore-not-found", "--timeout=45s"], check=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--node", action="append", required=True)
    parser.add_argument("--count", type=int, default=10)
    args = parser.parse_args()
    require(5 <= args.count <= 20, "expected 5..20 repetitions")
    kubectl = ["kubectl", "--context", args.context, "-n", "nefi"]
    spec = json.loads(sp.check_output(kubectl + ["get", "ds/nefi-agent", "-o", "json"]))
    archive = bundle()
    for target in args.node:
        worker(kubectl, target, spec["spec"]["template"]["spec"], archive, args.count)
