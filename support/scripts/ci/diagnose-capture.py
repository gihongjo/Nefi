#!/usr/bin/env python3
"""Opt-in isolated capture diagnosis. Writes one JSON object per trial."""
import argparse
import gzip
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[3]


def profiles(name, seconds):
    def case(events, ms=100, stage="full", size=100, **options):
        return dict(Events=events, Millis=ms, Stage=stage, Size=size, **options)

    if name == "smoke":
        return [case(500), case(2000, stage="raw"), case(500, Offline=True)]
    if name == "boundary":
        return [case(100, stage="decode", size=n, Boundary=edge)
                for n in (50, 63, 64, 100, 1024, 4095, 4096) for edge in (False, True)]
    if name == "rate":
        return [case(n*seconds, seconds*1000) for n in (100, 500, 1000, 2000, 5000, 10000, 20000)]
    if name == "ceiling":
        return [case(n*seconds, seconds*1000, Light=True) for n in (10000, 20000, 30000, 50000)]
    if name == "steady":
        return [case(20000*seconds, seconds*1000, Light=True)]
    if name == "large":
        return [case(n, ms, size=4096, Light=True) for n, ms in
                ((2000, 10), (2000, 25), (5000, 100), (20000, 1000))]
    if name == "large-pause":
        return [case(10000, 250, size=4096, PauseMS=n, Light=True) for n in (0, 20, 35, 60)]
    if name == "body":
        return [case(10000, 250, size=4096, Body=True, PauseMS=n, Light=True) for n in (0, 20, 35, 60)]
    if name == "mixed":
        return [case(10000, 250, size=4096, Mixed=True, PauseMS=n, Light=True) for n in (0, 60)]
    if name == "header-cpu":
        return [case(10000*seconds, seconds*1000, size=4096, Mixed=mixed, Light=True)
                for mixed in (False, True)]
    if name == "split":
        return [case(n, ms, size=size, Light=True, Split=split)
                for n, ms, size in ((10000, 100, 100), (5000, 100, 4096),
                                    (60000, 3000, 100), (150000, 3000, 100))
                for split in (False, True)]
    if name == "pause":
        return [case(10000, 500, stage="decode", PauseMS=n) for n in (0, 25, 45, 55, 60, 75)]
    if name == "children":
        return [case(800, Children=8), case(5000, Children=4), case(10000, Children=4)]
    if name == "burst":
        return [case(n, ms) for ms in (10, 50, 100, 500)
                for n in (500, 1000, 1500, 2000, 5000, 10000)]
    if name == "stages":
        return [case(10000, stage=s) for s in ("raw", "decode", "policy", "proc", "semantic", "full")]
    if name == "long-stages":
        return [case(5000, stage=s, size=4096) for s in ("raw", "decode", "policy", "proc", "semantic", "full")]
    if name == "long-burst":
        return [case(5000, size=4096, Light=light) for light in (False, True)]
    if name == "long-dns":
        return [case(5000, size=4096, DNS=True, Light=True, PauseMS=p) for p in (0, 35)]
    if name in ("long-paced", "long-dns-paced"):
        # Same 5,000 I/Os as the burst cases, spread over 250 ms (20k/s).
        return [case(5000, ms=250, size=4096, DNS=name == "long-dns-paced", Light=True)]
    if name == "workload":
        return [case(5000, size=n) for n in (50, 100, 512, 1024, 4096)] + [
            case(5000, Missing=True), case(1000, Reconnect=True), case(5000, Offline=True)]
    if name == "cpu":
        return [case(n, ms, Light=light) for n, ms in ((5000, 100), (10000, 100), (20000, 1000))
                for light in (False, True)]
    raise ValueError(name)


def run(args, cases):
    if len({case.get("DNS", False) for case in cases}) > 1:
        raise ValueError("HTTP-only and DNS-enabled trials require separate capture Pods")
    k = ["kubectl", "--context", args.context, "-n", "nefi"]

    def get(name):
        return json.loads(sp.check_output(k + ["get", name, "-o", "json"]))

    node = get("node/" + args.node)["status"]["nodeInfo"]
    arch = node["architecture"]
    if node["operatingSystem"] != "linux" or arch not in ("amd64", "arm64"):
        raise ValueError("unsupported worker")
    template = get("ds/nefi-agent")["spec"]["template"]["spec"]
    image = next(c["image"] for c in template["containers"] if c["name"] == "nefi-agent")
    with tempfile.TemporaryDirectory() as tmp:
        binary = Path(tmp) / "loss"
        sp.run(["go", "test", "-c", "-tags=nefi_diagnostic", "-o", binary, "./source/cmd/nefi-agent"],
               cwd=ROOT, env=dict(os.environ, GOARCH=arch, GOOS="linux", CGO_ENABLED="0"), check=True)
        data = gzip.compress(binary.read_bytes(), 1)
    deadline = 150 + sum(c["Millis"] / 1000 + (4 if c.get("Offline") else 1) for c in cases)
    timeout = int(deadline)
    wait = "until test -f /work/ready; do sleep 1; done\n"
    shared = {"name": "work", "mountPath": "/work"}
    common = dict(image=image, resources={"requests": {"cpu": "50m", "memory": "64Mi"},
                                         "limits": {"cpu": "1000m", "memory": "256Mi"}})
    fixture = dict(common, name="fixture", volumeMounts=[dict(shared, readOnly=True)],
                   securityContext={"runAsUser": 65534, "allowPrivilegeEscalation": False,
                                    "capabilities": {"drop": ["ALL"]}},
                   env=[{"name": "NEFI_LOSS_ROLE", "value": "fixture"}],
                   command=["sh", "-ec", wait + f"""
                    /work/loss -test.run='^TestLossSink$' -test.timeout={timeout}s &
                    exec /work/loss -test.run='^TestLossSource$' -test.timeout={timeout}s
                   """])
    agent = dict(common, name="agent", securityContext={"privileged": True},
                 volumeMounts=[shared, {"name": "debug", "mountPath": "/sys/kernel/debug", "readOnly": True}],
                 resources={"requests": {"cpu": "50m", "memory": "64Mi"},
                            "limits": {"cpu": f"{args.cpu}m", "memory": "256Mi"}},
                  env=[{"name": "NEFI_LOSS_ROLE", "value": "agent"},
                       {"name": "NEFI_LOSS_RING_MIB", "value": str(args.ring_mib)},
                       {"name": "NEFI_LOSS_BODY_MODE", "value": args.body_mode},
                      {"name": "NEFI_LOSS_CASES", "value": json.dumps(cases, separators=(",", ":"))}],
                 command=["sh", "-ec", wait + f"exec /work/loss -test.run='^TestLossDiagnostic$' -test.timeout={timeout}s"])
    if args.procs:
        agent["env"].append({"name": "GOMAXPROCS", "value": str(args.procs)})
    if not args.cpu:
        del agent["resources"]["limits"]["cpu"]
    pod = {"apiVersion": "v1", "kind": "Pod", "metadata": {"generateName": "nefi-loss-"},
           "spec": {"nodeName": args.node, "hostPID": True, "restartPolicy": "Never",
                    "automountServiceAccountToken": False, "enableServiceLinks": False,
                    "activeDeadlineSeconds": timeout, "terminationGracePeriodSeconds": 2,
                    "imagePullSecrets": template.get("imagePullSecrets", []),
                    "volumes": [{"name": "work", "emptyDir": {}},
                                {"name": "debug", "hostPath": {"path": "/sys/kernel/debug", "type": "Directory"}}],
                    "containers": [fixture, agent]}}
    name = sp.check_output(k + ["create", "-f", "-", "-o", "name"], input=json.dumps(pod).encode()).decode().strip()
    try:
        sp.run(k + ["wait", "--for=condition=Ready", name, "--timeout=60s"], check=True, stdout=sys.stderr)
        sp.run(k + ["exec", "-i", name, "-c", "agent", "--", "sh", "-ec",
                    "gzip -d >/work/loss && chmod 755 /work/loss && touch /work/ready"], input=data, check=True)
        count = 0
        passed = False
        with sp.Popen(k + ["logs", "-f", name, "-c", "agent"], stdout=sp.PIPE, text=True) as logs:
            for line in logs.stdout:
                if line.startswith("LOSS "):
                    row = json.loads(line[5:])
                    row.update(Node=args.node, Kernel=node["kernelVersion"], CPUM=args.cpu, Profile=args.profile)
                    print(json.dumps(row, separators=(",", ":")), flush=True)
                    count += 1
                elif line.strip() == "PASS":
                    passed = True
                elif "[sender]" not in line:
                    print(line, file=sys.stderr, end="")
        if logs.returncode or not passed or count != len(cases):
            sp.run(k + ["logs", name, "-c", "fixture", "--tail=8"], stdout=sys.stderr)
            raise RuntimeError(f"incomplete diagnostics: {count}/{len(cases)}")
    finally:
        sp.run(k + ["delete", name, "--ignore-not-found", "--wait=false"], check=True, stdout=sys.stderr)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--node", required=True)
    parser.add_argument("--cpu", type=int, choices=(0, 250, 500, 750, 1000), default=500, help="diagnostic CPU limit in millicores (0: omit limit)")
    parser.add_argument("--procs", type=int, choices=(1, 2), help="override diagnostic GOMAXPROCS")
    parser.add_argument("--ring-mib", type=int, choices=(4, 8), default=0, help="override only the diagnostic ring")
    parser.add_argument("--body-mode", choices=("inline", "off", "on"), default="off")
    parser.add_argument("--profile", choices=("smoke", "rate", "ceiling", "steady", "large", "large-pause", "body", "mixed", "header-cpu", "split", "pause", "burst",
                                              "stages", "long-stages", "long-burst", "long-dns", "long-paced", "long-dns-paced",
                                              "workload", "cpu", "boundary", "children"), default="smoke")
    parser.add_argument("--seconds", type=int, choices=range(1, 61), default=60)
    parser.add_argument("--repeat", type=int, choices=range(1, 21), default=1)
    args = parser.parse_args()
    if args.repeat > 5 and not args.profile.startswith("long-"):
        parser.error("more than five repeats are only supported for long-* burst profiles")
    run(args, profiles(args.profile, args.seconds) * args.repeat)
