#!/usr/bin/env python3
"""Opt-in worker matrix. Compile from this checkout and test only loopback I/O."""

import argparse
import gzip
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[3]


def test_worker(kubectl, node, template, binary, count, burst, tcp, fixture, go_tls, openssl_client):
    agent = next(c for c in template["containers"] if c["name"] == "nefi-agent")
    # Do not copy agent arguments, credentials, environment or host networking.
    pod = {
        "apiVersion": "v1", "kind": "Pod",
        "metadata": {"generateName": "nefi-live-check-"},
        "spec": {
            "nodeName": node, "restartPolicy": "Never", "hostPID": True,
            "automountServiceAccountToken": False, "enableServiceLinks": False,
            "activeDeadlineSeconds": 150, "terminationGracePeriodSeconds": 3,
            "imagePullSecrets": template.get("imagePullSecrets", []),
            "volumes": [{"name": "debug", "hostPath": {"path": "/sys/kernel/debug", "type": "Directory"}}],
            "containers": [{
                "name": "check", "image": agent["image"],
                "securityContext": {"privileged": True}, "resources": agent["resources"],
                "volumeMounts": [{"name": "debug", "mountPath": "/sys/kernel/debug", "readOnly": True}],
                "env": [{"name": "NEFI_TEST_LIVE_BPF", "value": "1"}],
                "command": ["sh", "-ec", 'until test -f /tmp/ready; do sleep 1; done; exec /tmp/check "$@"', "check"],
                "args": ["-test.run=^TestLiveCapture$", "-test.v", "-test.timeout=90s", f"-test.count={count}"],
            }],
        },
    }
    if tcp:
        pod["spec"]["containers"][0]["env"].append({"name": "NEFI_TEST_TCP", "value": "1"})
    if fixture:
        pod["spec"]["containers"][0]["env"].append({"name": "NEFI_TEST_OPENSSL", "value": "1"})
    if go_tls:
        pod["spec"]["containers"][0]["env"].append({"name": "NEFI_TEST_GOTLS", "value": " ".join(go_tls)})
    if openssl_client:
        pod["spec"]["containers"][0]["env"].append({"name": "NEFI_TEST_OPENSSL_CLIENT", "value": "/tmp/openssl-client"})
    if burst:
        pod["spec"]["containers"][0]["env"].append({"name": "NEFI_TEST_BURST", "value": "1"})
    name = subprocess.check_output(
        kubectl + ["create", "-f", "-", "-o", "name"], input=json.dumps(pod).encode()
    ).decode().strip()
    try:
        subprocess.run(kubectl + ["wait", "--for=condition=Ready", name, "--timeout=45s"], check=True)
        if fixture:
            subprocess.run(kubectl + ["exec", "-i", name, "--", "sh", "-ec",
                           "cat > /tmp/calls && chmod 700 /tmp/calls"], input=fixture, check=True)
        clients = dict(go_tls)
        if openssl_client:
            clients["/tmp/openssl-client"] = openssl_client
        for path, data in clients.items():
            subprocess.run(kubectl + ["exec", "-i", name, "--", "sh", "-ec",
                           'gzip -d > "$1" && chmod 700 "$1"', "sh", path], input=data, check=True)
        subprocess.run(kubectl + ["exec", "-i", name, "--", "sh", "-ec",
                       "gzip -d > /tmp/check && chmod 700 /tmp/check && touch /tmp/ready"],
                       input=binary, check=True)
        result = subprocess.check_output(kubectl + ["logs", "-f", name], text=True, timeout=105)
        print(result, flush=True)
        subprocess.run(kubectl + ["wait", "--for=jsonpath={.status.phase}=Succeeded",
                       name, "--timeout=10s"], check=True)
        cases = ["full", "partial", "full/body"]
        if tcp:
            cases.append("full/dns")
            cases.extend("full/protocols/" + p for p in ("postgresql", "mysql", "redis", "grpc", "kafka", "amqp", "nats", "mongodb", "cassandra"))
        if fixture:
            cases.append("full/openssl")
        if go_tls:
            cases.append("full/gotls")
        if openssl_client:
            cases.append("full/openssl-client")
        if burst:
            cases.extend(["full/burst", "full/retry-capacity"])
        for case in cases:
            if result.count(f"--- PASS: TestLiveCapture/{case} (") != count:
                raise RuntimeError(f"{node}: incomplete live capture check: {case}")
    finally:
        subprocess.run(kubectl + ["delete", name, "--wait=false", "--ignore-not-found"], check=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--namespace", default="nefi")
    parser.add_argument("--count", type=int, choices=range(1, 6), default=1)
    parser.add_argument("--openssl", action="store_true", help="build a local native C calling-convention fixture (requires --tcp)")
    parser.add_argument("--openssl-client", action="store_true",
                        help="also test real loopback TLS with static libssl and libcrypto (requires --tcp)")
    parser.add_argument("--gotls", action="append", default=[], metavar="TOOLCHAIN",
                        help="compile a real loopback TLS fixture with e.g. go1.27.5 (repeatable)")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--burst", action="store_true", help="exercise isolated ring saturation and recovery")
    mode.add_argument("--tcp", action="store_true", help="check TCP socket proof and both byte cursors")
    parser.add_argument("nodes", nargs="+")
    args = parser.parse_args()
    if args.openssl_client:
        args.openssl = True
    if args.openssl and not args.tcp:
        parser.error("--openssl requires --tcp")
    if args.gotls and not args.tcp:
        parser.error("--gotls requires --tcp")
    kubectl = ["kubectl", "--context", args.context, "-n", args.namespace]
    template = json.loads(subprocess.check_output(
        kubectl + ["get", "ds/nefi-agent", "-o", "jsonpath={.spec.template.spec}"]
    ))
    with tempfile.TemporaryDirectory(prefix="nefi-capture-") as tmp:
        for node in args.nodes:
            info = json.loads(subprocess.check_output(
                kubectl + ["get", f"node/{node}", "-o", "jsonpath={.status.nodeInfo}"]
            ))
            arch = info["architecture"]
            if info["operatingSystem"] != "linux" or arch not in ("amd64", "arm64"):
                raise RuntimeError(f"unsupported worker: {node}")
            print(f"[live] {node} {arch} {info['kernelVersion']}", flush=True)
            binary = Path(tmp) / arch
            if not binary.exists():
                subprocess.run(["go", "test", "-c", "-o", str(binary), "./source/internal/agent/ebpf"],
                               cwd=ROOT, env=dict(os.environ, GOARCH=arch, GOOS="linux", CGO_ENABLED="0"),
                               check=True)
            fixture = None
            openssl_client = None
            if args.openssl:
                if arch != subprocess.check_output(["go", "env", "GOHOSTARCH"], text=True).strip():
                    raise RuntimeError("OpenSSL fixture requires native architecture")
                calls = Path(tmp) / "calls"
                subprocess.run([os.environ.get("CC", "cc"), "-O0", "-o", str(calls),
                                "source/internal/agent/ebpf/testdata/openssl_calls.c"], cwd=ROOT, check=True)
                fixture = calls.read_bytes()
                if args.openssl_client:
                    client = Path(tmp) / "openssl-client"
                    if not client.exists():
                        subprocess.run([os.environ.get("CC", "cc"), "-static", "-O2", "-o", str(client),
                                        *shlex.split(os.environ.get("CPPFLAGS", "")),
                                        "source/internal/agent/ebpf/testdata/openssl_client.c",
                                        *shlex.split(os.environ.get("LDFLAGS", "")),
                                        "-lssl", "-lcrypto", "-ldl", "-pthread"], cwd=ROOT, check=True)
                    openssl_client = gzip.compress(client.read_bytes(), 1)
            go_tls = {}
            for i, toolchain in enumerate(args.gotls):
                target = Path(tmp) / f"tls-{arch}-{i}"
                if not target.exists():
                    subprocess.run(["go", "build", "-o", str(target),
                                    str(ROOT / "source/internal/agent/ebpf/testdata/gotls_calls.go")],
                                   cwd=tmp, env=dict(os.environ, GOARCH=arch, GOOS="linux", CGO_ENABLED="0",
                                                     GOWORK="off", GOTOOLCHAIN=toolchain), check=True)
                go_tls[f"/tmp/gotls-{i}"] = gzip.compress(target.read_bytes(), 1)
            test_worker(kubectl, node, template, gzip.compress(binary.read_bytes(), 1),
                        args.count, args.burst, args.tcp, fixture, go_tls, openssl_client)


if __name__ == "__main__":
    main()
