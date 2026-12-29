#!/usr/bin/env python3
"""Isolated HTTP capture baseline. Exit 1 for accuracy differences, 2 for invalid evidence."""
import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack
import json
from pathlib import Path
import runpy
import subprocess as sp
import sys
import uuid


oracle = runpy.run_path(str(Path(__file__).with_name("verify-http-oracle.py")))
require = oracle["require"]
CASES = oracle["CASES"]
GET = ["GET", "key:len<=8", 0, "BULK", True]
ERROR = ["GET", "key:len<=8", 1, "ERR", True]
RESP = {
    "split": ([22, 11], [GET]),
    "merged": ([58, 34], [GET, ["PING", "(no-key)", 0, "PONG", True], ERROR]),
    "array": ([36, 29], [["PING", "(no-key)", 0, "ARRAY", True], ERROR]),
    "incomplete": ([22, 9], []),
}


def parse_output(lines, key):
    results = [s[len(key)+1:] for s in lines if s.startswith(key + " ")]
    require(len(results) == 1 and "PASS" in lines, f"missing {key} result")
    return json.loads(results[0])


def compare(peer, trace, observed, role, rounds):
    """Anchor observations by the generating syscall's interval, never by parsed path."""
    cases = CASES + (["abort", "reuse", "abort", "gap"] if role == "edge" else [])
    if role == "redis":
        cases = list(RESP)
    require([r["Name"] for r in peer] == cases * rounds, "unexpected oracle cases")
    sides = {"server": "S", "client": "C"}.get(role, "CS")
    expected, ids = [], set()
    for row in peer:
        endpoints = {op["Side"]: op["Inode"] for op in row["Ops"]}
        require(set(endpoints) == set(sides) and len(set(endpoints.values())) == len(sides),
                "missing or ambiguous endpoints")
        for side in sides:
            inode = endpoints[side]
            require(inode not in ids, "inode reused")
            ids.add(inode)
            expected.append((inode, "client" if side == "C" else "server"))
        for op in row["Ops"]:
            require(endpoints[op["Side"]] == op["Inode"], "unexpected socket")
            expected.append((op["Inode"], op["N"]))
        expected.extend((endpoints[side], "close") for side in reversed(sides))
    retries = Counter()
    actual = oracle["parse_trace"](trace, retries)
    require([(sid, op) for sid, op in actual if op != "close" or sid in ids] == expected,
            "strace and endpoints disagree")

    results, events = {}, Counter()
    abort_fd = {}
    index = 0
    for row in peer:
        case = row["Name"]
        totals = {side: [0, 0] for side in sides}
        responses = {side: [] for side in sides}
        premature = Counter()
        dropped = Counter()
        missing = Counter()
        for op in row["Ops"]:
            side, n = op["Side"], op["N"]
            key = case + "/" + side
            incoming = n < 0
            response = incoming == (side == "C")
            totals[side][response] += abs(n)
            events["io"] += 1
            events["bytes"] += abs(n)
            if case == "abort":
                abort_fd[side] = op["FD"]
            if case in ("reuse", "gap"):
                require(abort_fd[side] == op["FD"], "FD reuse not exercised")
            ev = observed[index] if index < len(observed) else None
            if ev is None or ev["TS"] > op["End"]:
                missing[side] += 1
                events["missing_bytes"] += abs(n)
                continue
            require(ev["TS"] >= op["Start"] and ev["FD"] == op["FD"] and
                    ev["N"] == n and ev["Sum"] == op["Sum"], f"{key}: unexpected ring data")
            index += 1
            require(ev["Omitted"] == (case == "gap" and not response), "wrong loss injection")
            if ev["Omitted"]:
                dropped[side] += 1
                continue
            if role == "redis":
                if ev["RedisStatus"]:
                    require(response, "RESP reply on request side")
                    responses[side].append([ev["Method"], ev["Path"], ev["Status"], ev["RedisStatus"], ev["Latency"] > 0])
                else:
                    require(not ev["Latency"] and not ev["More"], "premature RESP result")
                for more in ev["More"] or []:
                    responses[side].append([more["operation"], more["resource"], more.get("status_code", 0),
                                            more["status"], more.get("latency_ns", 0) > 0])
                continue
            if ev["Latency"] and ev["Status"] < 200:
                premature[side] += 1
            if ev["Status"] >= 200:
                require(response, "response on request side")
                require(ev["Unmatched"] == (case == "gap"), "incorrect unmatched flag")
                responses[side].append([ev["Method"], ev["Path"], ev["Status"], ev["Latency"] > 0])
            for more in ev["More"] or []:
                require(response and ev["Status"] >= 200, "unexpected extra result")
                responses[side].append([more["operation"], more["resource"], more["status_code"], more.get("latency_ns", 0) > 0])
        for side in sides:
            key = case + "/" + side
            want = [["GET", "/one", 204, True], ["GET", "/two", 404, True]]
            lengths = [82, 154 if case == "early-hints" else 108]
            if role == "redis":
                lengths, want = RESP[case]
            elif case == "abort":
                want, lengths = [], [41, 0]
            elif case in ("reuse", "gap"):
                lengths = [41, 27]
                want = [["GET", "/new", 204, True]] if case == "reuse" else [["", "", 204, False]]
            require(totals[side] == lengths, f"{key}: invalid transfer")
            require(dropped[side] == int(case == "gap"), f"{key}: gap not exercised")
            result = results.setdefault(key, dict(trials=0, matched=0, missing_io=0, premature=0, variants={}))
            got = responses[side]
            result["trials"] += 1
            result["matched"] += int(got == want and not premature[side])
            result["missing_io"] += missing[side]
            result["premature"] += premature[side]
            variant = json.dumps(got, separators=(",", ":"))
            result["variants"][variant] = result["variants"].get(variant, 0) + 1
            events["omitted"] += dropped[side]
            events["matched"] += int(got == want and not premature[side])
            events["trials"] += 1
    require(index == len(observed), "unmatched observation")
    events.update(ring=index, received=index-events["omitted"], retries=sum(retries.values()))
    return dict(events=events, cases=results)


def resource(stack, k, manifest):
    name = sp.check_output(k + ["create", "-f", "-", "-o", "name"],
                           input=json.dumps(manifest), text=True).strip()
    stack.callback(sp.run, k + ["delete", name, "--ignore-not-found", "--timeout=45s"],
                   check=True, stdout=sys.stderr)
    return name


def start(stack, k, template, node, role, label, archive):
    image = next(c["image"] for c in template["containers"] if c["name"] == "nefi-agent")
    work = dict(name="work", mountPath="/work")
    data = dict(name="data", mountPath="/data")
    fixture = dict(name="peer", image=image, command=["sleep", "175"],
                   securityContext=dict(runAsUser=65534, runAsGroup=65534, allowPrivilegeEscalation=False,
                                        capabilities={"drop": ["ALL"]}, readOnlyRootFilesystem=True,
                                        seccompProfile={"type": "RuntimeDefault"}),
                   volumeMounts=[dict(work, readOnly=True), data],
                   resources={"requests": {"cpu": "50m", "memory": "32Mi"},
                              "limits": {"cpu": "1", "memory": "128Mi"}})
    probe = dict(name="probe", image=image, securityContext={"privileged": True},
                 volumeMounts=[work, dict(data, readOnly=True),
                               dict(name="debug", mountPath="/sys/kernel/debug", readOnly=True)],
                 env=[dict(name="NEFI_PROBE", value=role), dict(name="NEFI_NODE", value=node),
                      dict(name="GOMAXPROCS", value="1")],
                 command=["sh", "-ec", "until test -f /work/ready; do sleep 0.1; done\n"
                          "exec /work/oracle -test.run '^TestValidationProbe$' -test.timeout=150s"],
                 resources={"requests": {"cpu": "50m", "memory": "64Mi"},
                            "limits": {"cpu": "500m", "memory": "256Mi"}})
    spec = dict(nodeName=node, restartPolicy="Never", hostPID=True, activeDeadlineSeconds=180,
                terminationGracePeriodSeconds=1, automountServiceAccountToken=False,
                enableServiceLinks=False, securityContext={"fsGroup": 65534},
                imagePullSecrets=template.get("imagePullSecrets", []),
                volumes=[dict(name="work", emptyDir={"sizeLimit": "100Mi"}),
                         dict(name="data", emptyDir={"sizeLimit": "16Mi"}),
                         dict(name="debug", hostPath={"path": "/sys/kernel/debug", "type": "Directory"})],
                containers=[fixture, probe])
    pod = resource(stack, k, dict(apiVersion="v1", kind="Pod", spec=spec,
                                 metadata=dict(generateName="nefi-check-", labels={"validation": label})))
    sp.run(k + ["wait", "--for=condition=Ready", pod, "--timeout=60s"], check=True, stdout=sys.stderr)
    sp.run(k + ["exec", "-i", pod, "-c", "probe", "--", "sh", "-ec",
                "tar xzf - -C /work\nchmod 755 /work/oracle\ntouch /work/ready"], input=archive, check=True)
    return pod


def execute(k, pod, role, count, dest=""):
    cmd = f"""cd /work
    export NEFI_PEER={role} NEFI_ROUNDS={count} NEFI_DEST={dest}
    {oracle['TRACE'].replace('-o trace', '-o /data/trace')} ./oracle -test.run '^TestValidationPeer$'
    touch /data/done
    cat /data/trace"""
    peer = sp.run(k + ["exec", pod, "-c", "peer", "--", "sh", "-ec", cmd],
                  stdout=sp.PIPE, text=True, timeout=120)
    logs = sp.check_output(k + ["logs", "-f", pod, "-c", "probe"], text=True, timeout=100)
    if peer.returncode or "OBSERVED " not in logs:
        for text in (peer.stdout, logs):
            print("\n".join(s[:200] for s in text.splitlines() if ".go:" in s or "FAIL" in s)[:1200],
                  file=sys.stderr)
        raise ValueError("peer or probe failed")
    lines = peer.stdout.splitlines()
    observed = []
    for line in logs.splitlines():
        if line.startswith("ROW "):
            _, i, value = line.split(" ", 2)
            require(int(i) == len(observed), "reordered diagnostic log")
            observed.append(json.loads(value))
    require(len(observed) == parse_output(logs.splitlines(), "OBSERVED"), "truncated diagnostic log")
    return compare(parse_output(lines, "PEER"), lines[lines.index("PASS")+1:],
                   observed, role, count)


def route(k, template, archive, phase, src, dst, service, count):
    label = uuid.uuid4().hex
    with ExitStack() as stack:
        if phase != 3:
            role = {2: "local", 4: "edge", 7: "redis"}[phase]
            pod = start(stack, k, template, src, role, label, archive)
            return {role: execute(k, pod, role, count)}
        server = start(stack, k, template, dst, "server", label, archive)
        target = server
        field = "status.podIP"
        if service:
            target = resource(stack, k, dict(apiVersion="v1", kind="Service",
                              metadata=dict(generateName="nefi-check-"),
                              spec=dict(selector={"validation": label}, ports=[dict(port=18088)])))
            field = "spec.clusterIP"
        addr = sp.check_output(k + ["get", target, "-o", "jsonpath={."+field+"}"], text=True)
        client = start(stack, k, template, src, "client", label+"c", archive)
        with ThreadPoolExecutor(2) as pool:
            srv = pool.submit(execute, k, server, "server", count)
            sp.run(k + ["exec", server, "-c", "peer", "--", "sh", "-ec",
                        "until test -f /data/listening; do sleep 0.1; done"], check=True, timeout=20)
            cli = execute(k, client, "client", count, addr+":18088")
            return {"client": cli, "server": srv.result()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--context", required=True)
    parser.add_argument("--nodes", nargs=2, required=True)
    parser.add_argument("--phase", type=int, required=True, choices=(2, 3, 4, 7))
    parser.add_argument("--count", type=int, choices=range(5, 21), default=5)
    args = parser.parse_args()
    k = ["kubectl", "--context", args.context, "-n", "nefi"]
    template = json.loads(sp.check_output(k + ["get", "ds/nefi-agent", "-o", "json"]))["spec"]["template"]["spec"]
    a, b = args.nodes
    require(a != b, "two distinct nodes required")
    for node in args.nodes:
        state = json.loads(sp.check_output(k + ["get", "node", node, "-o", "json"]))
        require(not state["spec"].get("unschedulable") and state["status"]["nodeInfo"]["architecture"] == "amd64"
                and any(c["type"] == "Ready" and c["status"] == "True" for c in state["status"]["conditions"]),
                "requires ready, schedulable amd64 nodes")
    archive = oracle["bundle"](diagnostic=True)
    routes = [(a, a, False), (b, b, False)]
    if args.phase == 3:
        routes.extend([(a, b, False), (b, a, False), (a, b, True), (b, a, True)])
    different = False
    for src, dst, service in routes:
        results = route(k, template, archive, args.phase, src, dst, service, args.count)
        print(json.dumps(dict(phase=args.phase, src=src, dst=dst, service=service, results=results)), flush=True)
        for result in results.values():
            e = result["events"]
            different |= e["io"] != e["ring"] or e["matched"] != e["trials"]
    return int(different)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as exc:
        print(f"INVALID: {exc}", file=sys.stderr)
        sys.exit(2)
