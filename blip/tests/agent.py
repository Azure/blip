"""Run against the customer API in fabric.sh."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import suppress
import http.client
import json
import math
import os
from pathlib import Path
import socket
import ssl
import sys
import time

tmp, address, tenant, phase = sys.argv[1:]
tls = ssl.create_default_context(cafile=f"{tmp}/ca.crt")
tls.load_cert_chain(f"{tmp}/customer/user.crt", f"{tmp}/customer/user.key")
api = f"/tenants/{tenant}/apis/compute.tenon.io/v1alpha1/namespaces/default/"
box = "sandboxes/first"


def request(path, body=None, status=200, method=None):
    conn = http.client.HTTPSConnection(address, context=tls, timeout=20)
    conn.request(method or ("GET" if body is None else "POST"), api + path,
                 None if body is None else json.dumps(body), {"Content-Type": "application/json"})
    res = conn.getresponse()
    data = res.read()
    conn.close()
    if status is None:
        return res.status
    assert res.status == status, (path, res.status, data[:400])
    return data


def wait(test, interval=.2):
    end = time.monotonic() + 48
    while time.monotonic() < end:
        c = json.loads(request(box)).get("status", {}).get("control", {})
        if test(c):
            return c
        time.sleep(interval)
    raise AssertionError(c)


def sources(**disks):
    return {disk: json.loads(request("snapshots/" + name))["metadata"]["uid"] for disk, name in disks.items()}


def load(count):
    names = [f"load-{i}" for i in range(count)]
    uids = {}

    def create(name):
        obj = dict(apiVersion="compute.tenon.io/v1alpha1", kind="Sandbox", metadata=dict(name=name),
                   spec={"image": "busybox", "class": "standard"})
        uids[name] = json.loads(request("sandboxes", obj, 201))["metadata"]["uid"]

    def percentiles(samples):
        ordered = sorted(samples)
        return [round(ordered[math.ceil(len(ordered)*i/100)-1], 3) for i in (50, 95, 99, 100)]

    def measure(label, action, ready, phases=()):
        # Observe throughout submission: waiting for the last POST or polling
        # every 200 ms masks fast responses, especially at high concurrency.
        times = {}
        milestones = {phase: {} for phase in phases}

        def submit(name):
            times[name] = time.monotonic()
            action(name)

        def observe(stream):
            remaining = set(names)
            latency = []
            for line in stream:
                event = json.loads(line)
                assert event["type"] != "ERROR", event
                row = event["object"]
                name = row["metadata"].get("name")
                if name not in remaining:
                    continue
                status = row.get("status", {})
                phase = status.get("phase")
                assert phase != "Failed", (name, status)
                if phase in milestones:
                    milestones[phase].setdefault(name, time.monotonic() - times[name])
                if ready(status.get("control", {})):
                    remaining.remove(name)
                    observed = time.monotonic()
                    latency.append(observed - times[name])
                    if not remaining:
                        return observed, latency
            raise AssertionError((label, len(remaining), next(iter(remaining))))

        rv = json.loads(request("sandboxes"))["metadata"]["resourceVersion"]
        conn = http.client.HTTPSConnection(address, context=tls, timeout=310)
        conn.request("GET", api + f"sandboxes?watch=true&resourceVersion={rv}&timeoutSeconds=300")
        sock = conn.sock
        with conn.getresponse() as stream:
            assert stream.status == 200, (stream.status, stream.read()[:400])
            result = pool.submit(observe, stream)
            try:
                list(pool.map(submit, names))
            except Exception:
                # Unblock the watch when a rejected POST cannot produce an event.
                with suppress(OSError):
                    sock.shutdown(socket.SHUT_RD)
                raise
            observed, latency = result.result()
        conn.close()
        elapsed = observed - min(times.values())
        for phase, samples in milestones.items():
            if samples:
                print(f"create to {phase}: {len(samples)} observed, seconds p50/p95/p99/max",
                      *percentiles(samples.values()))
        print(f"{label}: {count} in {elapsed:.3f}s ({count/elapsed:.2f}/s), seconds p50/p95/p99/max",
              *percentiles(latency), flush=True)

    def steer(name, **args):
        request(f"sandboxes/{name}/steer", dict(uid=uids[name], **args))

    def delete(name):
        code = request(f"sandboxes/{name}", method="DELETE", status=None)
        assert code in (200, 202), (name, code)

    def check(name):
        events = request(f"transcripts/{uids[name]}/events?after=1&follow=true")
        rows = [json.loads(line) for line in events.splitlines()]
        assert [r["type"] for r in rows] == ["text", "cancel", "complete"], rows
        assert rows[-1]["reason"] == "cancelled"

    # One observer alongside the 24 request workers.
    with ThreadPoolExecutor(25) as pool:
        measure("create to ACP ready", create, lambda c: c.get("ready"), ("Offered", "Ready"))
        measure("steer to active", lambda n: steer(n, revision=0, prompt="pause"), lambda c: c.get("active"))
        time.sleep(10)
        measure("cancel to idle", lambda n: steer(n, revision=1, cancel=1),
                lambda c: c.get("result") == "cancelled" and not c.get("active"))
        list(pool.map(delete, names))
        list(pool.map(check, names))
        print("ok: all recorded turns cancelled and replayed")


if phase == "load":
    load(int(os.environ["AGENTS"]))
    sys.exit()

if phase == "opencode":
    start = time.monotonic()
    spec = {"image": "busybox", "class": "standard", "disks": [dict(name="work", snapshot="repo")]}
    obj = dict(apiVersion="compute.tenon.io/v1alpha1", kind="Sandbox", metadata=dict(name="first"), spec=spec)
    uid = json.loads(request("sandboxes", obj, 201))["metadata"]["uid"]
    while json.loads(request(box)).get('status', {}).get('phase') != 'Ready':
        assert time.monotonic() - start < 60
        time.sleep(.025)
    print('Ubuntu Ready', time.monotonic() - start, flush=True)
    wait(lambda c: c.get("ready"), .025)
    print('Ubuntu ACP ready', time.monotonic() - start, flush=True)
    assert json.loads(request(box))["status"]["sources"] == sources(work="repo")
    request(box + "/steer", dict(uid=uid, revision=0, prompt="delegate"))
    for _ in range(300):
        c = wait(lambda c: c.get("ready"))
        if c.get("turn", 0) >= 2 and not c.get("active"):
            break
        for req in c["requests"]:
            if not c["answers"]:
                answer = dict(request=req["id"], option=req["options"][0]["optionId"])
                request(box + "/steer", dict(uid=uid, revision=c["revision"], answer=answer))
                break
        time.sleep(.2)
    assert len(c["children"]) == 1 and c["result"] == "ok", c
    for name in [c["children"][0]["name"], "first"]:
        assert request("sandboxes/" + name, method="DELETE", status=None) in (200, 202)
    rows = [json.loads(line) for line in request(f"transcripts/{uid}/events?follow=true").splitlines()]
    assert any(r["type"] == "result" and r["text"] == "ok" for r in rows), rows
    assert sum(r["type"] == "complete" for r in rows) == 2, rows
    print("ok: Ubuntu OpenCode ACP, MCP delegation, automatic report and transcript")
    box = "sandboxes/empty"
    obj["metadata"]["name"] = "empty"
    obj["spec"] = {"image": "busybox", "class": "standard", "save": "empty-checkpoint"}
    request("sandboxes", obj, 201)
    session = wait(lambda c: c.get("ready"))["session"]
    assert request(box, method="DELETE", status=None) in (200, 202)
    print("ok: Ubuntu ACP without a work disk")
    end = time.monotonic() + 60
    while json.loads(request("snapshots/empty-checkpoint")).get("status", {}).get("phase") != "Ready":
        assert time.monotonic() < end, "checkpoint timeout"
        time.sleep(.2)
    box = "sandboxes/restored"
    obj["metadata"]["name"] = "restored"
    obj["spec"] = {"snapshot": "empty-checkpoint", "class": "standard"}
    uid = json.loads(request("sandboxes", obj, 201))["metadata"]["uid"]
    c = wait(lambda c: c.get("ready"))
    assert c["session"] != session and c["revision"] == 0, c
    request(box + "/steer", dict(uid=uid, revision=0, prompt="hello"))
    wait(lambda c: c.get("result") == "ok")
    assert request(box, method="DELETE", status=None) in (200, 202)
    print("ok: Ubuntu OpenCode started a fresh session on a saved root")
    sys.exit()

record = Path(tmp) / "original"
if phase == "offline":
    uid = record.read_text()
    path = f"transcripts/{uid}"
    status = json.loads(request(path))["status"]
    assert status["phase"] == "Closed" and status["streamRef"]["uid"], status
    data = request(path + "/events?follow=true")
    retained = Path(tmp, "retained.jsonl")
    if retained.exists():
        assert data == retained.read_bytes(), "transcript changed after host restart"
    else:
        retained.write_bytes(data)
    rows = [json.loads(line) for line in data.splitlines()]
    assert [r["seq"] for r in rows] == list(range(1, len(rows)+1))
    assert {"prompt", "decision", "permission", "spawn", "result", "cancel", "complete"} <= {r["type"] for r in rows}, rows
    assert [json.loads(line) for line in request(path + "/events?after=2").splitlines()] == rows[2:]
    assert [r["text"] for r in rows if r["type"] == "result"] == ["worker read seed", "rechecked"]
    assert sum(r["type"] == "prompt" and r["text"] == "crash" for r in rows) == 1
    assert rows[0]["direction"] == "input" and rows[0]["acp"]["method"] == "session/prompt"
    assert any(r.get("direction") == "output" and r["acp"].get("method") == "session/update" for r in rows)
    Path(tmp, "child_uid").write_text(next(r["uid"] for r in rows if r["type"] == "result"))
    print("ok: retained transcript and cursor", len(rows), "events")
    sys.exit()

c = wait(lambda c: c.get("ready"))
sandbox = json.loads(request(box))
uid = sandbox["metadata"]["uid"]
session = Path(tmp, "session")
assert c["revision"] == c["turn"] == 0 and not c["transcript"], c
assert request(f"transcripts/{uid}", status=None) == 404, "recording started before first instruction"
if phase == "restore":
    assert uid != record.read_text() and c["session"] != session.read_text(), c
    assert sandbox["status"]["sources"] == sources(root="checkpoint", work="edits")
    request(box + "/steer", dict(uid=record.read_text(), revision=0, prompt="restore"), 409)
    request(box + "/steer", dict(uid=uid, revision=0, prompt="restore"))
    wait(lambda c: c.get("result") == "restored")
    print("ok: restored root and work edits, fresh ACP session and fenced old Sandbox UID")
    request(box + "/steer", dict(uid=uid, revision=1, prompt="overflow"))
    end = time.monotonic() + 30
    while True:
        status = json.loads(request(box))["status"]
        if status["phase"] == "Failed":
            break
        assert time.monotonic() < end, status
        time.sleep(.1)
    assert status["message"] == "TranscriptFull" and not status["control"]["ready"], status
    runner = status["control"]["runner"]
    while any(Path(tmp).glob(f"run-*/{runner}/pid")):
        assert time.monotonic() < end, "failed sandbox still running"
        time.sleep(.1)
    assert json.loads(request(box))["status"]["phase"] == "Failed"
    request(box + "/steer", dict(uid=uid, revision=2, prompt="restore"), 409)
    path = f"transcripts/{uid}"
    assert json.loads(request(path))["status"]["phase"] == "Interrupted"
    rows = [json.loads(line) for line in request(path + "/events?follow=true").splitlines()]
    assert [r["type"] for r in rows] == ["prompt", "text", "complete", "prompt"]
    assert rows[-1]["text"] == "overflow"
    print("ok: terminal transcript overflow with committed history retained")
    sys.exit()

assert phase == "start"
record.write_text(uid)
session.write_text(c["session"])
assert sandbox["status"]["sources"] == sources(work="repo")
start = dict(uid=uid, revision=0, prompt="delegate", id="start")
assert request(box + "/steer", start) == request(box + "/steer", start)
c = wait(lambda c: c.get("requests"))
child = c["children"][0]["name"]
Path(tmp, "child").write_text(child)
request(box + "/steer", dict(uid=uid, revision=1, cancel=0), 409)
with ThreadPoolExecutor() as pool:
    codes = pool.map(lambda n: request(box + "/steer", dict(uid=uid, revision=1, prompt=f"next {n}"), None), range(2))
    assert sorted(codes) == [200, 409]
request(box + "/steer", dict(uid=uid, revision=2, prompt="overwrite"), 409)
request(box + "/steer", dict(uid=uid, revision=2, answer=dict(request=c["requests"][0]["id"], option="yes")))
wait(lambda c: c.get("result") == "collected" and not c.get("active"))
worker = json.loads(request("sandboxes/" + child))
assert worker["status"]["sources"] == sandbox["status"]["sources"]
assert worker["status"]["control"]["session"] != session.read_text()
assert "save" not in worker["spec"] and "save" not in worker["spec"]["disks"][0]
conn = http.client.HTTPSConnection(address, context=tls, timeout=20)
conn.request("GET", api + f"transcripts/{uid}/events?after=1&follow=true")
live = conn.getresponse()
assert live.status == 200 and json.loads(live.readline())["seq"] == 2
request(box + "/steer", dict(uid=uid, revision=3, prompt="pause"))
c = wait(lambda c: c.get("active"))
for seq in range(3, 100):
    event = json.loads(live.readline())
    assert event["seq"] == seq
    if event.get("text") == "waiting":
        break
else:
    raise AssertionError("live text missing")
live.close()
conn.close()
request(box + "/steer", dict(uid=uid, revision=4, cancel=c["turn"]))
wait(lambda c: c.get("result") == "cancelled" and not c.get("active"))
request(box + "/steer", dict(uid=uid, revision=5, prompt="crash", id="crash"))
wait(lambda c: c.get("result") == "Interrupted; delivery unknown" and not c.get("active"))
request(box + "/steer", dict(uid=uid, revision=6, prompt="reconnect"))
assert wait(lambda c: c.get("result") == "reconnected")["session"] == session.read_text()
print("ok: child MCP, private work disks, concurrent steering, permissions, cancellation and ACP restart")
