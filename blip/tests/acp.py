#!/usr/bin/python3
"""Deterministic ACP agent used inside the two-host test."""
import http.client
import json
import os
from pathlib import Path
import selectors
import socket
import subprocess
import sys
from urllib.parse import urlsplit


def emit(**msg):
    print(json.dumps(dict(jsonrpc="2.0", **msg)), flush=True)


def done(text):
    emit(method="session/update", params=dict(sessionId=session, update=dict(
        sessionUpdate="agent_message_chunk", content=dict(type="text", text=text))))
    emit(id=turn, result=dict(stopReason="end_turn"))


def tool(method, /, **args):
    c = http.client.HTTPConnection(url.netloc, timeout=20)
    c.request("POST", url.path, json.dumps(dict(jsonrpc="2.0", id=1, method="tools/call",
              params=dict(name=method, arguments=args))))
    result = json.load(c.getresponse())["result"]
    assert not result["isError"], result
    return json.loads(result["content"][0]["text"])


# Test equivalent of the Ubuntu image's systemd socket and mount units.
sel = selectors.DefaultSelector()
for port in (29798, 29799):
    sock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
    sock.bind((socket.VMADDR_CID_ANY, port))
    sock.listen(1)
    sel.register(sock, selectors.EVENT_READ, port)
while True:
    key = sel.select()[0][0]
    conn, _ = key.fileobj.accept()
    if key.data == 29799 and not os.path.ismount('/work'):
        subprocess.run(['mount', '-t', 'ext4', '-o', 'nodev,nosuid', '/dev/disk/by-id/virtio-work', '/work'], check=True)
    if not os.fork():
        os.dup2(conn.fileno(), 0)
        os.dup2(conn.fileno(), 1)
        conn.close()
        os.chdir('/work')
        break
    conn.close()
    os.wait()

# The load test exercises ACP alone. Only agents with work disks offer MCP.
capabilities = dict(loadSession=True)
if key.data == 29799:
    capabilities['mcpCapabilities'] = dict(http=True)
marker = Path('marker')
dispatched = Path('/dispatched')

for line in sys.stdin:
    msg = json.loads(line)
    method = msg.get("method")
    if method == "initialize":
        emit(id=msg["id"], result=dict(protocolVersion=1, agentCapabilities=capabilities))
    elif method in ("session/new", "session/load"):
        servers = msg["params"]["mcpServers"]
        if 'mcpCapabilities' in capabilities:
            url = urlsplit(servers[0]["url"])
            c = http.client.HTTPConnection(url.netloc, timeout=20)
            c.request("POST", url.path, json.dumps(dict(jsonrpc="2.0", id=1, method="tools/list")))
            assert len(json.load(c.getresponse())["result"]["tools"]) == 3
        else:
            assert servers == []
        if method == "session/load":
            session = msg["params"]["sessionId"]
            assert session == Path("/session").read_text()
        else:
            assert "sessionId" not in msg["params"]
            session = os.urandom(16).hex()
            Path("/session").write_text(session)
        emit(id=msg["id"], result=dict(sessionId=session))
    elif method == "session/prompt":
        assert msg["params"]["sessionId"] == session
        turn = msg["id"]
        text = " ".join(b["text"] for b in msg["params"]["prompt"])
        if text == "delegate":
            assert marker.read_text().strip() == "seed"
            marker.write_text("private")
            worker = tool("spawn", key="job", prompt="child")["name"]
            assert worker == tool("spawn", key="job", prompt="child")["name"]
            emit(id=20, method="session/request_permission", params=dict(sessionId=session, toolCall={"title": "continue"},
                 options=[dict(optionId="yes", name="Yes", kind="allow_once")]))
        elif text == "child":
            original = marker.read_text().strip()
            marker.write_text("child")
            done("worker read " + original)
        elif text == "recheck":
            assert marker.read_text() == "child"
            done("rechecked")
        elif text == "pause":
            emit(method="session/update", params=dict(sessionId=session, update=dict(
                sessionUpdate="agent_message_chunk", content=dict(type="text", text="waiting"))))
            continue
        elif text == "reconnect":
            assert dispatched.read_text() == session
            done("reconnected")
        elif text == "restore":
            assert dispatched.read_text() != session and marker.read_text() == "private"
            done("restored")
        elif text == "overflow":
            done("x" * 1048576)
        elif text == "crash":
            if dispatched.exists():
                done("duplicate delivery")
            else:
                dispatched.write_text(session)
                # The fixture has no power-button handler. Flush both disks before capture.
                os.sync()
                sys.exit(1)
        else:
            assert marker.read_text() == "private"
            if "worker read seed" in text:
                child = tool("inspect", name=worker)
                assert not child["busy"] and child["result"] == "worker read seed"
                args = dict(name=worker, instruction=dict(uid=child["uid"], revision=child["revision"], prompt="recheck"))
                assert tool("steer", **args) == tool("steer", **args)
                done("sent")
            else:
                done("collected" if "rechecked" in text else "next")
    elif method == "session/cancel":
        emit(id=turn, result=dict(stopReason="cancelled"))
    else:
        assert msg["result"]["outcome"]["optionId"] == "yes"
        done("approved")
