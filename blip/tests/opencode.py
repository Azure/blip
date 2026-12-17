"""Local model for the stock OpenCode KVM test."""
import http.server
import json
from pathlib import Path


class Model(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        # Docker export leaves an empty resolv.conf. The booted image needs
        # to use the DNS configuration installed by DHCP for real providers.
        assert "nameserver" in Path("/etc/resolv.conf").read_text()
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        tools = [t["function"]["name"] for t in body.get("tools", [])]
        message = {"role": "assistant", "content": "ok"}
        end = "stop"
        if tools and "delegate" in str([m for m in body["messages"] if m["role"] == "user"]) and not any(m["role"] == "tool" for m in body["messages"]):
            name, args = "tenon_spawn", {"key": "k", "prompt": "child"}
            if name not in tools:
                assert "execute" in tools, tools
                name, args = "execute", {"code": 'return await tools.tenon.spawn({key:"k",prompt:"child"})'}
            call = dict(index=0, id="call_1", type="function", function=dict(name=name, arguments=json.dumps(args)))
            message = dict(role="assistant", tool_calls=[call])
            end = "tool_calls"
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream" if body.get("stream") else "application/json")
        self.end_headers()

        def chunk(**choice):
            return json.dumps(dict(id="test", model="coder", created=1, choices=[dict(index=0, **choice)])).encode()

        if body.get("stream"):
            for row in (chunk(delta=message, finish_reason=None), chunk(delta={}, finish_reason=end), b"[DONE]"):
                self.wfile.write(b"data: " + row + b"\n\n")
        else:
            self.wfile.write(chunk(message=message, finish_reason=end))


http.server.ThreadingHTTPServer(("127.0.0.1", 14606), Model).serve_forever()
