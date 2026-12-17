#!/usr/bin/env python3
"""Writer/verifier for ./smoke.sh powerloss.

  powerloss.py write  ACKS SEED STOPFILE SERVER[,SERVER...]   (env: CA CERT KEY THREADS)
  powerloss.py verify ACKS SERVER[,SERVER...]

write: creates widgets and CAS-updates them (spec.v += 1) until STOPFILE exists; appends one line
"name rv v" to ACKS per acknowledged (2xx) write, flushed before the next request. verify: every
acked name must exist with resourceVersion >= acked rv and spec.v >= acked v (a later unacked
write may have landed; an acked one may never be lost)."""
import http.client, json, os, random, ssl, sys, threading, time

NS = "powerloss"
BASE = f"/apis/demo.tenon.io/v1/namespaces/{NS}/widgets"


def ctx():
    c = ssl.create_default_context(cafile=os.environ["CA"])
    c.load_cert_chain(os.environ["CERT"], os.environ["KEY"])
    return c


class Client:
    def __init__(self, servers):
        self.servers, self.ctx, self.conn, self.i = servers, ctx(), None, 0

    def req(self, method, path, body=None):
        for _ in range(2):
            try:
                if self.conn is None:
                    host = self.servers[self.i % len(self.servers)].replace("https://", "")
                    self.conn = http.client.HTTPSConnection(host, context=self.ctx, timeout=10)
                data = json.dumps(body) if body is not None else None
                self.conn.request(method, path, data, {"Content-Type": "application/json"})
                r = self.conn.getresponse()
                return r.status, r.read()
            except Exception:
                self.conn, self.i = None, self.i + 1
        return 0, b""


def load(acks):
    last = {}
    if os.path.exists(acks):
        for line in open(acks):
            p = line.split()
            if len(p) == 3:
                last[p[0]] = (p[1], int(p[2]))
    return last


def write(acks, seed, stop, servers):
    known = load(acks)
    lock = threading.Lock()
    out = open(acks, "a")
    names = sorted(known)
    stamp = seed * 1000003 + len(known)

    def worker(t):
        nonlocal stamp
        rnd, c = random.Random(seed * 131 + t + len(known)), Client(servers[t % len(servers):] + servers[: t % len(servers)])
        while not os.path.exists(stop):
            if not names or rnd.random() < 0.4:
                with lock:
                    stamp += 1
                    name = f"w{stamp:x}"
                obj = {"apiVersion": "demo.tenon.io/v1", "kind": "Widget",
                       "metadata": {"name": name, "namespace": NS}, "spec": {"v": 0, "pad": "x" * rnd.randrange(64, int(os.environ.get("PAD_MAX", "65536")))}}
                st, b = c.req("POST", BASE, obj)
                if st in (200, 201):
                    rv = json.loads(b)["metadata"]["resourceVersion"]
                    with lock:
                        out.write(f"{name} {rv} 0\n")
                        out.flush()
                        names.append(name)
                else:
                    time.sleep(0.05)
                continue
            name = rnd.choice(names)
            st, b = c.req("GET", f"{BASE}/{name}")
            if st != 200:
                time.sleep(0.05)
                continue
            obj = json.loads(b)
            v = obj["spec"]["v"] + 1
            obj["spec"]["v"] = v
            st, b = c.req("PUT", f"{BASE}/{name}", obj)
            if st == 200:
                rv = json.loads(b)["metadata"]["resourceVersion"]
                with lock:
                    out.write(f"{name} {rv} {v}\n")
                    out.flush()
            elif st != 409:
                time.sleep(0.05)

    ts = [threading.Thread(target=worker, args=(t,)) for t in range(int(os.environ.get("THREADS", "4")))]
    [t.start() for t in ts]
    [t.join() for t in ts]


def verify(acks, servers):
    best = {}
    for line in open(acks) if os.path.exists(acks) else []:
        n, rv, v = line.split()
        o = best.get(n)
        if o is None or int(v) >= o[1]:
            best[n] = (rv, int(v))
    c, bad = Client(servers), 0
    for n, (rv, v) in sorted(best.items()):
        for _ in range(50):
            st, b = c.req("GET", f"{BASE}/{n}")
            if st in (200, 404):
                break
            time.sleep(0.2)
        if st != 200:
            print(f"LOST {n}: acked rv={rv} v={v}, GET -> {st}")
            bad += 1
            continue
        obj = json.loads(b)
        grv, gv = obj["metadata"]["resourceVersion"], obj["spec"]["v"]
        if gv < v or (rv.isdigit() and grv.isdigit() and int(grv) < int(rv)):
            print(f"ROLLBACK {n}: acked rv={rv} v={v}, now rv={grv} v={gv}")
            bad += 1
    print(f"verify: {len(best)} keys, {bad} bad")
    return bad == 0


if __name__ == "__main__":
    a = sys.argv
    if a[1] == "write":
        write(a[2], int(a[3]), a[4], a[5].split(","))
    else:
        sys.exit(0 if verify(a[2], a[3].split(",")) else 1)
