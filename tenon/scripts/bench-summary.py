#!/usr/bin/env python3
"""Summarize scripts/bench.sh raw output: median rates, cumulative failures.

Reads the RAW file (blocks starting with `### label` followed by loadgen RESULT/SERVER_NODE/... lines)
and prints one row per label. An optional second argument filters labels by prefix.
"""
import sys, statistics as st

path = sys.argv[1]
only = sys.argv[2] if len(sys.argv) > 2 else ""
blocks, cur = {}, None
for line in open(path, errors="replace"):
    line = line.rstrip("\n")
    if line.startswith("### "):
        cur = line[4:].strip()
        blocks.setdefault(cur, []).append({"res": None, "nodes": [], "watch": None, "items": None, "peak": []})
        continue
    if cur is None:
        continue
    b = blocks[cur][-1]
    if line.startswith("RESULT "):
        b["res"] = dict(kv.split("=", 1) for kv in line.split()[1:] if "=" in kv)
    elif line.startswith("SERVER_NODE "):
        b["nodes"].append(dict(kv.split("=", 1) for kv in line.split()[1:] if "=" in kv))
    elif line.startswith("PEAK_RSS "):
        b["peak"].append(float(dict(kv.split("=", 1) for kv in line.split()[1:])["mb"]))
    elif line.startswith("WATCH "):
        b["watch"] = dict(kv.split("=", 1) for kv in line.split()[1:] if "=" in kv)
    elif line.startswith("ITEMS "):
        b["items"] = dict(kv.split("=", 1) for kv in line.split()[1:] if "=" in kv)


def median(vals):
    vals = [v for v in vals if v is not None]
    return st.median(vals) if vals else 0


def fmt(x, nd=0):
    return f"{x:,.{nd}f}"


def ok_rate(r):
    if "ok_s" in r:
        return float(r["ok_s"])
    # Older raw files report attempts only.
    total = int(r["total"])
    return float(r["ops_s"]) * (total - int(r["errors"])) / total if total else 0


failed = False
print(f"{'phase':>22} {'runs':>4} {'ok/s':>10} {'p50us':>9} {'p99us':>10} {'p99.9us':>10} {'peakMiB':>8} {'cores':>6} "
      f"{'wB/ok':>8} {'amp':>6} {'err':>5} {'watch totals / items':>20}")
for label, runs in blocks.items():
    if only and not label.startswith(only):
        continue
    complete = [r for r in runs if r["res"] and
                (r["res"].get("mode") != "watch" or r["watch"])]
    if len(complete) != len(runs):
        print(f"{label}: {len(runs) - len(complete)} incomplete run(s)", file=sys.stderr)
        failed = True
    res = [r["res"] for r in complete]
    if not res:
        continue
    ops = median([ok_rate(r) for r in res])
    p50 = median([float(r["p50_us"]) for r in res])
    p99 = median([float(r["p99_us"]) for r in res])
    p999 = [float(r["p999_us"]) for r in res if "p999_us" in r]
    peaks = [max(r["peak"]) for r in complete if r["peak"]]
    cores = median([sum(float(n["cores"]) for n in r["nodes"]) for r in complete if r["nodes"]])
    writes, amps = [], []
    for r in complete:
        ok = int(r["res"]["total"]) - int(r["res"]["errors"])
        size = int(r["res"].get("size", 0))
        if ok and r["nodes"]:
            writes.append(sum(int(n["write_bytes"]) for n in r["nodes"]) / ok)
            if size:
                amps.append(writes[-1] / size)
    err = sum(int(r["errors"]) for r in res)
    failed |= err > 0
    extra = ""
    w = [r["watch"] for r in complete if r["watch"]]
    if w:
        totals = {k: sum(int(x.get(k, 0)) for x in w) for k in
                  ("watchers", "events", "missing", "dups", "missing_watchers", "failed_watchers")}
        extra = " ".join(f"{k}={v}" for k, v in totals.items())
        failed |= any(totals[k] for k in ("missing", "dups", "failed_watchers", "missing_watchers"))
    it = [r["items"] for r in complete if r["items"]]
    if it:
        extra = f"{fmt(median([float(x['items_s']) for x in it]))} items/s"
    print(f"{label:>22} {len(res):>4} {fmt(ops):>10} {fmt(p50):>9} {fmt(p99):>10} "
          f"{fmt(median(p999)) if p999 else '-':>10} {fmt(median(peaks), 1) if peaks else '-':>8} {cores:>6.2f} "
          f"{fmt(median(writes)) if writes else '-':>8} {fmt(median(amps), 2) if amps else '-':>6} {fmt(err):>5} {extra}")

sys.exit(int(failed))
