#!/usr/bin/env python3
"""Offline replay of the NDR beacon / DNS-tunnel heuristics over Zeek JSON logs.

Calibration helper for phase 6 (reads conn.log / dns.log, plain or .gz).
  beacon_offline.py conn  <files...>   per (orig, resp, resp_p/proto): count, gaps, CV,
                                       and whether a 5-min sliding window with >=8 conns
                                       and CV<0.2 and 2<=mean<=300 would fire
  beacon_offline.py dns   <files...>   per (orig, base domain): max distinct names / 60 s,
                                       long-label (>=40, entropy>=3.5) query counts
"""
import collections
import gzip
import json
import math
import statistics
import sys

LOCAL = ("192.168.217.", "192.168.230.")
WIN, MIN_N, MAX_CV, MIN_MEAN, MAX_MEAN = 300, 8, 0.2, 2, 300


def rows(files):
    for f in files:
        op = gzip.open if f.endswith(".gz") else open
        with op(f, "rt") as fh:
            for line in fh:
                if line.startswith("{"):
                    yield json.loads(line)


def entropy(s):
    c = collections.Counter(s)
    return -sum(v / len(s) * math.log2(v / len(s)) for v in c.values()) if s else 0


def conn(files):
    g = collections.defaultdict(list)
    for r in rows(files):
        o, d = r["id.orig_h"], r["id.resp_h"]
        if not o.startswith("192.168.217.") or d.startswith(LOCAL) or ":" in d:
            continue
        g[(o, d, f'{r["id.resp_p"]}/{r["proto"]}', r.get("service"))].append(r["ts"])
    for k, ts in sorted(g.items(), key=lambda kv: -len(kv[1])):
        ts.sort()
        gaps = [b - a for a, b in zip(ts, ts[1:])]
        fire = None
        for i in range(len(ts)):
            w = [t for t in ts[: i + 1] if t > ts[i] - WIN]
            if len(w) >= MIN_N:
                gg = [b - a for a, b in zip(w, w[1:])]
                m = statistics.mean(gg)
                cv = statistics.pstdev(gg) / m if m else 99
                if cv < MAX_CV and MIN_MEAN <= m <= MAX_MEAN:
                    fire = (len(w), round(m, 2), round(cv, 3))
                    break
        if len(ts) < 3:
            continue
        m = statistics.mean(gaps)
        print(k, "n=", len(ts), "mean_gap=", round(m, 2), "cv=", round(statistics.pstdev(gaps) / m, 3) if m else "-",
              "WOULD_FIRE" if fire else "", fire or "")


def dns(files):
    g = collections.defaultdict(list)
    for r in rows(files):
        q = (r.get("query") or "").lower().rstrip(".")
        if not q:
            continue
        base = ".".join(q.split(".")[-2:])
        g[(r["id.orig_h"], r["id.resp_h"], base)].append((r["ts"], q))
    for k, v in sorted(g.items(), key=lambda kv: -len(kv[1])):
        v.sort()
        mx = 0
        for i, (t, _) in enumerate(v):
            mx = max(mx, len({q for tt, q in v[: i + 1] if tt > t - 60}))
        longl = [q for _, q in v if any(len(l) >= 40 and entropy(l) >= 3.5 for l in q.split("."))]
        maxlab = max(len(l) for _, q in v for l in q.split("."))
        print(k, "queries=", len(v), "max_distinct_60s=", mx, "long_high_entropy=", len(longl), "max_label=", maxlab)


if __name__ == "__main__":
    {"conn": conn, "dns": dns}[sys.argv[1]](sys.argv[2:])
