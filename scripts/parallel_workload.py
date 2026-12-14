#!/usr/bin/env python3
"""~5-min single-core workload: sustained sha256 chain + periodic Ghidra REST pulls.
Run: python3 scripts/parallel_workload.py <tag> [seconds] [ghidra_url]"""
import hashlib, json, sys, time, urllib.request

tag = sys.argv[1]
secs = int(sys.argv[2]) if len(sys.argv) > 2 else 300
url = sys.argv[3] if len(sys.argv) > 3 else "http://127.0.0.1:8089/get_functions?program=vaultkey"

blob = open(__file__.rsplit("/", 1)[0] + "/../vaultkey", "rb").read()
h = hashlib.sha256(blob).digest()
n = api = fails = 0
start = last_api = time.time()
while True:
    for _ in range(50000):
        h = hashlib.sha256(h).digest()
    n += 50000
    now = time.time()
    if now - start >= secs:
        break
    if now - last_api >= 30:  # pull function list every 30s so all 10 don't hammer at once
        last_api = now
        try:
            urllib.request.urlopen(url, timeout=10).read()
            api += 1
        except Exception:
            fails += 1

out = {"tag": tag, "seconds": round(time.time() - start, 1),
       "sha256_iters": n, "rate": round(n / (time.time() - start)),
       "final": h.hex()[:16], "api_ok": api, "api_fail": fails}
open(f"findings-par-{tag}.json", "w").write(json.dumps(out, indent=1))
print(json.dumps(out))
