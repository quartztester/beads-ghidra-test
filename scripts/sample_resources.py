#!/usr/bin/env python3
"""Sample system CPU%/mem/load every 2s to CSV; print peaks on exit. Run: sample_resources.py <csv> [seconds]"""
import csv, os, sys, time

csv_path = sys.argv[1]
secs = int(sys.argv[2]) if len(sys.argv) > 2 else 900
cores = os.cpu_count()

def cpu_times():
    f = open("/proc/stat").readline().split()[1:]
    v = list(map(int, f))
    return sum(v) - v[3] - v[4], sum(v)  # busy(all idle/iowait out), total

def mem_used():
    m = {l.split(":")[0]: int(l.split()[1]) for l in open("/proc/meminfo") if ":" in l}
    return (m["MemTotal"] - m["MemAvailable"]) // 1024  # MiB

prev = cpu_times()
with open(csv_path, "w", newline="") as fh:
    w = csv.writer(fh)
    w.writerow(["t", "cpu_pct_of_all_cores", "cores_busy_equiv", "mem_used_MiB", "load1", "load5", "load15"])
    end = time.time() + secs
    while time.time() < end:
        time.sleep(2)
        cur = cpu_times()
        busy = 100.0 * (cur[0] - prev[0]) / (cur[1] - prev[1])
        prev = cur
        l1, l5, l15 = os.getloadavg()
        mu = mem_used()
        w.writerow([round(time.time()), round(busy * cores, 1), round(busy * cores, 1), mu, l1, l5, l15])
        fh.flush()

rows = [r for r in csv.DictReader(open(csv_path)) if r["t"] and r["t"].replace(".","").isdigit()][0:]
print("PEAK cpu_pct_of_all_cores", max(float(r["cpu_pct_of_all_cores"]) for r in rows))
print("PEAK mem_used_MiB", max(int(r["mem_used_MiB"]) for r in rows))
print("PEAK load1", max(float(r["load1"]) for r in rows))
print("samples", len(rows))
