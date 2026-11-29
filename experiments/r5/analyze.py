#!/usr/bin/env python3
"""JSONL -> summary CSV + LaTeX (decision consistency, Table 8 style statistics).

  .venv/bin/python experiments/r5/analyze.py results/raw/a1_matrix_*.jsonl --out results/summary/a1

Outputs
  decisions.csv/.tex   artifact x mode: n, observed decisions, expected, matched n/N
  stages.csv/.tex      artifact x mode x step: n, mean, SD, min, max, 95% CI (t distribution)
                       for elapsed time (s), CPU % avg, RSS avg/max (MB) — the metrics rows that
                       the client logs at stage completion
"""
from __future__ import annotations

import argparse
import csv
import json
import math
from collections import Counter, defaultdict
from pathlib import Path

T975 = {1: 12.706, 2: 4.303, 3: 3.182, 4: 2.776, 5: 2.571, 6: 2.447, 7: 2.365, 8: 2.306, 9: 2.262,
        10: 2.228, 11: 2.201, 12: 2.179, 13: 2.160, 14: 2.145, 15: 2.131, 16: 2.120, 17: 2.110, 18: 2.101,
        19: 2.093, 20: 2.086, 25: 2.060, 30: 2.042}


def esc(v) -> str:
    return str(v).replace("_", "\\_")


def t975(df: int) -> float:
    if df in T975:
        return T975[df]
    keys = sorted(k for k in T975 if k <= df)
    return T975[keys[-1]] if df <= 30 else 1.96


def stats(xs):
    xs = [x for x in xs if x is not None]
    n = len(xs)
    if n == 0:
        return {"n": 0}
    m = sum(xs) / n
    sd = math.sqrt(sum((x - m) ** 2 for x in xs) / (n - 1)) if n > 1 else 0.0
    h = t975(n - 1) * sd / math.sqrt(n) if n > 1 else 0.0
    return {"n": n, "mean": m, "sd": sd, "min": min(xs), "max": max(xs), "ci_low": m - h, "ci_high": m + h}


def _f(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("jsonl", nargs="+")
    ap.add_argument("--out", default="experiments/r5/results/summary/latest")
    a = ap.parse_args()
    recs = [json.loads(l) for f in a.jsonl for l in Path(f).read_text().splitlines() if l.strip()]
    out = Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    dec = defaultdict(list)
    for r in recs:
        res = r["result"]
        dec[(r["artifact"], r["mode"])].append((f"{res.get('final_decision')}:{res.get('reason_code') or ''}".rstrip(":"), r["match"], r["expected"]))
    rows = []
    for (art, mode), xs in sorted(dec.items()):
        obs = Counter(x[0] for x in xs)
        rows.append({"artifact": art, "mode": mode, "n": len(xs), "expected": xs[0][2],
                     "observed": "; ".join(f"{k} x{v}" for k, v in obs.most_common()),
                     "matched": f"{sum(1 for x in xs if x[1])}/{len(xs)}"})
    with open(out / "decisions.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()) if rows else ["artifact"])
        w.writeheader()
        w.writerows(rows)
    with open(out / "decisions.tex", "w") as f:
        f.write("\\begin{tabular}{llllr}\n\\hline\nArtifact & Mode & Expected & Observed & Match\\\\\n\\hline\n")
        for r in rows:
            f.write(f"{esc(r['artifact'])} & {r['mode']} & {esc(r['expected'])} & "
                    f"{esc(r['observed'])} & {r['matched']}\\\\\n")
        f.write("\\hline\n\\end{tabular}\n")

    groups = defaultdict(lambda: defaultdict(list))
    for r in recs:
        for m in r.get("metrics") or []:
            key = (r["artifact"], r["mode"], m.get("step") or "(unnamed)")
            g = groups[key]
            g["time_s"].append(None if _f(m.get("elapsed_ms")) is None else _f(m["elapsed_ms"]) / 1000.0)
            g["cpu_pct"].append(_f(m.get("cpu_avg_pct")))
            g["rss_avg_mb"].append(_f(m.get("rss_avg_mb")))
            g["rss_max_mb"].append(_f(m.get("rss_max_mb")))
            g["sys_cpu_pct"].append(_f(m.get("sys_cpu_avg_pct")))
            g["sys_mem_used_max_mb"].append(_f(m.get("sys_mem_used_max_mb")))
    srows = []
    for (art, mode, step), g in sorted(groups.items()):
        row = {"artifact": art, "mode": mode, "step": step}
        for metric, xs in g.items():
            s = stats(xs)
            for k, v in s.items():
                row[f"{metric}_{k}"] = round(v, 4) if isinstance(v, float) else v
        srows.append(row)
    fields = sorted({k for r in srows for k in r}, key=lambda k: (k not in ("artifact", "mode", "step"), k))
    with open(out / "stages.csv", "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(srows)
    with open(out / "stages.tex", "w") as f:
        f.write("\\begin{tabular}{lllrrrrrr}\n\\hline\nArtifact & Mode & Stage & Time (s) & Min & Max & 95\\% CI & CPU (\\%) & RSS avg/max (MB)\\\\\n\\hline\n")
        for r in srows:
            if not r.get("time_s_n"):
                continue
            ci = f"[{r.get('time_s_ci_low', 0):.1f}, {r.get('time_s_ci_high', 0):.1f}]"
            cpu = f"{r['cpu_pct_mean']:.2f} $\\pm$ {r['cpu_pct_sd']:.2f}" if r.get("cpu_pct_n") else "--"
            rss = f"{r['rss_avg_mb_mean']:.2f} / {r['rss_max_mb_mean']:.2f}" if r.get("rss_avg_mb_n") else "--"
            f.write(f"{esc(r['artifact'])} & {r['mode']} & {r['step']} & {r['time_s_mean']:.1f} $\\pm$ {r['time_s_sd']:.1f} & "
                    f"{r['time_s_min']:.1f} & {r['time_s_max']:.1f} & {ci} & {cpu} & {rss}\\\\\n")
        f.write("\\hline\n\\end{tabular}\n")
    print(f"[analyze] {len(recs)} runs -> {out}/decisions.csv, stages.csv (+ .tex)")


if __name__ == "__main__":
    main()
