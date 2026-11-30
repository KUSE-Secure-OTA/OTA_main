#!/usr/bin/env python3
"""JSONL -> summary CSV + LaTeX (decision consistency, Table 8 style statistics).

  .venv/bin/python experiments/r5/analyze.py results/raw/a1_matrix_*.jsonl --out results/summary/a1

Outputs
  decisions.csv/.tex      artifact x mode: n, observed decisions, expected, matched n/N
  mode_matrix.csv/.tex    artifact x mode pivot of the observed decision:reason (spec 2-4, Table 5 extension)
  stages.csv/.tex         artifact x mode x step: n, mean, SD, min, max, 95% CI (t distribution)
                          for elapsed time (s), CPU % avg, RSS avg/max (MB) — the metrics rows that
                          the client logs at stage completion (process-level and system-wide columns)
  table8.csv/.tex         Table 8 rows (per-run sum of the steps in TABLE8_ROWS, time-weighted CPU/RSS avg,
                          max RSS) with Min, Max, 95% CI (spec 3-4)
  static_substeps.csv     "Static: <step>" rows (SBOM / vuln / license / secret / policy; Fig. 6, spec 3-2)
  dynamic_substeps.csv    "Dynamic: <step>" rows (Fig. 7 + scenario/observation/teardown)
  transfer.csv            chunks in CCM, chunks/bytes downloaded, CCM size, download time (Fig. 5)
  sizes.csv               trusted-metadata store bytes, CCM bytes, chunk-history bytes (A1/A2)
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


TABLE8_ROWS = [
    ("Metadata verification", ["Director Metadata Verification", "Image Metadata Verification", "Cross check metadatas",
                               "CCM Download", "Delegated CCM Verification"]),
    ("Stateful metadata check (A1)", ["Stateful Check: Director", "Stateful Check: Image", "Stateful Check: CCM",
                                      "Trusted Metadata Commit"]),
    ("Image transfer (baseline)", ["Download Images", "Target Verification"]),
    ("Chunk-based verification", ["Download Chunks", "Reassemble chunks", "Final Target Verification"]),
    ("History + protected-content", ["History Comparison", "Protected-Content Check"]),
    ("SBOM static verification", ["Static Verification"]),
    ("Dynamic verification", ["Dynamic Verification"]),
    ("Install (reported separately)", ["Build container image", "Install", "Commit History"]),
]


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
    _write_csv(out / "static_substeps.csv", [r for r in srows if str(r["step"]).startswith("Static")])
    _write_csv(out / "dynamic_substeps.csv", [r for r in srows if str(r["step"]).startswith("Dynamic")])

    # ---------------------------------------------------------------- mode matrix
    modes = sorted({r["mode"] for r in recs}, key=lambda m: ("muca" in m, m.startswith("stateful"), m))
    arts = list(dict.fromkeys(r["artifact"] for r in recs))
    mm = []
    for art in arts:
        row = {"artifact": art}
        for mode in modes:
            xs = dec.get((art, mode))
            if xs:
                obs = Counter(x[0] for x in xs).most_common()
                row[mode] = " / ".join(f"{k}" + (f" ({v}/{len(xs)})" if len(obs) > 1 else "") for k, v in obs)
            else:
                row[mode] = ""
        mm.append(row)
    _write_csv(out / "mode_matrix.csv", mm)
    with open(out / "mode_matrix.tex", "w") as f:
        f.write("\\begin{tabular}{l" + "l" * len(modes) + "}\n\\hline\nArtifact & " + " & ".join(modes) + "\\\\\n\\hline\n")
        for r in mm:
            f.write(esc(r["artifact"]) + " & " + " & ".join(esc(r[m]) for m in modes) + "\\\\\n")
        f.write("\\hline\n\\end{tabular}\n")

    # ---------------------------------------------------------------- Table 8 rows
    t8 = defaultdict(lambda: defaultdict(list))
    for r in recs:
        by_step = defaultdict(list)
        for m in r.get("metrics") or []:
            by_step[m.get("step")].append(m)
        for label, steps in TABLE8_ROWS:
            ms = [m for st in steps for m in by_step.get(st, []) if _f(m.get("elapsed_ms")) is not None]
            if not ms:
                continue
            g = t8[(r["artifact"], r["mode"], r.get("transfer", ""), label)]
            tot = sum(_f(m["elapsed_ms"]) for m in ms)
            g["time_s"].append(tot / 1000.0)
            for col in ("cpu_avg_pct", "rss_avg_mb", "sys_cpu_avg_pct", "sys_mem_used_avg_mb"):
                xs = [(_f(m.get(col)), _f(m["elapsed_ms"])) for m in ms if _f(m.get(col)) is not None]
                if xs and tot > 0:
                    g[col].append(sum(v * w for v, w in xs) / max(sum(w for _, w in xs), 1e-9))
            for col in ("rss_max_mb", "sys_mem_used_max_mb"):
                xs = [_f(m.get(col)) for m in ms if _f(m.get(col)) is not None]
                if xs:
                    g[col].append(max(xs))
    t8rows = []
    order = {l: i for i, (l, _) in enumerate(TABLE8_ROWS)}
    for (art, mode, tr, label), g in sorted(t8.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[0][2], order[kv[0][3]])):
        row = {"artifact": art, "mode": mode, "transfer": tr, "row": label}
        for metric, xs in g.items():
            for k, v in stats(xs).items():
                row[f"{metric}_{k}"] = round(v, 4) if isinstance(v, float) else v
        t8rows.append(row)
    _write_csv(out / "table8.csv", t8rows)
    with open(out / "table8.tex", "w") as f:
        f.write("\\begin{tabular}{lllrrrrrrr}\n\\hline\nArtifact & Mode & Stage & Time (s) & Min & Max & 95\\% CI & "
                "CPU (\\%) & RSS avg (MB) & RSS max (MB)\\\\\n\\hline\n")
        for r in t8rows:
            def pm(k, d=2):
                return f"{r[k + '_mean']:.{d}f} $\\pm$ {r[k + '_sd']:.{d}f}" if r.get(k + "_n") else "--"
            f.write(f"{esc(r['artifact'])} & {r['mode']}{'/' + r['transfer'] if r['transfer'] else ''} & {r['row']} & "
                    f"{pm('time_s', 1)} & {r['time_s_min']:.1f} & {r['time_s_max']:.1f} & "
                    f"[{r['time_s_ci_low']:.1f}, {r['time_s_ci_high']:.1f}] & {pm('cpu_avg_pct')} & "
                    f"{pm('rss_avg_mb')} & {pm('rss_max_mb')}\\\\\n")
        f.write("\\hline\n\\end{tabular}\n")

    # ---------------------------------------------------------------- transfer / sizes
    trows, zrows = [], []
    for r in recs:
        info = (r.get("result") or {}).get("info") or {}
        tm = (r.get("result") or {}).get("timings_ms") or {}
        tp, tr = info.get("transfer") or {}, info.get("transfer_result") or {}
        if tp or "download_image" in tm:
            trows.append({"artifact": r["artifact"], "mode": r["mode"], "transfer": r.get("transfer"),
                          "run_index": r["run_index"], "ccm_unique_chunks": tp.get("unique_chunks"),
                          "required_by_director": tp.get("required_by_director"), "downloaded_chunks": tr.get("downloaded_chunks"),
                          "downloaded_bytes": tr.get("downloaded_bytes"), "download_chunks_ms": tm.get("download_chunks"),
                          "download_image_ms": tm.get("download_image"), "ccm_download_ms": tm.get("ccm_download"),
                          "ccm_wire_bytes": info.get("ccm_wire_bytes")})
        zrows.append({"artifact": r["artifact"], "mode": r["mode"], "run_index": r["run_index"],
                      "trusted_store_bytes": info.get("trusted_store_bytes"), "ccm_bytes": info.get("ccm_bytes"),
                      "ccm_wire_bytes": info.get("ccm_wire_bytes"), "ccm_chunks": info.get("ccm_chunks"),
                      "chunk_history_bytes": info.get("chunk_history_size")})
    _write_csv(out / "transfer.csv", trows)
    _write_csv(out / "sizes.csv", zrows)
    print(f"[analyze] {len(recs)} runs -> {out}/: decisions, mode_matrix, stages, table8 (.csv/.tex), "
          f"static_substeps.csv, dynamic_substeps.csv, transfer.csv, sizes.csv")


def _write_csv(path: Path, rows):
    with open(path, "w", newline="") as f:
        if not rows:
            f.write("")
            return
        fields = list(dict.fromkeys(k for r in rows for k in r))
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    main()
