#!/usr/bin/env python3
"""Paired non-parametric statistical analysis across the 20-run benchmark dataset.

Computes for FN-DSA-Precomputed-512 vs FN-DSA-512 across all N sweep runs:
  - Median and IQR (Q1, Q3) for both profiles
  - Paired Wilcoxon signed-rank test (W, z, two-tailed p, Holm-Bonferroni adjusted p)
  - Matched-pairs rank-biserial correlation r = (W+ - W-) / (W+ + W-)
  - Hodges-Lehmann median paired difference (dynamic - precomputed) + 95% bootstrap CI
  - Win / tie / loss counts across runs
  - Little's Law steady-state throughput cross-check for stress VU levels
"""

from __future__ import annotations

import argparse
import json
import math
import random
import statistics as st
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import generate_multirun_figures as gmf  # noqa: E402

ROOT = Path(__file__).resolve().parents[1]
PRECOMP = "FN-DSA-Precomputed-512"
DYNAMIC = "FN-DSA-512"
BOOTSTRAP_SAMPLES = 5000
BOOTSTRAP_SEED = 20260719


def wilcoxon_paired(target: list[float], baseline: list[float], higher_is_better: bool = False) -> dict:
    """Paired Wilcoxon signed-rank test on positive improvement diffs.

    diff_i > 0 means target outperforms baseline.
    """
    diffs = [
        (t - b) if higher_is_better else (b - t)
        for t, b in zip(target, baseline)
    ]
    wins = sum(1 for d in diffs if d > 0)
    ties = sum(1 for d in diffs if d == 0)
    losses = sum(1 for d in diffs if d < 0)

    nonzero = [d for d in diffs if d != 0]
    n_nz = len(nonzero)
    if n_nz == 0:
        return {
            "n_runs": len(diffs),
            "n_nonzero": 0,
            "wins": wins,
            "ties": ties,
            "losses": losses,
            "w_plus": 0.0,
            "w_minus": 0.0,
            "w_stat": 0.0,
            "p_value": 1.0,
            "rank_biserial_r": 0.0,
            "hodges_lehmann_diff": 0.0,
            "boot_ci95_low": 0.0,
            "boot_ci95_high": 0.0,
        }

    abs_pairs = sorted((abs(d), 1 if d > 0 else -1) for d in nonzero)
    ranks: list[tuple[float, int]] = []
    tie_counts: list[int] = []
    i = 0
    while i < n_nz:
        j = i + 1
        while j < n_nz and abs_pairs[j][0] == abs_pairs[i][0]:
            j += 1
        avg_rank = (i + 1 + j) / 2.0
        tie_counts.append(j - i)
        for k in range(i, j):
            ranks.append((avg_rank, abs_pairs[k][1]))
        i = j

    w_plus = sum(r for r, sign in ranks if sign > 0)
    w_minus = sum(r for r, sign in ranks if sign < 0)
    w_stat = min(w_plus, w_minus)
    total_rank_sum = w_plus + w_minus
    rank_biserial_r = (w_plus - w_minus) / total_rank_sum if total_rank_sum > 0 else 0.0

    # Normal approximation with continuity and tie corrections
    mean_w = n_nz * (n_nz + 1) / 4.0
    tie_adj = sum(t**3 - t for t in tie_counts) / 2.0
    var_w = (n_nz * (n_nz + 1) * (2 * n_nz + 1) - tie_adj) / 24.0
    if var_w > 0:
        z = (w_stat - mean_w + 0.5) / math.sqrt(var_w)
        p_val = math.erfc(abs(z) / math.sqrt(2.0))
    else:
        p_val = 1.0

    # Hodges-Lehmann estimator: median of Walsh averages (d_i + d_j) / 2 for i <= j
    walsh = [
        0.5 * (diffs[a] + diffs[b])
        for a in range(len(diffs))
        for b in range(a, len(diffs))
    ]
    hl_diff = st.median(walsh)

    # Deterministic percentile bootstrap 95% CI for median paired difference
    rng = random.Random(BOOTSTRAP_SEED)
    n = len(diffs)
    boot_medians = sorted(
        st.median([diffs[rng.randrange(n)] for _ in range(n)])
        for _ in range(BOOTSTRAP_SAMPLES)
    )
    ci_low = boot_medians[int(0.025 * BOOTSTRAP_SAMPLES)]
    ci_high = boot_medians[int(0.975 * BOOTSTRAP_SAMPLES)]

    return {
        "n_runs": n,
        "n_nonzero": n_nz,
        "wins": wins,
        "ties": ties,
        "losses": losses,
        "w_plus": round(w_plus, 4),
        "w_minus": round(w_minus, 4),
        "w_stat": round(w_stat, 4),
        "p_value": p_val,
        "rank_biserial_r": round(rank_biserial_r, 4),
        "hodges_lehmann_diff": round(hl_diff, 6),
        "boot_ci95_low": round(ci_low, 6),
        "boot_ci95_high": round(ci_high, 6),
    }


def holm_bonferroni(p_values: list[float]) -> list[float]:
    m = len(p_values)
    indexed = sorted(enumerate(p_values), key=lambda pair: pair[1])
    adjusted = [0.0] * m
    running_max = 0.0
    for rank, (orig_idx, p) in enumerate(indexed):
        val = min(1.0, p * (m - rank))
        running_max = max(running_max, val)
        adjusted[orig_idx] = running_max
    return adjusted


def analyze(runs: list[dict]) -> dict:
    specs = [
        ("isolated", None, "pure_avg", False, "Pure signing avg (ms)"),
        ("isolated", None, "pure_p95", False, "Pure signing p95 (ms)"),
        ("isolated", None, "access_avg", False, "Isolated access JWT avg (ms)"),
        ("isolated", None, "access_p95", False, "Isolated access JWT p95 (ms)"),
        ("isolated", None, "refresh_avg", False, "Isolated refresh JWT avg (ms)"),
        ("isolated", None, "refresh_p95", False, "Isolated refresh JWT p95 (ms)"),
        ("isolated", None, "cpu_per_tok", False, "Isolated CPU per token (ms)"),
        ("stress", 10, "access_avg", False, "Stress 10VU access token_gen avg (ms)"),
        ("stress", 30, "access_avg", False, "Stress 30VU access token_gen avg (ms)"),
        ("stress", 50, "access_avg", False, "Stress 50VU access token_gen avg (ms)"),
        ("secondary", 10, "login_avg", False, "Stress 10VU login E2E avg (ms)"),
        ("secondary", 30, "login_avg", False, "Stress 30VU login E2E avg (ms)"),
        ("secondary", 50, "login_avg", False, "Stress 50VU login E2E avg (ms)"),
        ("secondary", 50, "rps", True, "Stress 50VU throughput (iter/s)"),
    ]

    rows = []
    for table, vu, metric, hib, label in specs:
        if table == "isolated":
            p_vals = [r["isolated"][PRECOMP][metric] for r in runs]
            d_vals = [r["isolated"][DYNAMIC][metric] for r in runs]
        else:
            p_vals = [r[table][PRECOMP][vu][metric] for r in runs]
            d_vals = [r[table][DYNAMIC][vu][metric] for r in runs]

        p_q1, p_med, p_q3 = gmf.quartiles(p_vals)
        d_q1, d_med, d_q3 = gmf.quartiles(d_vals)
        delta_pct = (
            ((p_med - d_med) / d_med * 100.0)
            if hib
            else ((d_med - p_med) / d_med * 100.0)
        ) if d_med != 0 else 0.0

        w = wilcoxon_paired(p_vals, d_vals, higher_is_better=hib)
        rows.append({
            "label": label,
            "scope": table,
            "vus": vu,
            "metric": metric,
            "precomp_median": round(p_med, 4),
            "precomp_iqr": [round(p_q1, 4), round(p_q3, 4)],
            "dynamic_median": round(d_med, 4),
            "dynamic_iqr": [round(d_q1, 4), round(d_q3, 4)],
            "median_improvement_pct": round(delta_pct, 2),
            **w,
        })

    adj = holm_bonferroni([r["p_value"] for r in rows])
    for row, p_adj in zip(rows, adj):
        row["p_value_holm"] = p_adj

    # Little's Law throughput verification across VU levels (flags gracefulStop inflation)
    littles_law = []
    for vu in (10, 30, 50):
        for alg in gmf.ALGS:
            login = st.median(r["secondary"][alg][vu]["login_avg"] for r in runs)
            refr = st.median(r["secondary"][alg][vu]["refresh_avg"] for r in runs)
            e2e = st.median(r["secondary"][alg][vu]["e2e_avg"] for r in runs)
            reported_iter_s = st.median(r["secondary"][alg][vu]["rps"] for r in runs)
            cycle_s = (login + refr + e2e + 50.0) / 1000.0
            steady_iter_s = vu / cycle_s
            inflation_pct = (reported_iter_s - steady_iter_s) / steady_iter_s * 100.0
            littles_law.append({
                "vus": vu,
                "algorithm": alg,
                "reported_iter_per_s": round(reported_iter_s, 3),
                "littles_law_steady_iter_per_s": round(steady_iter_s, 3),
                "graceful_stop_inflation_pct": round(inflation_pct, 2),
                "approx_http_rps_3x": round(steady_iter_s * 3.0, 2),
            })

    return {
        "runs": len(runs),
        "target": PRECOMP,
        "baseline": DYNAMIC,
        "note": (
            "Paired Wilcoxon signed-rank tests across all sweep runs with Holm-Bonferroni "
            "family-wise error adjustment. Stress refresh_avg is excluded from precomputed vs "
            "dynamic inference for historical 20-run sweeps because auth_service.RefreshToken "
            "silently fell back to dynamic FN-DSA-512 when both profiles shared one auth container."
        ),
        "comparisons": rows,
        "stress_littles_law_audit": littles_law,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, help="Optional JSON output path.")
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    args = parser.parse_args()

    runs = gmf.load_runs()
    if not runs:
        raise SystemExit("no usable result*.txt reports found")
    report = analyze(runs)

    if args.out:
        args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    if args.format == "json":
        print(json.dumps(report, indent=2))
        return 0

    print(f"# 20-Run Paired Statistical Analysis ({PRECOMP} vs {DYNAMIC}, N={report['runs']})\n")
    print("| Metric | Precomp med (IQR) | Dynamic med (IQR) | Delta | W/T/L | Wilcoxon p | Holm p | Rank-biserial r | HL diff [95% Boot CI] |")
    print("| --- | --- | --- | ---: | --- | ---: | ---: | ---: | --- |")
    for r in report["comparisons"]:
        print(
            f"| {r['label']} "
            f"| {r['precomp_median']} ({r['precomp_iqr'][0]}–{r['precomp_iqr'][1]}) "
            f"| {r['dynamic_median']} ({r['dynamic_iqr'][0]}–{r['dynamic_iqr'][1]}) "
            f"| {r['median_improvement_pct']:+.2f}% "
            f"| {r['wins']}/{r['ties']}/{r['losses']} "
            f"| {r['p_value']:.3e} "
            f"| {r['p_value_holm']:.3e} "
            f"| {r['rank_biserial_r']:+.3f} "
            f"| {r['hodges_lehmann_diff']:+.4f} [{r['boot_ci95_low']:+.4f}, {r['boot_ci95_high']:+.4f}] |"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
