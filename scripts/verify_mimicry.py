"""Verify mimicry similarity against legitimate traffic and compare server-side detectors.

Run from anywhere with: python scripts/verify_mimicry.py
Uses only server-visible features for detection and client ground-truth labels only for grouping.
"""

import argparse
from collections import Counter, defaultdict
import csv
from datetime import datetime
import hashlib
import json
import math
from pathlib import Path
import sys
from urllib.parse import parse_qs

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from server.traffic_log import analyze_behavioral_window, is_non_browser_ua


DEFAULT_CLIENT = ROOT / "data" / "client_sent.csv"
DEFAULT_SERVER = ROOT / "data" / "requests.csv"
DEFAULT_OUTPUT = ROOT / "results" / "mimicry_verification_report.json"


def read_rows(path):
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def row_key(row):
    run_id = row.get("run_id", "")
    request_id = row.get("request_id", "")
    return (run_id, request_id) if run_id and request_id else None


def condition_label(client_row):
    mode = client_row.get("mode")
    label = client_row.get("ground_truth")
    try:
        alpha = float(client_row.get("alpha", ""))
    except (TypeError, ValueError):
        return None
    if not math.isfinite(alpha) or not 0 <= alpha <= 1:
        return None
    if mode == "legitimate" and label == "legitimate":
        return "legitimate"
    if mode == "attack" and label == f"attack_alpha_{alpha:.2f}":
        return label
    return None


def shannon_entropy(counts):
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    entropy = -sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0)
    return 0.0 if entropy == 0 else entropy


def js_divergence(counts_p, counts_q):
    total_p = sum(counts_p.values())
    total_q = sum(counts_q.values())
    if total_p <= 0 or total_q <= 0:
        return None
    keys = counts_p.keys() | counts_q.keys()
    divergence = 0.0
    for key in keys:
        p = counts_p.get(key, 0) / total_p
        q = counts_q.get(key, 0) / total_q
        m = 0.5 * (p + q)
        if p > 0:
            divergence += 0.5 * p * math.log2(p / m)
        if q > 0:
            divergence += 0.5 * q * math.log2(q / m)
    return max(0.0, min(1.0, divergence))


def ks_statistic(sample_a, sample_b):
    if not sample_a or not sample_b:
        return None
    a = sorted(sample_a)
    b = sorted(sample_b)
    n_a, n_b = len(a), len(b)
    i = j = 0
    max_diff = 0.0
    while i < n_a and j < n_b:
        val = a[i] if a[i] <= b[j] else b[j]
        while i < n_a and a[i] == val:
            i += 1
        while j < n_b and b[j] == val:
            j += 1
        diff = abs(i / n_a - j / n_b)
        if diff > max_diff:
            max_diff = diff
    return max_diff


def coefficient_of_variation(values):
    if len(values) < 2:
        return None
    mean = sum(values) / len(values)
    if mean <= 0:
        return 0.0
    variance = sum((v - mean) ** 2 for v in values) / len(values)
    return math.sqrt(variance) / mean


def parse_optional_bool(value):
    text = str(value).strip().lower()
    if text == "true":
        return True
    if text == "false":
        return False
    return None


def parse_positive_float(value):
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return None
    return parsed if math.isfinite(parsed) and parsed > 0 else None


def server_target(server_row):
    path = server_row.get("path", "")
    query = server_row.get("query_string", "")
    return f"{path}?{query}" if query else path


def naive_heavy_query_alert(server_row):
    return server_row.get("path") == "/search" and "heavy_load" in parse_qs(
        server_row.get("query_string", "")
    ).get("q", [])


def per_request_behavioral_alert(server_row):
    marker = parse_optional_bool(server_row.get("browser_marker", ""))
    return is_non_browser_ua(server_row.get("user_agent", "")) or (marker is False)


def build_telemetry_row(idx, server_row):
    ts_str = server_row.get("timestamp", "")
    try:
        received_ts = datetime.fromisoformat(ts_str).timestamp()
    except ValueError:
        received_ts = None
    target = server_target(server_row)
    ua = server_row.get("user_agent", "")
    marker = parse_optional_bool(server_row.get("browser_marker", ""))
    return {
        "id": idx,
        "run_id": server_row.get("run_id", ""),
        "received_ts": received_ts,
        "target_hash": hashlib.sha256(target.encode("utf-8", errors="replace")).hexdigest()[:12],
        "ua_hash": hashlib.sha256(ua.encode("utf-8", errors="replace")).hexdigest()[:12],
        "browser_marker": None if marker is None else (1 if marker else 0),
        "non_browser_ua": 1 if is_non_browser_ua(ua) else 0,
    }


def normalize_intervals(values):
    if not values:
        return []
    mean = sum(values) / len(values)
    if mean <= 0:
        return []
    return [v / mean for v in values]


def analyze(client_path, server_path):
    client_rows = read_rows(client_path)
    server_rows = read_rows(server_path)
    client_by_key = defaultdict(list)
    server_by_key = defaultdict(list)
    for row in client_rows:
        if row_key(row):
            client_by_key[row_key(row)].append(row)
    for row in server_rows:
        if row_key(row):
            server_by_key[row_key(row)].append(row)

    shared_keys = client_by_key.keys() & server_by_key.keys()
    unique_keys = [
        k for k in shared_keys if len(client_by_key[k]) == len(server_by_key[k]) == 1
    ]

    grouped_pairs = defaultdict(list)
    inconsistent = 0
    for k in unique_keys:
        c_row = client_by_key[k][0]
        group = condition_label(c_row)
        if group is None:
            inconsistent += 1
            continue
        grouped_pairs[group].append((c_row, server_by_key[k][0]))

    if "legitimate" not in grouped_pairs:
        raise ValueError("Need matched 'legitimate' rows to compute mimicry similarity baseline")

    baseline_targets = Counter(server_target(s) for _, s in grouped_pairs["legitimate"])
    baseline_uas = Counter(s.get("user_agent", "") for _, s in grouped_pairs["legitimate"])
    baseline_intervals = normalize_intervals([
        iv
        for c, _ in grouped_pairs["legitimate"]
        for iv in (parse_positive_float(c.get("scheduled_interval_ms") or c.get("inter_arrival_ms")),)
        if iv is not None
    ])

    conditions = {}
    for name in sorted(grouped_pairs, key=lambda item: (item != "legitimate", item)):
        pairs = grouped_pairs[name]
        targets = Counter(server_target(s) for _, s in pairs)
        uas = Counter(s.get("user_agent", "") for _, s in pairs)
        raw_intervals = [
            iv
            for c, _ in pairs
            for iv in (parse_positive_float(c.get("scheduled_interval_ms") or c.get("inter_arrival_ms")),)
            if iv is not None
        ]
        norm_intervals = normalize_intervals(raw_intervals)

        marker_values = [parse_optional_bool(s.get("browser_marker", "")) for _, s in pairs]
        recorded_markers = [m for m in marker_values if m is not None]
        marker_rate = (
            sum(1 for m in recorded_markers if m) / len(recorded_markers)
            if recorded_markers
            else None
        )
        naive_alerts = sum(1 for _, s in pairs if naive_heavy_query_alert(s))
        req_behavioral_alerts = sum(1 for _, s in pairs if per_request_behavioral_alert(s))

        runs_map = defaultdict(list)
        for c, s in pairs:
            runs_map[s["run_id"]].append(s)

        run_results = {}
        eligible_runs = []
        for run_id, s_rows in sorted(runs_map.items()):
            telemetry = [build_telemetry_row(idx, s) for idx, s in enumerate(s_rows, 1)]
            result = analyze_behavioral_window(telemetry)
            run_results[run_id] = {
                "requests": len(s_rows),
                "score": result["score"],
                "verdict": result["verdict"],
                "signals": result["signals"],
            }
            if result["verdict"] != "Insufficient data":
                eligible_runs.append(result)

        mean_run_score = (
            round(sum(r["score"] for r in eligible_runs) / len(eligible_runs), 1)
            if eligible_runs
            else None
        )
        suspicious_or_attack_runs = sum(
            1 for r in eligible_runs if r["verdict"] in ("Suspicious", "Attack-like")
        )
        attack_like_runs = sum(1 for r in eligible_runs if r["verdict"] == "Attack-like")

        cv = coefficient_of_variation(raw_intervals)
        ep_jsd = js_divergence(targets, baseline_targets)
        ua_jsd = js_divergence(uas, baseline_uas)
        t_ks = ks_statistic(norm_intervals, baseline_intervals)

        conditions[name] = {
            "requests": len(pairs),
            "runs": len(runs_map),
            "eligible_runs": len(eligible_runs),
            "similarity_to_legitimate": {
                "path_entropy_bits": round(shannon_entropy(targets), 3),
                "endpoint_jsd": round(ep_jsd, 4) if ep_jsd is not None else None,
                "ua_jsd": round(ua_jsd, 4) if ua_jsd is not None else None,
                "timing_cv": round(cv, 3) if cv is not None else None,
                "timing_ks": round(t_ks, 4) if t_ks is not None else None,
                "browser_marker_rate": round(marker_rate, 4) if marker_rate is not None else None,
            },
            "detectors": {
                "naive_heavy_query_alert_rate": round(naive_alerts / len(pairs), 4),
                "per_request_behavioral_alert_rate": round(req_behavioral_alerts / len(pairs), 4),
                "run_behavioral_mean_score": mean_run_score,
                "run_suspicious_or_attack": f"{suspicious_or_attack_runs}/{len(eligible_runs)}",
                "run_attack_like": f"{attack_like_runs}/{len(eligible_runs)}",
            },
            "run_breakdown": run_results,
        }

    return {
        "client_csv": str(client_path),
        "server_csv": str(server_path),
        "data_quality": {
            "matched_unique_pairs": len(unique_keys),
            "inconsistent_label_pairs_excluded": inconsistent,
        },
        "conditions": conditions,
    }


def _fmt(value, digits=3, pct=False):
    if value is None:
        return "—"
    if pct:
        return f"{value * 100:.1f}%"
    return f"{value:.{digits}f}"


def print_tables(report):
    print("\n=== 1. Mimicry Similarity vs. Legitimate Baseline (0 = identical) ===")
    print(f"{'Condition':<18} {'Reqs':>5} {'Entropy':>8} {'Path JSD':>9} {'UA JSD':>8} {'Time CV':>8} {'Time KS':>8} {'Marker':>8}")
    print("-" * 78)
    for name, data in report["conditions"].items():
        sim = data["similarity_to_legitimate"]
        print(
            f"{name:<18} {data['requests']:>5} "
            f"{_fmt(sim['path_entropy_bits'], 2):>8} "
            f"{_fmt(sim['endpoint_jsd'], 3):>9} "
            f"{_fmt(sim['ua_jsd'], 3):>8} "
            f"{_fmt(sim['timing_cv'], 2):>8} "
            f"{_fmt(sim['timing_ks'], 3):>8} "
            f"{_fmt(sim['browser_marker_rate'], pct=True):>8}"
        )

    print("\n=== 2. Server-Side Detector Degradation Across Alpha ===")
    print(f"{'Condition':<18} {'Runs':>4} {'Naive Rule':>11} {'Req Behav.':>11} {'Site Score':>11} {'Flagged Runs':>13}")
    print("-" * 74)
    for name, data in report["conditions"].items():
        det = data["detectors"]
        score_str = "—" if det["run_behavioral_mean_score"] is None else f"{det['run_behavioral_mean_score']:.1f}/100"
        print(
            f"{name:<18} {data['runs']:>4} "
            f"{_fmt(det['naive_heavy_query_alert_rate'], pct=True):>11} "
            f"{_fmt(det['per_request_behavioral_alert_rate'], pct=True):>11} "
            f"{score_str:>11} "
            f"{det['run_suspicious_or_attack']:>13}"
        )
    print()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client-csv", type=Path, default=DEFAULT_CLIENT)
    parser.add_argument("--server-csv", type=Path, default=DEFAULT_SERVER)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    report = analyze(args.client_csv, args.server_csv)
    print_tables(report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Saved: {args.output.resolve()}")


if __name__ == "__main__":
    main()
