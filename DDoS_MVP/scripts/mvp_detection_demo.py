"""Offline MVP: test whether a server-visible attack signal fades with mimicry.

Run from anywhere with: python scripts/mvp_detection_demo.py
Use --probe-csv for a separate availability report from the legitimate probe log.
No HTTP requests are sent. The detector sees only the server's path and query string.
"""

import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
import math
from pathlib import Path
import re
from urllib.parse import parse_qs


ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CLIENT = ROOT / "data" / "client_sent.csv"
DEFAULT_SERVER = ROOT / "data" / "requests.csv"
DEFAULT_OUTPUT = ROOT / "results" / "mvp_detection_report.json"
DEFAULT_PROBE_OUTPUT = ROOT / "results" / "legitimate_availability.json"


def read_rows(path):
    with path.open(newline="", encoding="utf-8") as file:
        return list(csv.DictReader(file))


def key(row):
    run_id = row.get("run_id", "")
    request_id = row.get("request_id", "")
    return (run_id, request_id) if run_id and request_id else None


def condition(client_row):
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


def detector_alert(server_row):
    """One deliberately simple detector using only server-visible fields."""
    return server_row["path"] == "/search" and "heavy_load" in parse_qs(
        server_row["query_string"]
    ).get("q", [])


def wilson_95(alerts, count):
    z = 1.96
    proportion = alerts / count
    denominator = 1 + z * z / count
    center = (proportion + z * z / (2 * count)) / denominator
    margin = z * math.sqrt(
        proportion * (1 - proportion) / count + z * z / (4 * count * count)
    ) / denominator
    return [round(max(0, center - margin), 4), round(min(1, center + margin), 4)]


def analyze(client_path, server_path):
    client_rows = read_rows(client_path)
    server_rows = read_rows(server_path)
    client_by_key = defaultdict(list)
    server_by_key = defaultdict(list)
    for row in client_rows:
        if key(row):
            client_by_key[key(row)].append(row)
    for row in server_rows:
        if key(row):
            server_by_key[key(row)].append(row)

    shared_keys = client_by_key.keys() & server_by_key.keys()
    unique_keys = [
        item for item in shared_keys
        if len(client_by_key[item]) == len(server_by_key[item]) == 1
    ]
    counts = Counter()
    alerts = Counter()
    runs = defaultdict(set)
    inconsistent = 0
    for item in unique_keys:
        client_row = client_by_key[item][0]
        group = condition(client_row)
        if group is None:
            inconsistent += 1
            continue
        counts[group] += 1
        runs[group].add(item[0])
        alerts[group] += detector_alert(server_by_key[item][0])

    if not counts["legitimate"] or not any(
        name.startswith("attack_alpha_") and count for name, count in counts.items()
    ):
        raise ValueError("Need matched legitimate and attack requests with consistent labels")

    groups = {}
    for name in sorted(counts, key=lambda item: (item != "legitimate", item)):
        total = counts[name]
        flagged = alerts[name]
        groups[name] = {
            "requests": total,
            "runs": len(runs[name]),
            "alerts": flagged,
            "alert_rate": round(flagged / total, 4),
            "wilson_95": wilson_95(flagged, total),
        }

    return {
        "question": "Does a server-visible heavy-query detector lose recall as attack mimicry increases?",
        "detector": "alert if path=/search and query parameter q=heavy_load",
        "features_used": ["server.path", "server.query_string"],
        "client_labels_used_as_features": False,
        "source_sha256": {
            "client_sent.csv": hashlib.sha256(client_path.read_bytes()).hexdigest(),
            "requests.csv": hashlib.sha256(server_path.read_bytes()).hexdigest(),
        },
        "data_quality": {
            "client_rows": len(client_rows),
            "server_rows": len(server_rows),
            "matched_unique_pairs": len(unique_keys),
            "ambiguous_shared_keys_excluded": len(shared_keys) - len(unique_keys),
            "inconsistent_label_pairs_excluded": inconsistent,
            "client_only_keys": len(client_by_key.keys() - server_by_key.keys()),
            "server_only_keys": len(server_by_key.keys() - client_by_key.keys()),
            "server_rows_without_ids": sum(key(row) is None for row in server_rows),
        },
        "groups": groups,
    }


def analyze_availability(probe_path):
    """Measure probe outcomes even when requests never reach the server."""
    seen = set()
    runs = defaultdict(Counter)
    for row in read_rows(probe_path):
        request_key = key(row)
        if condition(row) != "legitimate" or not request_key or request_key in seen:
            raise ValueError("Probe CSV must contain only legitimate rows with unique run and request IDs")
        seen.add(request_key)

        outcome = runs[row["run_id"]]
        outcome["scheduled"] += 1
        if row["actual_start_time"]:
            outcome["attempted"] += 1
            if re.fullmatch(r"2[0-9]{2}", row["status_code"] or ""):
                outcome["succeeded"] += 1

    if not runs:
        raise ValueError("Probe CSV contains no requests")

    return {
        "probe_csv_sha256": hashlib.sha256(probe_path.read_bytes()).hexdigest(),
        "probe_runs": {
            run_id: {
                "scheduled": outcome["scheduled"],
                "attempted": outcome["attempted"],
                "succeeded": outcome["succeeded"],
                "failed": outcome["attempted"] - outcome["succeeded"],
                "not_sent": outcome["scheduled"] - outcome["attempted"],
                "availability": round(outcome["succeeded"] / outcome["attempted"], 4)
                if outcome["attempted"] else None,
            }
            for run_id, outcome in runs.items()
        },
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client-csv", type=Path, default=DEFAULT_CLIENT)
    parser.add_argument("--server-csv", type=Path, default=DEFAULT_SERVER)
    parser.add_argument("--probe-csv", type=Path, help="Report availability from a dedicated legitimate probe log")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    if args.probe_csv:
        output = args.output or DEFAULT_PROBE_OUTPUT
        report = analyze_availability(args.probe_csv)
        for run_id, outcome in report["probe_runs"].items():
            rate = "no attempts" if outcome["availability"] is None else f"{outcome['availability']:.1%}"
            print(f"{run_id}: {outcome['succeeded']}/{outcome['attempted']} successful attempts ({rate})")
    else:
        output = args.output or DEFAULT_OUTPUT
        report = analyze(args.client_csv, args.server_csv)
        for name, group in report["groups"].items():
            print(f"{name}: {group['alerts']}/{group['requests']} alerts ({group['alert_rate']:.1%})")
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Saved: {output.resolve()}")


if __name__ == "__main__":
    main()
