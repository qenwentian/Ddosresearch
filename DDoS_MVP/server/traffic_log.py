"""Bounded, shared request history and live behavioral detector for the traffic page."""

from collections import Counter
from contextlib import closing
from datetime import datetime, timezone
import hashlib
import math
from pathlib import Path
import sqlite3
import time

from flask import g, jsonify, render_template, request


LOG_ENDPOINTS = {"traffic_logs", "traffic_log_data", "traffic_log_clear"}
RETAINED_REQUESTS = 1000
DETECTOR_MIN_SAMPLES = 10
DETECTOR_ALL_RUNS_WINDOW = 200
MAX_SESSION_GAP_SEC = 30.0

BOT_UA_TOKENS = (
    "bot",
    "crawler",
    "spider",
    "automated",
    "headless",
    "python",
    "curl",
    "wget",
    "scrapy",
    "httpclient",
    "go-http-client",
)

TELEMETRY_COLUMNS = {
    "received_ts": "REAL",
    "target_hash": "TEXT",
    "ua_hash": "TEXT",
    "browser_marker": "INTEGER",
    "non_browser_ua": "INTEGER",
}


def is_non_browser_ua(user_agent):
    ua = (user_agent or "").strip()
    if not ua or "Mozilla/" not in ua:
        return True
    lowered = ua.lower()
    return any(token in lowered for token in BOT_UA_TOKENS)


def _short_hash(value):
    return hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()[:12]


def _shannon_entropy(counts):
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    entropy = -sum((count / total) * math.log2(count / total) for count in counts.values() if count > 0)
    return 0.0 if entropy == 0 else entropy


def analyze_behavioral_window(rows):
    telemetry = [row for row in rows if row["received_ts"] is not None]
    sample_size = len(telemetry)
    if sample_size == 0:
        return {
            "sample_size": 0,
            "min_samples": DETECTOR_MIN_SAMPLES,
            "score": None,
            "verdict": "Insufficient data",
            "signals": {
                "endpoint_entropy_bits": None,
                "top_endpoint_share": None,
                "inter_arrival_cv": None,
                "non_browser_ua_rate": None,
                "missing_marker_rate": None,
                "request_rate_rps": None,
            },
            "component_scores": {
                "endpoint_concentration": None,
                "timing_regularity": None,
                "user_agent": None,
                "browser_marker": None,
            },
            "reasons": [f"Collect at least {DETECTOR_MIN_SAMPLES} requests for behavioral scoring."],
        }

    target_counts = Counter(row["target_hash"] for row in telemetry)
    endpoint_entropy = _shannon_entropy(target_counts)
    top_share = max(target_counts.values()) / sample_size
    non_browser_rate = sum(1 for row in telemetry if row["non_browser_ua"]) / sample_size
    marker_rows = [row for row in telemetry if row["browser_marker"] is not None]
    missing_marker_rate = (
        sum(1 for row in marker_rows if not row["browser_marker"]) / len(marker_rows)
        if marker_rows
        else None
    )

    ordered = sorted(telemetry, key=lambda row: (row["received_ts"], row["id"]))
    deltas = []
    for prev, curr in zip(ordered, ordered[1:]):
        if prev["run_id"] and curr["run_id"] and prev["run_id"] != curr["run_id"]:
            continue
        gap = curr["received_ts"] - prev["received_ts"]
        if 0.0 <= gap <= MAX_SESSION_GAP_SEC:
            deltas.append(gap)

    inter_arrival_cv = None
    request_rate_rps = None
    if len(deltas) >= 3:
        mean_gap = sum(deltas) / len(deltas)
        if mean_gap > 0:
            variance = sum((gap - mean_gap) ** 2 for gap in deltas) / len(deltas)
            inter_arrival_cv = math.sqrt(variance) / mean_gap
            request_rate_rps = 1.0 / mean_gap
        else:
            inter_arrival_cv = 0.0

    entropy_deficit = max(0.0, min(1.0, (2.0 - endpoint_entropy) / 2.0))
    dominance_score = max(0.0, min(1.0, (top_share - 0.40) / 0.60))
    endpoint_score = max(entropy_deficit, dominance_score)
    timing_score = max(0.0, min(1.0, (0.85 - inter_arrival_cv) / 0.85)) if inter_arrival_cv is not None else None
    ua_score = non_browser_rate
    marker_score = missing_marker_rate

    weighted_components = [
        (0.30, endpoint_score),
        (0.25, timing_score),
        (0.25, ua_score),
        (0.20, marker_score),
    ]
    active = [(w, s) for w, s in weighted_components if s is not None]
    total_weight = sum(w for w, _ in active)
    raw_score = sum(w * s for w, s in active) / total_weight if total_weight > 0 else 0.0
    score = round(raw_score * 100, 1)

    reasons = []
    if sample_size < DETECTOR_MIN_SAMPLES:
        verdict = "Insufficient data"
        reasons.append(f"Need at least {DETECTOR_MIN_SAMPLES} requests ({sample_size} recorded so far).")
    else:
        if score >= 60.0:
            verdict = "Attack-like"
        elif score >= 25.0:
            verdict = "Suspicious"
        else:
            verdict = "Normal"

        if endpoint_score >= 0.25:
            reasons.append(
                f"Concentrated targets ({endpoint_entropy:.2f} bits entropy, {top_share * 100:.0f}% on top route)"
            )
        if timing_score is not None and timing_score >= 0.25:
            reasons.append(f"Regular request cadence (inter-arrival CV {inter_arrival_cv:.2f})")
        if ua_score >= 0.25:
            reasons.append(f"Automated or non-browser User-Agent ({ua_score * 100:.0f}% of requests)")
        if marker_score is not None and marker_score >= 0.25:
            reasons.append(f"Missing browser marker cookie ({marker_score * 100:.0f}% of requests)")
        if not reasons:
            reasons.append("Signals match multi-route browser traffic (no behavioral anomaly).")

    return {
        "sample_size": sample_size,
        "min_samples": DETECTOR_MIN_SAMPLES,
        "score": score,
        "verdict": verdict,
        "signals": {
            "endpoint_entropy_bits": round(endpoint_entropy, 3),
            "top_endpoint_share": round(top_share, 3),
            "inter_arrival_cv": round(inter_arrival_cv, 3) if inter_arrival_cv is not None else None,
            "non_browser_ua_rate": round(non_browser_rate, 3),
            "missing_marker_rate": round(missing_marker_rate, 3) if missing_marker_rate is not None else None,
            "request_rate_rps": round(request_rate_rps, 2) if request_rate_rps is not None else None,
        },
        "component_scores": {
            "endpoint_concentration": round(endpoint_score * 100, 1),
            "timing_regularity": round(timing_score * 100, 1) if timing_score is not None else None,
            "user_agent": round(ua_score * 100, 1),
            "browser_marker": round(marker_score * 100, 1) if marker_score is not None else None,
        },
        "reasons": reasons,
    }


def _ensure_schema(database):
    database.execute("""
        CREATE TABLE IF NOT EXISTS traffic (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            method TEXT NOT NULL,
            path TEXT NOT NULL,
            status INTEGER NOT NULL,
            response_ms REAL NOT NULL,
            run_id TEXT NOT NULL,
            request_id TEXT NOT NULL,
            received_ts REAL,
            target_hash TEXT,
            ua_hash TEXT,
            browser_marker INTEGER,
            non_browser_ua INTEGER
        )
    """)
    existing = {row[1] for row in database.execute("PRAGMA table_info(traffic)")}
    for column, col_type in TELEMETRY_COLUMNS.items():
        if column not in existing:
            database.execute(f"ALTER TABLE traffic ADD COLUMN {column} {col_type}")


def attach_traffic_log(app, log_path, on_clear=None):
    log_path = Path(log_path)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(log_path)) as database, database:
        database.execute("PRAGMA journal_mode=WAL")
        _ensure_schema(database)

    @app.before_request
    def start_traffic_timer():
        g.traffic_started = time.perf_counter()
        g.traffic_received_ts = time.time()

    @app.after_request
    def record_traffic(response):
        if request.endpoint in LOG_ENDPOINTS:
            response.headers["Cache-Control"] = "no-store"
            return response

        query_string = request.query_string.decode("utf-8", errors="replace")
        target_key = f"{request.path}?{query_string}" if query_string else request.path
        user_agent = request.headers.get("User-Agent", "")
        received_ts = getattr(g, "traffic_received_ts", time.time())
        started = getattr(g, "traffic_started", time.perf_counter())

        with closing(sqlite3.connect(log_path, timeout=5)) as database, database:
            database.execute("""
                INSERT INTO traffic (
                    timestamp, method, path, status, response_ms, run_id, request_id,
                    received_ts, target_hash, ua_hash, browser_marker, non_browser_ua
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
                request.method,
                request.path[:256],
                response.status_code,
                round((time.perf_counter() - started) * 1000, 3),
                request.headers.get("X-Run-ID", "")[:128],
                request.headers.get("X-Request-ID", "")[:128],
                received_ts,
                _short_hash(target_key),
                _short_hash(user_agent),
                1 if request.cookies.get("lab_browser_marker") == "1" else 0,
                1 if is_non_browser_ua(user_agent) else 0,
            ))
            database.execute("""
                DELETE FROM traffic WHERE id <= (
                    SELECT id FROM traffic ORDER BY id DESC LIMIT 1 OFFSET ?
                )
            """, (RETAINED_REQUESTS,))
        return response

    @app.get("/logs", endpoint="traffic_logs")
    def traffic_logs():
        return render_template("logs.html")

    @app.get("/logs/data", endpoint="traffic_log_data")
    def traffic_log_data():
        run_id = request.args.get("run_id", "")[:128]
        analysis_limit = RETAINED_REQUESTS if run_id else DETECTOR_ALL_RUNS_WINDOW
        with closing(sqlite3.connect(log_path, timeout=5)) as database, database:
            database.row_factory = sqlite3.Row
            database.execute("BEGIN")
            total = database.execute("SELECT COALESCE(MAX(id), 0) FROM traffic").fetchone()[0]
            matching = database.execute(
                "SELECT COUNT(*) FROM traffic WHERE ? = '' OR run_id = ?", (run_id, run_id)
            ).fetchone()[0]
            rows = database.execute("""
                SELECT id, timestamp, method, path, status, response_ms, run_id, request_id
                FROM traffic WHERE ? = '' OR run_id = ?
                ORDER BY id DESC LIMIT 100
            """, (run_id, run_id)).fetchall()
            telemetry_rows = database.execute("""
                SELECT id, run_id, received_ts, target_hash, ua_hash, browser_marker, non_browser_ua
                FROM traffic WHERE ? = '' OR run_id = ?
                ORDER BY id DESC LIMIT ?
            """, (run_id, run_id, analysis_limit)).fetchall()
        return jsonify(
            total_received=total,
            retention_limit=RETAINED_REQUESTS,
            matching_retained=matching,
            run_id=run_id,
            detector=analyze_behavioral_window(telemetry_rows),
            requests=[dict(row) for row in rows],
        )

    @app.post("/logs/clear", endpoint="traffic_log_clear")
    def traffic_log_clear():
        with closing(sqlite3.connect(log_path, timeout=5)) as database, database:
            database.execute("DELETE FROM traffic")
            has_seq = database.execute(
                "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'sqlite_sequence'"
            ).fetchone()
            if has_seq:
                database.execute("DELETE FROM sqlite_sequence WHERE name = 'traffic'")
        if on_clear is not None:
            on_clear()
        return jsonify(status="cleared", total_received=0, matching_retained=0)
