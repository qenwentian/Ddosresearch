"""Inline active Proposed Detector (statistical anomaly threshold + surgical mitigation)."""

from collections import Counter
from contextlib import closing
import json
import math
from pathlib import Path
import sqlite3
import time

from flask import jsonify, request

if __package__:
    from .traffic_log import is_non_browser_ua
else:
    from traffic_log import is_non_browser_ua

DETECTOR_ENDPOINTS = {
    "detector_status",
    "detector_mode",
    "detector_calibrate",
    "detector_reset",
}

FEATURE_NAMES = (
    "request_rate",
    "mean_iat",
    "source_diversity",
    "mean_request_size",
    "session_behavior",
    "resource_access_ent",
)

# Default baseline calibrated to traffic_generator.py legitimate traffic (recalibratable via POST /detector/calibrate)
DEFAULT_BASELINE = {
    "mu": {
        "request_rate": 10.0,
        "mean_iat": 0.10,
        "source_diversity": 3.5,
        "mean_request_size": 260.0,
        "session_behavior": 2.5,
        "resource_access_ent": 2.35,
    },
    "sigma": {
        "request_rate": 4.0,
        "mean_iat": 0.05,
        "source_diversity": 0.6,
        "mean_request_size": 80.0,
        "session_behavior": 1.5,
        "resource_access_ent": 0.45,
    },
    "src_rate_mu": 0.8,
    "src_rate_sigma": 0.6,
}


def _shannon_entropy(counts: Counter) -> float:
    total = sum(counts.values())
    if total <= 0:
        return 0.0
    val = -sum((c / total) * math.log2(c / total) for c in counts.values() if c > 0)
    return 0.0 if val == 0 else val


def _init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with closing(sqlite3.connect(db_path, timeout=5)) as db, db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("""
            CREATE TABLE IF NOT EXISTS detector_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                source_id TEXT NOT NULL,
                session_id TEXT NOT NULL,
                target TEXT NOT NULL,
                req_size INTEGER NOT NULL,
                non_browser_ua INTEGER NOT NULL,
                browser_marker INTEGER NOT NULL
            )
        """)
        db.execute("""
            CREATE TABLE IF NOT EXISTS detector_config (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL
            )
        """)
        defaults = {
            "mode": "off",  # "off" | "proposed" | "perfect"
            "window_sec": "5.0",
            "z_threshold": "2.2",
            "source_z_threshold": "1.8",
            "min_events": "10",
            "baseline": json.dumps(DEFAULT_BASELINE),
        }
        for k, v in defaults.items():
            db.execute(
                "INSERT OR IGNORE INTO detector_config (key, value) VALUES (?, ?)",
                (k, v),
            )


def _get_config(db: sqlite3.Connection) -> dict:
    rows = dict(db.execute("SELECT key, value FROM detector_config").fetchall())
    return {
        "mode": rows.get("mode", "off"),
        "window_sec": float(rows.get("window_sec", "5.0")),
        "z_threshold": float(rows.get("z_threshold", "2.2")),
        "source_z_threshold": float(rows.get("source_z_threshold", "1.8")),
        "min_events": int(rows.get("min_events", "10")),
        "baseline": json.loads(rows.get("baseline", json.dumps(DEFAULT_BASELINE))),
    }


def _extract_features(events: list[tuple], window_sec: float) -> dict[str, float]:
    n = len(events)
    if n == 0:
        return {f: 0.0 for f in FEATURE_NAMES}

    timestamps = [e[0] for e in events]
    sources = Counter(e[1] for e in events)
    sessions = Counter(e[2] for e in events)
    targets = Counter(e[3] for e in events)
    sizes = [e[4] for e in events]

    span = max(timestamps[-1] - timestamps[0], 1e-3)
    request_rate = n / max(span, min(window_sec, span))
    mean_iat = (
        sum(timestamps[i] - timestamps[i - 1] for i in range(1, n)) / (n - 1)
        if n > 1
        else window_sec
    )
    return {
        "request_rate": request_rate,
        "mean_iat": mean_iat,
        "source_diversity": _shannon_entropy(sources),
        "mean_request_size": sum(sizes) / n,
        "session_behavior": n / max(len(sessions), 1),
        "resource_access_ent": _shannon_entropy(targets),
    }


def _client_source_id() -> str:
    # Emulated source ID (Section 1.4) falls back to real proxy/client IP
    return (
        request.headers.get("X-Source-ID")
        or request.headers.get("CF-Connecting-IP")
        or request.remote_addr
        or "unknown"
    )[:64]


def attach_detector(app, db_path, exempt_endpoints=None):
    db_path = Path(db_path)
    exempt = set(exempt_endpoints or ()) | DETECTOR_ENDPOINTS | {"health", "set_browser_marker"}
    _init_db(db_path)

    @app.before_request
    def enforce_detector():
        if request.endpoint in exempt:
            return None

        now = time.time()
        source_id = _client_source_id()
        session_id = (request.headers.get("X-Session-ID") or source_id)[:64]
        qs = request.query_string.decode("utf-8", errors="replace")
        target = f"{request.path}?{qs}" if qs else request.path
        ua = request.headers.get("User-Agent", "")
        req_size = len(target.encode("utf-8")) + sum(
            len(k) + len(v) for k, v in request.headers.items()
        )
        non_browser = 1 if is_non_browser_ua(ua) else 0
        has_marker = 1 if request.cookies.get("lab_browser_marker") == "1" else 0

        with closing(sqlite3.connect(db_path, timeout=5)) as db, db:
            cfg = _get_config(db)
            mode = cfg["mode"]
            window_sec = cfg["window_sec"]

            db.execute(
                """
                INSERT INTO detector_events
                    (ts, source_id, session_id, target, req_size, non_browser_ua, browser_marker)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (now, source_id, session_id, target[:256], req_size, non_browser, has_marker),
            )
            cutoff = now - max(window_sec * 4, 60.0)
            db.execute("DELETE FROM detector_events WHERE ts < ?", (cutoff,))

            if mode == "off":
                request.environ["detector_meta"] = ("off", "allow", 0.0)
                return None

            # Upper-bound oracle (Figure 2.1 Perfect Detection) — NEVER read by "proposed" mode
            if mode == "perfect":
                gt = request.headers.get("X-Ground-Truth", "")
                if gt.startswith("attack"):
                    request.environ["detector_meta"] = ("perfect", "block", 1.0)
                    resp = jsonify({"error": "mitigated", "mode": "perfect"})
                    resp.status_code = 429
                    return resp
                request.environ["detector_meta"] = ("perfect", "allow", 0.0)
                return None

            events = db.execute(
                """
                SELECT ts, source_id, session_id, target, req_size, non_browser_ua, browser_marker
                FROM detector_events WHERE ts >= ? ORDER BY ts ASC
                """,
                (now - window_sec,),
            ).fetchall()

        if len(events) < cfg["min_events"]:
            request.environ["detector_meta"] = ("proposed", "allow", 0.0)
            return None

        base = cfg["baseline"]
        feats = _extract_features(events, window_sec)
        z_scores = [
            abs(feats[f] - base["mu"][f]) / max(base["sigma"][f], 1e-4)
            for f in FEATURE_NAMES
        ]
        rms_z = math.sqrt(sum(z * z for z in z_scores) / len(FEATURE_NAMES))
        window_alarm = rms_z >= cfg["z_threshold"]

        # Surgical per-source & request-signal check so legitimate flash-crowd clients keep 200 OK
        src_events = [e for e in events if e[1] == source_id]
        src_rate = len(src_events) / window_sec
        src_z = (src_rate - base["src_rate_mu"]) / max(base["src_rate_sigma"], 0.1)

        # Combine window anomaly with per-source rate / missing-browser signals
        source_suspicious = (
            src_z >= cfg["source_z_threshold"]
            or non_browser == 1
            or has_marker == 0
        )
        blocked = window_alarm and source_suspicious

        action = "block" if blocked else "allow"
        request.environ["detector_meta"] = ("proposed", action, round(rms_z, 4))

        if blocked:
            resp = jsonify({
                "error": "mitigated",
                "mode": "proposed",
                "anomaly_score": round(rms_z, 4),
            })
            resp.status_code = 429
            return resp
        return None

    @app.after_request
    def attach_detector_headers(response):
        meta = request.environ.get("detector_meta")
        if meta:
            mode, action, score = meta
            response.headers["X-Detector-Mode"] = str(mode)
            response.headers["X-Detector-Action"] = str(action)
            response.headers["X-Detector-Score"] = str(score)
        return response

    @app.get("/detector/status", endpoint="detector_status")
    def detector_status():
        with closing(sqlite3.connect(db_path, timeout=5)) as db:
            return jsonify(_get_config(db))

    @app.post("/detector/mode", endpoint="detector_mode")
    def detector_mode():
        payload = request.get_json(silent=True) or {}
        mode = payload.get("mode", request.args.get("mode", ""))
        if mode not in ("off", "proposed", "perfect"):
            return jsonify({"error": "mode must be off, proposed, or perfect"}), 400
        with closing(sqlite3.connect(db_path, timeout=5)) as db, db:
            db.execute(
                "INSERT OR REPLACE INTO detector_config (key, value) VALUES ('mode', ?)",
                (mode,),
            )
            for num_key in ("window_sec", "z_threshold", "source_z_threshold", "min_events"):
                if num_key in payload:
                    db.execute(
                        "INSERT OR REPLACE INTO detector_config (key, value) VALUES (?, ?)",
                        (num_key, str(payload[num_key])),
                    )
        return jsonify({"status": "ok", "mode": mode})

    @app.post("/detector/calibrate", endpoint="detector_calibrate")
    def detector_calibrate():
        """Compute baseline mu/sigma from recent clean legitimate traffic in detector_events."""
        with closing(sqlite3.connect(db_path, timeout=5)) as db, db:
            cfg = _get_config(db)
            window_sec = cfg["window_sec"]
            rows = db.execute(
                """
                SELECT ts, source_id, session_id, target, req_size, non_browser_ua, browser_marker
                FROM detector_events ORDER BY ts ASC
                """
            ).fetchall()
            if len(rows) < 20:
                return jsonify({"error": f"Need at least 20 clean events, have {len(rows)}"}), 400

            # Slice recorded clean traffic into overlapping 1-second steps of window_sec
            t_start, t_end = rows[0][0], rows[-1][0]
            samples = []
            src_rates = []
            t = t_start + window_sec
            while t <= t_end + 1e-6:
                win = [r for r in rows if (t - window_sec) <= r[0] <= t]
                if len(win) >= cfg["min_events"]:
                    samples.append(_extract_features(win, window_sec))
                    counts = Counter(r[1] for r in win)
                    src_rates.extend(c / window_sec for c in counts.values())
                t += 1.0

            if not samples:
                samples.append(_extract_features(rows, window_sec))
                counts = Counter(r[1] for r in rows)
                src_rates.extend(c / window_sec for c in counts.values())

            mu, sigma = {}, {}
            for f in FEATURE_NAMES:
                vals = [s[f] for s in samples]
                m = sum(vals) / len(vals)
                v = sum((x - m) ** 2 for x in vals) / max(len(vals) - 1, 1)
                mu[f] = round(m, 5)
                sigma[f] = round(max(math.sqrt(v), 0.05), 5)

            sm = sum(src_rates) / max(len(src_rates), 1)
            sv = sum((x - sm) ** 2 for x in src_rates) / max(len(src_rates) - 1, 1)
            baseline = {
                "mu": mu,
                "sigma": sigma,
                "src_rate_mu": round(sm, 5),
                "src_rate_sigma": round(max(math.sqrt(sv), 0.2), 5),
            }
            db.execute(
                "INSERT OR REPLACE INTO detector_config (key, value) VALUES ('baseline', ?)",
                (json.dumps(baseline),),
            )
            db.execute("DELETE FROM detector_events")
        return jsonify({"status": "calibrated", "windows_used": len(samples), "baseline": baseline})

    @app.post("/detector/reset", endpoint="detector_reset")
    def detector_reset():
        with closing(sqlite3.connect(db_path, timeout=5)) as db, db:
            db.execute("DELETE FROM detector_events")
        return jsonify({"status": "reset"})