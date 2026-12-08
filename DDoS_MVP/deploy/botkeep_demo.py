import csv
from datetime import datetime, timezone
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
import threading
import time

from flask import Flask, g, jsonify, render_template, request
from werkzeug.middleware.proxy_fix import ProxyFix

from traffic_log import LOG_ENDPOINTS, attach_traffic_log


CSV_HEADER = [
    "timestamp",
    "source_ip",
    "method",
    "path",
    "query_string",
    "user_agent",
    "response_ms",
    "status",
    "run_id",
    "request_id",
    "browser_marker",
]

REQUEST_LOG_PATH = Path(os.environ.get("REQUEST_LOG_PATH", "data/requests.csv"))
log_lock = threading.Lock()


def ensure_request_csv():
    REQUEST_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with log_lock:
        if not REQUEST_LOG_PATH.exists() or REQUEST_LOG_PATH.stat().st_size == 0:
            with REQUEST_LOG_PATH.open("w", newline="", encoding="utf-8") as file:
                csv.writer(file).writerow(CSV_HEADER)


def clear_request_csv():
    REQUEST_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
    with log_lock:
        temp_file = NamedTemporaryFile(
            mode="w", newline="", encoding="utf-8", dir=REQUEST_LOG_PATH.parent, delete=False
        )
        temp_path = Path(temp_file.name)
        try:
            with temp_file:
                csv.writer(temp_file).writerow(CSV_HEADER)
            temp_path.replace(REQUEST_LOG_PATH)
        finally:
            temp_path.unlink(missing_ok=True)


app = Flask(__name__)
attach_traffic_log(app, "data/traffic.sqlite3", on_clear=clear_request_csv)
if os.environ.get("TRUST_PROXY") == "1":
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1)
ensure_request_csv()


@app.before_request
def start_csv_timer():
    g.csv_start_time = time.perf_counter()


@app.after_request
def append_request_csv(response):
    if request.endpoint in LOG_ENDPOINTS:
        return response
    started = getattr(g, "csv_start_time", time.perf_counter())
    response_ms = round((time.perf_counter() - started) * 1000, 3)
    row = [
        datetime.now(timezone.utc).isoformat(),
        request.remote_addr or "",
        request.method,
        request.path,
        request.query_string.decode("utf-8", errors="replace"),
        request.headers.get("User-Agent", ""),
        response_ms,
        response.status_code,
        request.headers.get("X-Run-ID", ""),
        request.headers.get("X-Request-ID", ""),
        request.cookies.get("lab_browser_marker") == "1",
    ]
    with log_lock:
        if not REQUEST_LOG_PATH.exists() or REQUEST_LOG_PATH.stat().st_size == 0:
            REQUEST_LOG_PATH.parent.mkdir(parents=True, exist_ok=True)
            with REQUEST_LOG_PATH.open("w", newline="", encoding="utf-8") as file:
                csv.writer(file).writerow(CSV_HEADER)
        with REQUEST_LOG_PATH.open("a", newline="", encoding="utf-8") as file:
            csv.writer(file).writerow(row)
    return response


@app.get("/")
def home():
    return render_template("index.html", public_demo=True)


@app.get("/health")
def health():
    return jsonify(status="ok")


@app.get("/news")
def news():
    return jsonify(page="news", articles=10, status="ok")


@app.get("/profile")
def profile():
    return jsonify(page="profile", status="ok")


@app.get("/dashboard")
def dashboard():
    return jsonify(page="dashboard", status="ok")


@app.get("/search")
def search():
    return jsonify(page="search", query=request.args.get("q", ""), status="ok")


@app.post("/browser-marker")
def set_browser_marker():
    response = jsonify(status="marker_set", expires_in=3600)
    response.set_cookie(
        "lab_browser_marker", "1", max_age=3600, httponly=True, samesite="Lax", secure=True
    )
    return response
