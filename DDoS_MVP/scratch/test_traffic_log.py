"""Check shared history, bounded retention, and the actual BotKeep ZIP."""

from concurrent.futures import ThreadPoolExecutor
import csv
import importlib.util
import os
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from zipfile import ZipFile

from flask import Flask

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))


def check_log():
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        os.environ["REQUEST_LOG_PATH"] = str(directory / "requests.csv")
        from server.server import app, init_csv
        from server.traffic_log import attach_traffic_log

        init_csv()
        client = app.test_client()
        assert client.get("/logs").status_code == 200
        assert client.get("/logs/data").json["total_received"] == 0
        assert client.post("/logs/clear").status_code == 200
        response = client.get("/search?q=secret-query", headers={
            "X-Run-ID": "tc-01", "X-Request-ID": "1", "User-Agent": "private-browser",
        })
        assert response.status_code == 200
        client.get("/missing", headers={"X-Run-ID": "tc-02", "X-Request-ID": "2"})
        report = client.get("/logs/data?run_id=tc-01")
        assert report.headers["Cache-Control"] == "no-store"
        assert report.json["matching_retained"] == 1
        row = report.json["requests"][0]
        assert row["path"] == "/search" and row["status"] == 200 and row["request_id"] == "1"
        assert "secret-query" not in report.text and "private-browser" not in report.text
        assert "source_ip" not in row
        assert client.get("/logs/data?run_id=' OR 1=1 --").json["matching_retained"] == 0
        assert client.get("/logs/data").json["requests"][0]["status"] == 404
        with (directory / "requests.csv").open(newline="", encoding="utf-8") as file:
            assert len(list(csv.DictReader(file))) == 2

        # A second app models a different Gunicorn worker sharing the same database.
        worker = Flask("second_worker")
        attach_traffic_log(worker, directory / "requests.traffic.sqlite3")

        def send_batch(index):
            with worker.test_client() as other:
                for number in range(30):
                    assert other.get(f"/batch-{index}-{number}").status_code == 404

        with ThreadPoolExecutor(max_workers=4) as workers:
            list(workers.map(send_batch, range(4)))
        assert client.get("/logs/data").json["total_received"] == 122
        for _ in range(900):
            client.get("/health")
        report = client.get("/logs/data").json
        assert report["total_received"] == 1022 and report["matching_retained"] == 1000
        assert len(report["requests"]) == 100
        assert client.get("/logs/data?run_id=tc-01").json["matching_retained"] == 0

        restarted = Flask("restarted")
        attach_traffic_log(restarted, directory / "requests.traffic.sqlite3")
        assert restarted.test_client().get("/logs/data").json["total_received"] == 1022

        cleared = client.post("/logs/clear")
        assert cleared.status_code == 200
        assert cleared.headers["Cache-Control"] == "no-store"
        assert cleared.json == {"status": "cleared", "total_received": 0, "matching_retained": 0}
        after_clear = client.get("/logs/data").json
        assert after_clear["total_received"] == 0 and after_clear["matching_retained"] == 0
        assert after_clear["requests"] == []
        with (directory / "requests.csv").open(newline="", encoding="utf-8") as file:
            assert list(csv.DictReader(file)) == []
        client.get("/health", headers={"X-Run-ID": "fresh-run", "X-Request-ID": "1"})
        next_report = client.get("/logs/data").json
        assert next_report["total_received"] == 1 and next_report["matching_retained"] == 1
        print("Local log, CSV exclusion, redaction, filtering, retention, concurrency, restart and clear passed.")

    with TemporaryDirectory() as temporary:
        with ZipFile(ROOT / "deploy" / "traffic-lab-botkeep.zip") as archive:
            assert set(archive.namelist()) == {
                "app.py", "traffic_log.py", "templates/index.html", "templates/logs.html", "requirements.txt"
            }
            archive.extractall(temporary)
        previous_directory = Path.cwd()
        try:
            os.chdir(temporary)
            sys.path.insert(0, temporary)
            spec = importlib.util.spec_from_file_location("public_demo", Path(temporary) / "app.py")
            demo = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(demo)
            browser = demo.app.test_client()
            assert b"Traffic log" in browser.get("/").data
            assert browser.get("/logs").status_code == 200
            browser.get("/health", headers={"X-Run-ID": "demo-check", "X-Request-ID": "1"})
            data = browser.get("/logs/data?run_id=demo-check").json
            assert data["matching_retained"] == 1 and data["requests"][0]["path"] == "/health"
            assert "workload" not in browser.get("/search?q=heavy_load").json
        finally:
            os.chdir(previous_directory)
            sys.path.remove(temporary)
        print("Packaged BotKeep site and traffic page passed.")


if __name__ == "__main__":
    check_log()
