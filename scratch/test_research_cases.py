"""Check TC-01/02/03 through the CLI with mocked HTTP and no running website.

Run from the project root with python scratch/test_research_cases.py.
The two valid cases keep the real 100 requests/second scheduling clock.
"""

from collections import Counter
import contextlib
import csv
from datetime import datetime
import io
import json
from pathlib import Path
import random
import runpy
import sys
from tempfile import TemporaryDirectory
import threading
from unittest.mock import patch
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parent.parent
GENERATOR = ROOT / "client" / "traffic_generator.py"
sys.path.insert(0, str(GENERATOR.parent))
import traffic_generator as generator


class MockResponse:
    status = 200

    def __enter__(self):
        return self

    def __exit__(self, *arguments):
        pass

    def read1(self, size):
        return b""


class MockHTTP:
    def __init__(self):
        self.requests = []
        self.lock = threading.Lock()

    def open(self, request, **kwargs):
        with self.lock:
            self.requests.append(request)
        return MockResponse()


def check_case(test_id, alpha, count, directory):
    csv_path = directory / f"{test_id}.csv"
    http = MockHTTP()
    arguments = [str(GENERATOR), "--target-host", "127.0.0.1", "--mode", "attack",
                 "--alpha", str(alpha), "--rate", "100", "--num-requests", str(count),
                 "--allow-intensive-run", "--run-id", test_id, "--log-file", str(csv_path)]
    random.seed(20261118)
    with patch.object(sys, "argv", arguments), \
         patch("urllib.request.build_opener", return_value=http), \
         patch("socket.socket", side_effect=AssertionError("Network access forbidden in this test")), \
         contextlib.redirect_stdout(io.StringIO()):
        runpy.run_path(str(GENERATOR), run_name="__main__")

    with csv_path.open(newline="", encoding="utf-8") as file:
        rows = sorted(csv.DictReader(file), key=lambda row: int(row["request_id"]))
    assert len(rows) == len(http.requests) == count
    assert {row["request_id"] for row in rows} == {str(i) for i in range(1, count + 1)}
    assert all(row["status_code"] == "200" and row["actual_start_time"] for row in rows)
    assert all(row["run_id"] == test_id and row["ground_truth"] == f"attack_alpha_{alpha:.2f}" for row in rows)

    profiles = Counter()
    for request in http.requests:
        user_agent = request.get_header("User-agent")
        parsed = urlsplit(request.full_url)
        if user_agent == generator.NAIVE_ATTACK_USER_AGENT:
            profiles["naive"] += 1
            assert parsed.path + "?" + parsed.query == generator.NAIVE_ATTACK_ENDPOINT
            assert request.get_header("Cookie") is None
        else:
            profiles["legitimate_style"] += 1
            assert user_agent in generator.USER_AGENTS_LEGITIMATE
            assert parsed.path in dict(generator.LEGITIMATE_ENDPOINTS)
            assert request.get_header("Cookie") == "lab_browser_marker=1"
        assert request.get_header("X-run-id") == test_id

    times = [datetime.fromisoformat(row["scheduled_time"]) for row in rows]
    elapsed = (times[-1] - times[0]).total_seconds()
    scheduled_rate = (count - 1) / elapsed
    assert 90 <= scheduled_rate <= 110, scheduled_rate
    if alpha == 0:
        assert profiles["naive"] == count
        assert all(row["scheduled_interval_ms"] == "10.0" for row in rows)
        assert all(abs((later - earlier).total_seconds() - .01) < .00001
                   for earlier, later in zip(times, times[1:]))
    else:
        # The research's 50/50 mixture is a probability. Allow 45–55% in this seeded check.
        assert .45 <= profiles["legitimate_style"] / count <= .55
        assert len({row["scheduled_interval_ms"] for row in rows}) > 100
        naive_rows = [row for row in rows if row["target_url"].endswith(generator.NAIVE_ATTACK_ENDPOINT)]
        assert len(naive_rows) == profiles["naive"]
        assert all(row["scheduled_interval_ms"] == "10.0" for row in naive_rows)
    return {"case": test_id, "result": "PASS", "requests": count,
            "mocked_http_completions": len(http.requests), "profiles": dict(profiles),
            "scheduled_rate": round(scheduled_rate, 2)}


def check_invalid_alpha(directory):
    csv_path = directory / "TC-03.csv"
    http = MockHTTP()
    stderr = io.StringIO()
    with patch.object(sys, "argv", [str(GENERATOR), "--mode", "attack", "--alpha", "1.5",
                                    "--log-file", str(csv_path)]), \
         patch("urllib.request.build_opener", return_value=http), \
         patch("socket.socket", side_effect=AssertionError("Network access forbidden in this test")), \
         contextlib.redirect_stderr(stderr):
        try:
            runpy.run_path(str(GENERATOR), run_name="__main__")
        except SystemExit as error:
            assert error.code == 2
        else:
            raise AssertionError("Invalid alpha was accepted")
    assert "--alpha must be between 0.0 and 1.0" in stderr.getvalue()
    assert len(http.requests) == 0 and not csv_path.exists()
    return {"case": "TC-03", "result": "PASS", "exit_code": 2, "http_attempts": 0}


if __name__ == "__main__":
    with TemporaryDirectory() as temporary:
        directory = Path(temporary)
        for test_id, alpha, count in [("TC-01", 0.0, 1000), ("TC-02", 0.5, 2000)]:
            print(json.dumps(check_case(test_id, alpha, count, directory)), flush=True)
        print(json.dumps(check_invalid_alpha(directory)), flush=True)
    print("All three research cases passed with mocked HTTP. No network connections were opened.")
