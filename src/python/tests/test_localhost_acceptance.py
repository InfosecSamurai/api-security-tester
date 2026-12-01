"""Real HTTP and CLI acceptance tests. All servers bind to loopback only."""
from contextlib import contextmanager
from http.server import ThreadingHTTPServer
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import threading

import pytest
import yaml

from core.config_loader import load_config
from core.scanner import APIScanner
from core.utils import make_api_request

PROJECT = Path(__file__).resolve().parents[3]
spec = importlib.util.spec_from_file_location("local_lab", PROJECT / "lab" / "mock_api.py")
lab = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab)


class AcceptanceHandler(lab.Handler):
    calls = []
    sink_url = None

    def log_message(self, *args):
        pass

    def do_GET(self):
        self.calls.append((self.path, dict(self.headers)))
        if self.path == "/redirect-local":
            self.send_response(302)
            self.send_header("Location", "/health")
            self.end_headers()
        elif self.path == "/redirect-external":
            self.send_response(302)
            self.send_header("Location", self.sink_url + "/trap")
            self.end_headers()
        elif self.path == "/redirect-chain":
            self.send_response(302)
            self.send_header("Location", "/redirect-external")
            self.end_headers()
        elif self.path == "/protected":
            code = 200 if self.headers.get("Authorization") or self.headers.get("Cookie") or self.headers.get("X-Identity") else 401
            self.respond(code, {"status": "protected"})
        elif self.path == "/private-data":
            if self.headers.get("Authorization"):
                self.respond(200, {"password": "canary-secret"})
            else:
                self.respond(401, {"error": "Unauthorized"})
        else:
            super().do_GET()


@contextmanager
def serve(handler=AcceptanceHandler):
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


@pytest.fixture
def localhost():
    AcceptanceHandler.calls = []
    with serve() as url:
        yield url


def run_cli(target, config_path, output):
    return subprocess.run(
        [sys.executable, str(PROJECT / "src/python/main.py"), "--target", target,
         "--config", str(config_path), "--output", str(output)],
        cwd=PROJECT, env=os.environ.copy(), text=True, capture_output=True, timeout=30,
    )


def config_file(tmp_path, **sections):
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(sections))
    return path


def only_sensitive(tmp_path, endpoint):
    return config_file(tmp_path, tests={"sql_injection": False, "xss": False,
                                       "broken_auth": False, "rate_limiting": False},
                       sensitive_data={"endpoints": [endpoint]})


def test_existing_false_positive_lab_via_actual_cli(localhost, tmp_path):
    process = run_cli(localhost, PROJECT / "lab/false_positive_test.yaml", tmp_path / "reports")
    assert process.returncode == 2, process.stdout + process.stderr
    paths = list((tmp_path / "reports").glob("*.json"))
    assert len(paths) == 1
    report = json.loads(paths[0].read_text())
    assert report["summary"]["checks_run"] == 3
    assert report["summary"]["findings"] == 0
    assert report["summary"]["potential_findings"] == 0
    assert report["summary"]["errors"] == 0
    assert report["summary"]["inconclusive"] == 2
    assert report["status"] == "inconclusive"
    assert [check["status"] for check in report["vulnerabilities"]] == ["inconclusive", "no_finding", "inconclusive"]
    markdown = paths[0].with_suffix(".md").read_text()
    assert "**Findings:** 0" in markdown and "**Inconclusive Checks:** 2" in markdown


@pytest.mark.parametrize("endpoint,exit_code,findings", [("/metadata", 0, 0), ("/private-data", 0, 0)])
def test_clean_actual_cli(localhost, tmp_path, endpoint, exit_code, findings):
    process = run_cli(localhost, only_sensitive(tmp_path, endpoint), tmp_path / "reports")
    assert process.returncode == exit_code, process.stdout + process.stderr
    report = json.loads(next((tmp_path / "reports").glob("*.json")).read_text())
    assert report["status"] == "completed" and report["summary"]["findings"] == findings


def test_confirmed_actual_cli_exit_one(localhost, tmp_path):
    class Exposed(AcceptanceHandler):
        def do_GET(self):
            self.respond(200, {"password": "canary-exposed"})
    with serve(Exposed) as target:
        process = run_cli(target, only_sensitive(tmp_path, "/exposed"), tmp_path / "reports")
    assert process.returncode == 1, process.stdout + process.stderr
    report = json.loads(next((tmp_path / "reports").glob("*.json")).read_text())
    assert report["summary"]["findings"] == 1
    assert "canary-exposed" not in json.dumps(report)


def test_connection_refusal_actual_cli_is_error(tmp_path):
    # Hold a bound, non-listening socket so the port cannot be reassigned.
    with socket.socket() as bound:
        bound.bind(("127.0.0.1", 0))
        target = f"http://127.0.0.1:{bound.getsockname()[1]}"
        process = run_cli(target, PROJECT / "lab/false_positive_test.yaml", tmp_path / "reports")
    assert process.returncode == 2, process.stdout + process.stderr
    report = json.loads(next((tmp_path / "reports").glob("*.json")).read_text())
    assert report["status"] == "error"
    # Four SQL probes, one sensitive endpoint, one aborted rate probe.
    assert report["summary"]["errors"] == 6
    assert report["summary"]["findings"] == 0
    assert all(check["status"] == "error" for check in report["vulnerabilities"])
    text = next((tmp_path / "reports").glob("*.md")).read_text()
    assert "**Errors:** 6" in text and "No Finding" not in text


def test_out_of_origin_actual_cli_never_contacts_either_server(localhost, tmp_path):
    config = only_sensitive(tmp_path, "http://127.0.0.2:1/forbidden")
    process = run_cli(localhost, config, tmp_path / "reports")
    assert process.returncode == 2
    assert "outside the authorized target origin" in process.stderr
    assert AcceptanceHandler.calls == []
    assert not (tmp_path / "reports").exists()


def test_real_redirects_enforce_origin_each_hop(localhost):
    class Trap(AcceptanceHandler):
        calls = []
    with serve(Trap) as sink:
        AcceptanceHandler.sink_url = sink
        assert make_api_request(localhost + "/redirect-local", allow_redirects=True)["status_code"] == 200
        assert make_api_request(localhost + "/redirect-external", allow_redirects=True)["blocked"]
        assert make_api_request(localhost + "/redirect-chain", allow_redirects=True)["blocked"]
        assert Trap.calls == []
    assert len(AcceptanceHandler.calls) == 5


def test_real_unauthenticated_requests_do_not_inherit_headers(localhost):
    config = load_config()
    config["general"]["headers"] = {"Authorization": "Bearer canary", "Cookie": "session=canary",
                                     "X-Identity": "canary"}
    config["tests"] = dict.fromkeys(config["tests"], False)
    config["tests"].update(broken_auth=True, sensitive_data=True)
    config["broken_auth"]["test_credentials"] = []
    config["broken_auth"]["auth_endpoints"]["protected"] = "/protected"
    config["sensitive_data"]["endpoints"] = ["/private-data"]
    report = APIScanner(localhost, config).run_scan()
    assert report["status"] == "completed" and report["summary"]["findings"] == 0
    assert len(AcceptanceHandler.calls) == 2
    for _, headers in AcceptanceHandler.calls:
        assert not any(key.lower() in {"authorization", "cookie", "x-identity"} for key in headers)
