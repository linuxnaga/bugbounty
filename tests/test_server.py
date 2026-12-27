import http.client
import json
import threading
import time

import pytest

from bountyflow.server import create_server
from test_pipeline import FINDING, _wait_for


class Client:
    def __init__(self, server, url):
        self.server, self.port = server, server.server_address[1]
        self.key = url.split("key=")[1]

    def __call__(self, method, path, body=None, **headers):
        host = f"127.0.0.1:{self.port}"
        base = {"Host": host, "Cookie": f"{self.server.cookie}={self.key}", "Origin": f"http://{host}", "X-BountyFlow": "1"}
        merged = {k: v for k, v in (base | {k.replace("_", "-"): v for k, v in headers.items()}).items() if v is not None}
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        conn.request(method, path, json.dumps(body) if body is not None else None, merged)
        reply = conn.getresponse()
        data = reply.read()
        self.headers = reply.headers
        return reply.status, json.loads(data) if "json" in reply.headers["Content-Type"] else data.decode()


@pytest.fixture
def web(lab):
    lab.save()
    server, url = create_server(lab.home, 0)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield Client(server, url)
    server.shutdown()
    server.server_close()


def test_only_reachable_locally_and_with_the_key(web):
    assert web.server.server_address[0] == "127.0.0.1"
    assert web("GET", "/api/programs")[0] == 200
    assert web("GET", "/api/programs", Cookie=None)[0] == 401
    assert web("GET", "/", Cookie=f"{web.server.cookie}=wrong")[0] == 401
    assert web("GET", "/?key=wrong", Cookie=None)[0] == 401
    assert web("GET", f"/?key={web.key}", Cookie=None)[0] == 303
    assert "HttpOnly; SameSite=Strict" in web.headers["Set-Cookie"]


def test_other_websites_cannot_use_it(web):
    assert web("GET", "/api/programs", Host="evil.test")[0] == 403
    for bad in ({"Origin": "https://evil.test"}, {"Origin": None}, {"Origin": "null"}, {"X_BountyFlow": None}):
        assert web("POST", "/api/programs/acme/start", {}, **bad)[0] == 403
    web("GET", "/")
    policy = web.headers["Content-Security-Policy"]
    assert "script-src 'self'" in policy and "unsafe" not in policy and "frame-ancestors 'none'" in policy


@pytest.mark.parametrize("path", [
    "/../server.py", "/api/programs/..%2f..%2fsettings", "/api/programs/nope", "/api/other", "/api/programs/acme/runs/x",
    "/api/programs/acme/runs/x/endpoints", "/style.css/..",
])
def test_unknown_paths(web, path):
    assert web("GET", path)[0] == 404


def test_run_results_are_served_redacted(lab, web):
    lab.behaviour["findings"] = [FINDING]
    lab.behaviour["crawl"] = ["https://a.example.com/one", "https://a.example.com/100%25_x"]
    run_id = lab.run().run["id"]
    base = f"/api/programs/acme/runs/{run_id}"
    status, detail = web("GET", base)
    assert status == 200 and len(detail["services"]) == 2 and detail["totals"]["hosts"] == 3
    status, finding = web("GET", f"{base}/findings/{detail['findings'][0]['id']}")
    assert status == 200 and "TODO" in finding["draft"] and len(finding["missing"]) == 4
    assert "hunter2x" not in json.dumps(finding) and "verysecret1" not in json.dumps(finding)
    assert web("GET", f"{base}/endpoints?q=one")[1]["total"] == 1
    assert web("GET", f"{base}/endpoints?q=_")[1]["total"] == 1  # wildcards are literal
    assert web("GET", f"{base}?base={run_id}")[0] == 400


def test_scope_edits_are_validated_and_do_not_overwrite_newer_files(lab, web):
    path = lab.home / "config/programs/acme.yaml"
    before = path.read_text()
    program = web("GET", "/api/programs/acme")[1]
    send = lambda text, digest: web("PUT", "/api/programs/acme/config", {"text": text, "config_hash": digest})  # noqa: E731
    status, reply = send(before + "out_of_scop: {}\n", program["config_hash"])
    assert status == 422 and "out_of_scop" in reply["error"] and path.read_text() == before
    status, reply = send(before + "max_rps: 2\n", program["config_hash"])
    assert status == 200 and path.read_text().endswith("max_rps: 2\n")
    assert send(before, program["config_hash"])[0] == 409


def test_create_program_and_scope_check(lab, web):
    assert web("POST", "/api/programs", {"name": "../x"})[0] == 422
    assert web("POST", "/api/programs", {"name": "beta"})[0] == 200
    assert web("POST", "/api/programs", {"name": "beta"})[0] == 409
    assert web("POST", "/api/programs/beta/start", {})[0] == 409  # not confirmed
    checked = web("POST", "/api/programs/acme/scope", {"targets": ["a.example.com", "evil.test"]})[1]
    assert [c["allowed"] for c in checked] == [True, False]


def _until(check):
    for _ in range(200):
        value = check()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError("timed out")


def test_start_reports_failure_and_refuses_a_second_run(lab, web):
    lab.behaviour["subdomains"] = []
    # An IP target needs no DNS, so the real CLI can run here.
    lab.program["in_scope"] = {"cidrs": ["93.184.216.34/32"]}
    lab.program["out_of_scope"] = {}
    lab.behaviour["hang"] = ["httpx"]
    lab.save()
    assert web("POST", "/api/programs/acme/start", {})[0] == 200
    assert web("POST", "/api/programs/acme/start", {})[0] == 409
    _wait_for(lab, "httpx")
    assert web("GET", "/api/programs/acme/activity")[1]["state"] == "running"
    assert web("POST", "/api/programs/acme/stop", {})[1]["state"] in ("stopping", "idle")
    done = _until(lambda: (a := web("GET", "/api/programs/acme/activity")[1])["state"] == "idle" and a)
    assert done["exit_code"] == 130 and done["run"]["status"] == "interrupted"
    lab.behaviour["hang"] = []
    lab.save()
    web("POST", "/api/programs/acme/start", {})
    done = _until(lambda: (a := web("GET", "/api/programs/acme/activity")[1])["state"] == "idle" and a)
    assert done["exit_code"] == 0 and done["run"]["status"] == "completed"
    assert web("POST", "/api/programs/acme/stop", {})[0] == 409


def test_can_stop_a_run_started_elsewhere(lab, web):
    lab.behaviour["hang"] = ["httpx"]
    lab.program["in_scope"] = {"cidrs": ["93.184.216.34/32"]}
    lab.save()
    import subprocess
    import sys

    proc = subprocess.Popen([sys.executable, "-m", "bountyflow.cli", "run", "acme", "--home", str(lab.home)], stderr=subprocess.DEVNULL)
    _wait_for(lab, "httpx")
    assert web("POST", "/api/programs/acme/stop", {})[0] == 200
    assert proc.wait(15) == 130
