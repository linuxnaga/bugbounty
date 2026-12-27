"""Statuses, schedules, setup, scope import, reports, passive checks and the submission tracker."""
import json
import os
import plistlib
import sqlite3
import subprocess
import sys
from datetime import date, datetime, timedelta, timezone

import pytest
import yaml
from typer.testing import CliRunner

from bountyflow import cvss, installer, runner, schedule, scope_import, tracker
from bountyflow.cli import app
from bountyflow.config import ConfigError, load_program, load_settings
from bountyflow.db import Database
from bountyflow.stages.check import select_templates
from test_pipeline import FINDING
from test_server import web  # noqa: F401 (fixture)

PNG = b"\x89PNG\r\n\x1a\n" + b"0" * 50


def cli(lab, *args, **kwargs):
    return CliRunner().invoke(app, [*args, "--home", str(lab.home)], **kwargs)


# --- database upgrade -------------------------------------------------------
def test_existing_database_is_upgraded_in_place_with_a_backup(tmp_path):
    path = tmp_path / "bountyflow.db"
    db = Database(path)
    run = db.create_run("acme", "x")
    db.see_finding(run["seq"], "acme", "t", "", "https://a.example.com/", "low", {"name": "N"})
    for table in ("reviews", "attachments", "schedules", "submissions"):
        db.conn.execute(f"DROP TABLE {table}")
    db.conn.execute("PRAGMA user_version = 1")
    db.close()
    db = Database(path)
    assert [f["status"] for f in db.findings(run["seq"])] == ["new"]
    backup = sqlite3.connect(tmp_path / "bountyflow.schema1.bak")
    assert backup.execute("PRAGMA user_version").fetchone()[0] == 1
    assert backup.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 1
    db.conn.execute("PRAGMA user_version = 99")
    db.close()
    with pytest.raises(RuntimeError, match="newer"):
        Database(path)


# --- statuses ---------------------------------------------------------------
def test_dismissed_findings_stay_hidden_in_later_runs(lab):
    lab.behaviour["findings"] = [FINDING]
    first = lab.run()
    fid = lab.db.findings(first.run["seq"])[0]["id"]
    assert len(first.diff.new_findings) == 1
    assert cli(lab, "review", "acme", str(fid), "--status", "dismissed", "--note", "token=abcdef123456").exit_code == 0
    second = lab.run()
    row = lab.db.findings(second.run["seq"])[0]
    assert row["status"] == "dismissed" and "abcdef123456" not in row["note"]
    triage = (second.out_dir / "triage.md").read_text()
    assert "demo" not in triage.lower() and "1 dismissed" in triage
    assert not (second.out_dir / "drafts").exists()
    assert "Demo" not in cli(lab, "findings", "acme").stdout and "Demo" in cli(lab, "findings", "acme", "--all").stdout
    lab.behaviour["findings"] = []
    assert not lab.run().diff.resolved_findings
    assert cli(lab, "review", "acme", str(fid), "--status", "bogus").exit_code != 0
    assert cli(lab, "review", "acme", "999", "--status", "new").exit_code != 0


# --- schedules --------------------------------------------------------------
def test_slots():
    now = datetime(2026, 12, 23, 6, 0)  # a Wednesday
    assert schedule.latest_slot(None, "06:00", now) == now
    assert schedule.latest_slot(None, "06:01", now) == datetime(2026, 12, 22, 6, 1)
    assert schedule.latest_slot(2, "07:00", now) == datetime(2026, 12, 16, 7, 0)
    assert schedule.next_slot(0, "07:00", now) == datetime(2026, 12, 28, 7, 0)


def test_due_runs_start_once_and_record_their_result(lab):
    lab.program["in_scope"], lab.program["out_of_scope"] = {"cidrs": ["93.184.216.34/32"]}, {}
    lab.save()
    db = Database(lab.home / "data" / "bountyflow.db")
    schedule.save(db, "acme", True, None, "06:30")
    assert schedule.start_due(lab.home) == []  # saving never starts a run
    db.conn.execute("UPDATE schedules SET last_slot='2020-01-01T00:00:00Z'")
    assert schedule.start_due(lab.home) == ["acme"]
    assert schedule.start_due(lab.home) == []
    for _ in range(200):
        if db.schedule("acme")["last_result"].endswith("completed"):
            break
        import time
        time.sleep(0.1)
    assert db.schedule("acme")["last_result"].endswith("completed"), (lab.home / "data/acme.scheduled.log").read_text()
    lab.program["authorization"]["confirmed"] = False
    lab.save()
    assert cli(lab, "run", "acme", "--scheduled").exit_code != 0
    assert "failed: acme: set authorization.confirmed" in db.schedule("acme")["last_result"]
    db.conn.execute("UPDATE schedules SET last_slot='2020-01-01T00:00:00Z', enabled=0")
    assert schedule.start_due(lab.home) == []


@pytest.mark.parametrize("at, day", [("6:30", None), ("25:00", None), ("06:30", 7), ("06:30", True), (None, None)])
def test_bad_schedules_are_refused(lab, at, day):
    with pytest.raises(ValueError):
        schedule.save(Database(":memory:"), "acme", True, day, at)


def test_launchd_job(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(schedule.sys, "platform", "darwin")
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(schedule.time, "sleep", lambda s: None)
    codes = iter([1, 5, 0])  # not loaded yet, busy, loaded
    monkeypatch.setattr(schedule.subprocess, "run",
                        lambda argv, **k: calls.append(argv) or subprocess.CompletedProcess(argv, next(codes, 0), "", ""))
    job = schedule.Background(tmp_path / "Downloads" / "bounty flow")
    job.install()
    plist = plistlib.loads(job.plist.read_bytes())
    assert plist["ProgramArguments"][-2:] == ["--home", str(job.home)] and plist["StartInterval"] == 300
    assert [c[1] for c in calls] == ["bootout", "bootstrap", "bootstrap"]
    assert job.status()["installed"] and "Downloads" in job.status()["warning"]
    job.remove()
    assert not job.status()["installed"]


def test_cron_job_keeps_other_lines(tmp_path, monkeypatch):
    if sys.platform == "darwin":
        pytest.skip("cron is only used elsewhere")
    fake = tmp_path / "bin" / "crontab"
    fake.parent.mkdir()
    fake.write_text(f'#!/bin/sh\nif [ "$1" = -l ]; then [ -f {tmp_path}/tab ] && cat {tmp_path}/tab || {{ echo "no crontab for x" >&2; exit 1; }}; '
                    f'else cat > {tmp_path}/new && mv {tmp_path}/new {tmp_path}/tab; fi\n')
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{fake.parent}:{os.environ['PATH']}")
    job = schedule.Background(tmp_path / "a%b")
    assert not job.status()["installed"]
    (tmp_path / "tab").write_text("0 1 * * * mine\n")
    job.install()
    job.install()
    lines = (tmp_path / "tab").read_text().splitlines()
    assert len(lines) == 2 and lines[0] == "0 1 * * * mine" and r"a\%b" in lines[1] and job.status()["installed"]
    job.remove()
    assert (tmp_path / "tab").read_text() == "0 1 * * * mine\n"


def test_env_file_feeds_config_variables(lab, monkeypatch):
    lab.program["headers"] = {"X-Token": "${LAB_TOKEN_A}", "X-Other": "${LAB_TOKEN_B}"}
    lab.save()
    monkeypatch.setenv("LAB_TOKEN_A", "from-shell")
    monkeypatch.setenv("LAB_TOKEN_B", "x")
    monkeypatch.delenv("LAB_TOKEN_B")
    (lab.home / "config/.env").write_text("# c\nexport LAB_TOKEN_A=file\nLAB_TOKEN_B='from file'\n")
    program = load_program(lab.home, "acme")
    assert program.headers == {"X-Token": "from-shell", "X-Other": "from file"} and "from file" in program.secret_literals
    (lab.home / "config/.env").write_text("oops\n")
    with pytest.raises(ConfigError, match="line 1"):
        load_program(lab.home, "acme")


# --- setup ------------------------------------------------------------------
def _script(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!/bin/sh\n{text}\n")
    path.chmod(0o755)


def test_tools_are_found_in_the_go_folder_and_impostors_skipped(tmp_path, monkeypatch):
    monkeypatch.setenv("GOBIN", str(tmp_path / "gobin"))
    monkeypatch.setenv("PATH", f"{tmp_path / 'path'}:/usr/bin:/bin")
    with pytest.raises(runner.ToolError, match="bountyflow setup"):
        runner.verify_tool("httpx", "httpx")
    _script(tmp_path / "path/httpx", "echo python client")
    with pytest.raises(runner.ToolError, match="not the expected"):
        runner.verify_tool("httpx", "httpx")
    _script(tmp_path / "gobin/httpx", "echo projectdiscovery.io")
    assert runner.verify_tool("httpx", "httpx") == str(tmp_path / "gobin/httpx")


def test_setup_builds_only_what_is_missing(lab, tmp_path, monkeypatch):
    lab.settings["tools"]["gau"] = "gau"
    lab.save()
    monkeypatch.setenv("GOBIN", str(tmp_path / "gobin"))
    monkeypatch.setenv("PATH", f"{tmp_path / 'path'}:/usr/bin:/bin")
    _script(tmp_path / "path/go", f'''[ "$1" = version ] && echo "go version go1.24.1 x" && exit
echo "$2" >> {tmp_path}/built; printf '#!/bin/sh\\necho gau version 2\\n' > "$GOBIN/gau"; chmod +x "$GOBIN/gau"''')
    said = []
    assert installer.install_tools(load_settings(lab.home), said.append) == []
    assert (tmp_path / "built").read_text() == "github.com/lc/gau/v2/cmd/gau@latest\n"
    assert installer.install_tools(load_settings(lab.home), said.append) == []
    assert (tmp_path / "built").read_text().count("\n") == 1


def _releases(sha="0" * 64):
    files = [{"os": o, "arch": a, "kind": k, "filename": f"go1.99.{o}-{a}.{e}", "sha256": sha}
             for o, a, k, e in (("darwin", "arm64", "installer", "pkg"), ("darwin", "arm64", "archive", "tar.gz"), ("linux", "amd64", "archive", "tar.gz"))]
    return [{"stable": False, "files": []}, {"stable": True, "files": files}]


def test_go_download_is_checked(tmp_path, monkeypatch):
    import hashlib
    import io
    import tarfile

    assert installer.pick_release(_releases(), "Darwin", "arm64")["filename"] == "go1.99.darwin-arm64.tar.gz"
    with pytest.raises(installer.SetupError):
        installer.pick_release(_releases(), "Darwin", "ppc")
    data = io.BytesIO()
    with tarfile.open(fileobj=data, mode="w:gz") as tar:
        body = b"#!/bin/sh\necho go version go1.99 x\n"
        info = tarfile.TarInfo("go/bin/go")
        info.size, info.mode = len(body), 0o755
        tar.addfile(info, io.BytesIO(body))
    sha = [hashlib.sha256(data.getvalue()).hexdigest()]
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setattr(installer.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(installer.platform, "machine", lambda: "arm64")
    monkeypatch.setattr(installer.urllib.request, "urlopen", lambda url, timeout: io.BytesIO(
        json.dumps(_releases(sha[0])).encode() if "json" in url else data.getvalue()))
    go = installer.install_go(lambda s: None)
    assert go == str(tmp_path / ".local/share/bountyflow/go/bin/go") and installer._go_version(go) == (1, 99)
    sha[0] = "1" * 64
    with pytest.raises(installer.SetupError, match="checksum"):
        installer.install_go(lambda s: None)
    assert installer._go_version(go)  # the working copy is still there


# --- scope import -----------------------------------------------------------
CSV = """identifier,asset_type,instruction,eligible_for_bounty,eligible_for_submission,max_severity
*.example.com,WILDCARD,,true,true,critical
https://shop.example.com/pay,URL,,true,true,high
203.0.113.0/28,CIDR,"Office, only",true,true,high
com.example.app,GOOGLE_PLAY_APP_ID,,true,true,high
blog.example.com,URL,,false,false,
https://www.example.com/legacy/*,URL,,false,false,
api-*.example.com,WILDCARD,,false,false,
unclear.example.com,URL,,,,
"""


def _import(text, tmp_path, current=None):
    entries = scope_import.parse(text)
    proposal = scope_import.build("acme", current or {}, [(e.source, e.section) for e in entries])
    (tmp_path / "config/programs").mkdir(parents=True, exist_ok=True)
    (tmp_path / "config/programs/acme.yaml").write_text(proposal)
    return {e.source: e for e in entries}, load_program(tmp_path, "acme")


@pytest.mark.parametrize("delimiter", [",", "\t", ";"])
def test_hackerone_table(tmp_path, delimiter):
    text = CSV if delimiter == "," else CSV.replace('"Office, only"', "Office").replace(",", delimiter)
    entries, program = _import(text, tmp_path, {"max_rps": 2, "headers": {"X-A": "b"}, "authorization": {"confirmed": True, "policy_url": "https://h.test/p"}})
    allowed = lambda t: bool(program.scope.check(t))  # noqa: E731
    assert allowed("x.example.com") and allowed("203.0.113.5") and allowed("https://www.example.com/legacyfoo")
    for target in ("blog.example.com", "a.blog.example.com", "https://www.example.com/legacy", "https://www.example.com/legacy/x",
                   "api-1.example.com", "https://api-1.example.com:8443/x", "unclear.example.com", "example.com", "app.test"):
        assert not allowed(target), target
    assert entries["https://shop.example.com/pay"].section == "skip" and entries["com.example.app"].section == "skip"
    assert not program.authorized and program.policy_url == "https://h.test/p" and program.max_rps == 2 and program.headers


def test_copied_page_text(tmp_path):
    entries, program = _import("""In scope
Target name\tType
*.acme.test\tWebsite Testing
https://api.acme.test\tAPI Testing
https://acme.test:8443
Out of scope
status.acme.test\tOther
https://api.acme.test/admin/*
*.*
Questions? security@acme.test
""", tmp_path)
    assert program.scope.check("https://api.acme.test/x") and not program.scope.check("status.acme.test")
    assert not program.scope.check("https://api.acme.test/admin") and not program.scope.check("https://api.acme.test/%61dmin/x")
    assert entries["https://acme.test:8443"].section == "skip"
    assert "security@acme.test" not in entries


def test_unclear_rows_are_left_out(tmp_path):
    found = {e.source: e.section for e in scope_import.parse(
        "one.example.org\nTest two.example.org but not three.example.org\nWe run many things for customers on four.example.org today\n"
        "five.example.org is out of scope\nsix.example.org in scope\nsix.example.org out of scope\n")}
    assert found["one.example.org"] == "in" and found["five.example.org"] == "out"
    assert {found[f"{n}.example.org"] for n in ("two", "three", "four")} == {"skip"}
    lost = scope_import.parse("Out of scope\n*.*\n")[0]
    assert lost.section == "skip" and lost.reason.startswith("EXCLUSION NOT WRITTEN")
    both = [e.section for e in scope_import.parse("x.example.org in scope\nx.example.org out of scope")]
    assert both == ["skip", "out"]


def test_import_command_asks_before_saving(lab, tmp_path):
    lab.save()
    path = lab.home / "config/programs/acme.yaml"
    before = path.read_text()
    (tmp_path / "t.csv").write_text(CSV)
    assert cli(lab, "import", "acme", str(tmp_path / "t.csv"), input="n\n").exit_code == 1 and path.read_text() == before
    assert cli(lab, "import", "acme", str(tmp_path / "t.csv"), input="y\n").exit_code == 0
    assert yaml.safe_load(path.read_text())["platform"] == "hackerone"


def test_import_in_the_dashboard_only_proposes(lab, web):  # noqa: F811
    path = lab.home / "config/programs/acme.yaml"
    before = path.read_text()
    found = web("POST", "/api/programs/acme/import", {"text": CSV})[1]
    status, made = web("POST", "/api/programs/acme/proposal", {"platform": found["platform"], "choices": [[e["source"], e["section"]] for e in found["entries"]]})
    assert status == 200 and "confirmed: false" in made["text"] and path.read_text() == before
    status, reply = web("POST", "/api/programs/acme/proposal", {"choices": [["https://shop.example.com/pay", "in"]]})
    assert status == 422 and "only one path" in reply["error"]


# --- severity and reports ---------------------------------------------------
@pytest.mark.parametrize("vector, expected", [
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", (9.8, "critical")), ("AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", (6.1, "medium")),
    ("AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:H/A:H", (9.9, "critical")), ("AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", (10.0, "critical")),
    ("AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", (7.8, "high")), ("AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N", (3.7, "low")),
    ("AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", (0.0, "none")), ("AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", (4.6, "medium")),
])
def test_cvss(vector, expected):
    assert cvss.score("CVSS:3.1/" + vector) == expected


@pytest.mark.parametrize("vector", ["", "CVSS:3.1/", "CVSS:3.1/AV:N", "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                                    "CVSS:3.1/AV:X/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "CVSS:3.1/AV:N/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"])
def test_bad_cvss(vector):
    with pytest.raises(ValueError):
        cvss.score(vector)


def test_report_is_completed_in_the_dashboard(lab, web):  # noqa: F811
    lab.behaviour["findings"] = [FINDING]
    run_id = lab.run().run["id"]
    fid = web("GET", f"/api/programs/acme/runs/{run_id}")[1]["findings"][0]["id"]
    one, url = f"/api/programs/acme/findings/{fid}", f"/api/programs/acme/runs/{run_id}/findings/{fid}"
    vector = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N"
    assert web("PUT", one, {"cvss": "nonsense"})[0] == 400 and web("PUT", one, {"program": "x"})[0] == 400
    assert web("PUT", "/api/programs/acme/findings/999", {"status": "confirmed"})[0] == 404
    status, saved = web("PUT", one, {"status": "confirmed", "steps": "1. Open it with api_key=supersecret99", "impact": "Reads **x**.", "cvss": vector, "note": "mine only"})
    assert status == 200 and "supersecret99" not in saved["steps"]

    def upload(content, name="My shot ../1.png"):
        import http.client
        from urllib.parse import quote
        conn = http.client.HTTPConnection("127.0.0.1", web.port, timeout=10)
        host = f"127.0.0.1:{web.port}"
        conn.request("POST", f"{one}/attachments?name={quote(name)}", content, {
            "Host": host, "Origin": f"http://{host}", "X-BountyFlow": "1", "Cookie": f"{web.server.cookie}={web.key}"})
        return conn.getresponse().status

    assert upload(b"<svg onload=alert(1)>") == 400 and upload(PNG) == 200 and upload(PNG) == 200
    seen = web("GET", f"{url}?platform=hackerone")[1]
    assert seen["missing"] == [] and seen["score"] == [5.3, "medium"] and "TODO" not in seen["draft"].replace("TODO: describe", "")
    assert "## Steps To Reproduce" in seen["draft"] and "mine only" not in seen["draft"] and "supersecret99" not in seen["draft"]
    assert len(seen["attachments"]) == 1 and seen["attachments"][0]["name"] == "1-1.png"
    assert "## Demonstrated Impact" in web("GET", f"{url}?platform=bugcrowd")[1]["draft"]
    assert web("GET", f"{url}?platform=x")[0] == 400

    import http.client
    import io
    import zipfile
    conn = http.client.HTTPConnection("127.0.0.1", web.port, timeout=10)
    conn.request("GET", f"{url}/bundle", headers={"Cookie": f"{web.server.cookie}={web.key}"})
    archive = zipfile.ZipFile(io.BytesIO(conn.getresponse().read()))
    assert sorted(archive.namelist()) == ["1-1.png", "report.md"] and archive.read("1-1.png") == PNG
    assert "Draft for manual review" not in archive.read("report.md").decode()
    aid = seen["attachments"][0]["id"]
    assert web("DELETE", f"/api/programs/acme/attachments/{aid}")[0] == 200
    assert web("GET", f"/api/programs/acme/attachments/{aid}")[0] == 404
    assert not list((lab.home / "data/attachments").rglob("*.png"))


# --- passive checks ---------------------------------------------------------
def _in(days):
    return (datetime.now(timezone.utc) + timedelta(days=days)).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_passive_checks(lab):
    html = {"status_code": 200, "content_type": "text/html; charset=utf-8"}
    good = {n: "x" for n in ("strict_transport_security", "x_content_type_options", "referrer_policy")}
    lab.behaviour["services"] = {
        "a.example.com": {**html, "header": {"x_frame_options": "DENY", "set_cookie": "sid=topsecret1"}, "tls": {"not_after": _in(5), "subject_cn": "a"}},
        "b.example.com": {**html, "header": {**good, "content_security_policy": "frame-ancestors 'none'"}, "tls": {"not_after": _in(-1)}},
        "example.com": {"status_code": 404, "cname": ["old.github.io"], "header": {}, "tls": {"not_after": _in(90)}},
    }
    lab.aliases = {"a.example.com": "gone.azurewebsites.net", "legacy.example.com": "x.test"}
    before = len(lab.calls("httpx"))
    out = lab.run()
    found = {(f["template_id"].removeprefix("bountyflow-"), f["location"]): f for f in lab.db.findings(out.run["seq"])}
    assert set(found) == {
        ("certificate-expiring", "https://a.example.com"), ("certificate-expired", "https://b.example.com"),
        ("missing-security-headers", "https://a.example.com"), ("unclaimed-service", "https://example.com"),
        ("dangling-dns", "a.example.com")}
    missing = found["missing-security-headers", "https://a.example.com"]["data"]["extracted"]
    assert len(missing) == 4 and not any("Frame" in m for m in missing)
    assert len(lab.calls("httpx")) == before + 1  # nothing was requested twice
    assert "topsecret1" not in json.dumps([dict(r) for r in lab.db.conn.execute("SELECT data FROM asset_seen")])
    drafts = "".join(p.read_text() for p in (out.out_dir / "drafts").iterdir())
    assert "Look up the DNS records of `a.example.com`" in drafts
    # Fixed problems are reported as gone, and unknown headers are not reported as missing.
    lab.aliases, lab.behaviour["services"] = {}, {"a.example.com": {**html, "tls": {"not_after": _in(90)}}}
    later = lab.run()
    assert not lab.db.findings(later.run["seq"]) and len(later.diff.resolved_findings) == 5


def test_header_template_is_not_run_twice(lab):
    from conftest import TEMPLATE
    (lab.home / "nt/http/headers.yaml").write_text(TEMPLATE.replace("demo-check", "http-missing-security-headers"))
    lab.save()
    assert len(select_templates(load_settings(lab.home))[0]) == 1
    lab.settings["stages"] = {"passive": False}
    lab.save()
    assert len(select_templates(load_settings(lab.home))[0]) == 2


# --- submissions ------------------------------------------------------------
def test_submission_tracker(lab, web):  # noqa: F811
    lab.behaviour["findings"] = [FINDING]
    run = lab.run().run
    fid = lab.db.findings(run["seq"])[0]["id"]
    url = "/api/programs/acme/submissions"
    first = {"finding_id": fid, "title": "Demo", "submitted_on": "2026-01-01", "responded_on": "2026-01-03", "closed_on": "2026-01-11",
             "status": "resolved", "payout": "250.50", "currency": "usd"}
    assert web("POST", url, first)[0] == 200
    assert lab.db.findings(run["seq"])[0]["status"] == "reported"
    status, made = web("POST", url, {"title": "Second", "submitted_on": "2026-02-01"})
    assert status == 200
    info = web("GET", "/api/programs/acme")[1]
    assert info["tracker"] == {"program": "acme", "total": 2, "open": 1, "resolved": 1, "paid": {"USD": "250.50"}, "response_days": 2, "closing_days": 10}
    web("PUT", f"{url}/{made['id']}", {"title": "Second", "submitted_on": "2026-02-01", "status": "triaged"})
    row = tracker.get(lab.db, "acme", made["id"])
    assert row["responded_on"] == date.today().isoformat() or row["responded_on"] >= "2026-02-01"
    assert row["closed_on"] is None
    assert web("GET", "/api/overview")[1][0]["total"] == 2
    assert "acme: 2 submitted" in cli(lab, "submissions").stdout
    for bad in ({"title": ""}, {"title": "x", "payout": "-1"}, {"title": "x", "payout": "1.234"}, {"title": "x", "payout": "NaN"}, {"title": "x", "status": "?"},
                {"title": "x", "submitted_on": "2026-02-02", "closed_on": "2026-02-01"}, {"title": "x", "submitted_on": "soon"}, {"title": "x", "finding_id": 999}):
        assert web("POST", url, bad)[0] == 400, bad
    assert web("DELETE", f"{url}/{made['id']}")[0] == 200 and web("DELETE", f"{url}/{made['id']}")[0] == 404


def test_schedule_in_the_dashboard(lab, web, monkeypatch):  # noqa: F811
    status, saved = web("PUT", "/api/programs/acme/schedule", {"enabled": True, "weekday": 1, "at": "05:00"})
    assert status == 200 and saved["enabled"] and saved["next"] > datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    assert web("PUT", "/api/programs/acme/schedule", {"enabled": True, "at": "5"})[0] == 400
    assert web("PUT", "/api/background", {"enabled": True}, Origin="https://evil.test")[0] == 403


def test_setup_notices_when_no_templates_arrived(lab):
    lab.settings["check"]["template_paths"] = ["ssl"]
    lab.save()
    (lab.home / "nt/ssl").mkdir()
    said = []
    assert not installer.install_templates(load_settings(lab.home), said.append) and "nothing usable" in said[-1]
    (lab.home / "nt/ssl/x.yaml").write_text("id: x")
    assert installer.install_templates(load_settings(lab.home), said.append)
