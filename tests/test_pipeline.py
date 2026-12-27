import json
import os
import signal
import subprocess
import sys
import time

import pytest
from typer.testing import CliRunner

from bountyflow import notify
from bountyflow.cli import app
from bountyflow.pipeline import PipelineError
from bountyflow.redactor import Redactor

FINDING = {
    "template-id": "demo-check", "matched-at": "https://a.example.com/demo", "type": "http",
    "info": {"name": "Demo | <b>x</b>", "severity": "low"}, "request": "GET /demo\nCookie: sid=verysecret1",
    "response": "HTTP/1.1 200\n\n```\n# injected\n```\npassword=hunter2x",
}


def test_only_in_scope_targets_reach_tools(lab):
    lab.behaviour["urls"] = ["https://evil.test/x", "https://c.example.com/p?token=zzzz9999&id=1", "https://legacy.example.com/"]
    lab.behaviour["crawl"] = ["https://a.example.com/in", "https://evil.test/out"]
    out = lab.run()
    assert out.run["status"] == "completed"
    assert lab.calls("httpx")[0][1] == ["a.example.com", "b.example.com", "example.com"]
    urls = [r["url"] for r in lab.db.endpoints(out.run["seq"])]
    assert urls == ["https://a.example.com/in", "https://c.example.com/p?id=&token="]
    every_call = (lab.home / "calls.jsonl").read_text()
    assert "evil.test" not in every_call and "legacy" not in every_call
    # A host learned from archives is probed next time.
    lab.run()
    assert "c.example.com" in lab.calls("httpx")[1][1]


def test_hosts_resolving_to_private_or_excluded_ranges_are_not_contacted(lab):
    lab.program["out_of_scope"]["cidrs"] = ["198.51.100.0/24"]
    lab.addresses = {"a.example.com": ["10.0.0.1"], "b.example.com": ["198.51.100.3"]}
    lab.run()
    assert lab.calls("httpx")[0][1] == ["example.com"]


def test_scope_tightened_between_runs_applies_to_stored_hosts(lab):
    lab.run()
    lab.program["out_of_scope"]["domains"].append("b.example.com")
    lab.run()
    assert "b.example.com" not in lab.calls("httpx")[1][1]
    assert not any("b.example.com" in " ".join(a) for a, _ in lab.calls("nuclei")[2:])


def test_unconfirmed_program_is_refused(lab):
    lab.program["authorization"]["confirmed"] = False
    with pytest.raises(PipelineError, match="confirmed"):
        lab.run()
    assert not (lab.home / "calls.jsonl").exists()


def test_diff_reports_only_new_and_changed(lab):
    first = lab.run()
    assert first.diff.is_baseline and len(first.diff.new_services) == 2
    assert not lab.run().diff.alertable
    lab.behaviour["services"] = {"a.example.com": {"status_code": 403, "title": "A"}}
    third = lab.run().diff
    assert third.changed_services == [{"url": "https://a.example.com", "changes": {"status": [200, 403]}}]
    assert third.gone_services == ["https://b.example.com"] and not third.new_services
    # Coming back unchanged is not news.
    lab.behaviour["services"]["b.example.com"] = {"status_code": 200, "title": "B"}
    assert not lab.run().diff.alertable


def test_failed_probe_is_partial_and_does_not_claim_services_are_gone(lab):
    lab.run()
    lab.behaviour.update(services={}, fail=["httpx"])
    out = lab.run()
    assert out.run["status"] == "partial" and not out.diff.gone_services
    assert "Incomplete run" in (out.out_dir / "triage.md").read_text()


def _start(lab):
    lab.save()
    # Resolve example.com names without DNS.
    code = ("import sys, bountyflow.pipeline as p, bountyflow.stages.base as b;"
            "f=lambda h:['93.184.216.34'];p.execute.__kwdefaults__.update(resolver=f,dangling=lambda h:None);"
            "sys.argv=['bountyflow','run','acme','--home',sys.argv[1]];from bountyflow.cli import main;main()")
    return subprocess.Popen([sys.executable, "-c", code, str(lab.home)], stderr=subprocess.PIPE, text=True)


def _wait_for(lab, tool, count=1):
    for _ in range(200):
        if len(lab.calls(tool)) >= count:
            return
        time.sleep(0.05)
    raise AssertionError(f"{tool} never started")


@pytest.mark.parametrize("how", [signal.SIGTERM, signal.SIGINT])
def test_interrupted_run_resumes_without_repeating_finished_work(lab, how):
    lab.behaviour["hang"] = ["nuclei"]
    proc = _start(lab)
    _wait_for(lab, "nuclei")
    proc.send_signal(how)
    assert proc.wait(15) == 130 and "resume" in proc.stderr.read()
    lab.behaviour["hang"] = []
    out = lab.run()
    assert out.resumed and out.run["status"] == "completed"
    assert len(lab.calls("subfinder")) == len(lab.calls("httpx")) == 1
    assert out.diff.is_baseline and len(out.diff.new_hosts) == 3  # nothing was lost or marked as seen


def test_killed_run_keeps_its_lock_until_the_orphaned_tool_exits(lab):
    lab.behaviour["hang"] = ["httpx"]
    proc = _start(lab)
    _wait_for(lab, "httpx")
    proc.kill()
    proc.wait()
    lab.behaviour["hang"] = []
    with pytest.raises(PipelineError, match="still finishing"):
        lab.run()
    for pid in filter(str.isdigit, os.listdir("/proc")):
        try:
            if str(lab.home / "bin" / "httpx").encode() in open(f"/proc/{pid}/cmdline", "rb").read():
                os.kill(int(pid), signal.SIGKILL)
        except OSError:
            pass
    time.sleep(0.3)
    assert lab.run().resumed


def test_scope_change_starts_a_new_run_instead_of_resuming(lab):
    lab.behaviour["hang"] = ["nuclei"]
    proc = _start(lab)
    _wait_for(lab, "nuclei")
    proc.terminate()
    proc.wait(15)
    lab.behaviour["hang"] = []
    lab.program["out_of_scope"]["domains"].append("b.example.com")
    out = lab.run()
    assert not out.resumed
    assert [r["status"] for r in lab.db.runs("acme")] == ["completed", "abandoned"]


def test_reports_are_redacted_and_escape_target_text(lab):
    lab.behaviour["findings"] = [FINDING]
    lab.behaviour["services"]["a.example.com"]["title"] = "x | [click](https://evil.test) <img src=x>\x1b[31m\u202e"
    out = lab.run()
    saved = "".join(p.read_text() for p in out.out_dir.rglob("*") if p.is_file())
    assert "verysecret1" not in saved and "hunter2x" not in saved
    triage = (out.out_dir / "triage.md").read_text()
    assert "<img" not in triage and "[click](" not in triage and "\x1b" not in triage and "\u202e" not in triage
    draft = next((out.out_dir / "drafts").iterdir()).read_text()
    assert "````http" in draft and "Draft for manual review" in draft and "<b>" not in draft


def test_webhook_failure_is_retried_and_sent_once(lab, monkeypatch):
    lab.settings["notify"] = {"webhook_url": "https://hooks.test/x", "format": "discord"}
    sent, broken = [], [True]

    class Reply:
        def __enter__(self): return self
        def __exit__(self, *a): pass

    class Opener:
        def open(self, request, timeout):
            if broken[0]:
                raise OSError("down")
            sent.append(json.loads(request.data))
            return Reply()

    monkeypatch.setattr(notify.urllib.request, "build_opener", lambda *a: Opener())
    lab.run()
    assert not sent
    broken[0] = False
    lab.run()
    lab.run()
    assert len(sent) == 1 and "baseline" in sent[0]["content"] and sent[0]["allowed_mentions"] == {"parse": []}


def test_cli_diff_report_and_scope(lab):
    lab.run()
    cli = CliRunner()
    home = ["--home", str(lab.home)]
    data = json.loads(cli.invoke(app, ["diff", "acme", "--json", *home]).stdout)
    assert len(data["new_services"]) == 2
    assert cli.invoke(app, ["report", "acme", *home]).exit_code == 0
    assert cli.invoke(app, ["scope", "acme", "a.example.com", *home]).exit_code == 0
    assert cli.invoke(app, ["scope", "acme", "evil.test", *home]).exit_code == 1
    assert "completed" in cli.invoke(app, ["runs", "acme", *home]).stdout
    assert Redactor().text(data["run_id"]) == data["run_id"]
