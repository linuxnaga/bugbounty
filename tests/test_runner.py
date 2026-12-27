import os
import sys
import time

import pytest

from bountyflow.redactor import Redactor
from bountyflow.runner import Runner, ToolError, rate_flags, verify_tool


def run(tmp_path, code, timeout=10, limit=10_000_000, **kwargs):
    runner = Runner(tmp_path, Redactor(["s3cret-literal"]), timeout, limit)
    return runner.run([sys.executable, "-c", code], "t", **kwargs)


def test_output_is_parsed_and_logs_are_redacted(tmp_path):
    result = run(tmp_path, "import sys;print('{\"password\":\"hunter2x\",\"a\":1}');print('api_key=abcd1234',file=sys.stderr);print('s3cret-literal')")
    assert result.error is None and result.records == [{"password": "[REDACTED:secret]", "a": 1}]
    text = "".join(p.read_text() for p in tmp_path.iterdir())
    assert not any(s in text for s in ("hunter2x", "abcd1234", "s3cret-literal"))


def test_timeout_stops_grandchildren_and_keeps_partial_output(tmp_path):
    code = ("import subprocess,sys,time;p=subprocess.Popen([sys.executable,'-c','import time;time.sleep(60)']);"
            "print('{\"pid\":%d}'%p.pid,flush=True);time.sleep(60)")
    result = run(tmp_path, code, timeout=1.5)
    assert result.timed_out and "timed out" in result.error
    time.sleep(0.2)
    stat = f"/proc/{result.records[0]['pid']}/stat"
    assert not os.path.exists(stat) or open(stat).read().split()[2] == "Z"


def test_output_cap_and_exit_code(tmp_path):
    assert run(tmp_path, "while True: print('x'*1000)", limit=50_000, parse="lines").truncated
    assert "exit code 3" in run(tmp_path, "import sys;sys.exit(3)").error


def test_environment_is_minimal(tmp_path, monkeypatch):
    monkeypatch.setenv("PDCP_API_KEY", "x")
    result = run(tmp_path, "import os;print('PDCP_API_KEY' in os.environ, 'PATH' in os.environ)", parse="lines")
    assert result.records == ["False True"]


def test_rate_flags_never_round_up():
    assert rate_flags(2.9, 5, "-rd", "-c") == ["-rl", "2", "-c", "5"]
    assert rate_flags(0.4, 5, "-delay", "-t", "s") == ["-rl", "1", "-t", "1", "-delay", "3s"]


def test_same_named_tool_is_rejected(tmp_path):
    fake = tmp_path / "httpx"
    fake.write_text("#!/bin/sh\necho 'The httpx command line client'\n")
    fake.chmod(0o755)
    with pytest.raises(ToolError, match="not the expected"):
        verify_tool("httpx", str(fake))
    with pytest.raises(ToolError, match="not found"):
        verify_tool("httpx", "no-such-binary-x")
