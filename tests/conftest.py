"""Offline test setup: fake tools stand in for the real binaries."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest
import yaml

from bountyflow.config import load_program, load_settings
from bountyflow.db import Database
from bountyflow.pipeline import execute

# One script plays every tool. behaviour.json controls its output, and each start is logged.
FAKE = '''#!{python}
import json, pathlib, sys, time
home = pathlib.Path({home!r})
name = pathlib.Path(sys.argv[0]).name
args = sys.argv[1:]
if args in (["-version"], ["--version"]):
    print({{"gau": "gau version: 2"}}.get(name, "projectdiscovery.io " + name)); sys.exit()
flag = lambda f: args[args.index(f) + 1]
targets = pathlib.Path(flag("-l")).read_text().split() if "-l" in args else []
with open(home / "calls.jsonl", "a") as f:
    f.write(json.dumps([name, args, targets]) + "\\n")
b = json.loads((home / "behaviour.json").read_text())
if name in b.get("hang", []):
    print("", flush=True); time.sleep(60)
if name == "subfinder":
    for h in b["subdomains"]: print(json.dumps({{"host": h}}))
elif name == "httpx":
    for h in targets:
        if h in b["services"]: print(json.dumps({{"url": "https://" + h, **b["services"][h]}}))
elif name == "gau":
    print("\\n".join(b.get("urls", [])))
elif name == "katana":
    for u in b.get("crawl", []): print(json.dumps({{"request": {{"method": "GET", "endpoint": u}}}}))
elif name == "nuclei":
    for r in b.get("findings", []):
        if r["matched-at"].startswith(flag("-u")): print(json.dumps(r))
sys.exit(1 if name in b.get("fail", []) else 0)
'''

TEMPLATE = """id: demo-check
info: {name: Demo, severity: low, tags: misconfig}
http:
  - method: GET
    path: ["{{BaseURL}}/demo"]
    matchers: [{type: status, status: [200]}]
"""


class Lab:
    def __init__(self, home: Path) -> None:
        self.home = home
        self.addresses: dict[str, list[str]] = {}
        self.aliases: dict[str, str] = {}  # host -> missing name that its CNAME ends at
        self.behaviour = {
            "subdomains": ["a.example.com", "b.example.com", "legacy.example.com", "evil.test"],
            "services": {"a.example.com": {"status_code": 200, "title": "A"},
                         "b.example.com": {"status_code": 200, "title": "B"}},
        }
        (home / "bin").mkdir(parents=True)
        (home / "config" / "programs").mkdir(parents=True)
        (home / "nt" / "http").mkdir(parents=True)
        (home / "nt" / "http" / "demo.yaml").write_text(TEMPLATE)
        for name in ("subfinder", "httpx", "katana", "gau", "nuclei"):
            tool = home / "bin" / name
            tool.write_text(FAKE.format(python=sys.executable, home=str(home)))
            tool.chmod(0o755)
        self.settings = {
            "tools": {n: str(home / "bin" / n) for n in ("subfinder", "httpx", "katana", "gau", "nuclei")},
            "check": {"templates_dir": str(home / "nt"), "template_paths": ["http"]},
        }
        self.program = {
            "authorization": {"policy_url": "https://example.com/policy", "confirmed": True},
            "in_scope": {"domains": ["example.com", "*.example.com"]},
            "out_of_scope": {"domains": ["legacy.example.com"]},
        }

    def save(self) -> None:
        (self.home / "behaviour.json").write_text(json.dumps(self.behaviour))
        (self.home / "config" / "settings.yaml").write_text(yaml.safe_dump(self.settings))
        (self.home / "config" / "programs" / "acme.yaml").write_text(yaml.safe_dump(self.program))

    def run(self, **kwargs):
        self.save()
        self.db = Database(self.home / "data" / "bountyflow.db")
        return execute(self.home, self.db, load_settings(self.home), load_program(self.home, "acme"),
                       resolver=lambda h: self.addresses.get(h, ["93.184.216.34"]), dangling=self.aliases.get, **kwargs)

    def calls(self, tool: str) -> list[tuple[list[str], list[str]]]:
        path = self.home / "calls.jsonl"
        rows = [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        return [(args, targets) for name, args, targets in rows if name == tool]


@pytest.fixture
def lab(tmp_path: Path) -> Lab:
    return Lab(tmp_path)
