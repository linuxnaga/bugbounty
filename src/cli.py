"""Command line entry point."""
from __future__ import annotations

import json
import logging
import os
import shutil
import sys
from pathlib import Path
from typing import Annotated, Optional

import typer

from . import __version__
from . import diff as diffing
from .config import ConfigError, Program, Settings, check_name, load_program, load_settings
from .db import Database
from .pipeline import PipelineError, execute, stages_for
from .reporter import Reporter
from .runner import ToolError, verify_tool
from .scope import ScopeError
from .stages.check import select_templates

app = typer.Typer(
    help="Scope-enforced recon, asset monitoring and report drafting for authorized bug bounty work.",
    no_args_is_help=True, add_completion=False, pretty_exceptions_enable=False)

Home = Annotated[Path, typer.Option("--home", envvar="BOUNTYFLOW_HOME", help="Folder holding config/, data/ and outputs/.")]
ProgramName = Annotated[str, typer.Argument(help="Program name, matching config/programs/<name>.yaml.")]
_DEFAULTS = Path(__file__).resolve().parent / "defaults"


def _load(home: Path, name: str) -> tuple[Settings, Program]:
    return load_settings(home), load_program(home, name)


def _database(home: Path) -> Database:
    return Database(home / "data" / "bountyflow.db")


@app.callback()
def _setup(verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Show debug messages.")] = False) -> None:
    os.umask(0o077)  # recon data is sensitive: keep new files private to this user
    logging.basicConfig(format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S", stream=sys.stderr)
    logging.getLogger("bountyflow").setLevel(logging.DEBUG if verbose else logging.INFO)


@app.command()
def init(
    program: Annotated[Optional[str], typer.Argument(help="Also create a scope file for this program.")] = None,
    home: Home = Path("."),
) -> None:
    """Create the folder layout and starter config. Existing files are never overwritten."""
    for folder in ("config/programs", "data", "outputs"):
        (home / folder).mkdir(parents=True, exist_ok=True)
    wanted = {"settings.yaml": home / "config" / "settings.yaml",
              "example_prog.yaml": home / "config" / "programs" / "example_prog.yaml"}
    for source, target in wanted.items():
        if not target.exists():
            shutil.copyfile(_DEFAULTS / source, target)
            typer.echo(f"created {target}")
    if program:
        check_name(program)
        target = home / "config" / "programs" / f"{program}.yaml"
        if target.exists():
            typer.echo(f"{target} already exists, left unchanged")
        else:
            text = (_DEFAULTS / "example_prog.yaml").read_text(encoding="utf-8")
            target.write_text(text.replace("name: example_prog", f"name: {program}"), encoding="utf-8")
            typer.echo(f"created {target}; replace the example scope before running")


@app.command()
def run(
    program: ProgramName,
    home: Home = Path("."),
    fresh: Annotated[bool, typer.Option("--fresh", help="Start a new run instead of resuming an unfinished one.")] = False,
    dry_run: Annotated[bool, typer.Option("--dry-run", help="Show the plan without starting any tool.")] = False,
) -> None:
    """Run the pipeline. An interrupted run with the same scope resumes automatically."""
    settings, prog = _load(home, program)
    if dry_run:
        _show_plan(home, settings, prog)
        return
    try:
        outcome = execute(home, _database(home), settings, prog, fresh=fresh)
    except KeyboardInterrupt:
        typer.echo("Interrupted. Run the same command again to resume.", err=True)
        raise typer.Exit(130) from None
    diff = outcome.diff
    typer.echo(f"Run {outcome.run['id']}: {outcome.run['status']}")
    typer.echo(f"  new: {len(diff.new_hosts)} hosts, {len(diff.new_services)} services, "
               f"{len(diff.new_endpoints)} endpoints, {len(diff.new_findings)} findings")
    typer.echo(f"  changed services: {len(diff.changed_services)}, gone: {len(diff.gone_services)}")
    typer.echo(f"  report: {outcome.out_dir / 'triage.md'}")
    if outcome.run["status"] == "partial":
        raise typer.Exit(3)


def _show_plan(home: Path, settings: Settings, prog: Program) -> None:
    allow, deny = prog.scope.allow, prog.scope.deny
    typer.echo(f"Program {prog.name} (authorization {'confirmed' if prog.authorized else 'NOT confirmed, runs are refused'})")
    typer.echo(f"  in scope:     {', '.join([*sorted(allow.exact), *('*.' + w for w in allow.wildcards), *map(str, allow.cidrs)])}")
    typer.echo(f"  out of scope: {', '.join([*sorted(deny.exact), *('*.' + w for w in deny.wildcards), *map(str, deny.cidrs), *(p.pattern for p in deny.regexes)]) or 'nothing listed'}")
    typer.echo(f"  rate: {prog.rps(settings):g} requests/s, concurrency {settings.limits.concurrency}, "
               f"timeout {settings.limits.command_timeout}s per command")
    typer.echo(f"  stages: {', '.join(s.name for s in stages_for(settings)) or 'none'}")
    typer.echo(f"  subdomain enumeration: {', '.join(prog.scope.enum_roots()) or 'none'}")
    typer.echo(f"  directly listed hosts: {len(prog.scope.seed_hosts())}")
    known = _database(home).known_hosts(prog.name) if (home / "data" / "bountyflow.db").exists() else []
    typer.echo(f"  hosts known from earlier runs and still in scope: {len(prog.scope.filter(known)[0])}")


@app.command()
def diff(
    program: ProgramName,
    home: Home = Path("."),
    run_id: Annotated[Optional[str], typer.Option("--run", help="Run to inspect. Default: the latest finished run.")] = None,
    base_id: Annotated[Optional[str], typer.Option("--base", help="Earlier run to compare with. Default: the one before.")] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Print JSON.")] = False,
) -> None:
    """Show what is new or changed compared with an earlier run."""
    load_program(home, program)
    db = _database(home)
    row = _pick_run(db, program, run_id)
    result = diffing.compute(db, row, db.get_run(program, base_id) if base_id else None)
    if as_json:
        typer.echo(json.dumps(result.to_dict(), indent=2))
        return
    typer.echo(f"{result.run_id} compared with {result.baseline_id or 'nothing (first run)'}")
    groups = [
        ("new host", result.new_hosts),
        ("new service", [f"{s['url']} [{s.get('status')}] {s.get('title', '')}" for s in result.new_services]),
        ("changed", [f"{s['url']} ({', '.join(s['changes'])})" for s in result.changed_services]),
        ("gone", result.gone_services),
        ("new endpoint", result.new_endpoints),
        ("new finding", [f"[{f['severity']}] {f['template_id']} {f['location']}" for f in result.new_findings]),
        ("not detected", [f"{f['template_id']} {f['location']}" for f in result.resolved_findings]),
    ]
    for label, items in groups:
        for item in items:
            typer.echo(f"{label:<13} {item}")
    if not any(items for _, items in groups):
        typer.echo("no changes")


@app.command()
def report(
    program: ProgramName,
    home: Home = Path("."),
    run_id: Annotated[Optional[str], typer.Option("--run", help="Default: the latest finished run.")] = None,
) -> None:
    """Rebuild triage.md, exports and drafts from the database. Overwrites earlier copies."""
    settings, prog = _load(home, program)
    db = _database(home)
    row = _pick_run(db, program, run_id)
    out_dir = home / "outputs" / program / row["id"]
    files = Reporter(db, prog, settings, out_dir).write_all(row, diffing.compute(db, row))
    typer.echo(f"{files[0]} and {len(files) - 1} draft(s)")


@app.command()
def scope(
    program: ProgramName,
    targets: Annotated[list[str], typer.Argument(help="Hosts, IPs or URLs to test.")],
    home: Home = Path("."),
) -> None:
    """Explain whether targets are in scope. Makes no network calls."""
    rules = load_program(home, program).scope
    decisions = [(t, rules.check(t)) for t in targets]
    for target, decision in decisions:
        typer.echo(f"{'ALLOW' if decision else 'DENY ':<5} {target}  ({decision.reason})")
    if not all(d for _, d in decisions):
        raise typer.Exit(1)


@app.command()
def runs(program: ProgramName, home: Home = Path(".")) -> None:
    """List runs and the state of their stages."""
    load_program(home, program)
    db = _database(home)
    for row in db.runs(program):
        stages = ", ".join(f"{t['stage']} {t['done']}/{t['done'] + t['failed'] + t['pending']}" for t in db.task_summary(row["seq"]))
        typer.echo(f"{row['id']}  {row['status']:<11} {stages}")


@app.command()
def doctor(home: Home = Path(".")) -> None:
    """Check that the tools and templates are installed and usable."""
    settings = load_settings(home)
    failed = False
    for name in dict.fromkeys(n for s in stages_for(settings) for n in s.tools(settings)):
        try:
            typer.echo(f"ok      {name}: {verify_tool(name, getattr(settings.tools, name))}")
        except ToolError as exc:
            typer.echo(f"MISSING {exc}")
            failed = True
    if settings.stages.check:
        try:
            approved, refused = select_templates(settings)
            typer.echo(f"ok      templates: {len(approved)} approved, {sum(refused.values())} refused")
            for reason, count in sorted(refused.items(), key=lambda item: -item[1])[:8]:
                typer.echo(f"          {count:>5} refused: {reason}")
            failed = failed or not approved
        except FileNotFoundError as exc:
            typer.echo(f"MISSING {exc}")
            failed = True
    if failed:
        raise typer.Exit(1)


def _pick_run(db: Database, program: str, run_id: str | None):  # noqa: ANN202 (sqlite3.Row or None)
    row = db.get_run(program, run_id) if run_id else db.latest_final(program)
    if row is None:
        raise LookupError(f"{program} has no finished run yet")
    return row


@app.command()
def serve(
    home: Home = Path("."),
    port: Annotated[int, typer.Option(min=1024, max=65535, help="Local port.")] = 8787,
    open_browser: Annotated[bool, typer.Option("--open/--no-open", help="Open the dashboard in your browser.")] = True,
) -> None:
    """Open the web dashboard. It is reachable from this computer only."""
    from .server import create_server

    load_settings(home)
    try:
        server, url = create_server(home, port)
    except OSError as exc:
        raise PipelineError(f"cannot use port {port}: {exc.strerror}; pick another with --port") from exc
    typer.echo(f"Dashboard: {url}\nThe link contains your access key. Press Ctrl-C to stop; active runs keep going.")
    if open_browser:
        import webbrowser

        webbrowser.open(url)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


@app.command()
def version() -> None:
    """Print the version."""
    typer.echo(__version__)


def main() -> None:
    try:
        app()
    except (ConfigError, ScopeError, PipelineError, ToolError, LookupError, FileNotFoundError, ValueError) as exc:
        typer.echo(f"error: {exc}", err=True)
        sys.exit(2)


if __name__ == "__main__":
    main()
