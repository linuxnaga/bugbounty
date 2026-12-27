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

from . import __version__, installer, notify, scope_import, tracker
from . import diff as diffing
from . import schedule as scheduling
from .config import ConfigError, Program, Settings, check_name, load_program, load_settings, raw_program
from .db import REVIEW_STATUSES, Database
from .pipeline import PipelineError, execute, stages_for
from .redactor import Redactor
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
    scheduled: Annotated[bool, typer.Option("--scheduled", hidden=True)] = False,
) -> None:
    """Run the pipeline. An interrupted run with the same scope resumes automatically."""
    if scheduled:
        _scheduled_run(home, program)
        return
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


def _scheduled_run(home: Path, program: str) -> None:
    """Nobody is watching, so record how it went and show a notification when there is news."""
    db, desktop = _database(home), True
    try:
        settings, prog = _load(home, program)
        desktop = settings.notify.desktop
        outcome = execute(home, db, settings, prog)
    except KeyboardInterrupt:
        db.schedule_result(program, "interrupted; the next run resumes it")
        raise typer.Exit(130) from None
    except Exception as exc:
        db.schedule_result(program, f"failed: {exc}"[:500])
        if desktop:
            scheduling.desktop_notify(f"The scheduled run of {program} failed. Open the dashboard for details.")
        raise
    status = outcome.run["status"]
    db.schedule_result(program, status)
    message = notify.build_message(outcome.diff, status, 1)
    if message and desktop:
        scheduling.desktop_notify(message.splitlines()[0])
    if status == "partial":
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
def setup(
    home: Home = Path("."),
    upgrade: Annotated[bool, typer.Option("--upgrade", help="Also update tools that already work.")] = False,
) -> None:
    """Install Go if it is missing, then the scanning tools and check templates."""
    if not (home / "config" / "settings.yaml").exists():
        init(None, home)
    settings = load_settings(home)
    failed = installer.install_tools(settings, typer.echo, upgrade)
    if "nuclei" not in failed and not installer.install_templates(settings, typer.echo):
        failed.append("templates")
    if failed:
        typer.echo(f"Not finished: {', '.join(failed)}. Fix the message above and run 'bountyflow setup' again.", err=True)
        raise typer.Exit(1)
    typer.echo("Everything is installed. Checking it:")
    doctor(home)


@app.command()
def findings(
    program: ProgramName,
    home: Home = Path("."),
    show_all: Annotated[bool, typer.Option("--all", help="Include dismissed findings.")] = False,
) -> None:
    """List the findings of the latest finished run with their status."""
    db = _database(home)
    rows = db.findings(_pick_run(db, program, None)["seq"])
    for f in rows:
        if show_all or f["status"] != "dismissed":
            typer.echo(f"{f['id']:>5}  {f['severity']:<7} {f['status']:<10} {f['data'].get('name') or f['template_id']}  {f['location']}")
    hidden = sum(f["status"] == "dismissed" for f in rows)
    if hidden and not show_all:
        typer.echo(f"{hidden} dismissed, shown with --all")


@app.command()
def review(
    program: ProgramName,
    finding: Annotated[int, typer.Argument(help="Number shown by 'bountyflow findings'.")],
    status: Annotated[Optional[str], typer.Option(help=", ".join(REVIEW_STATUSES))] = None,
    note: Annotated[Optional[str], typer.Option(help="Private note. It never appears in a report.")] = None,
    home: Home = Path("."),
) -> None:
    """Set the status or note of a finding. It carries over to later runs."""
    settings, prog = _load(home, program)
    db = _database(home)
    if db.finding_program(finding) != program:
        raise LookupError(f"{program} has no finding {finding}")
    redactor = Redactor(prog.secret_literals, settings.report.extra_redact_patterns)
    changes = {k: v for k, v in {"status": status, "note": None if note is None else redactor.text(note)}.items() if v is not None}
    if not changes:
        raise ValueError("give --status, --note or both")
    db.review(finding, **changes)
    typer.echo(f"finding {finding} updated")


@app.command("import")
def import_scope(
    program: ProgramName,
    table: Annotated[Path, typer.Argument(help="Text or CSV file with the program's scope table.", exists=True, dir_okay=False)],
    home: Home = Path("."),
    yes: Annotated[bool, typer.Option("--yes", help="Save without asking.")] = False,
) -> None:
    """Create or replace a program's scope from a HackerOne or Bugcrowd table, after you review it."""
    check_name(program)
    target = home / "config" / "programs" / f"{program}.yaml"
    text = table.read_text(encoding="utf-8")
    entries = scope_import.parse(text)
    for e in entries:
        label = {"in": "IN  ", "out": "OUT ", "skip": "LEFT OUT"}[e.section]
        typer.echo(f"{label:<8} {e.source}{f'  ({e.reason})' if e.reason else ''}")
    current = raw_program(home, program) if target.exists() else {}
    proposal = scope_import.build(program, current, [(e.source, e.section) for e in entries],
                                  "hackerone" if scope_import.looks_like_hackerone(text) else None)
    typer.echo(f"\n{proposal}")
    if not any(e.section == "in" for e in entries):
        raise ValueError("no in-scope target was recognised, so nothing was saved")
    if not yes and not typer.confirm(f"{'Replace' if target.exists() else 'Create'} {target}?"):
        raise typer.Exit(1)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(proposal, encoding="utf-8")
    load_program(home, program)
    typer.echo(f"saved {target}; compare it with the policy, then set authorization.confirmed to true")


@app.command()
def submissions(home: Home = Path(".")) -> None:
    """Summarise submitted reports, payouts and response times. Add them in the dashboard."""
    db = _database(home)
    names = tracker.programs(db)
    for name in names:
        s = tracker.summary(db, name)
        paid = ", ".join(f"{v} {c}" for c, v in s["paid"].items()) or "nothing yet"
        first = "no answer yet" if s["response_days"] is None else f"{s['response_days']:g} days"
        typer.echo(f"{name}: {s['total']} submitted, {s['open']} open, {s['resolved']} resolved, paid {paid}, median first response {first}")
    if not names:
        typer.echo("no submissions recorded")


schedule_app = typer.Typer(help="Daily or weekly runs.", no_args_is_help=True)
app.add_typer(schedule_app, name="schedule")


@schedule_app.command("set")
def schedule_set(
    program: ProgramName,
    at: Annotated[str, typer.Option(help="Local time, such as 06:30.")],
    day: Annotated[Optional[str], typer.Option(help="Day name for a weekly run. Default: every day.")] = None,
    home: Home = Path("."),
) -> None:
    """Run a program every day, or every week with --day."""
    load_program(home, program)
    if day is not None and day.lower() not in scheduling.DAYS:
        raise ValueError(f"--day must be one of {', '.join(scheduling.DAYS)}")
    scheduling.save(_database(home), program, True, scheduling.DAYS.index(day.lower()) if day else None, at)
    typer.echo(f"{program} runs {f'every {day.capitalize()}' if day else 'every day'} at {at}")
    if not scheduling.Background(home).status()["installed"]:
        typer.echo("It only starts while the dashboard is open. To change that, run: bountyflow schedule background on")


@schedule_app.command("off")
def schedule_off(program: ProgramName, home: Home = Path(".")) -> None:
    """Turn a program's schedule off."""
    db = _database(home)
    row = db.schedule(program)
    if row is None:
        raise LookupError(f"{program} has no schedule")
    scheduling.save(db, program, False, row["weekday"], row["at"])
    typer.echo(f"schedule of {program} is off")


@schedule_app.command("list")
def schedule_list(home: Home = Path(".")) -> None:
    """Show every schedule and how its last run went."""
    for row in _database(home).schedules():
        when = "every day" if row["weekday"] is None else f"every {scheduling.DAYS[row['weekday']].capitalize()}"
        typer.echo(f"{row['program']}: {when} at {row['at']}{'' if row['enabled'] else ' (off)'}  {row['last_result']}".rstrip())
    typer.echo(f"background job: {'on' if scheduling.Background(home).status()['installed'] else 'off'}")


@schedule_app.command("background")
def schedule_background(
    state: Annotated[str, typer.Argument(help="on or off")],
    home: Home = Path("."),
) -> None:
    """Let scheduled runs start while the dashboard is closed (launchd on macOS, cron on Linux)."""
    if state not in ("on", "off"):
        raise ValueError("say on or off")
    job = scheduling.Background(home)
    job.install() if state == "on" else job.remove()
    typer.echo(f"background job is {state}")
    if state == "on" and job.status()["warning"]:
        typer.echo(job.status()["warning"])


@schedule_app.command("tick", hidden=True)
def schedule_tick(home: Home = Path(".")) -> None:
    """Start the runs that are due. The background job calls this."""
    for name in scheduling.start_due(home):
        typer.echo(f"started {name}")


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
    if failed:
        typer.echo("Run 'bountyflow setup' to install what is missing.")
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
    scheduling.watch(home)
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
    except (LookupError, FileNotFoundError, ValueError, RuntimeError) as exc:
        typer.echo(f"error: {exc}", err=True)
        sys.exit(2)


if __name__ == "__main__":
    main()
