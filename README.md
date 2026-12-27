# BountyFlow

A command line pipeline for **authorized** bug bounty work. It finds assets, watches them for
changes, runs safe configuration checks and drafts reports for you to verify by hand. It contains
no exploits, payload generators or brute forcing.

## Install

Needs Python 3.10+ on Linux or macOS.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .

bountyflow setup         # installs Go if it is missing, the scanning tools and the check templates
```

`setup` skips what already works, so run it again if a step fails. It puts Go in
`~/.local/share/bountyflow/go` and the tools in `~/go/bin`; neither has to be on your PATH. On a Mac,
katana also needs Apple's command line tools (`xcode-select --install`). `bountyflow setup --upgrade`
updates everything and `bountyflow doctor` checks it.

### Update from 0.2

Replace the code, keep your `config/`, `data/` and `outputs/` folders and run `pip install -e .` again,
because there is a new dependency. The database is upgraded the first time it is opened, and a copy from
before the upgrade is kept as `data/bountyflow.schema1.bak`. Version 0.2 cannot open the upgraded file.

## Use

```bash
bountyflow init acme                       # creates config/programs/acme.yaml
# edit the scope, then set authorization.confirmed: true
bountyflow scope acme api.acme.com         # explains one decision, offline
bountyflow run acme --dry-run              # shows the plan, starts nothing
bountyflow run acme                        # runs, or resumes an interrupted run
bountyflow diff acme                       # new and changed since the previous run
bountyflow report acme                     # rebuilds reports from the database
bountyflow runs acme                       # run history
bountyflow findings acme                   # findings with their number and status
bountyflow review acme 12 --status dismissed --note "expected"
bountyflow import acme scope.csv           # scope file from a HackerOne or Bugcrowd table
bountyflow schedule set acme --at 06:30    # add --day monday for a weekly run
bountyflow submissions                     # reports, payouts and response times per program
```

Commands use the current folder unless you pass `--home` or set `BOUNTYFLOW_HOME`.
`run` exits with 0 when complete, 3 when some tool failed, 2 on an error and 130 when interrupted.

### Dashboard

```bash
bountyflow serve                           # opens http://127.0.0.1:8787 in your browser
```

The dashboard shows what changed, findings with evidence and report drafts, services, endpoints
and run history. You can also start, stop and resume runs, add programs, edit the scope file and
test targets against it. It starts the same `bountyflow run` command you would type, so all scope,
rate and template rules apply.

- It listens on this computer only and needs the key in the printed link, which changes each time
  you start it. To use it on a remote machine, forward the port:
  `ssh -L 8787:127.0.0.1:8787 user@host`.
- Set any `${VARIABLE}` your program headers use before starting it, because runs inherit its
  environment.
- Runs keep going when you close it.
- Service and finding links open the target in your own browser. Those visits are not covered by
  BountyFlow's rate limit or program headers.

### Findings and reports

- Statuses are new, confirmed, reported, duplicate and dismissed. They carry over to later runs, and
  dismissed findings no longer appear in changes, alerts, triage or drafts. Private notes never appear in a
  report.
- Open a finding to write your steps and impact, score it with CVSS 3.1, add screenshots and choose a
  HackerOne, Bugcrowd or general layout. `platform:` in the program file sets the default. The page lists
  what is still missing. BountyFlow never submits anything.
- Text is masked when it is saved. **Screenshots are not**, so check them yourself.

### Scheduled runs

Set them under Runs and schedule. They start while the dashboard is open. Tick "Also run while the dashboard
is closed", or run `bountyflow schedule background on`, to add a job that looks for due runs every five
minutes (launchd on macOS, cron on Linux). `background off` removes it.

- A run missed while the computer was off or asleep starts once, when it is back.
- Alerts go to `notify.webhook_url` and, on macOS, to a notification. Only news triggers one.
- Background runs do not see variables from your shell. Put values for `${VARIABLES}` in `config/.env`, one
  `NAME=value` per line. Git ignores that file.
- macOS may block background access to Desktop, Documents and Downloads, so keep the folder elsewhere.

### Scope import

Paste a table in the Scope tab or use `bountyflow import`. You see every row before anything is saved, and you
have to confirm the authorization again. Rows that cannot be written exactly, such as one path on a shared
host, are left out with a reason. An excluded host also excludes everything below it. Always compare the result
with the policy page.

### Passive checks

The `passive` stage reports certificates that expire soon, missing security headers and DNS aliases that end
at a name that does not exist or at a hosting service that answers 404. It reuses the responses of the probe
stage and asks your own DNS resolver, so the target gets no extra requests. These are hints to verify, and
many programs do not accept missing headers alone. Do not register or claim an abandoned name unless the
policy allows it.

Results are in `outputs/<program>/<run_id>/`: `triage.md`, `drafts/`, `diff.json`, three JSONL
exports and redacted tool logs under `raw/`.

## Scope rules

| Rule | Matches |
| --- | --- |
| `example.com` | that exact host only |
| `*.example.com` | every subdomain at any depth, not `example.com` itself |
| `cidrs: [203.0.113.0/28]` | IP targets in the range |
| `regex:` (out_of_scope only) | host name or full URL, ignoring case, also after percent-decoding |

- `out_of_scope` always wins. Anything that cannot be parsed is refused, and so are unknown keys
  in the YAML files.
- Scope is checked when a target is found, when it is loaded from the database and again right
  before a tool starts. At that point the host is also resolved. A host that points into an
  excluded range, or to a private address that `in_scope` does not list, is skipped.
- Redirects are recorded, never followed.
- Regex rules cannot use lookaround or backreferences, because the crawler could not enforce them.

## What counts as a safe check

Severity is not a safety rating: plenty of low and medium nuclei templates send POST requests,
injection strings or default passwords. BountyFlow reads each template first and runs it only if
it consists of plain GET/HEAD requests or TLS handshakes to the target. Payload lists, raw
requests, scripts, callbacks, login headers, attack strings and paths that look state-changing are
all refused, and so is any option it does not recognise. Templates that request a path your scope
excludes are dropped for that program. `bountyflow doctor` shows the counts.

## Limits worth knowing

- **Rate.** The lower of `limits.max_rps` and the program's `max_rps` applies, and tools run one at
  a time per program. httpx and katana refill their allowance every second, so one rolling second
  can briefly contain up to twice the limit. If a program's limit is strict, set half of it.
  Two *different* programs can run at once, each with its own limit.
- **Time.** The default checks send roughly 1,600 requests per service, about 5.5 minutes at 5
  requests per second. Trim `check.template_paths` for large programs.
- **DNS.** Hosts are resolved just before use, but the tool resolves again itself. A name that
  changes between the two lookups is not fully covered.
- **Third parties.** subfinder and gau ask public sources about your target domains. The target's
  rate limit does not apply to those requests.
- **Redaction** is pattern based and will miss some secrets. Read every draft before sending it.
  Program headers are visible in local process lists while a tool runs.
- **Retention.** Nothing is deleted automatically. `data/` and `outputs/` are private to your user, and
  screenshots are kept in `data/attachments/`.

## Layout

The source is in `src/` and installs under the import name `bountyflow`. Besides the modules in
the original design there are `config.py` (strict YAML loading), `pipeline.py` (order, locking,
resume), `notify.py` (webhook queue), `schedule.py` (scheduled runs), `installer.py` (setup),
`scope_import.py`, `cvss.py`, `tracker.py` (submissions), `server.py` with `web/` (dashboard),
`stages/passive.py` and `stages/base.py` (shared helpers).

## Tests

```bash
pip install -e '.[dev]' && pytest
```

The tests run offline against fake tools.
