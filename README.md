# BountyFlow

A command line pipeline for **authorized** bug bounty work. It finds assets, watches them for
changes, runs safe configuration checks and drafts reports for you to verify by hand. It contains
no exploits, payload generators or brute forcing.

## Install

Needs Python 3.10+ on Linux or macOS.

```bash
python3 -m venv .venv && . .venv/bin/activate
pip install -e .

go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest
go install github.com/projectdiscovery/httpx/cmd/httpx@latest
go install github.com/projectdiscovery/katana/cmd/katana@latest
go install github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest
go install github.com/lc/gau/v2/cmd/gau@latest
nuclei -update-templates

bountyflow doctor        # confirms the tools and templates are usable
```

If `doctor` says httpx is not the expected tool, the Python package's `httpx` command is first on
your PATH. Set `tools.httpx` to the full path, usually `~/go/bin/httpx`.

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

Daily run from cron:

```cron
0 6 * * * cd /path/to/bountyflow && PATH=$HOME/go/bin:$PATH .venv/bin/bountyflow run acme 2>>data/cron.log
```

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
- **Retention.** Nothing is deleted automatically. `data/` and `outputs/` are private to your user.

## Layout

The source is in `src/` and installs under the import name `bountyflow`. Besides the modules in
the original design there are `config.py` (strict YAML loading), `pipeline.py` (order, locking,
resume), `notify.py` (webhook queue), `server.py` with `web/`
(dashboard) and `stages/base.py` (shared helpers).

## Tests

```bash
pip install -e '.[dev]' && pytest
```

The tests run offline against fake tools.
