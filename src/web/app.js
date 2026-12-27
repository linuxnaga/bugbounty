// All text goes through textContent (see h), because titles, hosts and evidence are
// written by scan targets and must never be treated as markup.

const $ = (id) => document.getElementById(id);
const main = $("main");
const STAGES = ["recon", "probe", "discover", "check"];
const TABS = [["changes", "Changes"], ["findings", "Findings"], ["services", "Services"],
  ["endpoints", "Endpoints"], ["scope", "Scope"], ["runs", "Runs"]];
const DONE = ["completed", "partial"];

const state = { program: null, detail: null, tab: "changes", run: null, base: null, finding: null };
let draftConfig = null; // unsaved scope edits: { program, text }
let loadId = 0;

function h(tag, props = {}, ...children) {
  const el = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (value === false || value == null) continue;
    if (key.startsWith("on")) el.addEventListener(key.slice(2), value);
    else if (key in el && key !== "list") el[key] = value;
    else el.setAttribute(key, value === true ? "" : value);
  }
  el.append(...children.flat(9).filter((c) => c != null && c !== false));
  return el;
}

async function api(path, method = "GET", body) {
  let response;
  try {
    response = await fetch("/api/programs" + path, {
      method,
      headers: method === "GET" ? {} : { "Content-Type": "application/json", "X-BountyFlow": "1" },
      body: body && JSON.stringify(body),
    });
  } catch {
    throw new Error("The dashboard is not responding. Check that 'bountyflow serve' is still running.");
  }
  if (response.status === 401) throw new Error("Your session ended. Open the link printed by 'bountyflow serve' again.");
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

let toastTimer;
function toast(message) {
  $("toast").textContent = message;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => ($("toast").textContent = ""), 6000);
}
const attempt = (fn) => async (...args) => {
  try { await fn(...args); } catch (error) { toast(error.message); }
};

const p = (name) => "/" + encodeURIComponent(name);
const when = (iso) => new Date(iso).toLocaleString([], { dateStyle: "medium", timeStyle: "medium" });
const tag = (text, kind = text) => h("span", { className: `tag ${kind}` }, text);
function link(url) {
  if (!/^https?:\/\//i.test(url || "")) return h("span", { className: "mono" }, url || "");
  return h("a", { className: "mono", href: url, target: "_blank", rel: "noopener noreferrer" }, url);
}

// --- navigation -----------------------------------------------------------
function go(changes) {
  const next = { program: state.program?.name, tab: state.tab, run: state.run, base: state.base, ...changes };
  const query = new URLSearchParams();
  if (next.run) query.set("run", next.run);
  if (next.base) query.set("base", next.base);
  return `#/${encodeURIComponent(next.program)}/${next.tab}${query.size ? "?" + query : ""}`;
}

async function route() {
  const id = ++loadId;
  const [path, query] = location.hash.slice(2).split("?");
  const [name, tab] = path.split("/").map(decodeURIComponent);
  const params = new URLSearchParams(query);
  try {
    const programs = await api("");
    if (id !== loadId) return;
    renderRail(programs, name);
    if (!programs.length) return renderWelcome();
    if (!programs.some((x) => x.name === name)) {
      const first = programs.find((x) => x.name !== "example_prog") || programs[0];
      return location.replace(`#/${first.name}/changes`);
    }
    const program = await api(p(name));
    const wanted = params.get("run") || program.runs.find((r) => DONE.includes(r.status))?.id || program.runs[0]?.id;
    const base = params.get("base");
    const detail = wanted
      ? await api(`${p(name)}/runs/${encodeURIComponent(wanted)}${base ? "?base=" + encodeURIComponent(base) : ""}`) : null;
    if (id !== loadId) return;
    if (state.program?.name !== name || state.run !== params.get("run")) state.finding = null;
    Object.assign(state, {
      program, detail, base, run: params.get("run"), tab: TABS.some(([t]) => t === tab) ? tab : "changes",
    });
    render();
    watch();
  } catch (error) {
    if (id === loadId) main.replaceChildren(h("p", { className: "notice bad" }, error.message));
  }
}

function renderRail(programs, current) {
  $("programs").replaceChildren(...programs.map((x) => h("li", {},
    h("a", { href: `#/${x.name}/changes`, "aria-current": x.name === current && "page" },
      h("span", { className: "name" }, x.name),
      x.error ? tag("error", "deny") : x.state !== "idle" ? tag(x.state, "running")
        : ["medium", "low"].filter((s) => x.findings[s]).slice(0, 1).map((s) => tag(`${x.findings[s]} ${s}`, s))))));
}

function renderWelcome() {
  main.replaceChildren(h("h1", {}, "No programs yet"),
    h("p", { className: "empty" }, "Add a program by name, then fill in its scope from the policy page."));
}

// --- program page ---------------------------------------------------------
function render() {
  const { program, detail } = state;
  document.title = `${program.name} · BountyFlow`;
  const d = detail?.diff;
  const counts = d ? {
    changes: detail.totals.new_hosts + detail.totals.new_endpoints + d.new_services.length + d.changed_services.length
      + d.gone_services.length + d.new_findings.length + d.resolved_findings.length,
    findings: detail.findings.length, services: detail.services.length, endpoints: detail.totals.endpoints,
  } : {};
  const usesRun = !["scope", "runs"].includes(state.tab);
  main.replaceChildren(...[
    h("div", { className: "head" },
      h("div", {}, h("h1", {}, program.name),
        h("p", { className: "soft small" },
          program.rps ? `Up to ${program.rps} requests per second. ` : "",
          /^https?:/.test(program.policy_url) && h("a", { href: program.policy_url, target: "_blank", rel: "noopener noreferrer" }, "Program policy"))),
      h("div", { className: "actions", id: "actions" })),
    program.error && h("p", { className: "notice bad" }, `The scope file has a problem, so runs are blocked: ${program.error}`),
    !program.error && !program.authorized && h("p", { className: "notice" },
      "Runs are blocked until you confirm that the policy allows this testing. Set confirmed to true in the ",
      h("a", { href: go({ tab: "scope" }) }, "scope file"), "."),
    h("div", { id: "live" }),
    usesRun && detail && renderCompare(),
    h("nav", { className: "tabs", "aria-label": "Program views" }, TABS.map(([key, label]) =>
      h("a", { href: go({ tab: key }), "aria-current": key === state.tab && "page" }, label,
        counts[key] != null && h("span", { className: "n" }, counts[key].toLocaleString())))),
    h("section", { className: "view" }, usesRun && !detail
      ? h("p", { className: "empty" }, program.activity.state === "idle"
        ? "Nothing here yet. Set the scope, then start the first run to record a baseline."
        : "The first run is in progress. Results appear here when it finishes.")
      : VIEWS[state.tab]()),
  ].filter(Boolean));
  renderActivity(program.activity);
}

function renderCompare() {
  const { program, detail } = state;
  const run = detail.run;
  const earlier = program.runs.filter((r) => r.seq < run.seq && DONE.includes(r.status));
  const option = (r, selected) => h("option", { value: r.id, selected }, `${when(r.started_at)}${DONE[0] === r.status ? "" : `, ${r.status}`}`);
  const incomplete = run.stages.filter((s) => s.failed || s.pending);
  return h("div", {},
    h("div", { className: "compare" },
      h("label", { htmlFor: "run" }, "Run"),
      h("select", { id: "run", onchange: (e) => (location.hash = go({ run: e.target.value, base: null })) },
        program.runs.map((r) => option(r, r.id === run.id))),
      earlier.length ? [h("label", { htmlFor: "base" }, "compared with"),
        h("select", { id: "base", onchange: (e) => (location.hash = go({ run: run.id, base: e.target.value })) },
          earlier.map((r) => option(r, r.id === detail.diff.baseline_id)))]
        : h("span", { className: "soft" }, "First baseline, so there is nothing to compare with."),
      run.status !== "completed" && tag(run.status)),
    run.status === "partial" && h("p", { className: "notice" },
      "Some tools failed, so missing items may not be real changes. ",
      incomplete.map((s) => `${s.stage}: ${s.failed} failed, ${s.pending} not run. ${s.error || ""} `)));
}

const VIEWS = {
  changes() {
    const { diff: d, totals } = state.detail;
    const group = (title, total, rows) => rows.length ? h("div", {}, h("h2", {}, `${title} `, h("span", { className: "soft" }, total.toLocaleString())),
      h("ul", { className: "diff" }, rows, total > rows.length && h("li", {}, h("span"), h("div", { className: "body soft" }, `${(total - rows.length).toLocaleString()} more in the full list`)))) : null;
    const row = (kind, ...body) => h("li", { className: kind },
      h("span", { className: "mark", role: "img", "aria-label": { new: "New", chg: "Changed", del: "Gone" }[kind] }, { new: "+", chg: "~", del: "−" }[kind]),
      h("div", { className: "body" }, body));
    const show = (v) => (Array.isArray(v) ? v.join(", ") : String(v ?? "")) || "empty";
    const all = (list) => list.length;
    const groups = [
      group("New findings", all(d.new_findings), d.new_findings.map((f) => row("new", tag(f.severity), " ", f.name || f.template_id, f.matcher ? ` (${f.matcher})` : "", h("div", {}, link(f.location))))),
      group("Changed services", all(d.changed_services), d.changed_services.map((s) => row("chg", link(s.url),
        Object.entries(s.changes).map(([key, [a, b]]) => h("div", { className: "field" }, h("span", { className: "soft" }, key), h("span", {}, h("del", {}, show(a)), " ", h("ins", {}, show(b)))))))),
      group("New services", all(d.new_services), d.new_services.map((s) => row("new", link(s.url), h("span", { className: "soft" }, ` ${s.status ?? ""} ${s.title || ""}`)))),
      group("No longer responding", all(d.gone_services), d.gone_services.map((u) => row("del", link(u)))),
      group("New hosts", totals.new_hosts, d.new_hosts.map((x) => row("new", h("span", { className: "mono" }, x)))),
      group("New endpoints", totals.new_endpoints, d.new_endpoints.map((x) => row("new", h("span", { className: "mono" }, x)))),
      group("No longer detected", all(d.resolved_findings), d.resolved_findings.map((f) => row("del", `${f.template_id} `, link(f.location)))),
    ].filter(Boolean);
    return groups.length ? h("div", { className: "stack" }, groups)
      : h("p", { className: "empty" }, "No changes. Everything in this run was already known.");
  },

  findings() {
    const { findings, diff, run } = state.detail;
    if (!findings.length) return h("p", { className: "empty" }, "No findings in this run.");
    const fresh = new Set(diff.new_findings.map((f) => `${f.template_id}|${f.matcher}|${f.location}`));
    const pane = h("div", {});
    const buttons = new Map();
    const open = attempt(async (f) => {
      state.finding = f.id;
      buttons.forEach((b, id) => b.setAttribute("aria-pressed", id === f.id));
      const full = await api(`${p(state.program.name)}/runs/${encodeURIComponent(run.id)}/findings/${f.id}`);
      if (state.finding !== f.id) return;
      const copy = attempt(async () => { await navigator.clipboard.writeText(full.draft); toast("Draft copied as Markdown."); });
      pane.replaceChildren(h("div", { className: "stack" },
        h("div", { className: "head" }, h("div", {}, h("h2", {}, full.data.name || full.template_id), link(full.location)),
          h("button", { className: "primary", onclick: copy }, "Copy draft")),
        h("p", {}, tag(full.severity), " ", h("span", { className: "soft small" }, "Severity comes from the check. Reproduce it by hand before you report it.")),
        full.data.description && h("p", {}, full.data.description),
        full.data.extracted?.length > 0 && h("div", {}, h("h3", { className: "small" }, "Extracted"), h("pre", {}, full.data.extracted.join("\n"))),
        full.data.request && h("div", {}, h("h3", { className: "small" }, "Request"), h("pre", {}, full.data.request)),
        full.data.response && h("div", {}, h("h3", { className: "small" }, "Response"), h("pre", {}, full.data.response)),
        h("details", {}, h("summary", {}, "Report draft"), h("pre", {}, full.draft))));
    });
    const items = findings.map((f) => {
      const button = h("button", { className: "pick", "aria-pressed": "false", onclick: () => open(f) },
        tag(f.severity), " ", fresh.has(`${f.template_id}|${f.matcher}|${f.location}`) && [tag("new"), " "],
        f.name || f.template_id, f.matcher && ` (${f.matcher})`, h("span", { className: "mono" }, f.location));
      buttons.set(f.id, button);
      return h("li", { "data-severity": f.severity }, button);
    });
    const filter = h("select", { id: "severity", onchange: (e) => items.forEach((li) => (li.hidden = e.target.value !== "" && li.dataset.severity !== e.target.value)) },
      h("option", { value: "" }, "All severities"), ["medium", "low", "info"].map((s) => h("option", { value: s }, `${s} (${findings.filter((f) => f.severity === s).length})`)));
    open(findings.find((f) => f.id === state.finding) || findings[0]);
    return h("div", { className: "findings" },
      h("div", { className: "stack" }, h("div", { className: "inline" }, h("label", { htmlFor: "severity" }, "Show"), filter), h("ul", { className: "list" }, items)), pane);
  },

  services() {
    const { services, diff } = state.detail;
    if (!services.length) return h("p", { className: "empty" }, "No live web services were found in this run.");
    const fresh = new Set(diff.new_services.map((s) => s.url));
    const changed = new Set(diff.changed_services.map((s) => s.url));
    const rows = services.map((s) => ({
      text: [s.url, s.status, s.title, s.server, s.ip, ...(s.tech || [])].join(" ").toLowerCase(),
      el: h("tr", {}, h("td", { className: "wide" }, link(s.url), " ", !diff.baseline_id ? "" : fresh.has(s.url) ? tag("new") : changed.has(s.url) ? tag("changed", "partial") : ""),
        h("td", { className: "num" }, String(s.status ?? "")), h("td", { className: "wide" }, s.title || "", s.location && h("div", { className: "soft small" }, `redirects to ${s.location}`)),
        h("td", { className: "keep" }, s.server || ""), h("td", {}, (s.tech || []).join(", ")), h("td", { className: "mono keep" }, s.ip || "")),
    }));
    return h("div", {},
      h("input", { type: "search", placeholder: "Filter by host, title or technology", "aria-label": "Filter services", size: 40,
        oninput: (e) => rows.forEach((r) => (r.el.hidden = !r.text.includes(e.target.value.toLowerCase()))) }),
      table(["Service", "Status", "Title", "Server", "Technology", "Address"], rows.map((r) => r.el)));
  },

  endpoints() {
    const { run } = state.detail;
    const out = h("div", {});
    let timer, request = 0;
    const load = attempt(async (q, offset) => {
      const id = ++request;
      const page = await api(`${p(state.program.name)}/runs/${encodeURIComponent(run.id)}/endpoints?${new URLSearchParams({ q, offset })}`);
      if (id !== request) return;
      const last = offset + page.items.length;
      out.replaceChildren(page.total ? table(["Method", "URL", "Found by"], page.items.map((e) => h("tr", {}, h("td", {}, e.method), h("td", { className: "wide mono" }, e.url), h("td", {}, e.source))))
        : h("p", { className: "empty" }, q ? "No endpoints match." : "No endpoints were recorded in this run."),
      page.total > page.items.length && h("div", { className: "compare" },
        h("button", { disabled: offset === 0, onclick: () => load(q, offset - 200) }, "Previous"),
        h("button", { disabled: last >= page.total, onclick: () => load(q, last) }, "Next"),
        h("span", { className: "soft" }, `${offset + 1} to ${last} of ${page.total.toLocaleString()}`)) || "");
    });
    load("", 0);
    return h("div", {}, h("input", { type: "search", placeholder: "Search URLs", "aria-label": "Search endpoints", size: 40,
      oninput: (e) => { clearTimeout(timer); timer = setTimeout(() => load(e.target.value, 0), 200); } }), out);
  },

  scope() {
    const { program } = state;
    const mine = draftConfig?.program === program.name;
    const error = h("p", { className: "notice bad", hidden: true });
    const editor = h("textarea", { id: "config", rows: 32, spellcheck: false, value: mine ? draftConfig.text : program.config,
      oninput: () => { draftConfig = { program: program.name, text: editor.value, hash: (mine && draftConfig?.hash) || program.config_hash }; } });
    const save = async () => {
      error.hidden = true;
      try {
        const saved = await api(p(program.name) + "/config", "PUT", { text: editor.value, config_hash: (draftConfig?.program === program.name && draftConfig.hash) || program.config_hash });
        draftConfig = null;
        toast(saved.running ? "Saved. The active run still uses the old scope; stop it if that matters." : "Scope saved.");
        route();
      } catch (problem) { error.textContent = `Not saved. ${problem.message}`; error.hidden = false; }
    };
    const results = h("div", {});
    const targets = h("textarea", { id: "targets", rows: 5, spellcheck: false, placeholder: "api.example.com\nhttps://example.com/admin" });
    const test = attempt(async () => {
      const list = targets.value.split("\n").map((t) => t.trim()).filter(Boolean);
      if (!list.length) return targets.focus();
      const checked = await api(p(program.name) + "/scope", "POST", { targets: list });
      results.replaceChildren(table(["Result", "Target"], checked.map((c) => h("tr", {}, h("td", {}, c.allowed ? tag("in scope", "allow") : tag("refused", "deny")),
        h("td", { className: "wide" }, h("span", { className: "mono" }, c.target), h("div", { className: "soft small" }, c.reason))))));
    });
    return h("div", { className: "two" },
      h("div", {}, h("label", { htmlFor: "config" }, h("h2", {}, "Scope file")), h("p", { className: "soft small" }, "Checked before saving. Mistakes and unknown keys are refused."), error,
        h("div", { className: "inline" }, editor),
        h("div", { className: "compare" }, h("button", { className: "primary", onclick: save }, "Save scope"),
          h("button", { onclick: () => { draftConfig = null; route(); } }, "Discard edits"))),
      h("div", {}, h("label", { htmlFor: "targets" }, h("h2", {}, "Test targets")), h("p", { className: "soft small" }, "One host, IP or URL per line, tested against the saved scope. Nothing is contacted."),
        h("div", { className: "inline" }, targets), h("div", { className: "compare" }, h("button", { onclick: test }, "Test")), results));
  },

  runs() {
    const { runs } = state.program;
    if (!runs.length) return h("p", { className: "empty" }, "No runs yet.");
    return table(["Started", "Status", "Finished", "Tasks done"], runs.map((r) => h("tr", {},
      h("td", {}, h("a", { href: go({ tab: "changes", run: r.id, base: null }) }, when(r.started_at)), h("div", { className: "soft small mono" }, r.id)),
      h("td", {}, tag(r.status)), h("td", {}, r.finished_at ? when(r.finished_at) : ""),
      h("td", { className: "wide" }, r.stages.map((s) => `${s.stage} ${s.done}/${s.done + s.failed + s.pending}`).join(", ")))));
  },
};

function table(headings, rows) {
  return h("div", { className: "table" }, h("table", {}, h("thead", {}, h("tr", {}, headings.map((x) => h("th", { scope: "col" }, x)))), h("tbody", {}, rows)));
}

// --- live run -------------------------------------------------------------
let poll;
function watch() {
  clearTimeout(poll);
  const name = state.program.name;
  if (state.program.activity.state === "idle") return;
  poll = setTimeout(async () => {
    try {
      const activity = await api(p(name) + "/activity");
      if (state.program?.name !== name) return;
      state.program.activity = activity;
      renderActivity(activity);
      if (activity.state === "idle") {
        // Do not redraw over someone typing in the scope editor.
        if (state.tab !== "scope") await route();
        toast(activity.exit_code ? "The run did not finish cleanly. See the log." : "Run finished.");
        return;
      }
    } catch (error) { toast(error.message); }
    watch();
  }, 2000);
}

function renderActivity(a) {
  const { program } = state;
  const act = (path, body) => attempt(async (event) => {
    event.target.disabled = true;
    try {
      program.activity = await api(p(program.name) + path, "POST", body);
      renderActivity(program.activity);
      watch();
    } finally { event.target.disabled = false; }
  });
  const unfinished = a.state === "idle" && ["running", "interrupted"].includes(a.run?.status);
  const blocked = !!program.error || !program.authorized;
  $("actions").replaceChildren(...(a.state === "idle" ? [
    unfinished && h("button", { disabled: blocked, onclick: act("/start", { fresh: true }) }, "Start over"),
    h("button", { className: "primary", disabled: blocked, onclick: act("/start", {}) }, unfinished ? "Resume run" : "Start run"),
  ] : [h("button", { disabled: a.state === "stopping", onclick: act("/stop", {}) }, a.state === "stopping" ? "Stopping…" : "Stop run")]).filter(Boolean));

  const logOpen = $("live").querySelector("details")?.open;
  const failed = a.state === "idle" && a.exit_code && a.exit_code !== 130;
  if (a.state === "idle" && !failed) return $("live").replaceChildren();
  const stages = Object.fromEntries((a.state !== "starting" && a.run?.stages || []).map((s) => [s.stage, s]));
  $("live").replaceChildren(h("div", { className: "live" },
    h("h2", {}, { starting: "Checking tools and templates", running: "Run in progress", stopping: "Stopping. You can resume later.", idle: "The last run did not finish cleanly" }[a.state]),
    a.state !== "idle" && h("div", { className: "steps" }, STAGES.map((name) => {
      const s = stages[name], total = s ? s.done + s.failed + s.pending : 0;
      return h("div", {}, h("span", {}, name), h("span", { className: "soft small" }, s ? ` ${s.done + s.failed}/${total}${s.failed ? `, ${s.failed} failed` : ""}` : " waiting"),
        h("progress", { max: total || 1, value: s ? s.done + s.failed : 0, "aria-label": name }));
    })),
    a.log.length > 0 && h("details", { open: logOpen ?? !!failed }, h("summary", {}, "Log"), h("pre", {}, a.log.join("\n")))));
}

$("new-program").addEventListener("submit", attempt(async (event) => {
  event.preventDefault();
  const name = $("new-name").value.trim();
  await api("", "POST", { name });
  $("new-name").value = "";
  location.hash = `#/${name}/scope`;
  toast(`${name} added. Replace the example scope with the program's own.`);
}));
addEventListener("beforeunload", (event) => { if (draftConfig) event.preventDefault(); });
addEventListener("hashchange", route);
route();
