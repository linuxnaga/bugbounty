// All text goes through textContent (see h), because titles, hosts and evidence are
// written by scan targets and must never be treated as markup.

const $ = (id) => document.getElementById(id);
const main = $("main");
const STAGES = ["recon", "probe", "passive", "discover", "check"];
const REVIEWS = ["new", "confirmed", "reported", "duplicate", "dismissed"];
const PLATFORMS = [["generic", "General"], ["hackerone", "HackerOne"], ["bugcrowd", "Bugcrowd"]];
const DAYS = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
const SUBMISSION = ["submitted", "needs info", "triaged", "resolved", "duplicate", "informative", "not applicable"];
const CVSS = [
  ["AV", "Attack vector", { N: "Network", A: "Adjacent", L: "Local", P: "Physical" }],
  ["AC", "Attack complexity", { L: "Low", H: "High" }],
  ["PR", "Privileges required", { N: "None", L: "Low", H: "High" }],
  ["UI", "User interaction", { N: "None", R: "Required" }],
  ["S", "Scope", { U: "Unchanged", C: "Changed" }],
  ["C", "Confidentiality", { N: "None", L: "Low", H: "High" }],
  ["I", "Integrity", { N: "None", L: "Low", H: "High" }],
  ["A", "Availability", { N: "None", L: "Low", H: "High" }],
];
const TABS = [["changes", "Changes"], ["findings", "Findings"], ["services", "Services"],
  ["endpoints", "Endpoints"], ["scope", "Scope"],
  ["submissions", "Submissions"], ["runs", "Runs and schedule"]];
const DONE = ["completed", "partial"];

const state = { program: null, detail: null, tab: "changes", run: null, base: null, finding: null };
let draftConfig = null; // unsaved scope edits: { program, text }
let loadId = 0;
let attachImage = null; // set while a finding is open, so that a screenshot can be pasted
let newSubmission = null; // finding to prefill the submission form with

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

async function api(path, method = "GET", body, root = "/api/programs") {
  let response;
  try {
    response = await fetch(root + path, {
      method,
      headers: method === "GET" ? {} : { "Content-Type": body instanceof Blob ? "application/octet-stream" : "application/json", "X-BountyFlow": "1" },
      body: body instanceof Blob ? body : body && JSON.stringify(body),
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
const select = (props, choices, value) => h("select", props, choices.map(([key, label]) => h("option", { value: key, selected: key === value }, label)));
const same = (list) => list.map((x) => [x, x]);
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
  attachImage = null;
  try {
    const programs = await api("");
    if (id !== loadId) return;
    renderRail(programs, name);
    if (name === "~submissions") {
      const rows = await api("/overview", "GET", undefined, "/api");
      return id === loadId && renderOverview(rows);
    }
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
    if (state.program?.name !== name) state.platform = null;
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
  $("overview").toggleAttribute("aria-current", current === "~submissions");
  $("programs").replaceChildren(...programs.map((x) => h("li", {},
    h("a", { href: `#/${x.name}/changes`, "aria-current": x.name === current && "page" },
      h("span", { className: "name" }, x.name),
      x.error ? tag("error", "deny") : x.state !== "idle" ? tag(x.state, "running")
        : ["medium", "low"].filter((s) => x.findings[s]).slice(0, 1).map((s) => tag(`${x.findings[s]} ${s}`, s))))));
}

function renderOverview(rows) {
  clearTimeout(poll);
  state.program = null;
  document.title = "Payouts and response times · BountyFlow";
  const days = (n) => (n == null ? "" : `${n} days`);
  main.replaceChildren(h("h1", {}, "Payouts and response times"),
    rows.length ? table(["Program", "Reports", "Open", "Resolved", "Paid", "First response", "Closed after"], rows.map((r) => h("tr", {},
      h("td", {}, h("a", { href: `#/${encodeURIComponent(r.program)}/submissions` }, r.program)), h("td", { className: "num" }, String(r.total)),
      h("td", { className: "num" }, String(r.open)), h("td", { className: "num" }, String(r.resolved)),
      h("td", { className: "num" }, money(r.paid)), h("td", { className: "num" }, days(r.response_days)), h("td", { className: "num" }, days(r.closing_days)))))
      : h("p", { className: "empty" }, "No reports recorded yet. Open a program and use its Submissions tab, or start from a finding."),
    rows.length > 0 && h("p", { className: "soft small" }, "Response times are medians, counted from the submission date.") || "");
}
const money = (paid) => Object.entries(paid).map(([currency, amount]) => `${amount} ${currency}`).join(", ") || "0";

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
    findings: detail.findings.filter((f) => f.status !== "dismissed").length, services: detail.services.length, endpoints: detail.totals.endpoints,
  } : {};
  counts.submissions = program.submissions.length;
  const usesRun = !["scope", "submissions", "runs"].includes(state.tab);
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

function findingPane(f, full, run, reload, refresh) {
  const path = `${p(state.program.name)}/findings/${f.id}`;
  let saving = Promise.resolve();
  const save = (changes) => (saving = store(changes));
  const store = async (changes) => {
    const saved = await api(path, "PUT", changes);
    Object.assign(full, saved);
    if (saved.status) f.status = saved.status;
    refresh();
    await updateReport();
    toast("Saved.");
    return saved;
  };
  // Text is saved when you leave the field. Secrets come back masked.
  const text = (key, rows, placeholder) => {
    const area = h("textarea", { id: `f-${key}`, className: "stacked", rows, placeholder, value: full[key],
      onchange: attempt(async () => { const sent = area.value; const saved = await save({ [key]: sent }); if (area.value === sent) area.value = saved[key]; }) });
    return area;
  };
  const report = h("div", { className: "stack" });
  const query = () => `?platform=${platform.value}`;
  const updateReport = async () => {
    const now = await api(`${p(state.program.name)}/runs/${encodeURIComponent(run.id)}/findings/${f.id}${query()}`);
    showReport(now);
  };
  const copy = (value, what) => attempt(async () => { await navigator.clipboard.writeText(value); toast(`${what} copied.`); });
  const showReport = (now) => {
    const bundle = `/api/programs${p(state.program.name)}/runs/${encodeURIComponent(run.id)}/findings/${f.id}/bundle${query()}`;
    report.replaceChildren(
      now.missing.length ? h("div", { className: "notice" }, "Before you submit:", h("ul", { className: "todo" }, now.missing.map((m) => h("li", {}, m))))
        : h("p", { className: "soft small" }, "Nothing is missing. Check the policy, known issues and the evidence once more before you submit."),
      h("div", { className: "table" }, h("table", {}, h("tbody", {}, now.fields.map(([label, value]) => h("tr", {}, h("th", { scope: "row" }, label), h("td", { className: "wide" }, value)))))),
      h("div", { className: "actions" }, h("button", { className: "primary", onclick: copy(now.draft, "Report text") }, "Copy report"),
        h("button", { onclick: copy(now.fields[0][1], "Title") }, "Copy title"),
        h("a", { className: "button", href: bundle, download: "" }, "Download with screenshots"),
        h("button", { onclick: () => { newSubmission = { finding_id: f.id, title: now.fields[0][1] }; location.hash = go({ tab: "submissions" }); } }, "Record submission")),
      h("details", {}, h("summary", {}, "Report text"), h("pre", {}, now.draft)));
    score.textContent = now.score ? `${now.score[0]} ${now.score[1]}` : "Not scored";
  };
  const platform = select({ id: "platform", onchange: attempt(async (e) => { state.platform = e.target.value; await updateReport(); }) }, PLATFORMS, full.platform);

  // Severity: the vector is saved once every metric is chosen.
  const score = h("strong", {});
  const chosen = Object.fromEntries((full.cvss || "").split("/").slice(1).map((x) => x.split(":")));
  const metrics = h("div", { className: "form" }, CVSS.map(([key, label, values]) => h("div", {}, h("label", { htmlFor: `m-${key}` }, label),
    select({ id: `m-${key}`, onchange: attempt(async (e) => {
      chosen[key] = e.target.value;
      const picked = CVSS.filter(([k]) => chosen[k]).length;
      if (picked === CVSS.length) await save({ cvss: "CVSS:3.1/" + CVSS.map(([k]) => `${k}:${chosen[k]}`).join("/") });
      else score.textContent = `${CVSS.length - picked} left to choose`;
    }) }, [["", "Choose"], ...Object.entries(values)], chosen[key] || ""))));

  const shots = h("div", { className: "shots" }, full.attachments.map((a) => {
    const url = `/api/programs${p(state.program.name)}/attachments/${a.id}`;
    return h("figure", {}, h("a", { href: url, target: "_blank" }, h("img", { src: url, alt: a.name })), h("figcaption", {}, a.name),
      h("button", { onclick: attempt(async () => { await api(`${p(state.program.name)}/attachments/${a.id}`, "DELETE"); await reload(); }) }, "Remove"));
  }));
  attachImage = attempt(async (files) => {
    document.activeElement?.blur(); // saves text that is still being typed, before the pane is redrawn
    await saving;
    for (const file of files) await api(`${path}/attachments?name=${encodeURIComponent(file.name || "screenshot")}`, "POST", file);
    await reload();
  });
  const upload = h("input", { type: "file", id: "shots", accept: "image/png,image/jpeg,image/gif", multiple: true, onchange: () => attachImage([...upload.files]) });
  const status = select({ id: "review", onchange: attempt((e) => save({ status: e.target.value })) }, same(REVIEWS), full.status);
  showReport(full);
  return h("div", { className: "stack" },
    h("div", {}, h("h2", {}, full.data.name || full.template_id), link(full.location)),
    h("p", {}, tag(full.severity), " ", h("span", { className: "soft small" }, "Severity comes from the check. Reproduce it by hand before you report it.")),
    full.data.description && h("p", {}, full.data.description),
    h("div", { className: "panel" },
      h("div", { className: "inline" }, h("label", { htmlFor: "review" }, "Status"), status),
      h("div", {}, h("label", { className: "field-label", htmlFor: "f-note" }, "Private note, never part of a report"), text("note", 2, ""))),
    full.data.extracted?.length > 0 && h("div", {}, h("h3", { className: "small" }, "Details"), h("pre", {}, full.data.extracted.join("\n"))),
    full.data.request && h("details", {}, h("summary", {}, "Request"), h("pre", {}, full.data.request)),
    full.data.response && h("details", {}, h("summary", {}, "Response"), h("pre", {}, full.data.response)),
    h("div", { className: "panel" },
      h("div", { className: "head" }, h("h2", {}, "Report"), h("div", { className: "inline" }, h("label", { htmlFor: "platform" }, "Layout"), platform)),
      h("div", {}, h("label", { className: "field-label", htmlFor: "f-steps" }, "Steps you used to reproduce it"), text("steps", 5, "1. Open …")),
      h("div", {}, h("label", { className: "field-label", htmlFor: "f-impact" }, "Impact you confirmed"), text("impact", 3, "")),
      h("details", { open: !!full.cvss }, h("summary", {}, "Severity score (CVSS 3.1): ", score), h("div", { className: "view" }, metrics)),
      h("div", {}, h("label", { className: "field-label", htmlFor: "shots" }, "Screenshots. Choose files or paste one here. They are not masked, so check them for secrets."), upload), shots,
      report));
}
document.addEventListener("paste", (event) => {
  const images = [...(event.clipboardData?.files || [])].filter((file) => file.type.startsWith("image/"));
  if (images.length && attachImage && state.tab === "findings") { event.preventDefault(); attachImage(images); }
});

function importPanel(program, putInEditor) {
  const out = h("div", {});
  const pasted = h("textarea", { id: "paste", rows: 6, spellcheck: false, placeholder: "Paste the scope table, or the CSV that HackerOne lets you download" });
  const read = attempt(async () => {
    const found = await api(p(program.name) + "/import", "POST", { text: pasted.value });
    if (!found.entries.length) { out.replaceChildren(h("p", { className: "notice" }, "No domains, URLs or IP ranges were recognised in this text.")); return; }
    const rows = found.entries.map((e, i) => ({ e, choice: select({ "aria-label": `Use of ${e.source}`, id: `import-${i}` }, [["in", "In scope"], ["out", "Out of scope"], ["skip", "Leave out"]], e.section) }));
    const build = attempt(async () => {
      const made = await api(p(program.name) + "/proposal", "POST", { platform: found.platform, choices: rows.map((r) => [r.e.source, r.choice.value]) });
      putInEditor(made.text);
      toast("The proposal is in the editor. Nothing is saved yet.");
    });
    const lost = found.entries.filter((e) => e.reason.startsWith("EXCLUSION")).length;
    out.replaceChildren(
      lost ? h("p", { className: "notice bad" }, `${lost} exclusion(s) could not be written as rules. Add them by hand under out_of_scope before you run anything.`) : "",
      table(["Target", "Use"], rows.map((r) => h("tr", {}, h("td", { className: "wide" }, h("span", { className: "mono" }, r.e.source), r.e.reason && h("div", { className: "soft small" }, r.e.reason)), h("td", {}, r.choice)))),
      h("div", { className: "compare" }, h("button", { className: "primary", onclick: build }, "Put into the editor")),
      h("p", { className: "soft small" }, "This replaces the scope rules in the editor and asks you to confirm the authorization again."));
  });
  return h("div", {}, h("label", { htmlFor: "paste" }, h("h2", {}, "Import a scope table")),
    h("p", { className: "soft small" }, "Works with HackerOne and Bugcrowd tables. You check every row before anything is saved."),
    h("div", { className: "inline" }, pasted), h("div", { className: "compare" }, h("button", { onclick: read }, "Read table")), out);
}

function schedulePanel(program) {
  const s = program.schedule, b = program.background;
  const day = select({ id: "day" }, [["", "Every day"], ...DAYS.map((d, i) => [String(i), `Every ${d}`])], s?.weekday == null ? "" : String(s.weekday));
  const at = h("input", { id: "at", type: "time", required: true, value: s?.at || "06:30" });
  const save = (enabled) => attempt(async () => {
    await api(p(program.name) + "/schedule", "PUT", { enabled, weekday: day.value === "" ? null : Number(day.value), at: at.value });
    toast(enabled ? "Schedule saved." : "Schedule turned off.");
    route();
  });
  const [time, ...result] = (s?.last_result || "").split(" ");
  return h("div", { className: "panel" }, h("h2", {}, "Schedule"),
    h("p", { className: "soft small" }, s?.enabled ? `Next run ${when(s.next)}. ` : "No scheduled runs. ", "You are only alerted about new or changed assets and new findings."),
    s?.last_result && h("p", { className: result[0] === "failed:" ? "notice bad" : "small" }, `Last scheduled run, ${when(time)}: ${result.join(" ")}`),
    h("div", { className: "compare" }, h("label", { htmlFor: "day" }, "Run"), day, h("label", { htmlFor: "at" }, "at"), at,
      h("button", { className: "primary", onclick: save(true) }, s?.enabled ? "Save schedule" : "Turn on"),
      s?.enabled && h("button", { onclick: save(false) }, "Turn off")),
    h("label", { className: "check" }, h("input", { type: "checkbox", checked: b.installed, disabled: !b.supported, onchange: async (e) => {
      try {
        program.background = await api("/background", "PUT", { enabled: e.target.checked }, "/api");
        toast(e.target.checked ? "Scheduled runs now start while the dashboard is closed." : "Scheduled runs now need the dashboard to be open.");
      } catch (error) { toast(error.message); }
      route();
    } }), h("span", {}, "Also run while the dashboard is closed", h("span", { className: "soft small" }, " Applies to every program. A run missed while the computer was asleep starts when it wakes."))),
    b.warning && h("p", { className: "notice" }, b.warning));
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
    const rows = new Map();
    const severity = h("select", { id: "severity", "aria-label": "Severity" });
    const status = h("select", { id: "status", "aria-label": "Status" });
    const refresh = () => {
      const count = (test) => findings.filter(test).length;
      const [sev, stat] = [severity.value, status.value];
      severity.replaceChildren(...[["", "All severities"], ...["medium", "low", "info"].map((s) => [s, `${s} (${count((f) => f.severity === s)})`])]
        .map(([v, l]) => h("option", { value: v, selected: v === sev }, l)));
      status.replaceChildren(...[["", `Not dismissed (${count((f) => f.status !== "dismissed")})`], ...REVIEWS.map((s) => [s, `${s} (${count((f) => f.status === s)})`]), ["all", `All (${findings.length})`]]
        .map(([v, l]) => h("option", { value: v, selected: v === stat }, l)));
      findings.forEach((f) => {
        const row = rows.get(f.id);
        row.li.hidden = (sev && f.severity !== sev) || (stat === "" ? f.status === "dismissed" : stat !== "all" && f.status !== stat);
        row.mark.replaceChildren(f.status === "new" ? "" : tag(f.status));
      });
    };
    const open = attempt(async (f) => {
      state.finding = f.id;
      rows.forEach((row, id) => row.button.setAttribute("aria-pressed", id === f.id));
      const platform = state.platform ? `?platform=${state.platform}` : "";
      const full = await api(`${p(state.program.name)}/runs/${encodeURIComponent(run.id)}/findings/${f.id}${platform}`);
      if (state.finding === f.id && pane.isConnected) pane.replaceChildren(findingPane(f, full, run, () => open(f), refresh));
    });
    const items = findings.map((f) => {
      const mark = h("span", {});
      const button = h("button", { className: "pick", "aria-pressed": "false", onclick: () => open(f) },
        tag(f.severity), " ", fresh.has(`${f.template_id}|${f.matcher}|${f.location}`) && [tag("new this run", "new"), " "], mark, " ",
        f.name || f.template_id, f.matcher && ` (${f.matcher})`, h("span", { className: "mono" }, f.location));
      const li = h("li", {}, button);
      rows.set(f.id, { li, mark, button });
      return li;
    });
    severity.addEventListener("change", refresh);
    status.addEventListener("change", refresh);
    refresh();
    const first = findings.find((f) => f.id === state.finding) || findings.find((f) => f.status !== "dismissed");
    if (first) setTimeout(() => open(first)); // after the pane is on the page
    else pane.append(h("p", { className: "empty" }, "Every finding in this run is dismissed. Choose All to see them."));
    return h("div", { className: "findings" },
      h("div", { className: "stack" }, h("div", { className: "inline" }, severity, status), h("ul", { className: "list" }, items)), pane);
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
    const putInEditor = (text) => {
      draftConfig = { program: program.name, text, hash: (draftConfig?.program === program.name && draftConfig.hash) || program.config_hash };
      editor.value = text;
      editor.scrollIntoView({ block: "nearest" });
    };
    return h("div", { className: "two" },
      h("div", {}, h("label", { htmlFor: "config" }, h("h2", {}, "Scope file")), h("p", { className: "soft small" }, "Checked before saving. Mistakes and unknown keys are refused."), error,
        h("div", { className: "inline" }, editor),
        h("div", { className: "compare" }, h("button", { className: "primary", onclick: save }, "Save scope"),
          h("button", { onclick: () => { draftConfig = null; route(); } }, "Discard edits"))),
      h("div", { className: "stack" }, importPanel(program, putInEditor), h("div", {}, h("label", { htmlFor: "targets" }, h("h2", {}, "Test targets")), h("p", { className: "soft small" }, "One host, IP or URL per line, tested against the saved scope. Nothing is contacted."),
        h("div", { className: "inline" }, targets), h("div", { className: "compare" }, h("button", { onclick: test }, "Test")), results)));
  },

  submissions() {
    const { program } = state;
    const t = program.tracker;
    const form = h("div", {});
    const edit = (row) => {
      const input = (key, label, props = {}) => h("div", { className: props.full && "full" }, h("label", { htmlFor: `s-${key}` }, label),
        h("input", { id: `s-${key}`, name: key, value: row[key] ?? "", ...props, full: null }));
      const el = h("form", { className: "panel", onsubmit: attempt(async (event) => {
        event.preventDefault();
        const values = { ...Object.fromEntries(new FormData(el)), finding_id: row.finding_id ?? null };
        await api(`${p(program.name)}/submissions${row.id ? "/" + row.id : ""}`, row.id ? "PUT" : "POST", values);
        toast("Saved.");
        route();
      }) },
      h("h2", {}, row.id ? "Edit submission" : "Record a submission"),
      h("div", { className: "form" }, input("title", "Title", { required: true, full: true }), input("reference", "Link or report number"),
        h("div", {}, h("label", { htmlFor: "s-status" }, "Status"), select({ id: "s-status", name: "status" }, same(SUBMISSION), row.status || "submitted")),
        input("submitted_on", "Submitted on", { type: "date", required: true }), input("responded_on", "First response", { type: "date" }), input("closed_on", "Closed on", { type: "date" }),
        input("payout", "Payout", { inputMode: "decimal" }), input("currency", "Currency", { maxLength: 5 }), input("note", "Note", { full: true })),
      h("div", { className: "actions" }, h("button", { className: "primary" }, "Save"), h("button", { type: "button", onclick: () => form.replaceChildren(add) }, "Cancel"),
        row.id && h("button", { type: "button", onclick: attempt(async () => {
          if (!confirm(`Delete the record of "${row.title}"?`)) return;
          await api(`${p(program.name)}/submissions/${row.id}`, "DELETE");
          route();
        }) }, "Delete")));
      form.replaceChildren(el);
      el.scrollIntoView({ block: "nearest" });
    };
    const local = new Date();
    const today = `${local.getFullYear()}-${String(local.getMonth() + 1).padStart(2, "0")}-${String(local.getDate()).padStart(2, "0")}`;
    const blank = { submitted_on: today, currency: program.submissions[0]?.currency || "USD" };
    const add = h("button", { className: "primary", onclick: () => edit(blank) }, "Record a submission");
    form.append(add);
    if (newSubmission) { edit({ ...blank, ...newSubmission }); newSubmission = null; }
    const stat = (label, value) => h("div", {}, h("strong", {}, value), h("span", { className: "soft small" }, label));
    const days = (n) => (n == null ? "–" : `${n} days`);
    return h("div", { className: "stack" },
      t.total > 0 && h("div", { className: "stats" }, stat("submitted", String(t.total)), stat("open", String(t.open)), stat("paid", money(t.paid)),
        stat("median first response", days(t.response_days)), stat("median time to close", days(t.closing_days))),
      form,
      program.submissions.length ? table(["Report", "Status", "Submitted", "First response", "Closed", "Payout", ""], program.submissions.map((r) => h("tr", {},
        h("td", { className: "wide" }, r.title, r.reference && h("div", {}, link(r.reference)), r.note && h("div", { className: "soft small" }, r.note)), h("td", {}, tag(r.status)),
        h("td", { className: "keep" }, r.submitted_on), h("td", { className: "keep" }, r.responded_on || ""), h("td", { className: "keep" }, r.closed_on || ""),
        h("td", { className: "num keep" }, Number(r.payout) ? `${r.payout} ${r.currency}` : ""), h("td", {}, h("button", { onclick: () => edit(r) }, "Edit")))))
        : h("p", { className: "empty" }, "Nothing recorded yet. BountyFlow never submits for you; record a report here after you send it."));
  },

  runs() {
    const { runs } = state.program;
    return h("div", { className: "stack" }, schedulePanel(state.program), !runs.length ? h("p", { className: "empty" }, "No runs yet.") : table(["Started", "Status", "Finished", "Tasks done"], runs.map((r) => h("tr", {},
      h("td", {}, h("a", { href: go({ tab: "changes", run: r.id, base: null }) }, when(r.started_at)), h("div", { className: "soft small mono" }, r.id)),
      h("td", {}, tag(r.status)), h("td", {}, r.finished_at ? when(r.finished_at) : ""),
      h("td", { className: "wide" }, r.stages.map((s) => `${s.stage} ${s.done}/${s.done + s.failed + s.pending}`).join(", "))))));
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
        // Do not redraw over someone typing.
        const typing = main.contains(document.activeElement) && document.activeElement.matches("input, textarea");
        if (state.tab !== "scope" && !typing) await route();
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
