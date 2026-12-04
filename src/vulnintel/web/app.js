// VulnIntel web app. No framework, no build step: hash routing over static JSON.

const $view = document.getElementById("view");
const $tip = document.getElementById("tooltip");

const TIERS = ["P1", "P2", "P3", "P4"];
const TIER_LABEL = { P1: "Act now", P2: "This sprint", P3: "Backlog", P4: "Monitor" };
const TIER_ICON = {
  P1: '<svg viewBox="0 0 12 12" aria-hidden="true"><path d="M3.5 0h5L12 3.5v5L8.5 12h-5L0 8.5v-5Z"/></svg>',
  P2: '<svg viewBox="0 0 12 12" aria-hidden="true"><path d="M6 0.5 12 11.5H0Z"/></svg>',
  P3: '<svg viewBox="0 0 12 12" aria-hidden="true"><path d="M6 0 12 6 6 12 0 6Z"/></svg>',
  P4: '<svg viewBox="0 0 12 12" aria-hidden="true"><circle cx="6" cy="6" r="5"/></svg>',
};
const FACTORS = {
  kev: "In CISA KEV",
  kev_ransomware: "Ransomware use",
  gov_advisory: "FBI / NSA / joint advisory",
  epss: "EPSS percentile",
  network: "Network attack vector",
  adjacent: "Adjacent attack vector",
  no_privileges: "No privileges required",
  no_user_interaction: "No user interaction",
  cvss: "CVSS base score",
  ot: "OT footprint",
  remote_unauth_check: "Remote unauth check",
};
const SOURCE_NAMES = {
  nvd: "NVD", "cisa-kev": "CISA KEV", "first-epss": "FIRST EPSS", "cisa-csaf": "CISA ICS (CSAF)",
  "cisa-aa": "CISA joint advisories", "fbi-ic3": "FBI IC3", nsa: "NSA",
};
const STATUSES = { "": "Untriaged", investigating: "Investigating", content: "Content built", na: "Not applicable" };
const PAGE = 50;

const state = { summary: null, cves: [], byId: new Map(), advisories: [], quality: null, details: new Map() };

// ------------------------------------------------------------------ helpers

const esc = (v) =>
  String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
const fmt = (n, d = 0) => (n == null ? "–" : Number(n).toLocaleString(undefined, { maximumFractionDigits: d, minimumFractionDigits: d }));
const pct = (p) => (p == null ? "–" : `${Math.round(p * 100)}%`);
const date = (s) => (s ? String(s).slice(0, 10) : "–");
const tier = (t, lg = false) => `<span class="tier ${t}${lg ? " lg" : ""}" title="${t}: ${TIER_LABEL[t]}">${TIER_ICON[t]}${t}</span>`;
const domain = (d) => `<span class="tag"><i class="sw" style="background:var(--${d.toLowerCase()})"></i>${d}</span>`;
const cveLink = (id) => (state.byId.has(id) ? `<a href="#/cve/${id}">${id}</a>` : `<span title="Not in the current queue">${id}</span>`);
const affected = (c) => [c.vendor, c.product].filter(Boolean).join(" · ");

async function getJSON(path) {
  const res = await fetch(path, { cache: "no-cache" });
  if (!res.ok) throw new Error(`${path}: HTTP ${res.status}`);
  return res.json();
}

// Analyst triage state lives in this browser only.
const triage = {
  key: "vulnintel.triage",
  all() { try { return JSON.parse(localStorage.getItem(this.key)) || {}; } catch { return {}; } },
  get(id) { return this.all()[id] || { status: "", note: "" }; },
  set(id, value) {
    const all = this.all();
    if (!value.status && !value.note) delete all[id];
    else all[id] = { ...value, updated: new Date().toISOString() };
    localStorage.setItem(this.key, JSON.stringify(all));
  },
};

function tooltip(el, html) {
  const show = (e) => {
    $tip.innerHTML = html;
    $tip.hidden = false;
    const r = e.type === "focus" ? el.getBoundingClientRect() : null;
    const x = r ? r.left + r.width / 2 : e.clientX;
    const y = r ? r.top : e.clientY;
    const w = $tip.offsetWidth, h = $tip.offsetHeight;
    $tip.style.left = `${Math.min(window.innerWidth - w - 8, Math.max(8, x - w / 2))}px`;
    $tip.style.top = `${y - h - 12 < 8 ? y + 18 : y - h - 12}px`;
  };
  const hide = () => ($tip.hidden = true);
  el.addEventListener("mousemove", show);
  el.addEventListener("focus", show);
  el.addEventListener("mouseleave", hide);
  el.addEventListener("blur", hide);
}

function download(name, text, type = "text/plain") {
  const a = Object.assign(document.createElement("a"), {
    href: URL.createObjectURL(new Blob([text], { type })),
    download: name,
  });
  a.click();
  URL.revokeObjectURL(a.href);
}

// ------------------------------------------------------------------ charts

// Tall segmented bars: priority tiers split by domain.
function tierChart(tiers) {
  const rows = [["All", "all"], ["IT", "IT"], ["OT", "OT"]];
  const body = rows
    .map(([label, key]) => {
      const total = TIERS.reduce((s, t) => s + tiers[t][key], 0);
      const parts = TIERS.filter((t) => tiers[t][key] > 0)
        .map((t) => {
          const n = tiers[t][key];
          const share = n / total;
          return `<div class="part ${t}" tabindex="0" style="flex:${n} 1 0"
                   data-tip="<b>${label} · ${t} ${TIER_LABEL[t]}</b>${fmt(n)} CVEs · ${Math.round(share * 100)}%"
                   aria-label="${label}, ${t}: ${n} CVEs, ${Math.round(share * 100)} percent">${share >= 0.08 ? fmt(n) : ""}</div>`;
        })
        .join("");
      return `<div class="row-label">${label}</div>
              <div class="seg${total ? "" : " empty"}" role="img" aria-label="${label}: ${total} CVEs">${parts}</div>
              <div class="row-total num">${fmt(total)}</div>`;
    })
    .join("");
  const table = `<table class="small"><thead><tr><th>Domain</th>${TIERS.map((t) => `<th class="r">${t}</th>`).join("")}</tr></thead>
    <tbody>${rows.map(([l, k]) => `<tr><td>${l}</td>${TIERS.map((t) => `<td class="r num">${tiers[t][k]}</td>`).join("")}</tr>`).join("")}</tbody></table>`;
  return `<div class="seg-rows">${body}</div>
    <div class="legend">${TIERS.map((t) => `<span><i style="background:var(--${t.toLowerCase()})"></i>${t} ${TIER_LABEL[t]}</span>`).join("")}</div>
    <details class="small" style="margin-top:10px"><summary class="toggle-table">Show as table</summary>${table}</details>`;
}

function wireTips(root) {
  root.querySelectorAll("[data-tip]").forEach((el) => tooltip(el, el.dataset.tip));
}

// Horizontal bars: points per scoring factor (single series, one hue).
function breakdownChart(why) {
  const entries = Object.entries(why).sort((a, b) => b[1] - a[1]);
  if (!entries.length) return `<p class="muted">No scoring factors apply.</p>`;
  const max = Math.max(30, ...entries.map(([, v]) => v));
  return `<div class="bars">${entries
    .map(
      ([k, v]) => `<div class="name">${esc(FACTORS[k] || k)}</div>
        <div class="track"><div class="fill" style="width:${(v / max) * 100}%" data-tip="<b>${esc(FACTORS[k] || k)}</b>+${fmt(v, 1)} points"></div></div>
        <div class="val num">+${fmt(v, v % 1 ? 1 : 0)}</div>`,
    )
    .join("")}</div>`;
}

// ------------------------------------------------------------------ views

function viewOverview() {
  const { counts, tiers, windowDays, runs } = state.summary;
  const top = state.cves.filter((c) => c.active).slice(0, 8);
  const recent = state.advisories.filter((a) => a.recent).slice(0, 7);

  const tiles = [
    ["Active CVEs", counts.active, `changed in the last ${windowDays} days`, "#/queue"],
    [`${tier("P1")} Act now`, counts.p1, "score 70 and up", "#/queue?tier=P1"],
    [`${tier("P2")} This sprint`, counts.p2, "score 50 to 69", "#/queue?tier=P2"],
    ["OT CVEs", counts.ot, "ICS advisory or OT vendor", "#/queue?domain=OT"],
    ["Newly exploited", counts.newKev, "added to CISA KEV", "#/queue?kev=1"],
    ["Data quality flags", counts.flags, "NVD vs CISA gaps", "#/quality"],
  ];

  $view.innerHTML = `
    <div class="head">
      <div><h1>Overview</h1><p class="sub">What changed in the last ${windowDays} days and what to act on first.</p></div>
      <a class="btn primary" href="#/queue">Open triage queue</a>
    </div>
    <div class="tiles">${tiles
      .map(([l, v, n, href]) => `<a class="tile" href="${href}"><div class="label">${l}</div><div class="value">${fmt(v)}</div><div class="note">${n}</div></a>`)
      .join("")}</div>
    <div class="grid side-main">
      <div class="stack">
        <section class="card">
          <header><h2>Priority by domain</h2><span class="muted small">active CVEs</span></header>
          ${tierChart(tiers)}
        </section>
        <section class="card">
          <header><h2>Top priorities</h2><a class="small" href="#/queue">See all</a></header>
          ${top.length ? `<ul class="list">${top
            .map(
              (c) => `<li>${tier(c.tier)}<div class="grow"><div class="line"><a class="mono" href="#/cve/${c.id}"><b>${c.id}</b></a>
                <span class="muted"> ${esc(affected(c))}</span></div>
                <div class="tags" style="margin-top:4px">${domain(c.domain)}${c.kev ? '<span class="tag kev">KEV</span>' : ""}${c.gov.length ? `<span class="tag gov">${esc(c.gov.join(", "))}</span>` : ""}</div></div>
                <div class="score num">${fmt(c.score)}</div></li>`,
            )
            .join("")}</ul>` : `<p class="empty">No active CVEs in this window.</p>`}
        </section>
      </div>
      <div class="stack">
        <section class="card">
          <header><h2>Latest advisories</h2><a class="small" href="#/advisories">All</a></header>
          ${recent.length ? `<ul class="list">${recent
            .map(
              (a) => `<li><div class="grow"><div class="line title">${esc(a.title || a.id)}</div>
                <div class="muted small">${a.kind === "ics" ? "CISA ICS" : esc(a.agencies.join(", ") || SOURCE_NAMES[a.source])} · ${date(a.date)} · ${a.cves.length} CVE${a.cves.length === 1 ? "" : "s"}</div></div></li>`,
            )
            .join("")}</ul>` : `<p class="muted">None in this window.</p>`}
        </section>
        <section class="card">
          <header><h2>Source health</h2><span class="muted small">last run</span></header>
          <ul class="list health">${runs
            .map(
              (r) => `<li class="${r.status === "ok" ? "ok" : "err"}"><span class="dot"></span>
                <div class="grow"><div>${esc(SOURCE_NAMES[r.source] || r.source)}</div>
                <div class="muted small line" title="${esc(r.status)}">${r.status === "ok" ? `${fmt(r.records)} records` : "Failed"} · ${date(r.started)}</div></div>
                <span class="small muted">${r.status === "ok" ? "OK" : "Error"}</span></li>`,
            )
            .join("")}</ul>
        </section>
      </div>
    </div>`;
  wireTips($view);
}

function parseQuery(q) {
  const p = new URLSearchParams(q);
  return {
    q: p.get("q") || "",
    tier: (p.get("tier") || "").split(",").filter(Boolean),
    domain: p.get("domain") || "",
    kev: p.get("kev") === "1",
    gov: p.get("gov") === "1",
    all: p.get("all") === "1",
    status: p.get("status") ?? "any",
    sort: p.get("sort") || "score",
    dir: p.get("dir") || "desc",
    page: Math.max(1, parseInt(p.get("page") || "1", 10)),
  };
}

function writeQuery(f) {
  const p = new URLSearchParams();
  if (f.q) p.set("q", f.q);
  if (f.tier.length) p.set("tier", f.tier.join(","));
  if (f.domain) p.set("domain", f.domain);
  if (f.kev) p.set("kev", "1");
  if (f.gov) p.set("gov", "1");
  if (f.all) p.set("all", "1");
  if (f.status !== "any") p.set("status", f.status);
  if (f.sort !== "score") p.set("sort", f.sort);
  if (f.dir !== "desc") p.set("dir", f.dir);
  if (f.page > 1) p.set("page", f.page);
  const s = p.toString();
  history.replaceState(null, "", `#/queue${s ? `?${s}` : ""}`);
}

function filterCves(f) {
  const notes = triage.all();
  const q = f.q.trim().toLowerCase();
  let rows = state.cves.filter((c) => {
    if (!f.all && !c.active) return false;
    if (f.tier.length && !f.tier.includes(c.tier)) return false;
    if (f.domain && c.domain !== f.domain) return false;
    if (f.kev && !c.kev) return false;
    if (f.gov && !c.gov.length) return false;
    if (f.status !== "any" && (notes[c.id]?.status || "") !== f.status) return false;
    if (q) {
      const hay = `${c.id} ${c.vendor || ""} ${c.product || ""} ${c.desc || ""} ${c.gov.join(" ")}`.toLowerCase();
      if (!q.split(/\s+/).every((w) => hay.includes(w))) return false;
    }
    return true;
  });
  const key = {
    score: (c) => c.score, cve: (c) => c.id, cvss: (c) => c.cvss ?? -1, epss: (c) => c.epssPct ?? -1,
    affected: (c) => affected(c).toLowerCase(), modified: (c) => c.modified || c.kevAdded || "",
  }[f.sort] || ((c) => c.score);
  const mul = f.dir === "asc" ? 1 : -1;
  rows = rows.slice().sort((a, b) => {
    const x = key(a), y = key(b);
    return (x > y ? 1 : x < y ? -1 : 0) * mul || (b.score - a.score);
  });
  return rows;
}

function viewQueue(query) {
  const f = parseQuery(query);
  $view.innerHTML = `
    <div class="head">
      <div><h1>Triage queue</h1><p class="sub">Every CVE scored by the rubric. Click a row for the full breakdown.</p></div>
      <div class="toolbar" style="margin:0">
        <button class="btn" id="export-csv" type="button">Export CSV</button>
        <button class="btn" id="export-notes" type="button">Export triage notes</button>
      </div>
    </div>
    <div class="toolbar">
      <label class="search"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 2a8 8 0 0 1 6.3 12.9l5.4 5.4-1.4 1.4-5.4-5.4A8 8 0 1 1 10 2Zm0 2a6 6 0 1 0 0 12 6 6 0 0 0 0-12Z"/></svg>
        <input id="q" type="search" placeholder="Search CVE, vendor, product, description" value="${esc(f.q)}" aria-label="Search"></label>
      ${TIERS.map((t) => `<button class="chip" type="button" data-tier="${t}" aria-pressed="${f.tier.includes(t)}"><i style="background:var(--${t.toLowerCase()})"></i>${t}</button>`).join("")}
      <select class="chip" id="domain" aria-label="Domain">
        <option value="">IT + OT</option><option value="IT" ${f.domain === "IT" ? "selected" : ""}>IT only</option><option value="OT" ${f.domain === "OT" ? "selected" : ""}>OT only</option>
      </select>
      <button class="chip" type="button" data-flag="kev" aria-pressed="${f.kev}">In KEV</button>
      <button class="chip" type="button" data-flag="gov" aria-pressed="${f.gov}">FBI / NSA</button>
      <select class="chip" id="status" aria-label="Triage status">
        <option value="any">Any status</option>
        ${Object.entries(STATUSES).map(([k, v]) => `<option value="${k}" ${f.status === k ? "selected" : ""}>${v}</option>`).join("")}
      </select>
      <button class="chip" type="button" data-flag="all" aria-pressed="${f.all}" title="Include P1, P2 and KEV entries outside the window">Include older</button>
    </div>
    <div id="results"></div>`;

  const render = () => {
    writeQuery(f);
    const rows = filterCves(f);
    const pages = Math.max(1, Math.ceil(rows.length / PAGE));
    f.page = Math.min(f.page, pages);
    const slice = rows.slice((f.page - 1) * PAGE, f.page * PAGE);
    const notes = triage.all();
    const th = (key, label, cls = "") => {
      const active = f.sort === key;
      return `<th class="${cls}" ${active ? `aria-sort="${f.dir === "asc" ? "ascending" : "descending"}"` : ""}>
        <button type="button" data-sort="${key}">${label}${active ? (f.dir === "asc" ? " ↑" : " ↓") : ""}</button></th>`;
    };
    document.getElementById("results").innerHTML = rows.length
      ? `<div class="table-wrap"><table>
          <thead><tr><th>Tier</th>${th("cve", "CVE")}${th("score", "Score", "r")}<th>Domain</th>${th("affected", "Affected")}
            ${th("cvss", "CVSS", "r")}${th("epss", "EPSS pct", "r")}<th>Signals</th><th>Status</th>${th("modified", "Updated")}</tr></thead>
          <tbody>${slice
            .map((c) => {
              const s = notes[c.id]?.status || "";
              return `<tr class="click" data-id="${c.id}" tabindex="0">
                <td>${tier(c.tier)}</td>
                <td><a class="cve" href="#/cve/${c.id}">${c.id}</a></td>
                <td class="r num"><b>${fmt(c.score)}</b></td>
                <td>${domain(c.domain)}</td>
                <td><div class="aff" title="${esc(affected(c))}">${esc(affected(c)) || '<span class="muted">–</span>'}</div></td>
                <td class="r num">${fmt(c.cvss, 1)}</td>
                <td class="r num">${pct(c.epssPct)}</td>
                <td><div class="tags">${c.kev ? `<span class="tag kev">KEV${c.ransomware ? " · ransomware" : ""}</span>` : ""}${c.gov.length ? `<span class="tag gov">${esc(c.gov.join(", "))}</span>` : ""}</div></td>
                <td>${s ? `<span class="status-pill ${s}">${STATUSES[s]}</span>` : '<span class="muted small">–</span>'}</td>
                <td class="num muted nowrap">${date(c.modified || c.kevAdded)}</td></tr>`;
            })
            .join("")}</tbody></table></div>
        <div class="pager"><span>${fmt(rows.length)} CVEs · page ${f.page} of ${pages}</span>
          <span class="toolbar" style="margin:0"><button class="btn" data-page="-1" ${f.page <= 1 ? "disabled" : ""}>Previous</button>
          <button class="btn" data-page="1" ${f.page >= pages ? "disabled" : ""}>Next</button></span></div>`
      : `<div class="card empty">No CVEs match these filters.</div>`;
    state.lastRows = rows;
  };

  let timer;
  $view.querySelector("#q").addEventListener("input", (e) => {
    clearTimeout(timer);
    timer = setTimeout(() => { f.q = e.target.value; f.page = 1; render(); }, 120);
  });
  $view.querySelectorAll("[data-tier]").forEach((b) =>
    b.addEventListener("click", () => {
      const t = b.dataset.tier;
      f.tier = f.tier.includes(t) ? f.tier.filter((x) => x !== t) : [...f.tier, t];
      b.setAttribute("aria-pressed", f.tier.includes(t));
      f.page = 1; render();
    }),
  );
  $view.querySelectorAll("[data-flag]").forEach((b) =>
    b.addEventListener("click", () => {
      const k = b.dataset.flag;
      f[k] = !f[k];
      b.setAttribute("aria-pressed", f[k]);
      f.page = 1; render();
    }),
  );
  $view.querySelector("#domain").addEventListener("change", (e) => { f.domain = e.target.value; f.page = 1; render(); });
  $view.querySelector("#status").addEventListener("change", (e) => { f.status = e.target.value; f.page = 1; render(); });
  const results = $view.querySelector("#results");
  results.addEventListener("click", (e) => {
    const sort = e.target.closest("[data-sort]");
    if (sort) {
      const k = sort.dataset.sort;
      f.dir = f.sort === k ? (f.dir === "desc" ? "asc" : "desc") : k === "cve" || k === "affected" ? "asc" : "desc";
      f.sort = k; render(); return;
    }
    const pg = e.target.closest("[data-page]");
    if (pg) { f.page += Number(pg.dataset.page); render(); window.scrollTo({ top: 0 }); return; }
    const row = e.target.closest("tr[data-id]");
    if (row && !e.target.closest("a")) location.hash = `#/cve/${row.dataset.id}`;
  });
  results.addEventListener("keydown", (e) => {
    const row = e.target.closest("tr[data-id]");
    if (row && e.key === "Enter") location.hash = `#/cve/${row.dataset.id}`;
  });
  $view.querySelector("#export-csv").addEventListener("click", () => {
    const notes = triage.all();
    const cols = ["id", "tier", "score", "domain", "vendor", "product", "cvss", "epssPct", "kev", "ransomware", "gov", "status", "note"];
    const cell = (v) => `"${String(v ?? "").replace(/"/g, '""')}"`;
    const lines = [cols.join(",")].concat(
      (state.lastRows || []).map((c) =>
        [c.id, c.tier, c.score, c.domain, c.vendor, c.product, c.cvss, c.epssPct, c.kev, c.ransomware, c.gov.join(" "),
          STATUSES[notes[c.id]?.status || ""], notes[c.id]?.note].map(cell).join(","),
      ),
    );
    download(`vulnintel-queue-${new Date().toISOString().slice(0, 10)}.csv`, lines.join("\n"), "text/csv");
  });
  $view.querySelector("#export-notes").addEventListener("click", () =>
    download(`vulnintel-triage-${new Date().toISOString().slice(0, 10)}.json`, JSON.stringify(triage.all(), null, 2), "application/json"),
  );
  render();
}

async function viewCve(id) {
  const c = state.byId.get(id);
  if (!c) {
    $view.innerHTML = `<a class="crumb" href="#/queue">← Triage queue</a><div class="card empty">${esc(id)} is not in the current dataset.
      <a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(id)}">Look it up on NVD</a>.</div>`;
    return;
  }
  $view.innerHTML = `<div class="loading">Loading ${esc(id)}…</div>`;
  let d = state.details.get(id);
  if (!d) {
    try { d = await getJSON(`data/cve/${id}.json`); state.details.set(id, d); }
    catch { d = { products: [], advisories: [], provenance: [], cwes: [] }; }
  }
  if (location.hash !== `#/cve/${id}`) return; // navigated away while loading

  const t = triage.get(id);
  const ics = d.advisories.filter((a) => a.source === "cisa-csaf");
  const gov = d.advisories.filter((a) => a.source !== "cisa-csaf");
  const facts = [
    ["CVSS", c.cvss != null ? `${fmt(c.cvss, 1)}${c.severity ? ` ${c.severity.toLowerCase()}` : ""}` : "not scored"],
    ["Attack vector", (c.av || "–").toLowerCase().replace("_", " ")],
    ["Privileges", (d.privileges || "–").toLowerCase()],
    ["User interaction", (d.userInteraction || "–").toLowerCase()],
    ["EPSS", c.epss != null ? `${(c.epss * 100).toFixed(2)}% (${pct(c.epssPct)} pct)` : "–"],
    ["CWE", d.cwes.length ? d.cwes.join(", ") : "–"],
    ["Published", date(c.published)],
    ["NVD status", c.nvdStatus || "not in NVD yet"],
  ];

  $view.innerHTML = `
    <a class="crumb" href="#/queue">← Triage queue</a>
    <div class="detail-head">
      <h1>${esc(id)}</h1>${tier(c.tier, true)}${domain(c.domain)}
      ${c.kev ? `<span class="tag kev">CISA KEV${c.ransomware ? " · ransomware" : ""}</span>` : ""}
      ${c.gov.length ? `<span class="tag gov">Named by ${esc(c.gov.join(", "))}</span>` : ""}
      <div class="big-score"><div class="value num">${fmt(c.score)}</div><div class="label">priority score / 100</div></div>
    </div>
    <p class="desc">${esc(d.description || c.desc || "No description yet.")}</p>
    <div class="grid side-main">
      <div class="stack">
        <section class="card"><header><h2>Why this score</h2><span class="muted small">points per factor</span></header>${breakdownChart(c.why)}</section>
        <section class="card"><h2>Key facts</h2><dl class="facts">${facts.map(([k, v]) => `<div><dt>${k}</dt><dd>${esc(v)}</dd></div>`).join("")}</dl>
          ${d.cvssVector ? `<p class="mono muted" style="margin:14px 0 0">${esc(d.cvssVector)}</p>` : ""}</section>
        ${d.products.length ? `<section class="card"><h2>Affected products</h2><div class="table-wrap" style="border:0"><table>
          <thead><tr><th>Vendor</th><th>Product</th><th>Versions</th><th>Source</th></tr></thead>
          <tbody>${d.products.map((p, i) => `<tr ${i >= 8 ? 'class="more" hidden' : ""}><td>${esc(p.vendor)}</td><td>${esc(p.product)}</td><td class="mono">${esc(p.versions || "–")}</td><td class="muted small nowrap">${esc(SOURCE_NAMES[p.source] || p.source)}</td></tr>`).join("")}</tbody></table></div>
          ${d.products.length > 8 ? `<button class="toggle-table" id="more-products" type="button" style="margin-top:10px">Show all ${d.products.length} products</button>` : ""}</section>` : ""}
        ${d.advisories.length ? `<section class="card"><h2>Advisories</h2><ul class="list">${[...gov, ...ics]
          .map((a) => `<li><div class="grow"><div class="title">${a.url ? `<a href="${esc(a.url)}" rel="noopener">${esc(a.title || a.id)}</a>` : esc(a.title || a.id)}</div>
            <div class="muted small">${esc(a.source === "cisa-csaf" ? `CISA ICS ${a.id}` : (a.agencies ? a.agencies.split(",").join(", ") : SOURCE_NAMES[a.source]))} · ${date(a.date)}${a.cvss != null ? ` · CVSS ${a.cvss}` : ""}${a.cwe ? ` · ${esc(a.cwe)}` : ""}</div></div></li>`)
          .join("")}</ul></section>` : ""}
        ${d.provenance.length ? `<section class="card"><header><h2>Provenance</h2><span class="muted small">which source said what</span></header>
          <div class="table-wrap" style="border:0"><table><thead><tr><th>Field</th><th>Source</th><th>Value</th><th>Fetched</th></tr></thead>
          <tbody>${d.provenance.map((p) => `<tr><td>${esc(p.field.replace(/^gov_advisory:/, "named in "))}</td><td>${esc(SOURCE_NAMES[p.source] || p.source)}</td>
            <td class="mono wrap">${esc(p.value)}</td><td class="muted small">${date(p.fetched)}</td></tr>`).join("")}</tbody></table></div></section>` : ""}
      </div>
      <div class="stack">
        <section class="card triage">
          <h2>Your triage</h2>
          <label for="t-status">Status</label>
          <select id="t-status">${Object.entries(STATUSES).map(([k, v]) => `<option value="${k}" ${t.status === k ? "selected" : ""}>${v}</option>`).join("")}</select>
          <label for="t-note">Notes</label>
          <textarea id="t-note" placeholder="Exposure, validation results, content ideas…">${esc(t.note)}</textarea>
          <div class="saved" id="t-saved">${t.updated ? `Saved ${new Date(t.updated).toLocaleString()}` : "Saved in this browser only"}</div>
        </section>
        ${d.kev ? `<section class="card"><h2>CISA KEV</h2><dl class="facts">
          <div><dt>Added</dt><dd>${date(d.kev.date_added)}</dd></div><div><dt>Federal due date</dt><dd>${date(d.kev.due_date)}</dd></div></dl>
          <p class="small" style="margin:12px 0 0">${esc(d.kev.required_action)}</p></section>` : ""}
        <section class="card"><h2>Look it up</h2><div class="links">
          <a href="https://nvd.nist.gov/vuln/detail/${id}" rel="noopener">NVD</a>
          <a href="https://www.cve.org/CVERecord?id=${id}" rel="noopener">CVE.org record</a>
          <a href="https://api.first.org/data/v1/epss?cve=${id}" rel="noopener">FIRST EPSS</a>
          ${c.kev ? `<a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=${id}" rel="noopener">CISA KEV entry</a>` : ""}
          <a href="https://github.com/search?q=${id}&type=repositories" rel="noopener">Public PoCs on GitHub</a>
        </div></section>
      </div>
    </div>`;
  wireTips($view);
  $view.querySelector("#more-products")?.addEventListener("click", (e) => {
    $view.querySelectorAll("tr.more").forEach((r) => (r.hidden = false));
    e.target.remove();
  });

  const save = () => {
    const value = { status: $view.querySelector("#t-status").value, note: $view.querySelector("#t-note").value };
    triage.set(id, value);
    $view.querySelector("#t-saved").textContent = `Saved ${new Date().toLocaleTimeString()}`;
  };
  let timer;
  $view.querySelector("#t-status").addEventListener("change", save);
  $view.querySelector("#t-note").addEventListener("input", () => { clearTimeout(timer); timer = setTimeout(save, 400); });
}

function viewAdvisories(query) {
  const p = new URLSearchParams(query);
  let kind = p.get("kind") || "ics";
  let q = p.get("q") || "";
  $view.innerHTML = `
    <div class="head"><div><h1>Advisories</h1><p class="sub">CISA ICS advisories, and CISA, FBI and NSA threat advisories, with the CVEs each one names.</p></div></div>
    <div class="toolbar">
      <div class="tabs" role="tablist">
        <button role="tab" data-kind="ics">ICS advisories</button>
        <button role="tab" data-kind="gov">FBI, NSA and joint</button>
      </div>
      <label class="search"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M10 2a8 8 0 0 1 6.3 12.9l5.4 5.4-1.4 1.4-5.4-5.4A8 8 0 1 1 10 2Zm0 2a6 6 0 1 0 0 12 6 6 0 0 0 0-12Z"/></svg>
        <input id="aq" type="search" placeholder="Search title, vendor, CVE" value="${esc(q)}" aria-label="Search advisories"></label>
    </div>
    <div id="adv"></div>`;
  const render = () => {
    history.replaceState(null, "", `#/advisories?${new URLSearchParams({ kind, ...(q ? { q } : {}) })}`);
    $view.querySelectorAll("[data-kind]").forEach((b) => b.setAttribute("aria-selected", b.dataset.kind === kind));
    const ql = q.toLowerCase();
    const rows = state.advisories.filter(
      (a) => a.kind === kind && (!ql || `${a.id} ${a.title} ${a.vendor || ""} ${a.agencies.join(" ")} ${a.cves.join(" ")}`.toLowerCase().includes(ql)),
    );
    $view.querySelector("#adv").innerHTML = rows.length
      ? `<div class="adv-grid">${rows
          .map(
            (a) => `<article class="card adv">
              <div class="meta">${a.kind === "ics" ? `<span class="tag">${esc(a.id)}</span>` : a.agencies.map((g) => `<span class="tag gov">${esc(g)}</span>`).join("")}
                <span>${date(a.date)}</span>${a.maxCvss != null ? `<span>· max CVSS <b class="num">${fmt(a.maxCvss, 1)}</b></span>` : ""}</div>
              <div class="title">${a.url ? `<a href="${esc(a.url)}" rel="noopener">${esc(a.title || a.id)}</a>` : esc(a.title || a.id)}</div>
              ${a.vendor ? `<div class="muted small">${esc(a.vendor)}</div>` : ""}
              <div class="cve-chips">${a.cves.length ? a.cves.slice(0, 24).map(cveLink).join("") + (a.cves.length > 24 ? `<span>+${a.cves.length - 24}</span>` : "") : '<span class="muted">No CVEs named</span>'}</div>
            </article>`,
          )
          .join("")}</div>`
      : `<div class="card empty">${kind === "gov" ? "No FBI, NSA or joint advisories collected yet. Run <code>vulnintel collect gov</code>." : "No advisories match."}</div>`;
  };
  $view.querySelectorAll("[data-kind]").forEach((b) => b.addEventListener("click", () => { kind = b.dataset.kind; render(); }));
  let timer;
  $view.querySelector("#aq").addEventListener("input", (e) => { clearTimeout(timer); timer = setTimeout(() => { q = e.target.value; render(); }, 120); });
  render();
}

function viewQuality() {
  const { disagreements, unanalyzed, threshold } = state.quality;
  $view.innerHTML = `
    <div class="head"><div><h1>Data quality</h1><p class="sub">Where public sources disagree or lag. These are curation leads, not conclusions.</p></div></div>
    <div class="grid two">
      <section class="card"><header><h2>CVSS disagreements</h2><span class="muted small">NVD vs CISA, ${threshold} or more apart</span></header>
        ${disagreements.length ? `<div class="table-wrap" style="border:0"><table><thead><tr><th>CVE</th><th class="r">NVD</th><th class="r">CISA</th><th class="r">Gap</th><th>Advisory</th></tr></thead>
          <tbody>${disagreements.map((r) => `<tr><td class="mono">${cveLink(r.cve_id)}</td><td class="r num">${fmt(r.nvd, 1)}</td><td class="r num">${fmt(r.cisa, 1)}</td>
            <td class="r num"><b>${fmt(Math.abs(r.nvd - r.cisa), 1)}</b></td><td class="muted small">${esc(r.advisory_id)}</td></tr>`).join("")}</tbody></table></div>`
          : '<p class="muted">No disagreements found.</p>'}
      </section>
      <section class="card"><header><h2>OT CVEs NVD hasn't analyzed</h2><span class="muted small">from recent ICS advisories</span></header>
        ${unanalyzed.length ? `<div class="table-wrap" style="border:0"><table><thead><tr><th>CVE</th><th>NVD status</th><th>Advisory</th></tr></thead>
          <tbody>${unanalyzed.map((r) => `<tr><td class="mono">${cveLink(r.cve_id)}</td><td>${esc(r.status)}</td><td class="muted small">${esc(r.advisory_id)}</td></tr>`).join("")}</tbody></table></div>`
          : '<p class="muted">Every recent OT CVE has an NVD analysis.</p>'}
      </section>
    </div>`;
}

function viewMethod() {
  const r = state.summary.rubric;
  const rows = [
    ["In CISA KEV", r.exploitation.kev, "Confirmed exploitation in the wild"],
    ["KEV ransomware use", `+${r.exploitation.kev_ransomware}`, "Known use in ransomware campaigns"],
    ["Named in an FBI, NSA or joint advisory", r.exploitation.gov_advisory, "A tracked threat actor is using it"],
    ["EPSS percentile", `0 to ${r.exploitation.epss_max}`, "Likelihood of exploitation, scaled"],
    ["Attack vector: network / adjacent", `${r.reachability.network} / ${r.reachability.adjacent}`, "Adjacent matters in OT: fieldbus and L2 protocols"],
    ["No privileges required", r.reachability.no_privileges, "No credentials needed"],
    ["No user interaction", r.reachability.no_user_interaction, "Can be automated"],
    ["CVSS base score", `0 to ${r.impact.cvss_max}`, "Severity, scaled"],
    ["OT footprint", r.footprint.ot, `In a CISA ICS advisory, or affects one of ${state.summary.otVendorCount} known OT vendors`],
    ["Remote, unauthenticated", r.detectability.remote_unauth_check, "A scanner check is likely feasible"],
  ];
  $view.innerHTML = `
    <div class="head"><div><h1>Methodology</h1><p class="sub">How every number in this app is produced.</p></div></div>
    <div class="grid two">
      <section class="card"><h2>Scoring rubric</h2><p class="muted small" style="margin-top:-6px">Points add up to a maximum of 100. Weights live in <code>rubric.toml</code>.</p>
        <div class="table-wrap" style="border:0"><table><thead><tr><th>Factor</th><th class="r">Points</th><th>Why</th></tr></thead>
        <tbody>${rows.map(([a, b, c]) => `<tr><td>${a}</td><td class="r num"><b>${b}</b></td><td class="muted">${c}</td></tr>`).join("")}</tbody></table></div>
        <h3 style="margin-top:18px">Tiers</h3>
        <ul class="list">${TIERS.map((t, i) => `<li>${tier(t)}<span class="grow">${TIER_LABEL[t]}</span><span class="muted num">${i < 3 ? `${r.tiers[t]} and up` : `below ${r.tiers.P3}`}</span></li>`).join("")}</ul>
      </section>
      <section class="card prose"><h2>Sources</h2>
        <ul class="list">
          <li><div><b>NVD CVE API 2.0</b><div class="muted small">Descriptions, CVSS, CWE, CPE version ranges</div></div></li>
          <li><div><b>CISA KEV</b><div class="muted small">Confirmed exploitation, ransomware use, federal due dates</div></div></li>
          <li><div><b>FIRST EPSS</b><div class="muted small">Probability of exploitation in the next 30 days</div></div></li>
          <li><div><b>CISA ICS advisories (CSAF)</b><div class="muted small">OT and medical advisories, vendor CVSS, affected models</div></div></li>
          <li><div><b>CISA joint advisories, FBI IC3, NSA</b><div class="muted small">CVEs named in threat advisories, with the agencies that published them</div></div></li>
        </ul>
        <h3 style="margin-top:18px">Notes</h3>
        <p class="small">Triage status and notes are stored in your browser only. Use <b>Export triage notes</b> in the queue to keep them.</p>
        <p class="small muted">This product uses the NVD API but is not endorsed or certified by the NVD.</p>
      </section>
    </div>`;
}

// ------------------------------------------------------------------ router

const routes = {
  overview: viewOverview,
  queue: viewQueue,
  advisories: viewAdvisories,
  quality: viewQuality,
  method: viewMethod,
};

function route() {
  $tip.hidden = true;
  const raw = location.hash.replace(/^#\/?/, "") || "overview";
  const [path, query = ""] = raw.split("?");
  const [name, arg] = path.split("/");
  document.querySelectorAll("[data-nav]").forEach((a) =>
    a.toggleAttribute("aria-current", a.dataset.nav === (name === "cve" ? "queue" : name)),
  );
  document.querySelectorAll("[data-nav][aria-current]").forEach((a) => a.setAttribute("aria-current", "page"));
  if (name === "cve" && arg) viewCve(decodeURIComponent(arg).toUpperCase());
  else (routes[name] || viewOverview)(query);
  document.title = `${name === "cve" ? arg : (document.querySelector(`[data-nav="${name}"]`)?.textContent || "Overview")} · VulnIntel`;
}

let lastPath = "";
window.addEventListener("hashchange", () => {
  const path = location.hash.split("?")[0];
  if (path !== lastPath) window.scrollTo({ top: 0 });
  lastPath = path;
  route();
});

document.getElementById("theme").addEventListener("click", () => {
  const dark = getComputedStyle(document.documentElement).colorScheme === "dark";
  const next = dark ? "light" : "dark";
  document.documentElement.dataset.theme = next;
  localStorage.setItem("vulnintel.theme", next);
});

async function boot() {
  try {
    const [summary, cves, advisories, quality] = await Promise.all([
      getJSON("data/summary.json"), getJSON("data/cves.json"), getJSON("data/advisories.json"), getJSON("data/quality.json"),
    ]);
    Object.assign(state, { summary, cves, advisories, quality, byId: new Map(cves.map((c) => [c.id, c])) });
    document.getElementById("freshness").textContent = `Data as of ${new Date(summary.generated).toLocaleString()}`;
    document.getElementById("nav-flags").textContent = summary.counts.flags || "";
    lastPath = location.hash.split("?")[0];
    route();
  } catch (err) {
    $view.innerHTML = `<div class="card empty"><b>Couldn't load data.</b><br>${esc(err.message)}<br>
      <span class="small">Build it with <code>vulnintel site --out site</code>, then serve it with <code>vulnintel serve</code>.</span></div>`;
  }
}

boot();
