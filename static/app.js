"use strict";
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let me = null;
let activeCaseId = null;
let editingCaseId = null;
let investigationsCache = [];

async function api(path, options = {}) {
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options,
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty */ }
  if (!res.ok) throw new Error((data && data.detail) || `Σφάλμα ${res.status}`);
  return data;
}

/* ---------------------------------------------------------- connectivity */
async function checkConnectivity(force = false) {
  const badge = $("connectivity");
  try {
    const r = await api(`/api/connectivity${force ? "?force=true" : ""}`);
    badge.textContent = r.online ? "● Online — πηγές διαθέσιμες"
                                 : "● Offline — χωρίς διαδίκτυο";
    badge.className = `badge ${r.online ? "found" : "unknown"}`;
    badge.title = r.message;
    if (!r.online) {
      $("banner").textContent = "⚠️ " + r.message;
      $("banner").classList.remove("hidden");
    } else if (me && me.auth_enabled) {
      $("banner").classList.add("hidden");
    }
    return r;
  } catch {
    badge.textContent = "● Άγνωστη σύνδεση";
    badge.className = "badge unknown";
    return null;
  }
}
$("recheck").onclick = () => checkConnectivity(true);
window.addEventListener("online", () => checkConnectivity(true));
window.addEventListener("offline", () => checkConnectivity(true));
setInterval(() => checkConnectivity(false), 60000);

/* ------------------------------------------------------------------ auth */
async function init() {
  checkConnectivity(false);
  me = await api("/api/me");
  if (!me.auth_enabled) {
    $("banner").textContent = "⚠️ Η αυθεντικοποίηση είναι απενεργοποιημένη (AUTH_ENABLED=false). "
      + "Η εφαρμογή είναι ανοικτή σε όποιον έχει πρόσβαση στον server — μην τη χρησιμοποιείς έτσι δημόσια.";
    $("banner").classList.remove("hidden");
  }
  if (me.auth_enabled && !me.user) {
    $("authview").classList.remove("hidden");
    $("app").classList.add("hidden");
    if (me.needs_setup) {
      $("authtitle").textContent = "Αρχική ρύθμιση διαχειριστή";
      $("authnote").textContent = "Δεν υπάρχουν χρήστες. Δημιούργησε τον πρώτο διαχειριστή (κωδικός ≥8 χαρακτήρες).";
      $("authbtn").textContent = "Δημιουργία διαχειριστή";
    }
    return;
  }
  $("authview").classList.add("hidden");
  $("app").classList.remove("hidden");
  const u = me.user;
  $("userbox").innerHTML = `<span class="badge">${esc(u.username)} · ${esc(u.role)}</span>
    ${me.auth_enabled ? '<button id="logout">Αποσύνδεση</button>' : ""}`;
  if (me.auth_enabled) $("logout").onclick = async () => { await api("/api/auth/logout", { method: "POST" }); location.reload(); };
  if (u.role === "admin" && me.auth_enabled) { $("admincard").classList.remove("hidden"); loadUsers(); }
  await loadCases();
  await loadInvestigations();
  loadEvidence(); loadPivots();
}

$("authbtn").onclick = async () => {
  $("autherror").textContent = "";
  const body = JSON.stringify({ username: $("authuser").value, password: $("authpass").value });
  try {
    if (me && me.needs_setup) await api("/api/auth/setup", { method: "POST", body });
    await api("/api/auth/login", { method: "POST", body });
    await init();
  } catch (e) { $("autherror").textContent = e.message; }
};
$("authpass").addEventListener("keydown", (e) => { if (e.key === "Enter") $("authbtn").click(); });

async function loadUsers() {
  try {
    const users = await api("/api/users");
    $("userlist").innerHTML = users.map((u) =>
      `<div>${esc(u.username)} — ${esc(u.role)} <span class="muted">(${esc(u.created_at)})</span></div>`).join("");
  } catch { /* not admin */ }
}
$("createuser").onclick = async () => {
  try {
    await api("/api/users", { method: "POST", body: JSON.stringify({
      username: $("new_username").value, password: $("new_password").value, role: $("new_role").value }) });
    $("new_username").value = ""; $("new_password").value = "";
    loadUsers();
  } catch (e) { alert(e.message); }
};

/* ----------------------------------------------------------------- cases */
async function loadCases() {
  const cases = await api("/api/cases");
  $("caselist").innerHTML =
    `<div class="caseitem ${activeCaseId === null ? "active" : ""}" data-case="">
       <b>Χωρίς υπόθεση</b><div class="meta">Γενικές έρευνες</div></div>` +
    cases.map((c) => `
      <div class="caseitem ${activeCaseId === c.id ? "active" : ""}" data-case="${c.id}">
        <b>${esc(c.title)}</b> <span class="badge">${esc(c.status)}</span>
        <div class="meta">${esc(c.reference || "")} · ${c.investigation_count} έρευνες · ${esc(c.created_by)}</div>
        <button data-edit="${c.id}">Επεξεργασία / κλείσιμο</button>
      </div>`).join("");
  document.querySelectorAll("[data-case]").forEach((el) => {
    el.onclick = (e) => {
      if (e.target.dataset.edit) return;
      activeCaseId = el.dataset.case ? Number(el.dataset.case) : null;
      refreshCaseViews(cases);
    };
  });
  document.querySelectorAll("[data-edit]").forEach((btn) => {
    btn.onclick = () => {
      const c = cases.find((x) => x.id === Number(btn.dataset.edit));
      editingCaseId = c.id;
      $("case_title").value = c.title; $("case_reference").value = c.reference || "";
      $("case_legal").value = c.legal_basis || ""; $("case_desc").value = c.description || "";
      $("case_status").value = c.status;
      $("caseform").classList.remove("hidden");
    };
  });
  updateActiveCaseLabel(cases);
}

function updateActiveCaseLabel(cases) {
  if (activeCaseId === null) {
    $("activecase").textContent = "Χωρίς υπόθεση (οι έρευνες αποθηκεύονται χωρίς σύνδεση με υπόθεση)";
  } else if (cases) {
    const c = cases.find((x) => x.id === activeCaseId);
    if (c) $("activecase").textContent = `Ενεργή υπόθεση: ${c.title}${c.reference ? " · " + c.reference : ""}`;
  }
}

async function refreshCaseViews(cases) {
  await loadCases();
  await loadInvestigations();
  loadGraph(); loadTimeline(); loadNotes(); loadAudit(); loadEvidence(); loadPivots();
}

$("newcasebtn").onclick = () => {
  editingCaseId = null;
  $("caseform").reset();
  $("caseform").classList.toggle("hidden");
};
$("casecancel").onclick = () => $("caseform").classList.add("hidden");
$("caseform").onsubmit = async (e) => {
  e.preventDefault();
  const body = JSON.stringify({
    title: $("case_title").value, reference: $("case_reference").value,
    legal_basis: $("case_legal").value, description: $("case_desc").value,
    status: $("case_status").value,
  });
  try {
    if (editingCaseId) {
      await api(`/api/cases/${editingCaseId}`, { method: "PUT", body });
    } else {
      const created = await api("/api/cases", { method: "POST", body });
      activeCaseId = created.id;
    }
    $("caseform").classList.add("hidden");
    await refreshCaseViews();
  } catch (err) { alert(err.message); }
};

document.querySelectorAll("[data-report]").forEach((btn) => {
  btn.onclick = () => {
    if (activeCaseId === null) { alert("Επίλεξε πρώτα μια υπόθεση."); return; }
    window.open(`/api/cases/${activeCaseId}/report?format=${btn.dataset.report}`, "_blank");
  };
});
$("exportzip").onclick = () => {
  if (activeCaseId === null) { alert("Επίλεξε πρώτα μια υπόθεση."); return; }
  window.open(`/api/cases/${activeCaseId}/export.zip`, "_blank");
};

/* ------------------------------------------------------------ investigate */
document.querySelectorAll("[data-example]").forEach((btn) => {
  btn.onclick = () => { $("target").value = btn.dataset.example; $("type").value = ""; };
});
$("target").addEventListener("keydown", (e) => { if (e.key === "Enter") $("run").click(); });

function renderInvestigation(inv) {
  const r = inv.result;
  const sections = (r.sections || []).map((s) => {
    const rows = (s.items || []).map((i) => `<tr><td>${esc(i.label)}</td><td>
      ${i.status ? `<span class="badge ${esc(i.status)}">${esc(i.value)}</span>` : esc(i.value)}
      ${i.url ? ` <a href="${esc(i.url)}" target="_blank" rel="noopener">↗</a>` : ""}</td></tr>`).join("");
    const links = (s.links || []).map((l) =>
      `<li><a href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.label)}</a></li>`).join("");
    return `<h3>${esc(s.title)}</h3>${rows ? `<table>${rows}</table>` : ""}${links ? `<ul>${links}</ul>` : ""}`;
  }).join("");
  const caveats = (r.caveats || []).map((c) => `<div class="caveat">⚠️ ${esc(c)}</div>`).join("");
  const seen = (inv.seen_before || []).length ? `<div class="seenbefore">
    🔁 <b>Έχει ξαναεμφανιστεί:</b> ${inv.seen_before.map((s) =>
      `έρευνα #${s.id} ${s.case_id ? `στην υπόθεση «${esc(s.case_title || s.case_id)}»` : "χωρίς υπόθεση"} (${esc(s.created_at)} UTC)`).join(" · ")}
    </div>` : "";
  return `<div class="invitem" style="cursor:default">${seen}
    <b>[${inv.id}] ${esc(inv.type.toUpperCase())} — ${esc(inv.target)}</b>
    <span class="badge ${esc(inv.confidence)}">${esc(inv.confidence)}</span>
    <div class="meta">${esc(inv.created_at)} UTC · ${esc(inv.created_by)} · ${esc(r.summary || "")}</div>
    <div class="hash">SHA-256: ${esc(inv.sha256)}</div>
    <div class="row" style="margin:.5rem 0">
      ${inv.type === "url" ? `<button data-capturefill="${esc(inv.target)}" class="primary">Καταγραφή ως αποδεικτικό →</button>` : ""}
      <button data-verify="${inv.id}">Επαλήθευση hash</button>
      <select data-conf="${inv.id}">
        ${["ανεπιβεβαίωτο", "πιθανό", "επιβεβαιωμένο"].map((c) =>
          `<option ${c === inv.confidence ? "selected" : ""}>${c}</option>`).join("")}
      </select>
      <span data-verifyresult="${inv.id}"></span>
    </div>
    ${sections}${caveats}
    <p class="muted">Πηγές: ${esc((inv.sources || []).join(", "))}</p>
    ${(inv.pivots || []).length ? `<h3>Προτεινόμενα pivots (${inv.pivots.length})</h3>
      ${inv.pivots.map((p) => pivotRow(p)).join("")}` : ""}
  </div>`;
}

function pivotRow(p) {
  const statusBadge = p.status === "pending" ? '<span class="badge possible">εκκρεμεί</span>'
    : p.status === "investigated" ? '<span class="badge found">ερευνήθηκε</span>'
    : '<span class="badge not-found">απορρίφθηκε</span>';
  return `<div class="pivotitem" data-pivotrow="${p.id}">
    <span class="badge">${esc(p.type)}</span> <b>${esc(p.value)}</b> ${statusBadge}
    <span class="muted">από ${esc(p.source_entity || "—")}</span>
    ${p.status === "pending" ? `<span class="row" style="display:inline-flex">
      <button data-pivotrun="${p.id}" class="primary">Έρευνα</button>
      <button data-pivotdismiss="${p.id}">Απόρριψη</button></span>` : ""}
    <span data-pivotmsg="${p.id}"></span>
  </div>`;
}

function bindPivotActions(container) {
  container.querySelectorAll("[data-pivotrun]").forEach((btn) => {
    btn.onclick = async () => {
      btn.disabled = true; btn.textContent = "Έρευνα…";
      try {
        const r = await api(`/api/pivots/${btn.dataset.pivotrun}/investigate`, { method: "POST" });
        const row = container.querySelector(`[data-pivotrow="${btn.dataset.pivotrun}"]`);
        if (row) row.outerHTML = pivotRow(r.pivot);
        if (r.investigation) {
          $("result").innerHTML = renderInvestigation(r.investigation);
          bindInvestigationActions($("result"));
          window.scrollTo({ top: 0, behavior: "smooth" });
        }
        if (r.evidence) {
          $("captureresult").innerHTML = renderEvidence(r.evidence);
          bindEvidenceActions($("captureresult"));
        }
        await loadInvestigations(); loadGraph(); loadTimeline(); loadCases();
        loadEvidence(); loadPivots();
      } catch (e) {
        btn.disabled = false; btn.textContent = "Έρευνα";
        const msg = container.querySelector(`[data-pivotmsg="${btn.dataset.pivotrun}"]`);
        if (msg) msg.innerHTML = `<span class="error">${esc(e.message)}</span>`;
      }
    };
  });
  container.querySelectorAll("[data-pivotdismiss]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const p = await api(`/api/pivots/${btn.dataset.pivotdismiss}/dismiss`, { method: "POST" });
        const row = container.querySelector(`[data-pivotrow="${btn.dataset.pivotdismiss}"]`);
        if (row) row.outerHTML = pivotRow(p);
        loadPivots();
      } catch (e) { alert(e.message); }
    };
  });
}

async function loadPivots() {
  try {
    const pivots = await api(activeCaseId
      ? `/api/pivots?case_id=${activeCaseId}` : "/api/pivots");
    const pending = pivots.filter((p) => p.status === "pending");
    const badge = $("pivotcount");
    badge.textContent = pending.length;
    badge.classList.toggle("hidden", pending.length === 0);
    $("pivotlist").innerHTML = pivots.length
      ? pivots.map((p) => pivotRow(p)).join("")
      : '<p class="muted">Καμία πρόταση pivot ακόμη. Τρέξε μια έρευνα ή καταγραφή web.</p>';
    bindPivotActions($("pivotlist"));
  } catch { /* viewer/auth transitions */ }
}

function bindInvestigationActions(container) {
  bindPivotActions(container);
  container.querySelectorAll("[data-capturefill]").forEach((btn) => {
    btn.onclick = () => {
      $("captureurl").value = btn.dataset.capturefill;
      $("captureurl").scrollIntoView({ behavior: "smooth", block: "center" });
      $("captureurl").focus();
    };
  });
  container.querySelectorAll("[data-verify]").forEach((btn) => {
    btn.onclick = async () => {
      const out = container.querySelector(`[data-verifyresult="${btn.dataset.verify}"]`);
      try {
        const v = await api(`/api/investigations/${btn.dataset.verify}/verify`, { method: "POST" });
        out.innerHTML = v.match ? '<span class="badge found">✓ hash ταιριάζει</span>'
                                : '<span class="badge" style="color:var(--bad)">✗ HASH ΔΕΝ ΤΑΙΡΙΑΖΕΙ</span>';
      } catch (e) { out.textContent = e.message; }
    };
  });
  container.querySelectorAll("[data-conf]").forEach((sel) => {
    sel.onchange = async () => {
      try {
        await api(`/api/investigations/${sel.dataset.conf}/confidence`,
          { method: "PUT", body: JSON.stringify({ confidence: sel.value }) });
        loadInvestigations();
      } catch (e) { alert(e.message); }
    };
  });
}

$("run").onclick = async () => {
  $("runerror").textContent = "";
  $("run").disabled = true; $("run").textContent = "Έρευνα σε εξέλιξη…";
  try {
    const inv = await api("/api/investigate", { method: "POST", body: JSON.stringify({
      target: $("target").value, type: $("type").value || null,
      case_id: activeCaseId, confidence: $("confidence").value }) });
    $("result").innerHTML = renderInvestigation(inv);
    bindInvestigationActions($("result"));
    await loadInvestigations(); loadGraph(); loadTimeline(); loadCases(); loadPivots();
  } catch (e) { $("runerror").textContent = e.message; }
  $("run").disabled = false; $("run").textContent = "Έρευνα";
};

async function loadInvestigations() {
  const path = activeCaseId ? `/api/investigations?case_id=${activeCaseId}` : "/api/investigations";
  investigationsCache = await api(path);
  $("invlist").innerHTML = investigationsCache.length
    ? investigationsCache.map((inv) => `
      <div class="invitem" data-inv="${inv.id}">
        <b>[${inv.id}] ${esc(inv.type)} — ${esc(inv.target)}</b>
        <span class="badge ${esc(inv.confidence)}">${esc(inv.confidence)}</span>
        <div class="meta">${esc(inv.created_at)} UTC · ${esc(inv.created_by)} · ${esc(inv.result.summary || "")}</div>
      </div>`).join("")
    : '<p class="muted">Καμία έρευνα ακόμη.</p>';
  document.querySelectorAll("[data-inv]").forEach((el) => {
    el.onclick = () => {
      const inv = investigationsCache.find((i) => i.id === Number(el.dataset.inv));
      $("result").innerHTML = renderInvestigation(inv);
      bindInvestigationActions($("result"));
      window.scrollTo({ top: 0, behavior: "smooth" });
    };
  });
}

/* ------------------------------------------------------------------ tabs */
document.querySelectorAll(".tabs button").forEach((btn) => {
  btn.onclick = () => {
    document.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("active", b === btn));
    document.querySelectorAll(".tabpane").forEach((p) =>
      p.classList.toggle("hidden", p.id !== `tab-${btn.dataset.tab}`));
    if (btn.dataset.tab === "evidence") loadEvidence();
    if (btn.dataset.tab === "pivots") loadPivots();
    if (btn.dataset.tab === "graph") loadGraph();
    if (btn.dataset.tab === "timeline") loadTimeline();
    if (btn.dataset.tab === "notes") loadNotes();
    if (btn.dataset.tab === "audit") loadAudit();
  };
});

/* ----------------------------------------------------------------- graph */
const TYPE_COLORS = { username: "#2f81f7", email: "#3fb950", domain: "#d29922",
                      ip: "#f85149", phone: "#bc8cff", image: "#39c5cf", url: "#ff7b72",
                      wallet: "#e3b341", iban: "#79c0ff" };
async function loadGraph() {
  const box = $("graph");
  if (activeCaseId === null) { box.innerHTML = '<p class="muted">Επίλεξε υπόθεση για γράφημα οντοτήτων.</p>'; return; }
  const g = await api(`/api/cases/${activeCaseId}/graph`);
  if (!g.nodes.length) { box.innerHTML = '<p class="muted">Καμία οντότητα ακόμη — τρέξε έρευνες στην υπόθεση.</p>'; return; }
  const W = 820, H = Math.max(360, g.nodes.length * 34), cx = W / 2, cy = H / 2;
  const R = Math.min(cx, cy) - 90;
  const pos = {};
  g.nodes.forEach((n, i) => {
    const a = (2 * Math.PI * i) / g.nodes.length - Math.PI / 2;
    pos[n.id] = g.nodes.length === 1 ? [cx, cy] : [cx + R * Math.cos(a), cy + R * Math.sin(a)];
  });
  const edges = g.edges.map((e) => {
    const [x1, y1] = pos[e.source], [x2, y2] = pos[e.target];
    return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}" stroke-width="${e.explicit ? 2.5 : 1}">
      <title>${esc(e.relation)}</title></line>`;
  }).join("");
  const nodes = g.nodes.map((n) => {
    const [x, y] = pos[n.id];
    const label = n.value.length > 26 ? n.value.slice(0, 25) + "…" : n.value;
    return `<g data-node="${esc(n.id)}" style="cursor:pointer">
      <circle cx="${x}" cy="${y}" r="13" fill="${TYPE_COLORS[n.type] || "#888"}"></circle>
      <text x="${x}" y="${y + 28}" text-anchor="middle">${esc(label)}</text>
      <text x="${x}" y="${y + 41}" text-anchor="middle" fill="#8b949e">${esc(n.type)}</text></g>`;
  }).join("");
  box.innerHTML = `<svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto">${edges}${nodes}</svg>
    <p class="muted">${Object.entries(TYPE_COLORS).map(([t, c]) =>
      `<span style="color:${c}">●</span> ${t}`).join(" · ")}</p>`;
  box.querySelectorAll("[data-node]").forEach((el) => {
    el.onclick = () => {
      const node = g.nodes.find((n) => n.id === el.dataset.node);
      const invs = investigationsCache.filter((i) => node.investigations.includes(i.id));
      $("graphdetail").innerHTML = `<h3>${esc(node.type)}: ${esc(node.value)}</h3>` +
        (invs.length ? invs.map((i) => `<div class="invitem"><b>[${i.id}] ${esc(i.type)} — ${esc(i.target)}</b>
          <div class="meta">${esc(i.created_at)} UTC · ${esc(i.confidence)}</div></div>`).join("")
                     : '<p class="muted">Χειροκίνητη οντότητα χωρίς έρευνες.</p>');
    };
  });
}
$("addlink").onclick = async () => {
  if (activeCaseId === null) { alert("Επίλεξε υπόθεση."); return; }
  try {
    await api(`/api/cases/${activeCaseId}/links`, { method: "POST", body: JSON.stringify({
      source_entity: $("link_src").value.trim(), target_entity: $("link_dst").value.trim(),
      relation: $("link_rel").value.trim() || "συνδέεται με" }) });
    loadGraph();
  } catch (e) { alert(e.message); }
};

/* ------------------------------------------------------- timeline / notes */
async function loadTimeline() {
  if (activeCaseId === null) { $("timeline").innerHTML = '<p class="muted">Επίλεξε υπόθεση.</p>'; return; }
  const events = await api(`/api/cases/${activeCaseId}/timeline`);
  $("timeline").innerHTML = events.map((e) => `
    <div class="timeline-item"><b>${esc(e.ts)} UTC</b> · ${esc(e.title)}
    <div class="muted">${esc(e.actor)} · ${esc(e.kind)}</div></div>`).join("");
}
async function loadNotes() {
  if (activeCaseId === null) { $("noteslist").innerHTML = '<p class="muted">Επίλεξε υπόθεση.</p>'; return; }
  const detail = await api(`/api/cases/${activeCaseId}`);
  $("noteslist").innerHTML = detail.notes.length
    ? detail.notes.map((n) => `<div class="invitem" style="cursor:default">
        ${esc(n.body)}<div class="meta">${esc(n.created_at)} UTC · ${esc(n.author)}</div></div>`).join("")
    : '<p class="muted">Καμία σημείωση.</p>';
}
$("addnote").onclick = async () => {
  if (activeCaseId === null) { alert("Επίλεξε υπόθεση."); return; }
  try {
    await api(`/api/cases/${activeCaseId}/notes`, { method: "POST",
      body: JSON.stringify({ body: $("notebody").value }) });
    $("notebody").value = "";
    loadNotes(); loadTimeline();
  } catch (e) { alert(e.message); }
};

/* ------------------------------------------------------------- bulk/image */
$("runbulk").onclick = async () => {
  $("runbulk").disabled = true;
  $("bulkresult").innerHTML = '<p class="muted">Εκτέλεση… οι έρευνες τρέχουν διαδοχικά.</p>';
  try {
    const r = await api("/api/bulk", { method: "POST", body: JSON.stringify({
      text: $("bulktext").value, case_id: activeCaseId }) });
    $("bulkresult").innerHTML = `<p><b>${r.succeeded}/${r.total}</b> επιτυχείς</p>` +
      r.results.map((x) => `<div class="invitem" style="cursor:default">
        ${x.ok ? "✓" : "✗"} ${esc(x.target)} ${x.ok
          ? `<span class="badge">${esc(x.type)}</span> <span class="muted">${esc(x.summary)}</span>
             ${(x.seen_before || []).length ? `<div class="seenbefore">🔁 Έχει ξαναεμφανιστεί σε ${x.seen_before.length} προηγούμενη/ες έρευνα/ες.</div>` : ""}`
          : `<span class="error">${esc(x.error)}</span>`}</div>`).join("");
    await loadInvestigations(); loadGraph(); loadTimeline(); loadCases(); loadPivots();
  } catch (e) { $("bulkresult").innerHTML = `<p class="error">${esc(e.message)}</p>`; }
  $("runbulk").disabled = false;
};
$("runimage").onclick = async () => {
  const file = $("imagefile").files[0];
  if (!file) { alert("Επίλεξε εικόνα."); return; }
  const form = new FormData();
  form.append("file", file);
  if (activeCaseId !== null) form.append("case_id", activeCaseId);
  $("runimage").disabled = true;
  try {
    const res = await fetch("/api/image", { method: "POST", body: form, credentials: "same-origin" });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || `Σφάλμα ${res.status}`);
    $("imageresult").innerHTML = renderInvestigation(data);
    bindInvestigationActions($("imageresult"));
    await loadInvestigations(); loadCases();
  } catch (e) { $("imageresult").innerHTML = `<p class="error">${esc(e.message)}</p>`; }
  $("runimage").disabled = false;
};

/* ------------------------------------------------------------ web evidence */
function renderEvidence(ev) {
  const shot = ev.has_screenshot
    ? `<img class="thumb" alt="Screenshot" src="/api/evidence/${ev.id}/files/screenshot.png">`
    : `<div class="caveat">📷 Screenshot μη διαθέσιμο: ${esc(ev.screenshot_status || "άγνωστος λόγος")}</div>`;
  const chain = (ev.redirect_chain || []).map((h) =>
    `${esc(h.status)} ${esc(h.url)}`).join(" → ");
  return `<div class="invitem" style="cursor:default">
    <b>[${ev.id}] Καταγραφή web — ${esc(ev.title || ev.final_url)}</b>
    <div class="meta">${esc(ev.captured_at)} UTC · ${esc(ev.captured_by)} · HTTP ${esc(ev.status_code)}
      · ${esc(ev.size_bytes)} bytes</div>
    <div>Ζητήθηκε: <a href="${esc(ev.url)}" target="_blank" rel="noopener">${esc(ev.url)}</a><br>
    Τελικό URL: <a href="${esc(ev.final_url)}" target="_blank" rel="noopener">${esc(ev.final_url)}</a></div>
    ${chain ? `<div class="muted">Ανακατευθύνσεις: ${chain}</div>` : ""}
    ${ev.note ? `<div>Σημείωση: ${esc(ev.note)}</div>` : ""}
    ${shot}
    <div class="hash">SHA-256 HTML: ${esc(ev.html_sha256)}<br>
    SHA-256 screenshot: ${esc(ev.screenshot_sha256 || "—")}<br>
    SHA-256 κειμένου: ${esc(ev.text_sha256)}<br>
    SHA-256 manifest: ${esc(ev.manifest_sha256)}</div>
    <div class="row" style="margin:.5rem 0">
      <button data-evverify="${ev.id}">Επαλήθευση hashes</button>
      <a href="/api/evidence/${ev.id}/files/page.html"><button>page.html</button></a>
      ${ev.has_screenshot ? `<a href="/api/evidence/${ev.id}/files/screenshot.png"><button>screenshot.png</button></a>` : ""}
      <a href="/api/evidence/${ev.id}/files/text.txt"><button>text.txt</button></a>
      <a href="/api/evidence/${ev.id}/files/metadata.json"><button>metadata.json</button></a>
      <span data-evverifyresult="${ev.id}"></span>
    </div>
    <details><summary>Απόσπασμα κειμένου σελίδας</summary>
      <pre class="excerpt">${esc(ev.text_excerpt || "")}</pre></details>
    ${(ev.pivots || []).length ? `<h3>Προτεινόμενα pivots (${ev.pivots.length})</h3>
      ${ev.pivots.map((p) => pivotRow(p)).join("")}` : ""}
  </div>`;
}

function bindEvidenceActions(container) {
  bindPivotActions(container);
  container.querySelectorAll("[data-evverify]").forEach((btn) => {
    btn.onclick = async () => {
      const out = container.querySelector(`[data-evverifyresult="${btn.dataset.evverify}"]`);
      try {
        const v = await api(`/api/evidence/${btn.dataset.evverify}/verify`, { method: "POST" });
        out.innerHTML = v.match ? '<span class="badge found">✓ όλα τα hashes ταιριάζουν</span>'
          : '<span class="badge" style="color:var(--bad)">✗ ΑΝΑΝΤΙΣΤΟΙΧΙΑ HASH</span>';
      } catch (e) { out.textContent = e.message; }
    };
  });
}

async function loadEvidence() {
  try {
    const rows = await api(activeCaseId
      ? `/api/evidence?case_id=${activeCaseId}` : "/api/evidence");
    $("evidencelist").innerHTML = rows.length
      ? rows.map((ev) => renderEvidence(ev)).join("")
      : '<p class="muted">Καμία καταγραφή web ακόμη.</p>';
    bindEvidenceActions($("evidencelist"));
  } catch { /* viewer/auth transitions */ }
}

$("runcapture").onclick = async () => {
  $("captureerror").textContent = "";
  $("runcapture").disabled = true; $("runcapture").textContent = "Καταγραφή…";
  try {
    const ev = await api("/api/capture", { method: "POST", body: JSON.stringify({
      url: $("captureurl").value, case_id: activeCaseId,
      note: $("capturenote").value }) });
    $("captureresult").innerHTML = renderEvidence(ev);
    bindEvidenceActions($("captureresult"));
    loadEvidence(); loadPivots(); loadGraph(); loadTimeline(); loadCases();
  } catch (e) { $("captureerror").textContent = e.message; }
  $("runcapture").disabled = false; $("runcapture").textContent = "Καταγραφή";
};
$("captureurl").addEventListener("keydown", (e) => { if (e.key === "Enter") $("runcapture").click(); });

/* ---------------------------------------------------------- global search */
const SEARCH_KIND_EL = { case: "Υπόθεση", investigation: "Έρευνα", note: "Σημείωση",
                         web_evidence: "Καταγραφή web", pivot: "Pivot" };
async function runGlobalSearch() {
  const q = $("globalsearch").value.trim();
  if (q.length < 2) { $("searchresults").innerHTML = '<p class="error">Δώσε τουλάχιστον 2 χαρακτήρες.</p>'; return; }
  $("searchresults").innerHTML = '<p class="muted">Αναζήτηση…</p>';
  try {
    const r = await api(`/api/search?q=${encodeURIComponent(q)}`);
    if (!r.total) {
      $("searchresults").innerHTML = `<p class="muted">Κανένα αποτέλεσμα για «${esc(q)}».</p>`;
      return;
    }
    $("searchresults").innerHTML = `<p class="muted">${r.total} αποτελέσματα</p>` +
      r.groups.map((g) => `<h3>${esc(g.case_title)}</h3>` + g.results.map((x) => `
        <div class="invitem" style="cursor:default">
          <span class="badge">${esc(SEARCH_KIND_EL[x.kind] || x.kind)}</span>
          ${x.exact_match ? '<span class="badge found">ακριβής στόχος</span>' : ""}
          <b>${esc(x.title)}</b>
          <div class="meta">${esc(x.ts)} UTC</div>
          <div>${esc(x.context)}</div>
        </div>`).join("")).join("");
  } catch (e) {
    $("searchresults").innerHTML = `<p class="error">${esc(e.message)}</p>`;
  }
}
$("runsearch").onclick = runGlobalSearch;
$("globalsearch").addEventListener("keydown", (e) => { if (e.key === "Enter") runGlobalSearch(); });

/* ------------------------------------------------------------------ audit */
async function loadAudit() {
  const path = activeCaseId ? `/api/audit?case_id=${activeCaseId}` : "/api/audit";
  const rows = await api(path);
  $("auditlist").innerHTML = `<table><tr><th>Χρόνος (UTC)</th><th>Χρήστης</th><th>Ενέργεια</th><th>Λεπτομέρειες</th></tr>` +
    rows.map((a) => `<tr><td>${esc(a.ts)}</td><td>${esc(a.actor)}</td>
      <td>${esc(a.action)}</td><td>${esc(a.details)}</td></tr>`).join("") + "</table>";
}
$("loadaudit").onclick = loadAudit;

init().catch((e) => { document.body.insertAdjacentHTML("beforeend",
  `<p class="error" style="padding:1rem">${esc(e.message)}</p>`); });
