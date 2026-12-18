"use strict";
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

let me = null;
let activeCaseId = null;
let editingCaseId = null;
let investigationsCache = [];
let casesCache = [];
let graphCache = null;
let selectedGraphNodeId = null;

/* ------------------------------------------------------------------ i18n */
/* UI strings only. Stored investigation/evidence content and user data are
   never re-translated; canonical DB values (case status, confidence) keep
   their Greek value and are only displayed translated. */
const I18N = {
  el: {
    doc_title: "OSINT Investigator — Εργαλείο Ερευνών",
    subtitle: "Εργαλείο ερευνών ανοικτών πηγών · υποθέσεις · αποδεικτικό υλικό · audit",
    lang_select_title: "Γλώσσα",
    connectivity_title: "Οι έρευνες απαιτούν διαδίκτυο",
    connectivity_checking: "Έλεγχος σύνδεσης…",
    recheck: "Επανέλεγχος",
    recheck_title: "Επανέλεγχος σύνδεσης στο διαδίκτυο",
    conn_online: "● Online — πηγές διαθέσιμες",
    conn_offline: "● Offline — χωρίς διαδίκτυο",
    conn_unknown: "● Άγνωστη σύνδεση",
    auth_login: "Σύνδεση",
    auth_username: "Όνομα χρήστη",
    auth_password: "Κωδικός",
    auth_setup_title: "Αρχική ρύθμιση διαχειριστή",
    auth_setup_note: "Δεν υπάρχουν χρήστες. Δημιούργησε τον πρώτο διαχειριστή (κωδικός ≥8 χαρακτήρες).",
    auth_setup_btn: "Δημιουργία διαχειριστή",
    auth_disabled_banner: "⚠️ Η αυθεντικοποίηση είναι απενεργοποιημένη (AUTH_ENABLED=false). Η εφαρμογή είναι ανοικτή σε όποιον έχει πρόσβαση στον server — μην τη χρησιμοποιείς έτσι δημόσια.",
    logout: "Αποσύνδεση",
    global_search_title: "Αναζήτηση σε όλες τις υποθέσεις",
    global_search_placeholder: "τηλέφωνο, email, username, wallet, IBAN, λέξη…",
    search_btn: "Αναζήτηση",
    cases_title: "Υποθέσεις",
    new_case_btn: "+ Νέα υπόθεση",
    case_title_label: "Τίτλος *",
    case_reference_label: "Αριθμός αναφοράς",
    case_reference_placeholder: "π.χ. ΑΒΜ 123/2026",
    case_legal_label: "Νομική βάση / εξουσιοδότηση",
    case_legal_placeholder: "π.χ. εισαγγελική παραγγελία, αριθμός…",
    case_desc_label: "Περιγραφή",
    case_status_label: "Κατάσταση",
    status_open: "ανοικτή",
    status_in_progress: "σε εξέλιξη",
    status_closed: "κλειστή",
    status_archived: "αρχειοθετημένη",
    case_save: "Αποθήκευση υπόθεσης",
    case_cancel: "Ακύρωση",
    export_title: "Εξαγωγή αναφοράς",
    export_for_case: "Για την επιλεγμένη υπόθεση:",
    export_zip: "ZIP υπόθεσης",
    export_zip_note: "Το ZIP περιέχει αναφορές, αποδεικτικά web και manifest με SHA-256 για κάθε αρχείο.",
    admin_users_title: "Χρήστες (admin)",
    admin_name: "Όνομα",
    admin_role: "Ρόλος",
    role_investigator: "investigator (ερευνητής)",
    role_viewer: "viewer (μόνο ανάγνωση)",
    role_admin: "admin (διαχειριστής)",
    create_user: "Δημιουργία χρήστη",
    new_investigation: "Νέα έρευνα",
    no_case_active: "Χωρίς υπόθεση (οι έρευνες αποθηκεύονται χωρίς σύνδεση με υπόθεση)",
    target_placeholder: "username, email, domain, IP, τηλέφωνο, URL, wallet ή IBAN…",
    type_auto: "Αυτόματη ανίχνευση",
    type_phone: "Τηλέφωνο",
    conf_unverified: "ανεπιβεβαίωτο",
    conf_probable: "πιθανό",
    conf_confirmed: "επιβεβαιωμένο",
    run_btn: "Έρευνα",
    examples_label: "Παραδείγματα:",
    capture_title: "Καταγραφή web αποδεικτικού υλικού",
    capture_intro: "Διατηρεί HTML, κείμενο και screenshot δημόσιας σελίδας με hashes SHA-256, στην ενεργή υπόθεση. Ιδιωτικές/internal διευθύνσεις απορρίπτονται (SSRF προστασία).",
    capture_note_placeholder: "Σημείωση (προαιρετικά)",
    capture_btn: "Καταγραφή",
    tab_investigations: "Έρευνες",
    tab_evidence: "Αποδεικτικά web",
    tab_pivots: "Pivots",
    tab_graph: "Γράφημα οντοτήτων",
    tab_timeline: "Χρονολόγιο",
    tab_notes: "Σημειώσεις",
    tab_bulk: "Μαζική εισαγωγή & εικόνα",
    tab_audit: "Audit log",
    evidence_intro: "Καταγραφές web της επιλεγμένης υπόθεσης (ή πρόσφατες, χωρίς υπόθεση).",
    pivots_intro: "Οντότητες που εντοπίστηκαν αυτόματα μέσα σε ευρήματα και καταγραφές. «Έρευνα» τις τρέχει στην ίδια υπόθεση και τις συνδέει στο γράφημα.",
    graph_intro: "Οντότητες της επιλεγμένης υπόθεσης. Κλικ σε κόμβο για τις σχετικές έρευνες.",
    manual_link_title: "Χειροκίνητη σύνδεση οντοτήτων",
    link_src_placeholder: "π.χ. phone:+306971234567",
    link_rel_placeholder: "σχέση",
    link_dst_placeholder: "π.χ. email:a@b.gr",
    link_btn: "Σύνδεση",
    link_rel_default: "συνδέεται με",
    notes_placeholder: "Νέα σημείωση για την επιλεγμένη υπόθεση…",
    add_note: "Προσθήκη σημείωσης",
    bulk_title: "Μαζική εισαγωγή στόχων",
    bulk_intro_before: "Ένας στόχος ανά γραμμή (έως 50), προαιρετικά",
    bulk_code: "στόχος,τύπος",
    bulk_intro_after: ". Οι έρευνες τρέχουν διαδοχικά και συνδέονται με την επιλεγμένη υπόθεση.",
    run_bulk: "Εκτέλεση μαζικής έρευνας",
    image_title: "Ανάλυση εικόνας (EXIF)",
    image_intro: "Ανέβασε εικόνα για εξαγωγή μεταδεδομένων EXIF/GPS και hash αρχείου. Αποθηκεύεται ως αποδεικτικό υλικό.",
    run_image: "Ανάλυση εικόνας",
    audit_intro: "Append-only καταγραφή ενεργειών. Δεν υπάρχει δυνατότητα επεξεργασίας ή διαγραφής.",
    audit_refresh: "Ανανέωση",
    footer_text: "Μόνο δημόσιες πηγές. Κάθε εύρημα χρειάζεται επαλήθευση και τεκμηρίωση νομικής βάσης πριν από οποιαδήποτε επιχειρησιακή χρήση.",
    error_status: "Σφάλμα {status}",
    no_case: "Χωρίς υπόθεση",
    general_investigations: "Γενικές έρευνες",
    case_investigations_count: "{count} έρευνες",
    edit_close_case: "Επεξεργασία / κλείσιμο",
    active_case: "Ενεργή υπόθεση: {title}",
    select_case_first: "Επίλεξε πρώτα μια υπόθεση.",
    select_case: "Επίλεξε υπόθεση.",
    seen_before_label: "Έχει ξαναεμφανιστεί:",
    seen_investigation: "έρευνα #{id}",
    seen_in_case: "στην υπόθεση «{title}»",
    seen_without_case: "χωρίς υπόθεση",
    capture_as_evidence: "Καταγραφή ως αποδεικτικό →",
    verify_hash: "Επαλήθευση hash",
    sources_label: "Πηγές: {sources}",
    suggested_pivots: "Προτεινόμενα pivots ({count})",
    pivot_pending: "εκκρεμεί",
    pivot_investigated: "ερευνήθηκε",
    pivot_dismissed: "απορρίφθηκε",
    pivot_from: "από {source}",
    pivot_dismiss: "Απόρριψη",
    pivot_running: "Έρευνα…",
    no_pivots: "Καμία πρόταση pivot ακόμη. Τρέξε μια έρευνα ή καταγραφή web.",
    hash_match: "✓ hash ταιριάζει",
    hash_mismatch: "✗ HASH ΔΕΝ ΤΑΙΡΙΑΖΕΙ",
    run_in_progress: "Έρευνα σε εξέλιξη…",
    no_investigations: "Καμία έρευνα ακόμη.",
    graph_select_case: "Επίλεξε υπόθεση για γράφημα οντοτήτων.",
    graph_no_entities: "Καμία οντότητα ακόμη — τρέξε έρευνες στην υπόθεση.",
    graph_manual_no_inv: "Χειροκίνητη οντότητα χωρίς έρευνες.",
    no_notes: "Καμία σημείωση.",
    bulk_running: "Εκτέλεση… οι έρευνες τρέχουν διαδοχικά.",
    bulk_successful: "επιτυχείς",
    bulk_seen_before: "🔁 Έχει ξαναεμφανιστεί σε {count} προηγούμενη/ες έρευνα/ες.",
    select_image: "Επίλεξε εικόνα.",
    screenshot_unavailable: "📷 Screenshot μη διαθέσιμο: {reason}",
    screenshot_unknown_reason: "άγνωστος λόγος",
    evidence_title: "Καταγραφή web — {title}",
    evidence_requested: "Ζητήθηκε:",
    evidence_final_url: "Τελικό URL:",
    evidence_redirects: "Ανακατευθύνσεις:",
    evidence_note: "Σημείωση: {note}",
    hash_text_label: "SHA-256 κειμένου:",
    verify_hashes: "Επαλήθευση hashes",
    evidence_text_excerpt: "Απόσπασμα κειμένου σελίδας",
    evidence_hashes_match: "✓ όλα τα hashes ταιριάζουν",
    evidence_hash_mismatch: "✗ ΑΝΑΝΤΙΣΤΟΙΧΙΑ HASH",
    no_evidence: "Καμία καταγραφή web ακόμη.",
    capture_running: "Καταγραφή…",
    kind_case: "Υπόθεση",
    kind_investigation: "Έρευνα",
    kind_note: "Σημείωση",
    kind_web_evidence: "Καταγραφή web",
    kind_pivot: "Pivot",
    search_min_chars: "Δώσε τουλάχιστον 2 χαρακτήρες.",
    search_running: "Αναζήτηση…",
    search_no_results: "Κανένα αποτέλεσμα για «{q}».",
    search_results_count: "{count} αποτελέσματα",
    search_exact_match: "ακριβής στόχος",
    audit_time: "Χρόνος (UTC)",
    audit_user: "Χρήστης",
    audit_action: "Ενέργεια",
    audit_details: "Λεπτομέρειες",
  },
  en: {
    doc_title: "OSINT Investigator — Investigation Tool",
    subtitle: "Open-source investigation tool · cases · evidence · audit",
    lang_select_title: "Language",
    connectivity_title: "Investigations require internet access",
    connectivity_checking: "Checking connection…",
    recheck: "Recheck",
    recheck_title: "Recheck internet connection",
    conn_online: "● Online — sources available",
    conn_offline: "● Offline — no internet",
    conn_unknown: "● Unknown connection",
    auth_login: "Sign in",
    auth_username: "Username",
    auth_password: "Password",
    auth_setup_title: "Initial administrator setup",
    auth_setup_note: "There are no users yet. Create the first administrator (password ≥8 characters).",
    auth_setup_btn: "Create administrator",
    auth_disabled_banner: "⚠️ Authentication is disabled (AUTH_ENABLED=false). The application is open to anyone with access to the server — do not use it like this publicly.",
    logout: "Sign out",
    global_search_title: "Search across all cases",
    global_search_placeholder: "phone, email, username, wallet, IBAN, word…",
    search_btn: "Search",
    cases_title: "Cases",
    new_case_btn: "+ New case",
    case_title_label: "Title *",
    case_reference_label: "Reference number",
    case_reference_placeholder: "e.g. Ref. 123/2026",
    case_legal_label: "Legal basis / authorisation",
    case_legal_placeholder: "e.g. prosecutor's order, number…",
    case_desc_label: "Description",
    case_status_label: "Status",
    status_open: "open",
    status_in_progress: "in progress",
    status_closed: "closed",
    status_archived: "archived",
    case_save: "Save case",
    case_cancel: "Cancel",
    export_title: "Export report",
    export_for_case: "For the selected case:",
    export_zip: "Case ZIP",
    export_zip_note: "The ZIP contains reports, web evidence and a manifest with a SHA-256 for every file.",
    admin_users_title: "Users (admin)",
    admin_name: "Name",
    admin_role: "Role",
    role_investigator: "investigator",
    role_viewer: "viewer (read-only)",
    role_admin: "admin (administrator)",
    create_user: "Create user",
    new_investigation: "New investigation",
    no_case_active: "No case (investigations are saved without being linked to a case)",
    target_placeholder: "username, email, domain, IP, phone, URL, wallet or IBAN…",
    type_auto: "Auto-detect",
    type_phone: "Phone",
    conf_unverified: "unverified",
    conf_probable: "probable",
    conf_confirmed: "confirmed",
    run_btn: "Investigate",
    examples_label: "Examples:",
    capture_title: "Capture web evidence",
    capture_intro: "Preserves the HTML, text and screenshot of a public page with SHA-256 hashes, in the active case. Private/internal addresses are rejected (SSRF protection).",
    capture_note_placeholder: "Note (optional)",
    capture_btn: "Capture",
    tab_investigations: "Investigations",
    tab_evidence: "Web evidence",
    tab_pivots: "Pivots",
    tab_graph: "Entity graph",
    tab_timeline: "Timeline",
    tab_notes: "Notes",
    tab_bulk: "Bulk import & image",
    tab_audit: "Audit log",
    evidence_intro: "Web captures for the selected case (or recent ones, without a case).",
    pivots_intro: "Entities detected automatically in findings and captures. “Investigate” runs them in the same case and links them in the graph.",
    graph_intro: "Entities in the selected case. Click a node for the related investigations.",
    manual_link_title: "Manual entity link",
    link_src_placeholder: "e.g. phone:+306971234567",
    link_rel_placeholder: "relation",
    link_dst_placeholder: "e.g. email:a@b.gr",
    link_btn: "Link",
    link_rel_default: "linked to",
    notes_placeholder: "New note for the selected case…",
    add_note: "Add note",
    bulk_title: "Bulk target import",
    bulk_intro_before: "One target per line (up to 50), optionally",
    bulk_code: "target,type",
    bulk_intro_after: ". Investigations run sequentially and are linked to the selected case.",
    run_bulk: "Run bulk investigation",
    image_title: "Image analysis (EXIF)",
    image_intro: "Upload an image to extract EXIF/GPS metadata and the file hash. It is stored as evidence.",
    run_image: "Analyse image",
    audit_intro: "Append-only log of actions. It cannot be edited or deleted.",
    audit_refresh: "Refresh",
    footer_text: "Public sources only. Every finding needs verification and documented legal basis before any operational use.",
    error_status: "Error {status}",
    no_case: "No case",
    general_investigations: "General investigations",
    case_investigations_count: "{count} investigations",
    edit_close_case: "Edit / close",
    active_case: "Active case: {title}",
    select_case_first: "Select a case first.",
    select_case: "Select a case.",
    seen_before_label: "Seen before:",
    seen_investigation: "investigation #{id}",
    seen_in_case: "in case “{title}”",
    seen_without_case: "without a case",
    capture_as_evidence: "Capture as evidence →",
    verify_hash: "Verify hash",
    sources_label: "Sources: {sources}",
    suggested_pivots: "Suggested pivots ({count})",
    pivot_pending: "pending",
    pivot_investigated: "investigated",
    pivot_dismissed: "dismissed",
    pivot_from: "from {source}",
    pivot_dismiss: "Dismiss",
    pivot_running: "Investigating…",
    no_pivots: "No pivot suggestions yet. Run an investigation or web capture.",
    hash_match: "✓ hash matches",
    hash_mismatch: "✗ HASH MISMATCH",
    run_in_progress: "Investigation in progress…",
    no_investigations: "No investigations yet.",
    graph_select_case: "Select a case for the entity graph.",
    graph_no_entities: "No entities yet — run investigations in this case.",
    graph_manual_no_inv: "Manual entity with no investigations.",
    no_notes: "No notes.",
    bulk_running: "Running… investigations run sequentially.",
    bulk_successful: "successful",
    bulk_seen_before: "🔁 Seen before in {count} previous investigation(s).",
    select_image: "Select an image.",
    screenshot_unavailable: "📷 Screenshot unavailable: {reason}",
    screenshot_unknown_reason: "unknown reason",
    evidence_title: "Web capture — {title}",
    evidence_requested: "Requested:",
    evidence_final_url: "Final URL:",
    evidence_redirects: "Redirects:",
    evidence_note: "Note: {note}",
    hash_text_label: "SHA-256 text:",
    verify_hashes: "Verify hashes",
    evidence_text_excerpt: "Page text excerpt",
    evidence_hashes_match: "✓ all hashes match",
    evidence_hash_mismatch: "✗ HASH MISMATCH",
    no_evidence: "No web captures yet.",
    capture_running: "Capturing…",
    kind_case: "Case",
    kind_investigation: "Investigation",
    kind_note: "Note",
    kind_web_evidence: "Web capture",
    kind_pivot: "Pivot",
    search_min_chars: "Enter at least 2 characters.",
    search_running: "Searching…",
    search_no_results: "No results for “{q}”.",
    search_results_count: "{count} results",
    search_exact_match: "exact target",
    audit_time: "Time (UTC)",
    audit_user: "User",
    audit_action: "Action",
    audit_details: "Details",
  },
};

let lang = "el";
try {
  const savedLang = localStorage.getItem("osint-lang");
  if (savedLang === "el" || savedLang === "en") lang = savedLang;
} catch { /* storage unavailable */ }

function t(key, vars = {}) {
  let s = (I18N[lang] && I18N[lang][key]) ?? I18N.el[key] ?? key;
  for (const [name, value] of Object.entries(vars)) {
    s = s.split(`{${name}}`).join(String(value));
  }
  return s;
}

/* Canonical DB values are Greek; display is translated, value/class unchanged. */
const CONFIDENCE_KEYS = {
  "ανεπιβεβαίωτο": "conf_unverified", "πιθανό": "conf_probable",
  "επιβεβαιωμένο": "conf_confirmed",
  unverified: "conf_unverified", probable: "conf_probable", confirmed: "conf_confirmed",
};
const CONFIDENCE_CANONICAL = {
  unverified: "ανεπιβεβαίωτο", probable: "πιθανό", confirmed: "επιβεβαιωμένο",
};
const confidenceCanonical = (v) => CONFIDENCE_CANONICAL[v] || v;
const confidenceLabel = (v) => (CONFIDENCE_KEYS[v] ? t(CONFIDENCE_KEYS[v]) : v);
const CASE_STATUS_KEYS = {
  "ανοικτή": "status_open", "σε εξέλιξη": "status_in_progress",
  "κλειστή": "status_closed", "αρχειοθετημένη": "status_archived",
};
const caseStatusLabel = (v) => (CASE_STATUS_KEYS[v] ? t(CASE_STATUS_KEYS[v]) : v);

function applyStaticI18n() {
  document.documentElement.lang = lang;
  document.title = t("doc_title");
  document.querySelectorAll("[data-i18n]").forEach((el) => {
    el.textContent = t(el.dataset.i18n);
  });
  document.querySelectorAll("[data-i18n-placeholder]").forEach((el) => {
    el.placeholder = t(el.dataset.i18nPlaceholder);
  });
  document.querySelectorAll("[data-i18n-title]").forEach((el) => {
    el.title = t(el.dataset.i18nTitle);
  });
  $("langselect").value = lang;
  /* Default relation follows the UI language; a custom value is left alone. */
  const rel = $("link_rel");
  if (rel.value === I18N.el.link_rel_default || rel.value === I18N.en.link_rel_default) {
    rel.value = t("link_rel_default");
  }
}

async function setLang(next) {
  lang = next === "en" ? "en" : "el";
  try { localStorage.setItem("osint-lang", lang); } catch { /* storage unavailable */ }
  applyStaticI18n();
  renderAuthState();
  renderUserbox();
  updateActiveCaseLabel();
  if (me && !me.auth_enabled) showAuthDisabledBanner();
  checkConnectivity(true);
  if ($("app").classList.contains("hidden")) return;
  try { await loadCases(); await loadInvestigations(); } catch { /* auth transitions */ }
  const jobs = [loadEvidence(), loadPivots(), loadGraph(),
                loadTimeline(), loadNotes(), loadAudit()];
  if (!$("admincard").classList.contains("hidden")) jobs.push(loadUsers());
  await Promise.allSettled(jobs);
  if ($("searchresults").innerHTML.trim()
      && $("globalsearch").value.trim().length >= 2) await runGlobalSearch();
  /* #result (and capture/image/bulk results) stay as-is: stored material. */
}

applyStaticI18n();
$("langselect").onchange = (e) => setLang(e.target.value);

async function api(path, options = {}) {
  const { headers, ...rest } = options;
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Lang": lang, ...(headers || {}) },
    ...rest,
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty */ }
  if (!res.ok) throw new Error((data && data.detail) || t("error_status", { status: res.status }));
  return data;
}

/* ---------------------------------------------------------- connectivity */
async function checkConnectivity(force = false) {
  const badge = $("connectivity");
  try {
    const r = await api(`/api/connectivity?${force ? "force=true&" : ""}lang=${lang}`);
    badge.textContent = r.online ? t("conn_online") : t("conn_offline");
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
    badge.textContent = t("conn_unknown");
    badge.className = "badge unknown";
    return null;
  }
}
$("recheck").onclick = () => checkConnectivity(true);
window.addEventListener("online", () => checkConnectivity(true));
window.addEventListener("offline", () => checkConnectivity(true));
setInterval(() => checkConnectivity(false), 60000);

/* ------------------------------------------------------------------ auth */
function showAuthDisabledBanner() {
  $("banner").textContent = t("auth_disabled_banner");
  $("banner").classList.remove("hidden");
}

function renderAuthState() {
  if (me && me.needs_setup) {
    $("authtitle").textContent = t("auth_setup_title");
    $("authnote").textContent = t("auth_setup_note");
    $("authbtn").textContent = t("auth_setup_btn");
  } else {
    $("authtitle").textContent = t("auth_login");
    $("authnote").textContent = "";
    $("authbtn").textContent = t("auth_login");
  }
}

function renderUserbox() {
  if (!me || !me.user) return;
  const u = me.user;
  $("userbox").innerHTML = `<span class="badge">${esc(u.username)} · ${esc(u.role)}</span>
    ${me.auth_enabled ? `<button id="logout">${esc(t("logout"))}</button>` : ""}`;
  if (me.auth_enabled) $("logout").onclick = async () => { await api("/api/auth/logout", { method: "POST" }); location.reload(); };
}

async function init() {
  checkConnectivity(false);
  me = await api("/api/me");
  if (!me.auth_enabled) showAuthDisabledBanner();
  if (me.auth_enabled && !me.user) {
    $("authview").classList.remove("hidden");
    $("app").classList.add("hidden");
    renderAuthState();
    return;
  }
  $("authview").classList.add("hidden");
  $("app").classList.remove("hidden");
  const u = me.user;
  renderUserbox();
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
  casesCache = cases;
  $("caselist").innerHTML =
    `<div class="caseitem ${activeCaseId === null ? "active" : ""}" data-case="">
       <b>${esc(t("no_case"))}</b><div class="meta">${esc(t("general_investigations"))}</div></div>` +
    cases.map((c) => `
      <div class="caseitem ${activeCaseId === c.id ? "active" : ""}" data-case="${c.id}">
        <b>${esc(c.title)}</b> <span class="badge">${esc(caseStatusLabel(c.status))}</span>
        <div class="meta">${esc(c.reference || "")} · ${esc(t("case_investigations_count", { count: c.investigation_count }))} · ${esc(c.created_by)}</div>
        <button data-edit="${c.id}">${esc(t("edit_close_case"))}</button>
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
  updateActiveCaseLabel();
}

function updateActiveCaseLabel() {
  if (activeCaseId === null) {
    $("activecase").textContent = t("no_case_active");
  } else {
    const c = casesCache.find((x) => x.id === activeCaseId);
    if (c) $("activecase").textContent = t("active_case", { title: c.title })
      + (c.reference ? " · " + c.reference : "");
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
    if (activeCaseId === null) { alert(t("select_case_first")); return; }
    window.open(`/api/cases/${activeCaseId}/report?format=${btn.dataset.report}&lang=${lang}`, "_blank");
  };
});
$("exportzip").onclick = () => {
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  window.open(`/api/cases/${activeCaseId}/export.zip?lang=${lang}`, "_blank");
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
    🔁 <b>${esc(t("seen_before_label"))}</b> ${inv.seen_before.map((s) =>
      `${esc(t("seen_investigation", { id: s.id }))} ${s.case_id ? esc(t("seen_in_case", { title: s.case_title || s.case_id })) : esc(t("seen_without_case"))} (${esc(s.created_at)} UTC)`).join(" · ")}
    </div>` : "";
  return `<div class="invitem" style="cursor:default">${seen}
    <b>[${inv.id}] ${esc(inv.type.toUpperCase())} — ${esc(inv.target)}</b>
    <span class="badge ${esc(confidenceCanonical(inv.confidence))}">${esc(confidenceLabel(inv.confidence))}</span>
    <div class="meta">${esc(inv.created_at)} UTC · ${esc(inv.created_by)} · ${esc(r.summary || "")}</div>
    <div class="hash">SHA-256: ${esc(inv.sha256)}</div>
    <div class="row" style="margin:.5rem 0">
      ${inv.type === "url" ? `<button data-capturefill="${esc(inv.target)}" class="primary">${esc(t("capture_as_evidence"))}</button>` : ""}
      <button data-verify="${inv.id}">${esc(t("verify_hash"))}</button>
      <select data-conf="${inv.id}">
        ${["ανεπιβεβαίωτο", "πιθανό", "επιβεβαιωμένο"].map((c) =>
          `<option value="${c}" ${c === confidenceCanonical(inv.confidence) ? "selected" : ""}>${esc(confidenceLabel(c))}</option>`).join("")}
      </select>
      <span data-verifyresult="${inv.id}"></span>
    </div>
    ${sections}${caveats}
    <p class="muted">${esc(t("sources_label", { sources: (inv.sources || []).join(", ") }))}</p>
    ${(inv.pivots || []).length ? `<h3>${esc(t("suggested_pivots", { count: inv.pivots.length }))}</h3>
      ${inv.pivots.map((p) => pivotRow(p)).join("")}` : ""}
  </div>`;
}

function pivotRow(p) {
  const statusBadge = p.status === "pending" ? `<span class="badge possible">${esc(t("pivot_pending"))}</span>`
    : p.status === "investigated" ? `<span class="badge found">${esc(t("pivot_investigated"))}</span>`
    : `<span class="badge not-found">${esc(t("pivot_dismissed"))}</span>`;
  return `<div class="pivotitem" data-pivotrow="${p.id}">
    <span class="badge">${esc(p.type)}</span> <b>${esc(p.value)}</b> ${statusBadge}
    <span class="muted">${esc(t("pivot_from", { source: p.source_entity || "—" }))}</span>
    ${p.status === "pending" ? `<span class="row" style="display:inline-flex">
      <button data-pivotrun="${p.id}" class="primary">${esc(t("run_btn"))}</button>
      <button data-pivotdismiss="${p.id}">${esc(t("pivot_dismiss"))}</button></span>` : ""}
    <span data-pivotmsg="${p.id}"></span>
  </div>`;
}

function bindPivotActions(container) {
  container.querySelectorAll("[data-pivotrun]").forEach((btn) => {
    btn.onclick = async () => {
      btn.disabled = true; btn.textContent = t("pivot_running");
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
        btn.disabled = false; btn.textContent = t("run_btn");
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
      : `<p class="muted">${esc(t("no_pivots"))}</p>`;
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
        out.innerHTML = v.match ? `<span class="badge found">${esc(t("hash_match"))}</span>`
                                : `<span class="badge" style="color:var(--bad)">${esc(t("hash_mismatch"))}</span>`;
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
  $("run").disabled = true; $("run").textContent = t("run_in_progress");
  try {
    const inv = await api("/api/investigate", { method: "POST", body: JSON.stringify({
      target: $("target").value, type: $("type").value || null,
      case_id: activeCaseId, confidence: $("confidence").value, lang }) });
    $("result").innerHTML = renderInvestigation(inv);
    bindInvestigationActions($("result"));
    await loadInvestigations(); loadGraph(); loadTimeline(); loadCases(); loadPivots();
  } catch (e) { $("runerror").textContent = e.message; }
  $("run").disabled = false; $("run").textContent = t("run_btn");
};

async function loadInvestigations() {
  const path = activeCaseId ? `/api/investigations?case_id=${activeCaseId}` : "/api/investigations";
  investigationsCache = await api(path);
  $("invlist").innerHTML = investigationsCache.length
    ? investigationsCache.map((inv) => `
      <div class="invitem" data-inv="${inv.id}">
        <b>[${inv.id}] ${esc(inv.type)} — ${esc(inv.target)}</b>
        <span class="badge ${esc(confidenceCanonical(inv.confidence))}">${esc(confidenceLabel(inv.confidence))}</span>
        <div class="meta">${esc(inv.created_at)} UTC · ${esc(inv.created_by)} · ${esc(inv.result.summary || "")}</div>
      </div>`).join("")
    : `<p class="muted">${esc(t("no_investigations"))}</p>`;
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
function renderGraphDetail() {
  const node = graphCache && graphCache.nodes.find((n) => n.id === selectedGraphNodeId);
  if (!node) { $("graphdetail").innerHTML = ""; return; }
  const invs = investigationsCache.filter((i) => node.investigations.includes(i.id));
  $("graphdetail").innerHTML = `<h3>${esc(node.type)}: ${esc(node.value)}</h3>` +
    (invs.length ? invs.map((i) => `<div class="invitem"><b>[${i.id}] ${esc(i.type)} — ${esc(i.target)}</b>
      <div class="meta">${esc(i.created_at)} UTC · ${esc(confidenceLabel(i.confidence))}</div></div>`).join("")
                 : `<p class="muted">${esc(t("graph_manual_no_inv"))}</p>`);
}

async function loadGraph() {
  const box = $("graph");
  if (activeCaseId === null) {
    graphCache = null; renderGraphDetail();
    box.innerHTML = `<p class="muted">${esc(t("graph_select_case"))}</p>`; return;
  }
  const g = await api(`/api/cases/${activeCaseId}/graph`);
  graphCache = g;
  if (!g.nodes.length) {
    renderGraphDetail();
    box.innerHTML = `<p class="muted">${esc(t("graph_no_entities"))}</p>`; return;
  }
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
    el.onclick = () => { selectedGraphNodeId = el.dataset.node; renderGraphDetail(); };
  });
  renderGraphDetail();
}
$("addlink").onclick = async () => {
  if (activeCaseId === null) { alert(t("select_case")); return; }
  try {
    await api(`/api/cases/${activeCaseId}/links`, { method: "POST", body: JSON.stringify({
      source_entity: $("link_src").value.trim(), target_entity: $("link_dst").value.trim(),
      relation: $("link_rel").value.trim() || t("link_rel_default") }) });
    loadGraph();
  } catch (e) { alert(e.message); }
};

/* ------------------------------------------------------- timeline / notes */
async function loadTimeline() {
  if (activeCaseId === null) { $("timeline").innerHTML = `<p class="muted">${esc(t("select_case"))}</p>`; return; }
  const events = await api(`/api/cases/${activeCaseId}/timeline`);
  $("timeline").innerHTML = events.map((e) => `
    <div class="timeline-item"><b>${esc(e.ts)} UTC</b> · ${esc(e.title)}
    <div class="muted">${esc(e.actor)} · ${esc(e.kind)}</div></div>`).join("");
}
async function loadNotes() {
  if (activeCaseId === null) { $("noteslist").innerHTML = `<p class="muted">${esc(t("select_case"))}</p>`; return; }
  const detail = await api(`/api/cases/${activeCaseId}`);
  $("noteslist").innerHTML = detail.notes.length
    ? detail.notes.map((n) => `<div class="invitem" style="cursor:default">
        ${esc(n.body)}<div class="meta">${esc(n.created_at)} UTC · ${esc(n.author)}</div></div>`).join("")
    : `<p class="muted">${esc(t("no_notes"))}</p>`;
}
$("addnote").onclick = async () => {
  if (activeCaseId === null) { alert(t("select_case")); return; }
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
  $("bulkresult").innerHTML = `<p class="muted">${esc(t("bulk_running"))}</p>`;
  try {
    const r = await api("/api/bulk", { method: "POST", body: JSON.stringify({
      text: $("bulktext").value, case_id: activeCaseId, lang }) });
    $("bulkresult").innerHTML = `<p><b>${r.succeeded}/${r.total}</b> ${esc(t("bulk_successful"))}</p>` +
      r.results.map((x) => `<div class="invitem" style="cursor:default">
        ${x.ok ? "✓" : "✗"} ${esc(x.target)} ${x.ok
          ? `<span class="badge">${esc(x.type)}</span> <span class="muted">${esc(x.summary)}</span>
             ${(x.seen_before || []).length ? `<div class="seenbefore">${esc(t("bulk_seen_before", { count: x.seen_before.length }))}</div>` : ""}`
          : `<span class="error">${esc(x.error)}</span>`}</div>`).join("");
    await loadInvestigations(); loadGraph(); loadTimeline(); loadCases(); loadPivots();
  } catch (e) { $("bulkresult").innerHTML = `<p class="error">${esc(e.message)}</p>`; }
  $("runbulk").disabled = false;
};
$("runimage").onclick = async () => {
  const file = $("imagefile").files[0];
  if (!file) { alert(t("select_image")); return; }
  const form = new FormData();
  form.append("file", file);
  form.append("lang", lang);
  if (activeCaseId !== null) form.append("case_id", activeCaseId);
  $("runimage").disabled = true;
  try {
    const res = await fetch("/api/image", { method: "POST", body: form,
      credentials: "same-origin", headers: { "X-Lang": lang } });
    const data = await res.json();
    if (!res.ok) throw new Error(data.detail || t("error_status", { status: res.status }));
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
    : `<div class="caveat">${esc(t("screenshot_unavailable", { reason: ev.screenshot_status || t("screenshot_unknown_reason") }))}</div>`;
  const chain = (ev.redirect_chain || []).map((h) =>
    `${esc(h.status)} ${esc(h.url)}`).join(" → ");
  return `<div class="invitem" style="cursor:default">
    <b>[${ev.id}] ${esc(t("evidence_title", { title: ev.title || ev.final_url }))}</b>
    <div class="meta">${esc(ev.captured_at)} UTC · ${esc(ev.captured_by)} · HTTP ${esc(ev.status_code)}
      · ${esc(ev.size_bytes)} bytes</div>
    <div>${esc(t("evidence_requested"))} <a href="${esc(ev.url)}" target="_blank" rel="noopener">${esc(ev.url)}</a><br>
    ${esc(t("evidence_final_url"))} <a href="${esc(ev.final_url)}" target="_blank" rel="noopener">${esc(ev.final_url)}</a></div>
    ${chain ? `<div class="muted">${esc(t("evidence_redirects"))} ${chain}</div>` : ""}
    ${ev.note ? `<div>${esc(t("evidence_note", { note: ev.note }))}</div>` : ""}
    ${shot}
    <div class="hash">SHA-256 HTML: ${esc(ev.html_sha256)}<br>
    SHA-256 screenshot: ${esc(ev.screenshot_sha256 || "—")}<br>
    ${esc(t("hash_text_label"))} ${esc(ev.text_sha256)}<br>
    SHA-256 manifest: ${esc(ev.manifest_sha256)}</div>
    <div class="row" style="margin:.5rem 0">
      <button data-evverify="${ev.id}">${esc(t("verify_hashes"))}</button>
      <a href="/api/evidence/${ev.id}/files/page.html"><button>page.html</button></a>
      ${ev.has_screenshot ? `<a href="/api/evidence/${ev.id}/files/screenshot.png"><button>screenshot.png</button></a>` : ""}
      <a href="/api/evidence/${ev.id}/files/text.txt"><button>text.txt</button></a>
      <a href="/api/evidence/${ev.id}/files/metadata.json"><button>metadata.json</button></a>
      <span data-evverifyresult="${ev.id}"></span>
    </div>
    <details><summary>${esc(t("evidence_text_excerpt"))}</summary>
      <pre class="excerpt">${esc(ev.text_excerpt || "")}</pre></details>
    ${(ev.pivots || []).length ? `<h3>${esc(t("suggested_pivots", { count: ev.pivots.length }))}</h3>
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
        out.innerHTML = v.match ? `<span class="badge found">${esc(t("evidence_hashes_match"))}</span>`
          : `<span class="badge" style="color:var(--bad)">${esc(t("evidence_hash_mismatch"))}</span>`;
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
      : `<p class="muted">${esc(t("no_evidence"))}</p>`;
    bindEvidenceActions($("evidencelist"));
  } catch { /* viewer/auth transitions */ }
}

$("runcapture").onclick = async () => {
  $("captureerror").textContent = "";
  $("runcapture").disabled = true; $("runcapture").textContent = t("capture_running");
  try {
    const ev = await api("/api/capture", { method: "POST", body: JSON.stringify({
      url: $("captureurl").value, case_id: activeCaseId,
      note: $("capturenote").value, lang }) });
    $("captureresult").innerHTML = renderEvidence(ev);
    bindEvidenceActions($("captureresult"));
    loadEvidence(); loadPivots(); loadGraph(); loadTimeline(); loadCases();
  } catch (e) { $("captureerror").textContent = e.message; }
  $("runcapture").disabled = false; $("runcapture").textContent = t("capture_btn");
};
$("captureurl").addEventListener("keydown", (e) => { if (e.key === "Enter") $("runcapture").click(); });

/* ---------------------------------------------------------- global search */
const SEARCH_KIND_KEYS = { case: "kind_case", investigation: "kind_investigation",
                           note: "kind_note", web_evidence: "kind_web_evidence",
                           pivot: "kind_pivot" };
const searchKindLabel = (kind) => (SEARCH_KIND_KEYS[kind] ? t(SEARCH_KIND_KEYS[kind]) : kind);
async function runGlobalSearch() {
  const q = $("globalsearch").value.trim();
  if (q.length < 2) { $("searchresults").innerHTML = `<p class="error">${esc(t("search_min_chars"))}</p>`; return; }
  $("searchresults").innerHTML = `<p class="muted">${esc(t("search_running"))}</p>`;
  try {
    const r = await api(`/api/search?q=${encodeURIComponent(q)}`);
    if (!r.total) {
      $("searchresults").innerHTML = `<p class="muted">${esc(t("search_no_results", { q }))}</p>`;
      return;
    }
    $("searchresults").innerHTML = `<p class="muted">${esc(t("search_results_count", { count: r.total }))}</p>` +
      r.groups.map((g) => `<h3>${esc(g.case_title)}</h3>` + g.results.map((x) => `
        <div class="invitem" style="cursor:default">
          <span class="badge">${esc(searchKindLabel(x.kind))}</span>
          ${x.exact_match ? `<span class="badge found">${esc(t("search_exact_match"))}</span>` : ""}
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
  $("auditlist").innerHTML = `<table><tr><th>${esc(t("audit_time"))}</th><th>${esc(t("audit_user"))}</th><th>${esc(t("audit_action"))}</th><th>${esc(t("audit_details"))}</th></tr>` +
    rows.map((a) => `<tr><td>${esc(a.ts)}</td><td>${esc(a.actor)}</td>
      <td>${esc(a.action)}</td><td>${esc(a.details)}</td></tr>`).join("") + "</table>";
}
$("loadaudit").onclick = loadAudit;

init().catch((e) => { document.body.insertAdjacentHTML("beforeend",
  `<p class="error" style="padding:1rem">${esc(e.message)}</p>`); });
