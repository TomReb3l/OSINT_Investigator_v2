"use strict";
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

// Allows only safe link targets (no script: URLs); anything else becomes "#".
// Use it for every URL that comes from data.
function safeHref(url) {
  const text = String(url ?? "").trim();
  if (/[\\\u0000-\u001f\u007f]/.test(text)) return "#";
  if (text.startsWith("#") || (text.startsWith("/") && !text.startsWith("//"))) return text;
  try {
    const parsed = new URL(text);
    return /^(https?:)$/i.test(parsed.protocol) && /^https?:\/\//i.test(text) ? text : "#";
  } catch { return "#"; }
}
let me = null;
let activeCaseId = null;
let editingCaseId = null;
let investigationsCache = [];
let currentEphemeralInvestigation = null;
let casesCache = [];
let graphCache = null;
let selectedGraphNodeId = null;
let graphNewNodeIds = new Set();
let graphViewBox = null;
let editingLinkId = null;
let correlationsCache = [];
let heroMode = "investigate";
let resultBoxId = "result", duplicateBoxId = "duplicatebox", runErrorId = "runerror";
const cardInputs = {};
let lastQuick = null;
/* QA-005: rendered investigation model per result container, so a
   language switch re-renders dynamic chrome + display variant locally
   with no repeated external request. Stored evidence is untouched. */
let pendingRenderedInvestigation = null;
const renderedInvestigations = new Map();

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
    global_search_placeholder: "τηλέφωνο, email, username, wallet, IBAN…",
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
    preparing_export: "Προετοιμασία εξαγωγής…",
    export_zip: "ZIP υπόθεσης",
    export_zip_note: "Το ZIP περιέχει αναφορές, αποδεικτικά web και manifest με SHA-256 για κάθε αρχείο.",
    admin_users_title: "Χρήστες (admin)",
    admin_name: "Όνομα",
    admin_role: "Ρόλος",
    role_investigator: "Ερευνητής",
    role_viewer: "viewer (μόνο ανάγνωση)",
    role_admin: "admin (διαχειριστής)",
    create_user: "Δημιουργία χρήστη",
    new_investigation: "Τι ψάχνεις;",
    no_case_active: "Χωρίς υπόθεση (οι έρευνες αποθηκεύονται χωρίς σύνδεση με υπόθεση)",
    target_placeholder: "Επικόλλησε τηλέφωνο, email, όνομα, πινακίδα…",
    type_auto: "Χωρίς επιλογή — πρόταση συστήματος",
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
    tab_pivots: "Επόμενα στοιχεία",
    tab_graph: "Γράφημα οντοτήτων",
    tab_timeline: "Χρονολόγιο",
    tab_notes: "Σημειώσεις",
    tab_bulk: "Μαζική εισαγωγή & εικόνα",
    tab_audit: "Ιστορικό ενεργειών",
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
    rphoto_title: "🔎 Καθοδηγούμενο reverse photo search",
    rphoto_intro: "Ανέβασε φωτό για EXIF/GPS/hash, κάνε τοπικό crop περιοχής αν χρειάζεται, έλεγξε χειροκίνητα Google Lens/Yandex/TinEye/Bing και καταχώρησε πιθανούς υποψηφίους. Καμία αναγνώριση προσώπου/ταυτοποίηση.",
    rphoto_caveat: "⚠️ Κάθε υποψήφιος social URL/username είναι πιθανός μόνο και θέλει ανθρώπινη επιβεβαίωση με ανεξάρτητα στοιχεία. Η εφαρμογή δεν αναγνωρίζει πρόσωπα.",
    rphoto_left: "Crop αριστερά %",
    rphoto_top: "Crop πάνω %",
    rphoto_width: "Πλάτος %",
    rphoto_height: "Ύψος %",
    rphoto_crop_download: "Κατέβασμα crop (τοπικά)",
    rphoto_crop_use: "Χρήση crop για ανάλυση",
    rphoto_step1: "Ανάλυση εικόνας για EXIF/GPS/hash (πάνω).",
    rphoto_step2: "Άνοιξε κάθε μηχανή και ανέβασε την ίδια φωτό ή το crop χειροκίνητα.",
    rphoto_step3: "Σύγκρινε πλαίσιο/φόντο/σήματα, όχι πρόσωπο· σημείωσε ακριβή ή παρόμοια εικόνα.",
    rphoto_step4: "Καταχώρησε πιθανό URL/username παρακάτω και τρέξε pivot social έλεγχο.",
    rphoto_url_ph: "Πιθανό social URL",
    rphoto_username_ph: "Πιθανό username",
    rphoto_note_ph: "Σημείωση σύγκρισης",
    rphoto_add: "Καταχώρηση υποψηφίου (πιθανός)",
    rphoto_possible: "Πιθανός υποψήφιος — θέλει ανθρώπινη επιβεβαίωση",
    rphoto_pivot_user: "Pivot username/social", rphoto_pivot_url: "Pivot URL",
    rphoto_demo_local: "DEMO εφήμερο: φωτό/υποψήφιοι μόνο σε αυτή τη συνεδρία, τίποτα δεν αποθηκεύτηκε.",
    rphoto_saved: "Υποψήφιος καταχωρήθηκε στην έρευνα ως πιθανός.",
    rphoto_need: "Δώσε URL ή username υποψηφίου.",
    rphoto_sample: "🧪 DEMO ασφαλής εικόνα δείγματος (χωρίς πρόσωπο)",
    rphoto_sample_note: "Τοπικά παραγόμενη εικόνα για δοκιμή reverse photo· σε DEMO δεν αποθηκεύεται.",
    rphoto_preview_ready: "Προεπισκόπηση έτοιμη: {width}×{height}px.",
    rphoto_preview_failed: "Η προεπισκόπηση δεν αποκωδικοποιήθηκε σε αυτόν τον browser· δοκίμασε JPG/PNG/WebP. Η ανάλυση EXIF/hash μπορεί ακόμη να τρέξει.",
    demo_social_note: "🧪 DEMO: το αποτέλεσμα μένει μόνο σε αυτή την οθόνη. Οι χειροκίνητοι σύνδεσμοι ανοίγουν στον browser σου.",
    demo_darkweb_note: "🧪 DEMO: αναφορές μόνο σε αυτή την οθόνη· Ahmia/Intelligence X/ransomware.live μόνο χειροκίνητοι σύνδεσμοι.",
    demo_quick_note: "🧪 DEMO εφήμερο: τίποτα δεν αποθηκεύεται.",
    demo_result_banner: "🧪 DEMO εφήμερο αποτέλεσμα — εξήγαγέ το τώρα αν το χρειάζεσαι.",
    demo_recent_empty: "🧪 DEMO εφήμερο: τα Πρόσφατα είναι κενά επίτηδες — καμία έρευνα δεν αποθηκεύεται ή φαίνεται σε άλλον δοκιμαστή.",
    demo_activity_empty: "🧪 DEMO εφήμερο: η Δραστηριότητα είναι κενή επίτηδες — καμία έρευνα δεν αποθηκεύεται ή φαίνεται σε άλλον δοκιμαστή.",
    cap_loading: "⏳ Φόρτωση ερευνητικής ικανότητας…",
    modules_loading: "⏳ Φόρτωση modules & API keys…",
    rphoto_sample_ready: "DEMO δείγμα έτοιμο — ανάλυση εικόνας ενεργή.",
    demo_capture_locked: "🔒 DEMO εφήμερο: η καταγραφή web αποδεικτικού είναι κλειδωμένη — δεν δημιουργείται evidence/υπόθεση.",
    demo_api_banner: "🧪 DEMO εφήμερο: τα προσωπικά API keys είναι κλειδωμένα και δεν αποθηκεύονται. Οι έρευνες χρησιμοποιούν μόνο τυχόν κεντρικά keys του admin· καμία τιμή key δεν εμφανίζεται.",
    demo_settings_intro: "Κατάσταση πηγών μόνο για ανάγνωση σε DEMO. Modules/κεντρικά keys αλλάζει μόνο ο admin· προσωπικά keys δεν αποθηκεύονται σε κοινό test λογαριασμό.",
    demo_image_intro: "DEMO εφήμερο: ανέβασε εικόνα ή ασφαλές δείγμα για EXIF/GPS/hash και reverse photo. Η φωτογραφία δεν αποθηκεύεται ως evidence και δεν συνδέεται με υπόθεση.",
    demo_file_title: "Ανάλυση αρχείου (DEMO εφήμερο)",
    demo_file_intro: "DEMO εφήμερο: hashes και reverse-image links μόνο για την τρέχουσα συνεδρία· το αρχείο δεν αποθηκεύεται ως evidence/chain of custody.",
    demo_run_file: "Ανάλυση αρχείου (χωρίς αποθήκευση)",
    image_title: "Ανάλυση εικόνας (EXIF)",
    image_intro: "Ανέβασε εικόνα για εξαγωγή μεταδεδομένων EXIF/GPS και hash αρχείου. Αποθηκεύεται ως αποδεικτικό υλικό.",
    run_image: "Ανάλυση εικόνας",
    audit_intro: "Append-only καταγραφή ενεργειών. Δεν υπάρχει δυνατότητα επεξεργασίας ή διαγραφής.",
    audit_refresh: "Ανανέωση",
    footer_text: "Μόνο δημόσιες πηγές. Κάθε εύρημα χρειάζεται επαλήθευση και τεκμηρίωση νομικής βάσης πριν από οποιαδήποτε επιχειρησιακή χρήση.",
    error_status: "Σφάλμα {status}",
    need_target: "Γράψε πρώτα στοιχείο για έρευνα.",
    src_success: "επιτυχία", src_partial: "μερική απάντηση", src_local: "τοπικός έλεγχος", src_manual: "χειροκίνητη αναφορά", src_no_result: "χωρίς αποτέλεσμα", src_timeout: "timeout", src_unavailable: "μη διαθέσιμη", src_skipped: "παραλείφθηκε", src_authentication_error: "σφάλμα κλειδιού/πιστοποίησης", src_quota_exceeded: "εξαντλήθηκε όριο/credits",
    local_user: "τοπικός χρήστης",
    no_case: "Χωρίς υπόθεση",
    general_investigations: "Γενικές έρευνες",
    case_investigations_count: "{count} έρευνες",
    edit_close_case: "Επεξεργασία / κλείσιμο",
    active_case: "Ενεργή υπόθεση: {title}",
    select_case_first: "Επίλεξε πρώτα μια υπόθεση.",
    case_workspace: "Χώρος εργασίας υπόθεσης",
    dossier_empty: "Επίλεξε υπόθεση για να δεις τον φάκελό της.",
    select_case: "Επίλεξε υπόθεση.",
    seen_before_label: "Έχει ξαναεμφανιστεί:",
    seen_investigation: "έρευνα #{id}",
    seen_in_case: "στην υπόθεση «{title}»",
    seen_without_case: "χωρίς υπόθεση",
    capture_as_evidence: "Καταγραφή ως αποδεικτικό →",
    verify_hash: "Επαλήθευση hash",
    sources_label: "Πηγές: {sources}",
    suggested_pivots: "Επόμενα στοιχεία για έρευνα ({count})",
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
        paste_anything: "Επικόλλησε οτιδήποτε: τηλέφωνο, email, ΑΦΜ/VAT, domain, IP, URL, wallet, IBAN, hash, εταιρεία, πρόσωπο ή username…",
    detected_type: "Πρόταση: {type}",
    chosen_type: "🔒 Επιλογή σου: {type}",
    ambiguous_type: "Τι είναι αυτό;",
    type_mismatch_name: "Μοιάζει με όνομα — ψάξε ως Όνομα",
    type_taxid: "ΑΦΜ / VAT",
    type_company: "Εταιρεία/όνομα",
    type_person: "Όνομα (πρόσωπο)",
    type_onion: "🧅 .onion (offline έλεγχος)",
    darkweb_checked: "Έλεγχος αναφορών: {when}",
    type_hash: "Hash",
    case_select_label: "Υπόθεση",
    quick_case: "+ Γρήγορη υπόθεση",
    quick_case_prompt: "Τίτλος νέας υπόθεσης:",
    recent_title: "Πρόσφατα & αγαπημένα",
    pinned_label: "📌 Αγαπημένα",
    recent_label: "Πρόσφατα",
    duplicate_title: "Ήδη ερευνημένο (χωρίς υπόθεση ή στην ίδια υπόθεση)",
    duplicate_open: "Άνοιγμα υπάρχουσας",
    duplicate_rerun: "Εκτέλεση ξανά",
    next_steps: "Τι να κάνεις τώρα",
    already_done: "ήδη ερευνημένο",
    source_badges: "Κατάσταση πηγών",
    src_answered: "απάντησε",
    src_failed: "δεν απάντησε",
    src_link_only: "σύνδεσμος",
    src_local: "τοπικός έλεγχος",
    profile_label: "Βάθος ελέγχου",
    profile_full: "Πλήρες",
    profile_fast: "Γρήγορο",
    profile_passive: "Μόνο χωρίς επαφή με τον στόχο",
    cancel_btn: "Ακύρωση",
    settings_title: "Ρυθμίσεις πηγών (modules)",
    settings_intro: "Κατάσταση πηγών. Ο admin αλλάζει modules/κεντρικά keys· κάθε ερευνητής μπορεί να βάλει προσωπικά keys (προτεραιότητα προσωπικό → κεντρικό). Τα κλειδιά δεν εμφανίζονται ποτέ.",
    module_enabled: "ενεργό",
    module_disabled: "απενεργοποιημένο",
    module_passive: "παθητικό",
    module_active: "ενεργητικό",
    module_requires_key: "απαιτεί API key",
    module_optional_key: "προαιρετικό API key",
    module_readonly: "Μόνο προβολή — αλλαγές μόνο από διαχειριστή.",
    apikeys_title: "Κεντρικά API keys (μόνο admin)",
    my_apikeys_title: "Τα προσωπικά μου API keys",
    my_apikeys_intro: "Προτεραιότητα: πρώτα το προσωπικό σου key, μετά το κεντρικό του admin. Αποθηκεύονται κρυπτογραφημένα, δεν εμφανίζονται ξανά (μόνο …τελευταία 4) και ο admin βλέπει μόνο κατάσταση/χρήση, όχι την τιμή. Quota μετριέται ξεχωριστά ανά χρήστη/πηγή. DEMO/viewer δεν αποθηκεύουν keys.",
    apikey_scope_personal: "προσωπικό", apikey_scope_central: "κεντρικό",
    apikey_effective: "χρησιμοποιείται: {scope}",
    apikey_central_fallback: "κεντρικό fallback: {state}",
    apikey_personal_users: "Προσωπικά keys ερευνητών (μόνο κατάσταση/χρήση):",
    usage_title: "Υπόλοιπο ορίου API",
    usage_used: "Χρησιμοποιήθηκαν {used}/{limit}",
    usage_remaining: "απομένουν ~{remaining}",
    usage_remaining_official: "απομένουν {remaining} (επίσημο υπόλοιπο παρόχου)",
    usage_estimate: "εκτίμηση από τοπική χρήση σε αυτή την εγκατάσταση· χρήση ίδιου κλειδιού αλλού δεν φαίνεται",
    usage_unknown: "Όριο άγνωστο/εξαρτάται από πλάνο — ο admin μπορεί να ορίσει όριο. Κλήσεις εδώ: σήμερα {today}, μήνας {month}.",
    usage_reset: "ανανέωση {date} UTC",
    usage_period_day: "ανά ημέρα", usage_period_month: "ανά μήνα",
    usage_period_hour: "ανά ώρα", usage_period_total: "συνολικά (χωρίς υπόσχεση ανανέωσης)",
    usage_low: "⚠️ Χαμηλό υπόλοιπο (<20%)",
    usage_exhausted: "⛔ Το όριο φαίνεται εξαντλημένο — αποτέλεσμα πηγής = άγνωστο, όχι «δεν βρέθηκε»",
    usage_429: "HTTP 429 σήμερα: {count} — όριο ρυθμού, αποτέλεσμα άγνωστο",
    usage_set_limit: "Όριο", usage_period: "Περίοδος",
    usage_save_limit: "Αποθήκευση ορίου", usage_clear_limit: "Επαναφορά προεπιλογής",
    usage_reset_counter: "Μηδενισμός μετρητή",
    usage_calls: "Κλήσεις εδώ: σήμερα {today} · μήνας {month} · σύνολο {total} (UTC)",

    apikey_configured: "ορισμένο",
    apikey_not_configured: "δεν έχει οριστεί",
    apikey_env: "από περιβάλλον (env)",
    apikey_placeholder: "Νέο API key (δεν θα εμφανιστεί ξανά)",
    apikey_save: "Αποθήκευση κλειδιού",
    apikey_test: "Δοκιμή & αποθήκευση",
    apikey_delete: "Διαγραφή κλειδιού",
    apikey_get: "Απόκτησε κλειδί",
    apikey_saved: "Το API key αποθηκεύτηκε κρυπτογραφημένα.",
    apikey_deleted: "Το API key διαγράφηκε.",
    apikey_product: "Προϊόν AbstractAPI (ξεχωριστό κλειδί ανά προϊόν)",
    apikey_product_note: "Phone Intelligence = κύριο. Αν το κλειδί σου είναι Phone Validation, διάλεξέ το ή πάτα «Δοκιμή κλειδιού» για αυτόματη αναγνώριση — αλλιώς HTTP 401.",
    encryption_backend: "Κρυπτογράφηση αποθήκευσης",
    src_disabled: "απενεργοποιημένη από διαχειριστή",
    src_skipped_profile: "εκτός προφίλ σάρωσης",
    src_requires_key: "απαιτείται API key (ρυθμίσεις)",
    bulk_cancelled: "Η μαζική έρευνα ακυρώθηκε από τον χρήστη.",
    bulk_modules: "modules: {used} χρησιμοποιήθηκαν, {skipped} παραλείφθηκαν",
    deep_cancelling: "Διακοπή μετά το τρέχον pivot…",
    deep_budget: "Όρια: βάθος {depth}, έως {runs} έρευνες, έως {minutes} λεπτά.",
    deep_depth: "Βάθος",
    deep_runs: "Έρευνες",
    deep_minutes: "Λεπτά",
    deep_progress: "Deep pivot σε εξέλιξη: {done} έρευνες ολοκληρώθηκαν.",
    deep_changed: "Τα εκκρεμή pivots άλλαξαν. Πάτα ξανά Deep pivot.",
    deep_lost: "Η εκτέλεση διακόπηκε στον server.",
    pivot_score: "βαθμός {score}",
    deep_stop_done: "Ολοκληρώθηκε.",
    deep_stop_max_depth: "Σταμάτησε στο μέγιστο βάθος ({left} εκκρεμή).",
    deep_stop_max_runs: "Σταμάτησε στο όριο ερευνών ({left} εκκρεμή).",
    deep_stop_max_seconds: "Σταμάτησε στο όριο χρόνου ({left} εκκρεμή).",
    deep_stop_cancelled: "Διακόπηκε από τον χρήστη ({left} εκκρεμή).",
    deep_modules: "Deep pivot ({profile}): {done} εκτελέστηκαν, {failed} απέτυχαν.",
    copy_summary: "Αντιγραφή σύνοψης ερευνητή",
    copied: "Αντιγράφηκε ✓", copy_failed: "Η αντιγραφή απέτυχε",
    sum_title: "Σύνοψη έρευνας OSINT", sum_target: "Στόχος", sum_type: "Τύπος",
    sum_time: "Χρόνος (UTC)", sum_findings: "Κύρια ευρήματα",
    sum_details: "Λεπτομέρειες", sum_sources: "Κατάσταση πηγών",
    sum_caveats: "Επιφυλάξεις", sum_version: "Έκδοση εφαρμογής",
    sum_demo: "DEMO εφήμερο — δεν αποθηκεύτηκε", sum_redacted: "Ανωνυμοποιημένη σύνοψη",
    pin: "📌 Κάρφωμα",
    unpin: "Ξεκάρφωμα",
    watch: "👁 Παρακολούθηση",
    unwatch: "Διακοπή παρακολούθησης",
    recheck_btn: "Επανέλεγχος τώρα",
    recheck_running: "Επανέλεγχος…",
    watch_history: "Ιστορικό επανελέγχων",
    watch_changed: "αλλαγές",
    watch_no_change: "χωρίς αλλαγές",
    assign_case: "Ανάθεση σε υπόθεση",
    assign_btn: "Μετακίνηση",
    star_finding: "Σήμανση βασικού ευρήματος",
    unstar_finding: "Αφαίρεση σήμανσης",
    filters_title: "Φίλτρα ιστορικού",
    filter_search_ph: "Αναζήτηση στόχου/σύνοψης…",
    filter_all_types: "Όλοι οι τύποι",
    filter_all_conf: "Όλες οι βεβαιότητες",
    filter_pinned: "Μόνο αγαπημένα",
    filter_watched: "Μόνο παρακολουθούμενα",
    filter_unassigned: "Χωρίς υπόθεση",
    filter_apply: "Εφαρμογή",
    foritotita_title: "Τρέχων πάροχος — foritotita.gr (χειροκίνητα)",
    foritotita_copy: "Αντιγραφή 10ψήφιου",
    foritotita_open: "Άνοιγμα foritotita.gr",
    foritotita_note: "Η φόρμα έχει CAPTCHA και δεν καλείται αυτόματα. Κατάγραψε το αποτέλεσμα:",
    mc_port_provider: "Πάροχος φορητότητας",
    mc_orig_provider: "Πάροχος αρχικής εκχώρησης",
    mc_ported: "Σε φορητότητα",
    mc_yes: "Ναι",
    mc_no: "Όχι",
    mc_unknown: "Άγνωστο",
    mc_date: "Ημερομηνία ελέγχου",
    mc_note: "Σημείωση",
    mc_save: "Καταγραφή αποτελέσματος",
    finding_add: "Κατέγραψε τι βρήκες",
    finding_source: "Πού το βρήκες (π.χ. Google)",
    finding_url: "Σύνδεσμος (https://…)",
    finding_found: "Βρέθηκε",
    finding_possible: "Πιθανό",
    finding_not_found: "Δεν βρέθηκε",
    finding_missing: "Συμπλήρωσε πηγή και σύνδεσμο ή σημείωση.",
    mc_saved: "Καταγράφηκε ✓",
    manual_checks_title: "Χειροκίνητοι έλεγχοι",
    hash_matches_title: "Ταυτίσεις σε αποθηκευμένο υλικό",
    hash_no_matches: "Καμία ταύτιση σε αποθηκευμένο υλικό.",
    case_priority: "Προτεραιότητα",
    prio_low: "χαμηλή",
    prio_normal: "κανονική",
    prio_high: "υψηλή",
    investigator_name: "Ονοματεπώνυμο ερευνητή",
    investigator_unit: "Υπηρεσία/μονάδα",
    exec_summary: "Εκτελεστική σύνοψη (για φάκελο)",
    dossier_btn: "Φάκελος υπόθεσης (HTML/PDF)",
    dossier_redacted: "Φάκελος ανωνυμοποιημένος",
    zip_redacted: "ZIP ανωνυμοποιημένο",
    integrity_btn: "Έλεγχος ακεραιότητας",
    integrity_running: "Έλεγχος…",
    checklist_title: "Λίστα πληρότητας φακέλου",
    deep_pivot_btn: "Deep pivot (όλα τα εκκρεμή)",
    deep_pivot_confirm: "Θα εκτελεστούν {count} εκκρεμή pivots στην υπόθεση. Συνέχεια;",
    deep_pivot_done: "Deep pivot: {done} εκτελέστηκαν, {failed} απέτυχαν.",
    bulk_duplicates: "διπλές παραλείφθηκαν",
    bulk_progress: "Πρόοδος: {done}/{total}",
    file_title: "Ανέβασμα αρχείου αποδεικτικού υλικού",
    file_intro: "Οποιοδήποτε αρχείο έως 15 MB: hashes SHA-256/SHA-1/MD5, αποθήκευση με hash (chain of custody), reverse-image links για εικόνες.",
    run_file: "Καταγραφή αρχείου",
    select_file: "Επίλεξε αρχείο.",
    shortcuts_help: "Συντομεύσεις: / εστίαση στη μπάρα έρευνας · ? αυτή η βοήθεια · Esc κλείσιμο/καθαρισμός",
    loading: "Φόρτωση…",
    audit_details: "Λεπτομέρειες",
    nav_main: "Κύρια πλοήγηση",
    nav_new: "Νέα",
    nav_home: "Έρευνα",
    nav_activity: "Δραστηριότητα",
    nav_tools: "Εργαλεία",
    nav_social: "Social Media",
    social_title: "🌐 Social Media",
    social_intro: "Βασικός κατάλογος 46 πλατφορμών (13 αυτόματα + 33 χειροκίνητα), συν εκτεταμένος έλεγχος εκατοντάδων ακόμη. Η διαθεσιμότητα εξαρτάται από τις ρυθμίσεις.",
    social_account_title: "Σύσταση: ξεχωριστός λογαριασμός έρευνας",
    social_account_body: "Για περισσότερα ευρήματα, σύνδεσε στον browser σου έναν δικό σου λογαριασμό που έφτιαξες ειδικά για έρευνες — όχι τον προσωπικό σου. Η σύνδεση γίνεται μόνο στον browser σου· μην δίνεις ποτέ κωδικούς social στην εφαρμογή, η οποία δεν αποθηκεύει social credentials.",
    social_warn_terms: "Μην παραβιάζεις τους όρους χρήσης καμίας πλατφόρμας.",
    social_warn_identity: "Μην δημιουργείς ψεύτικη ταυτότητα και μην κάνεις επαφή ή παρακολούθηση χωρίς νόμιμη βάση και εξουσιοδότηση.",
    social_warn_same: "Ίδιο username σε πολλές πλατφόρμες δεν αποδεικνύει ίδιο πρόσωπο· πλατφόρμες με soft-200 ελέγχονται μόνο χειροκίνητα.",
    social_username_ph: "username χωρίς @, π.χ. demo-investigator",
    social_run: "Αναζήτηση βάσει προφίλ",
    social_run_note: "Η αναζήτηση τρέχει ως κανονική έρευνα username και αποθηκεύεται με τα ίδια δικαιώματα ιδιωτικότητας. Οι χειροκίνητοι σύνδεσμοι ανοίγουν στον browser σου, όπου μπορεί να είσαι συνδεδεμένος με τον λογαριασμό έρευνας.",
    social_cat_confirmed: "Επιβεβαιωμένα αυτόματα",
    social_cat_probable: "Πιθανά — χειροκίνητη επιβεβαίωση",
    social_cat_manual: "Χειροκίνητα μόνο",
    social_cat_confirmed_note: "Η πλατφόρμα απαντά αξιόπιστα αν υπάρχει δημόσιο προφίλ. Άνοιξε το προφίλ και σύγκρινε φωτογραφία, bio και συνδέσμους.",
    social_cat_probable_note: "Η σελίδα απάντησε, αλλά η πλατφόρμα μπορεί να απαντά έτσι και για ανύπαρκτα ονόματα ή να μπλοκάρει bots. Επιβεβαίωσε ανοίγοντας τον σύνδεσμο, ιδανικά συνδεδεμένος με λογαριασμό έρευνας.",
    social_cat_manual_note: "Δεν ελέγχεται αυτόματα: η πλατφόρμα απαντά 200 και για ανύπαρκτα προφίλ ή απαιτεί σύνδεση/CAPTCHA/αριθμητικό ID. Άνοιξε τον σύνδεσμο στον browser σου· η σύνδεση με λογαριασμό έρευνας μπορεί να δείξει περισσότερα δημόσια στοιχεία.",
    social_platform_guide: "Οδηγία",
    social_need_username: "Γράψε πρώτα ένα username.",
    nav_darkweb: "Dark Web",
    nav_activity_short: "Δραστηρ.",
    nav_social_short: "Social",
    darkweb_title: "🧅 Dark Web — αναφορές μόνο",
    darkweb_intro: "Κεντρική αναζήτηση αναφορών για email, username, domain, τηλέφωνο, wallet, όνομα ή .onion. Δημόσια μεταδεδομένα μόνο.",
    darkweb_warn_title: "Αναφορά, όχι επιβεβαιωμένο εύρημα",
    darkweb_warn_body: "Η εφαρμογή δεν συνδέεται στο Tor, δεν ανοίγει .onion και δεν κατεβάζει αρχεία, credentials ή διαρροές. Δεν κάνει login, αγορά ή επαφή. Κάθε αναφορά θέλει διασταύρωση και νομική βάση.",
    darkweb_step1: "Γράψε το στοιχείο που έχεις.",
    darkweb_step2: "Πάτα αναζήτηση αναφορών.",
    darkweb_step3: "Διάβασε πηγή, ημερομηνία και εμπιστοσύνη στο χρονολόγιο.",
    darkweb_step4: "Καταχώρησε μόνο μεταδεδομένα· ποτέ περιεχόμενο διαρροής.",
    darkweb_ph: "email / username / domain / τηλέφωνο / wallet / όνομα / .onion",
    darkweb_run: "Αναζήτηση αναφορών",
    darkweb_run_note: "Η αναζήτηση τρέχει ως κανονική έρευνα με τα ίδια δικαιώματα ιδιωτικότητας. Για email/username/domain ο στόχος αποστέλλεται αυτόματα στην Hudson Rock (τρίτο μέρος)· Ahmia/Intelligence X/ransomware.live μόνο χειροκίνητοι σύνδεσμοι, το ερώτημα φεύγει μόνο με κλικ.",
    darkweb_src_hudson: "Μεταδεδομένα infostealer για email/username/domain. Ο στόχος αποστέλλεται στην Hudson Rock. Credentials απορρίπτονται.",
    third_party_notice: "Διαφάνεια: για στόχους email, username και domain, ο στόχος αποστέλλεται στην Hudson Rock (τρίτο μέρος) για μεταδεδομένα infostealer — και στο προφίλ «Μόνο χωρίς επαφή με τον στόχο». Δεν αποστέλλεται στο «Γρήγορο» ή αν ο διαχειριστής απενεργοποιήσει το module.",
    darkweb_src_ahmia: "Χειροκίνητη αναζήτηση σε δημόσιο ευρετήριο αναφορών, χωρίς API/scraping.",
    darkweb_src_intelx: "Χειροκίνητος selector μόνο όπου δέχεται η πηγή· όνομα/username μπορεί να απορριφθεί.",
    darkweb_src_ransomware: "Χειροκίνητοι ισχυρισμοί θυμάτων. Ισχυρισμός δράστη ≠ απόδειξη.",
    darkweb_tor_title: "Οδηγός Tor — μόνο εκτός εφαρμογής",
    darkweb_tor_intro: "Αν η υπηρεσία εγκρίνει επίσκεψη, γίνεται μόνο από εσένα, εκτός OSINT Investigator και εκτός server.",
    darkweb_tor_vm: "Ξεχωριστός υπολογιστής ή VM μόνο για έρευνα, χωρίς προσωπικούς/υπηρεσιακούς λογαριασμούς και χωρίς στοιχεία υπόθεσης.",
    darkweb_tor_official: "Μόνο επίσημο Tor Browser από Tor Project, πλήρως ενημερωμένο πριν από κάθε χρήση.",
    darkweb_tor_js: "Security Level Safest όπου γίνεται (JavaScript κλειστό παντού)· αλλιώς Safer και σημείωσε γιατί.",
    darkweb_tor_addons: "Κανένα πρόσθετο add-on/plugin και καμία αλλαγή που κάνει τον browser μοναδικό.",
    darkweb_tor_public: "Μόνο δημόσιες αναφορές. Χωρίς login, αγορά, μήνυμα, επαφή, κατέβασμα ή άνοιγμα αρχείων.",
    darkweb_tor_record: "Καταχώρησε μόνο πηγή, ημερομηνία/ώρα, selector, μεταδεδομένα και SHA-256 τυχόν screenshot/σημείωσης.",
    darkweb_tor_legal: "Νομική βάση, εξουσιοδότηση και διαδικασία υπηρεσίας πριν από οτιδήποτε. Αν δεις παράνομο περιεχόμενο, σταμάτα και ακολούθησε την υπηρεσιακή διαδικασία.",
    darkweb_tor_download: "Επίσημη λήψη Tor Browser ↗",
    darkweb_tor_manual: "Εγχειρίδιο Tor Browser ↗",
    darkweb_tor_security: "Ασφάλεια Tor Browser ↗",
    darkweb_need_target: "Γράψε πρώτα στοιχείο για αναζήτηση αναφορών.",
    darkweb_queries: "Έτοιμα queries",
    darkweb_timeline: "Χρονολόγιο αναφορών",
    darkweb_source: "Πηγή",
    darkweb_confidence: "Εμπιστοσύνη",
    darkweb_mention_not_confirmed: "Αναφορά, όχι επιβεβαιωμένο εύρημα",
    activity_intro: "Τι άλλαξε, ανατεθειμένες υποθέσεις και δραστηριότητα ομάδας — μόνο ό,τι δικαιούσαι να δεις.",
    nav_cases: "Υποθέσεις",
    nav_recent: "Πρόσφατα",
    nav_search: "Αναζήτηση",
    nav_export: "Εξαγωγή",
    graph_view_list: "Λίστα οντοτήτων",
    graph_view_graph: "Γράφημα",
    graph_relations: "Σχέσεις",
    corr_title: "Συσχετίσεις",
    corr_none: "Καμία συσχέτιση ακόμη.",
    corr_note: "Παρατηρήσεις, όχι συμπεράσματα ταυτότητας. «Επιβεβαιωμένο» = ακριβής ταύτιση κανονικοποιημένης τιμής/hash.",
    corr_filter_all: "Όλες οι βεβαιότητες",
    corr_evidence: "Αποδεικτικές έρευνες",
    corr_cross_case: "μεταξύ υποθέσεων",
    graph_search: "Αναζήτηση κόμβου…",
    graph_filter_type: "Όλοι οι τύποι",
    graph_filter_conf: "Όλες οι βεβαιότητες",
    graph_only_connected: "Μόνο συνδεδεμένοι",
    graph_central: "Κεντρικές οντότητες",
    graph_bridge: "γέφυρα",
    graph_degree: "βαθμός",
    graph_export_png: "Εξαγωγή PNG",
    graph_export_svg: "Εξαγωγή SVG",
    graph_fit: "Προσαρμογή",
    graph_new_node: "νέος κόμβος",
    tf_title: "Transforms",
    tf_investigate: "🔎 Έρευνα οντότητας",
    tf_pivots: "↪ Pivots / επόμενα βήματα",
    tf_cross_case: "🗂 Αναζήτηση σε άλλες υποθέσεις",
    tf_watch: "👁 Παρακολούθηση (watch)",
    tf_copy: "⧉ Αντιγραφή τιμής",
    tf_open: "📄 Άνοιγμα ερευνών",
    tf_link: "🔗 Χειροκίνητη σχέση",
    tf_copied: "Αντιγράφηκε ✓",
    tf_watched: "Μπήκε σε παρακολούθηση ✓",
    tf_no_pivots: "Κανένα εκκρεμές pivot για αυτή την οντότητα.",
    tf_no_matches: "Δεν βρέθηκε σε άλλη υπόθεση.",
    link_note_placeholder: "σημείωση (προαιρετικά)",
    link_edit: "Επεξεργασία",
    link_delete: "Διαγραφή",
    link_save: "Αποθήκευση σχέσης",
    link_confirm_delete: "Διαγραφή αυτής της χειροκίνητης σχέσης;",
    rel_works: "συνεργάζεται με",
    rel_owner: "ιδιοκτήτης",
    rel_relative: "συγγενής",
    rel_linked: "συνδεδεμένος λογαριασμός",
    rel_same: "ίδιο πρόσωπο (πιθανό)",
    rel_connected: "συνδέεται με",
    rel_other: "άλλο", rel_cooccur: "συνεμφάνιση σε έρευνα",
    mode_investigate: "Νέα έρευνα",
    mode_quick: "⚡ Γρήγορη αναζήτηση",
    quick_note: "Εφήμερο αποτέλεσμα: δεν ανοίγει υπόθεση και δεν αποθηκεύεται στο ιστορικό. Αποθήκευσέ το σε υπόθεση μόνο αν χρειαστεί.",
    quick_title: "Γρήγορη αναζήτηση",
    quick_run: "⚡ Αναζήτηση",
    quick_banner: "⚡ Εφήμερο αποτέλεσμα — δεν αποθηκεύτηκε πουθενά.",
    quick_save_title: "Αποθήκευση σε υπόθεση",
    quick_save_btn: "Αποθήκευση σε υπόθεση",
    quick_save_new: "+ Νέα υπόθεση & αποθήκευση",
    quick_saved: "Αποθηκεύτηκε στην υπόθεση ✓",
    quick_copy: "Αντιγραφή σύνοψης",
    nav_quick: "Γρήγορη",
    type_plate: "Πινακίδα οχήματος",
    plate_country: "Χώρα πινακίδας",
    logo_alt: "Σήμα OSINT Investigator",
    appversion_title: "Έκδοση εφαρμογής",
    account_label: "Λογαριασμός",
    example_company: "ΕΤΑΙΡΕΙΑ ΔΕΙΓΜΑ",
    example_company_value: "ΕΤΑΙΡΕΙΑ ΔΕΙΓΜΑ",
    example_plate: "ΑΒΓ-1234 (πινακίδα)",
    example_plate_value: "ΑΒΓ-1234",
    example_taxid_label: "DEMO ΑΦΜ/VAT",
    example_taxid: "EL000000000 (DEMO ΑΦΜ/VAT)",
    plate_cty_GR: "🇬🇷 Ελλάδα (GR)",
    plate_cty_NL: "🇳🇱 Ολλανδία (NL)",
    plate_cty_GB: "🇬🇧 Ηνωμένο Βασίλειο (GB)",
    plate_cty_IT: "🇮🇹 Ιταλία (IT)",
    plate_cty_FR: "🇫🇷 Γαλλία (FR)",
    plate_cty_DE: "🇩🇪 Γερμανία (DE)",
    plate_cty_ES: "🇪🇸 Ισπανία (ES)",
    plate_cty_PL: "🇵🇱 Πολωνία (PL)",
    plate_cty_SE: "🇸🇪 Σουηδία (SE)",
    plate_cty_DK: "🇩🇰 Δανία (DK)",
    plate_cty_FI: "🇫🇮 Φινλανδία (FI)",
    plate_cty_NO: "🇳🇴 Νορβηγία (NO)",
    plate_cty_CY: "🇨🇾 Κύπρος (CY)",
    plate_cty_BG: "🇧🇬 Βουλγαρία (BG)",
    plate_cty_RO: "🇷🇴 Ρουμανία (RO)",
    plate_cty_AL: "🇦🇱 Αλβανία (AL)",
    plate_cty_TR: "🇹🇷 Τουρκία (TR)",
    plate_cty_MK: "🇲🇰 Β. Μακεδονία (MK)",
    plate_cty_BE: "🇧🇪 Βέλγιο (BE)",
    plate_cty_AT: "🇦🇹 Αυστρία (AT)",
    plate_cty_CH: "🇨🇭 Ελβετία (CH)",
    plate_cty_PT: "🇵🇹 Πορτογαλία (PT)",
    plate_cty_IE: "🇮🇪 Ιρλανδία (IE)",
    plate_cty_CZ: "🇨🇿 Τσεχία (CZ)",
    plate_cty_HU: "🇭🇺 Ουγγαρία (HU)",
    plate_cty_HR: "🇭🇷 Κροατία (HR)",
    opencar_title: "OpenCar gov.gr (χειροκίνητα)",
    opencar_copy: "Αντιγραφή πινακίδας",
    opencar_open: "Άνοιγμα OpenCar",
    opencar_note: "Δεν καλείται αυτόματα (δεν επαληθεύτηκε δημόσιο API χωρίς ταυτοποίηση). Έλεγξε και κατάγραψε:",
    oc_status: "Κατάσταση (κίνηση/ακινησία/κλαπέν)",
    oc_insured: "Ασφάλιση (ασφαλισμένο/ανασφάλιστο)",
    oc_ins_from: "Ασφάλιση από",
    oc_ins_to: "Ασφάλιση έως",
    oc_make: "Κατασκευαστής",
    oc_model: "Τύπος/μοντέλο",
    oc_color: "Χρώμα",
    oc_vin: "VIN (αριθμός πλαισίου)",
    oc_first_reg: "Πρώτη ταξινόμηση",
    oc_kteo_result: "Αποτέλεσμα ΚΤΕΟ",
    oc_kteo_date: "Ημερομηνία ΚΤΕΟ",
    oc_kteo_next: "Επόμενο ΚΤΕΟ",
    oc_mileage: "Χιλιόμετρα ΚΤΕΟ",
    oc_save_hint: "Σε γρήγορη αναζήτηση τα στοιχεία κρατούνται μόνο εδώ· αποθηκεύονται μαζί όταν πατήσεις «Αποθήκευση σε υπόθεση».",
    guide_btn: "📖 Οδηγίες",
    guide_btn_title: "Πλήρης οδηγός χρήσης",
    guide_title: "Οδηγός χρήσης",
    guide_search_ph: "Αναζήτηση στον οδηγό…",
    guide_print: "Εκτύπωση / PDF",
    guide_contents: "Περιεχόμενα",
    guide_no_results: "Καμία ενότητα δεν ταιριάζει στην αναζήτηση.",
    guide_version: "Έκδοση {version} · {date}",
    close_btn: "Κλείσιμο",
    welcome_title: "Καλώς ήρθες στο OSINT Investigator",
    welcome_body: "Πριν ξεκινήσεις, διάβασε τον οδηγό χρήσης: τι κάνει το εργαλείο, βαθμοί βεβαιότητας, προφίλ σάρωσης, γράφημα/συσχετίσεις, monitoring, εξωτερικά API και όρια νομιμότητας. Ο οδηγός είναι πάντα διαθέσιμος από το κουμπί «Οδηγίες» πάνω.",
    welcome_start: "Ξεκίνα οδηγό",
    welcome_later: "Αργότερα",
    welcome_dont: "Να μην εμφανίζεται ξανά",
    welcome_2fa_body: "Πριν από οτιδήποτε άλλο, ενεργοποίησε το 2FA στον λογαριασμό σου: εφαρμογή authenticator στο κινητό, σκανάρισμα QR, φύλαξη εφεδρικών κωδικών. Παίρνει 2 λεπτά και προστατεύει όλες τις υποθέσεις αν κλαπεί ο κωδικός σου. Μετά διάβασε τον οδηγό χρήσης από το κουμπί «Οδηγίες» πάνω.",
    welcome_2fa_start: "🔐 Ενεργοποίηση 2FA τώρα",
    notif_title: "Ειδοποιήσεις",
    notif_read_all: "Σήμανση όλων ως διαβασμένες",
    notif_none: "Καμία ειδοποίηση.",
    notif_unread: "αδιάβαστη",
    notif_sev_high: "υψηλή",
    notif_sev_normal: "κανονική",
    dashboard_title: "Τι άλλαξε",
    dashboard_changes: "Τελευταίες αλλαγές watched",
    dashboard_no_changes: "Καμία αλλαγή σε παρακολουθούμενα στοιχεία ακόμη.",
    dashboard_corr: "Εκκρεμείς συσχετίσεις",
    dashboard_no_corr: "Καμία συσχέτιση στις πρόσφατες υποθέσεις.",
    dashboard_recent_cases: "Πρόσφατες υποθέσεις",
    dashboard_recent_invs: "Πρόσφατες έρευνες",
    dashboard_corr_count: "{count} συσχετίσεις ({confirmed} επιβεβαιωμένες)",
    mon_title: "Monitoring (αυτόματος επανέλεγχος)",
    mon_enabled: "Ενεργό",
    mon_interval: "Διάστημα (ώρες)",
    mon_max: "Μέγιστο ανά κύκλο",
    mon_save: "Αποθήκευση monitoring",
    mon_run_now: "Έλεγχος τώρα",
    mon_watched: "Παρακολουθούμενα: {count}",
    mon_last: "Τελευταίος κύκλος: {value}",
    mon_next: "Επόμενος: {value}",
    mon_never: "ποτέ",
    mon_result: "Ελέγχθηκαν {checked}, άλλαξαν {changed}, σφάλματα {errors}",
    mon_error: "Τελευταίο σφάλμα: {value}",
    mon_saved: "Ρυθμίσεις monitoring αποθηκεύτηκαν ✓",
    mon_running: "Έλεγχος σε εξέλιξη…",
    smtp_title: "Email ειδοποιήσεις (SMTP, μόνο admin)",
    smtp_intro: "Προαιρετικό. Το email περιέχει μόνο τίτλο υπόθεσης, τύπο αλλαγής και σύνδεσμο — ποτέ στόχους/ευρήματα. Ο κωδικός αποθηκεύεται κρυπτογραφημένος και δεν εμφανίζεται.",
    smtp_enabled: "Ενεργό",
    smtp_host: "SMTP host",
    smtp_port: "Θύρα",
    smtp_user: "Όνομα χρήστη",
    smtp_pass: "Κωδικός (κενό = ίδιος)",
    smtp_from: "Από (from)",
    smtp_to: "Προς (to)",
    smtp_tls: "STARTTLS",
    smtp_app_url: "Διεύθυνση εφαρμογής (link στο email)",
    smtp_save: "Αποθήκευση SMTP",
    smtp_test: "Δοκιμαστικό email",
    smtp_saved: "Ρυθμίσεις SMTP αποθηκεύτηκαν ✓",
    smtp_pass_set: "κωδικός ορισμένος",
    admin_temp_password: "Κωδικός (κενό = προσωρινός αυτόματα)",
    admin_account_expiry: "Λήξη λογαριασμού (προαιρετικά)",
    settings_btn: "⚙️ Ρυθμίσεις",
    settings_btn_title: "Ρυθμίσεις εφαρμογής",
    settings_page_title: "⚙️ Ρυθμίσεις",
    settings_back: "← Επιστροφή στην έρευνα",
    settings_back_generic: "← Επιστροφή",
    settings_back_social: "← Επιστροφή στο Social Media",
    settings_back_darkweb: "← Επιστροφή στο Dark Web",
    settings_back_tools: "← Επιστροφή στα Εργαλεία",
    settings_back_recent: "← Επιστροφή στα Πρόσφατα",
    settings_back_activity: "← Επιστροφή στη Δραστηριότητα",
    settings_back_cases: "← Επιστροφή στις Υποθέσεις",
    settings_tab_users: "👥 Χρήστες",
    settings_tab_modules: "🧩 Modules & API keys",
    settings_tab_monitoring: "🔔 Monitoring & ειδοποιήσεις",
    settings_tab_retention: "🗄️ Διατήρηση & καθαρισμός",
    settings_tab_security: "🔐 Ασφάλεια / κωδικοί",
    settings_tab_system: "💾 Σύστημα / χώρος",
    settings_tab_capability: "🎯 Ερευνητική ικανότητα",
    cap_title: "🎯 Μετρητής ερευνητικής ικανότητας",
    cap_intro: "Πόσο πλήρως είναι ρυθμισμένη η εγκατάσταση για έρευνα. Το 100% επιτυγχάνεται χωρίς καμία πληρωμή· επί πληρωμή και δωρεάν phone-validation κλειδιά είναι μόνο bonus.",
    cap_score: "Ερευνητική ικανότητα",
    cap_bonus: "Bonus (εκτός σκορ): {earned}/{max}",
    cap_paid_optional: "Προαιρετικά bonus (εκτός σκορ — δεν χρειάζονται για 100%)",
    cap_free_keys: "Δωρεάν κλειδιά (μετρούν στο σκορ)",
    apikey_overview_title: "Ποια site έχουν API key;",
    apikey_overview_intro: "Μία ματιά: ✅ έχουμε key και δούλεψε στη δοκιμή · ⚠️ έχουμε key χωρίς επιτυχή δοκιμή · ❌ δεν βάλαμε key. Το key φαίνεται μόνο ως …τελευταία 4.",
    apikey_summary_free: "Δωρεάν βασικά: {configured}/{total} με key",
    apikey_summary_bonus: "Δωρεάν bonus: {configured}/{total} με key",
    apikey_summary_paid: "Επί πληρωμή προαιρετικά: {configured}/{total} με key",
    apikey_filter_all: "Όλα",
    apikey_filter_with: "Με key",
    apikey_filter_without: "Χωρίς key",
    apikey_search_ph: "Αναζήτηση site…",
    apikey_state_tested: "✅ Έχει key · δοκιμάστηκε",
    apikey_state_untested: "⚠️ Έχει key · χωρίς επιτυχή δοκιμή",
    apikey_state_missing: "❌ Δεν έχει key",
    apikey_cat_free: "Δωρεάν βασικό",
    apikey_cat_bonus: "Δωρεάν bonus",
    apikey_cat_paid: "Επί πληρωμή προαιρετικό",
    apikey_last_test: "Τελευταία δοκιμή",
    apikey_last_test_ok: "πέτυχε",
    apikey_last_test_fail: "δεν πέτυχε",
    apikey_never_tested: "δεν δοκιμάστηκε ποτέ",
    apikey_no_match: "Κανένα site με αυτά τα φίλτρα.",
    apikey_col_site: "Site",
    apikey_col_state: "Κατάσταση key",
    apikey_col_plan: "Πλάνο",
    apikey_col_remaining: "Υπόλοιπο / χρήση",
    apikey_col_test: "Τελευταία δοκιμή",
    apikey_col_actions: "Ενέργειες",
    apikey_details: "Λεπτομέρειες πλάνου & ορίου",
    apikey_remaining_short: "Υπόλοιπο ~{remaining}/{limit} {period}",
    apikey_remaining_official_short: "Υπόλοιπο {remaining}/{limit} {period} (επίσημο)",
    cap_plan_checked: "Έλεγχος πλάνου",
    cap_pricing: "Επίσημη τιμολόγηση",
    cap_next: "Επόμενα βήματα",
    cap_open_wizard: "🧭 Wizard ρύθμισης",
    cap_wizard_title: "🧭 Wizard ρύθμισης — μέγιστη ικανότητα",
    cap_wizard_intro: "Βήμα-βήμα: τι κερδίζεις, πού παίρνεις κλειδί, δοκιμή επί τόπου. Παράλειψε ό,τι δεν θέλεις· θυμάται την επιλογή σου.",
    cap_step_of: "Βήμα {current} από {total}",
    cap_gain: "Κερδίζεις +{points} μονάδες",
    cap_get_key: "Απόκτησε δωρεάν κλειδί (επίσημη σελίδα)",
    cap_key_ph: "Επικόλλησε το API key (δεν θα εμφανιστεί ξανά)",
    cap_key_save_test: "Δοκιμή & αποθήκευση",
    cap_skip: "Παράλειψη",
    cap_later: "Αργότερα",
    cap_restore: "Επαναφορά παραλειμμένων",
    cap_restart: "Επανεκκίνηση wizard",
    cap_prev: "← Προηγούμενο",
    cap_next_btn: "Επόμενο →",
    cap_apply: "Εφάρμοσε τώρα",
    cap_goto: "Άνοιξε τη ρύθμιση",
    cap_done_all: "🎉 Όλα ρυθμισμένα — μέγιστη ερευνητική ικανότητα!",
    cap_readonly: "Μόνο ανάγνωση: ο διαχειριστής ρυθμίζει πηγές και κλειδιά.",
    cap_points: "{earned}/{weight}",
    user_search_ph: "Αναζήτηση χρήστη…",
    user_filter_all_roles: "Όλοι οι ρόλοι",
    user_filter_all_status: "Όλες οι καταστάσεις",
    user_action_title: "Ενέργεια σε λογαριασμό",
    user_action_account: "Λογαριασμός",
    user_action_label: "Ενέργεια",
    user_action_run: "Εκτέλεση ενέργειας",
    user_action_none: "Δεν βρέθηκε λογαριασμός με αυτά τα φίλτρα.",
    user_action_self_hint: "Δεν μπορείς να απενεργοποιήσεις, διαγράψεις ή υποβιβάσεις τον εαυτό σου.",
    user_action_last_admin_hint: "Είναι ο τελευταίος ενεργός διαχειριστής και δεν μπορεί να αφαιρεθεί.",
    user_new_role: "Νέος ρόλος",
    user_delete_mode_label: "Τι θα γίνει με τα δεδομένα του",
    user_delete_keep: "Διατήρηση (ορφανά, created_by στο audit)",
    user_delete_transfer: "Μεταφορά σε άλλον χρήστη",
    user_delete_data: "Διαγραφή των ερευνών του",
    user_confirm_username: "Πληκτρολόγησε το username για επιβεβαίωση",
    system_version: "Έκδοση εφαρμογής",
    system_user: "Συνδεδεμένος χρήστης",
    admin_users_csv: "Εξαγωγή χρηστών CSV",
    pw_policy_title: "Πολιτική κωδικού",
    pw_min_length: "Ελάχιστο μήκος",
    pw_expiry_days: "Λήξη κωδικού (ημέρες, 0=ποτέ)",
    pw_policy_save: "Αποθήκευση πολιτικής",
        pw_policy_saved: "Πολιτική κωδικού αποθηκεύτηκε ✓",
    auth_2fa_note: "Δώσε τον 6ψήφιο κωδικό από την εφαρμογή authenticator ή έναν εφεδρικό κωδικό.",
    auth_2fa_code: "Κωδικός 2FA",
    auth_2fa_verify: "Επαλήθευση 2FA",
    totp_title: "🔐 Διπλή επαλήθευση (2FA)",
    totp_enabled: "Το 2FA είναι ενεργό ✓ · εφεδρικοί κωδικοί που απομένουν: {count}",
    totp_disabled: "Το 2FA δεν είναι ενεργό.",
    totp_required_grace: "⚠️ Η πολιτική ασφάλειας απαιτεί 2FA για τον ρόλο σου. Ενεργοποίησέ το έως {date}, αλλιώς η σύνδεση θα περιορίζεται μόνο στην εγγραφή 2FA.",
    totp_required_now: "⚠️ Απαιτείται ενεργοποίηση 2FA τώρα για να συνεχίσεις.",
    totp_enroll_btn: "Ενεργοποίηση 2FA",
    totp_enroll_pass: "Κωδικός λογαριασμού (επιβεβαίωση)",
    totp_scan: "Σκάναρε το QR με εφαρμογή authenticator (π.χ. Google/Microsoft Authenticator, Aegis, 2FAS) ή γράψε χειροκίνητα το μυστικό:",
    totp_confirm_code: "6ψήφιος κωδικός από την εφαρμογή",
    totp_confirm_btn: "Επιβεβαίωση και ενεργοποίηση",
    totp_backup_title: "Εφεδρικοί κωδικοί — αποθήκευσέ τους τώρα, εμφανίζονται μία φορά:",
    totp_backup_note: "Κάθε κωδικός δουλεύει μία φορά αν χάσεις το κινητό. Φύλαξέ τους εκτός συσκευής (π.χ. εκτύπωση σε φάκελο).",
    totp_disable_btn: "Απενεργοποίηση 2FA",
    totp_regen_btn: "Νέοι εφεδρικοί κωδικοί",
    totp_code_label: "Κωδικός 2FA ή εφεδρικός",
    totp_enroll_now: "🔐 Ενεργοποίηση 2FA τώρα",
    totp_what: "Με τη διπλή επαλήθευση, εκτός από τον κωδικό σου θα ζητείται και ένας 6ψήφιος κωδικός από εφαρμογή στο κινητό σου, που αλλάζει κάθε 30 δευτερόλεπτα. Έτσι, ακόμη κι αν κάποιος μάθει τον κωδικό σου, δεν μπορεί να μπει χωρίς το κινητό σου.",
    totp_step1: "Βήμα 1 — Βάλε στο κινητό σου μια δωρεάν εφαρμογή authenticator, αν δεν έχεις ήδη: Google Authenticator ή Microsoft Authenticator (Android/iPhone), Aegis (Android) ή 2FAS (Android/iPhone).",
    totp_step2: "Βήμα 2 — Γράψε παρακάτω τον κωδικό του λογαριασμού σου και πάτα «Ενεργοποίηση 2FA». Θα εμφανιστεί ένα QR code (τετράγωνο με μαύρα σχήματα).",
    totp_step3: "Βήμα 3 — Άνοιξε την εφαρμογή authenticator, πάτα «+» / «Προσθήκη» και σκάναρε το QR με την κάμερα του κινητού. Αν δεν μπορείς να σκανάρεις, διάλεξε «Εισαγωγή κλειδιού χειροκίνητα» στην εφαρμογή και γράψε το μυστικό κλειδί που θα δεις κάτω από το QR.",
    totp_step4: "Βήμα 4 — Η εφαρμογή θα δείχνει έναν 6ψήφιο κωδικό. Γράψε τον εδώ για επιβεβαίωση και φύλαξε τους 10 εφεδρικούς κωδικούς που θα εμφανιστούν (εκτύπωση ή χαρτί σε φάκελο, όχι μόνο στο κινητό).",
    totp_secret_label: "Μυστικό κλειδί (μόνο αν δεν μπορείς να σκανάρεις το QR):",
    totp_copy_secret: "Αντιγραφή κλειδιού",
    totp_copy_codes: "Αντιγραφή κωδικών",
    totp_download_codes: "Λήψη ως αρχείο .txt",
    totp_copied: "Αντιγράφηκε ✓",
    totp_done_btn: "Τους φύλαξα — ολοκλήρωση",
    totp_success: "✅ Η διπλή επαλήθευση (2FA) ενεργοποιήθηκε! Από την επόμενη σύνδεση θα σου ζητείται και ο 6ψήφιος κωδικός από την εφαρμογή.",
    totp_err_empty_password: "Γράψε πρώτα τον κωδικό του λογαριασμού σου.",
    totp_err_empty_code: "Γράψε τον 6ψήφιο κωδικό που δείχνει τώρα η εφαρμογή authenticator.",
    totp_qr_missing: "Το QR δεν μπόρεσε να δημιουργηθεί σε αυτόν τον server. Χρησιμοποίησε το μυστικό κλειδί παρακάτω με χειροκίνητη εισαγωγή στην εφαρμογή.",
    totp_status_on: "Ενεργό ✓",
    totp_status_off: "Ανενεργό",
    sec_policy_title: "Πολιτική ασφάλειας (admin)",
    sec_totp_mode: "Απαίτηση 2FA",
    sec_mode_optional: "Προαιρετικό για όλους",
    sec_mode_admin: "Υποχρεωτικό για admin",
    sec_mode_all: "Υποχρεωτικό για όλους",
    sec_grace_days: "Περίοδος χάριτος εγγραφής (ημέρες)",
    sec_idle_min: "Αυτόματη αποσύνδεση αδράνειας (λεπτά)",
    sec_absolute_h: "Απόλυτη διάρκεια συνεδρίας (ώρες)",
    sec_policy_save: "Αποθήκευση πολιτικής ασφάλειας",
    sec_policy_saved: "Πολιτική ασφάλειας αποθηκεύτηκε ✓",
    sessions_title: "Οι συνεδρίες μου",
    sessions_current: "τρέχουσα",
    sessions_revoke_others: "Ανάκληση άλλων συνεδριών",
    sessions_revoked: "Ανακλήθηκαν {count} συνεδρίες.",
    user_reset_2fa: "Reset 2FA",
    user_2fa_on: "2FA ✓",
    integrity_title: "Έλεγχος ακεραιότητας συστήματος",
    integrity_run: "Εκτέλεση ελέγχου",
    integrity_ok: "Όλα εντάξει ✓",
    integrity_problems: "⚠️ Βρέθηκαν προβλήματα — δες παρακάτω.",
    backup_title: "💾 Backup / Restore (admin)",
    backup_note: "Κρυπτογραφημένο backup με φράση ≥10 χαρακτήρων περιλαμβάνει βάση, αποδεικτικά και .settings_secret. Χωρίς φράση, το .settings_secret ΔΕΝ περιλαμβάνεται και API keys/2FA secrets δεν θα αποκρυπτογραφούνται μετά από restore.",
    backup_passphrase: "Φράση κρυπτογράφησης (≥10, κενό = χωρίς κρυπτογράφηση)",
    backup_create: "Δημιουργία backup",
    backup_download: "Λήψη",
    backup_delete: "Διαγραφή",
    backup_encrypted: "κρυπτογραφημένο",
    backup_plain: "χωρίς κρυπτογράφηση",
    backup_none: "Δεν υπάρχουν backups.",
    backup_sched_title: "Προγραμματισμένα backups",
    backup_sched_enabled: "Ενεργά",
    backup_sched_interval: "Κάθε (ώρες)",
    backup_sched_keep: "Διατήρηση τελευταίων",
    backup_sched_pass: "Φράση για προγραμματισμένα (κενό = αμετάβλητη· γράψε - για αφαίρεση)",
    backup_sched_save: "Αποθήκευση προγράμματος",
    restore_title: "Restore από αρχείο",
    restore_file: "Αρχείο .osintbak",
    restore_pass: "Φράση κρυπτογράφησης backup",
    restore_preview: "Προεπισκόπηση / επαλήθευση",
    restore_confirm_label: "Γράψε RESTORE για επιβεβαίωση (θα γίνει αυτόματο pre-restore backup και θα αποσυνδεθείς)",
    restore_btn: "Εκτέλεση restore",
    restore_preview_ok: "✓ Manifest εντάξει: {files} αρχεία, έκδοση {version}, δημιουργήθηκε {date}.",
    user_status_active: "ενεργός",
    user_status_disabled: "απενεργοποιημένος",
    user_status_locked: "κλειδωμένος",
    user_status_expired: "ληγμένος",
    user_last_login: "τελευταία σύνδεση",
    user_sessions: "συνεδρίες",
    user_cases_invs: "{cases} υποθέσεις · {invs} έρευνες",
    user_reset: "Reset κωδικού",
    user_disable: "Απενεργοποίηση",
    user_enable: "Ενεργοποίηση",
    user_revoke: "Ανάκληση συνεδριών",
    user_unlock: "Ξεκλείδωμα",
    user_delete: "Διαγραφή προφίλ",
    user_demo_mark: "Σήμανση test/demo (εφήμερο)",
    user_demo_unmark: "Αφαίρεση σήμανσης demo",
    user_demo_cleanup_preview: "DEMO καθαρισμός — προεπισκόπηση counts",
    user_demo_cleanup: "DEMO καθαρισμός ιστορικού",
    user_demo_create: "Test/demo λογαριασμός — εφήμερος, καμία έρευνα στο ιστορικό",
    demo_ephemeral_badge: "DEMO εφήμερο",
    demo_ephemeral_banner: "🧪 Λογαριασμός DEMO (εφήμερος): οι έρευνες δεν αποθηκεύονται, δεν μπαίνουν σε πρόσφατα/δραστηριότητα/υποθέσεις και δεν φαίνονται σε άλλον δοκιμαστή. Εξήγαγε το τρέχον αποτέλεσμα αν το χρειάζεσαι. Η αλλαγή κωδικού είναι κλειδωμένη — επικοινώνησε με τον διαχειριστή για επαναφορά.",
    demo_password_locked: "Λογαριασμός DEMO: η αλλαγή κωδικού είναι κλειδωμένη. Επικοινώνησε με τον διαχειριστή για επαναφορά κωδικού.",
    demo_no_case: "DEMO εφήμερο — χωρίς υπόθεση, τίποτα δεν αποθηκεύεται",
    demo_locked_action: "Λογαριασμός DEMO: η ενέργεια είναι κλειδωμένη για κοινό test λογαριασμό.",
    type_darkweb: "🧅 Dark Web (αναφορές μόνο)",
    social_progress: "Έλεγχος βάσει προφίλ…",
    demo_cleanup_confirm: "Πληκτρολόγησε ΚΑΘΑΡΙΣΜΟΣ DEMO για διαγραφή του παλιού ιστορικού του demo λογαριασμού:",
    bulk_demo_title: "🧪 Υπάρχοντες test/demo λογαριασμοί (bulk)",
    bulk_demo_note: "Διάλεξε τους υπάρχοντες test λογαριασμούς, σήμανσέ τους DEMO εφήμερους, δες dry-run counts και καθάρισε το παλιό ιστορικό τους. Κανονικοί λογαριασμοί δεν πειράζονται.",
    bulk_demo_mark: "Σήμανση επιλεγμένων DEMO",
    bulk_demo_preview: "Προεπισκόπηση καθαρισμού (counts)",
    bulk_demo_phrase: "Για καθαρισμό γράψε ΚΑΘΑΡΙΣΜΟΣ DEMO",
    bulk_demo_count: "Πλήθος επιλεγμένων λογαριασμών",
    bulk_demo_cleanup: "Καθαρισμός παλιού ιστορικού επιλεγμένων DEMO",
    bulk_demo_selected: "Επιλεγμένοι",
    protection_title: "Επίπεδο προστασίας εξαγωγής",
    protection_standard: "Κανονική εξαγωγή",
    protection_standard_desc: "Όλα τα στοιχεία όπως αποθηκεύτηκαν. Μόνο για εσωτερική/εξουσιοδοτημένη χρήση.",
    protection_partial: "Μερική απόκρυψη",
    protection_partial_desc: "Καλύπτονται διευθύνσεις ηλεκτρονικού ταχυδρομείου, τηλέφωνα, IBAN, ονόματα χρήστη, επωνυμίες και άλλα αναγνωριστικά. Εμφανίζεται ένδειξη με το πλήθος των καλυμμένων πεδίων.",
    protection_strict: "Αυστηρή απόκρυψη",
    protection_strict_desc: "Ισχυρότερη προστασία για κοινοποίηση: κάλυψη αναγνωριστικών και αφαίρεση στοιχείων ταυτοποίησης υπόθεσης/ερευνητή όπου υποστηρίζεται.",
    protection_applied: "Προστασία: {protection}",
    export_started: "Η εξαγωγή {format} ξεκίνησε · {protection}",
    social_config_before: "Διαφάνεια ρύθμισης πριν την αναζήτηση",
    social_config_after: "Διαφάνεια ρύθμισης μετά την αναζήτηση",
    social_config_summary: "{auto} αυτόματοι έλεγχοι + {manual} χειροκίνητοι σύνδεσμοι = {total} πλατφόρμες",
    social_config_auto_note: "Μόνο οι αυτόματες πλατφόρμες επικοινωνούνται τώρα, για δημόσιο προφίλ με αυτό το username.",
    social_config_manual_note: "Οι χειροκίνητες πλατφόρμες δεν ελέγχθηκαν και δεν επικοινωνήθηκαν· το username φεύγει μόνο αν ανοίξεις σύνδεσμο.",
    social_config_no_credentials: "Δεν ζητούνται/αποθηκεύονται κωδικοί social· ίδιο username δεν αποδεικνύει ίδιο πρόσωπο.",
    social_after_summary: "Αυτόματοι έλεγχοι πλατφορμών: {found} βρέθηκαν · {notfound} δεν βρέθηκαν · {unknown} άγνωστο/παραλείφθηκε · Χειροκίνητα: {manual} δεν ελέγχθηκαν",
    social_manual_not_checked: "δεν ελέγχθηκε χειροκίνητα",
    search_cancelled_user: "Ακύρωσες την αναζήτηση. Δεν αποθηκεύτηκε νέο αποτέλεσμα από αυτή την προσπάθεια.",
    search_superseded: "Η προηγούμενη αναζήτηση αντικαταστάθηκε από νεότερη· το παλιό αποτέλεσμα απορρίφθηκε.",
    search_cancelled_navigation: "Η αναζήτηση σταμάτησε επειδή άλλαξες οθόνη/κάρτα· δεν εμφανίζεται παλιό αποτέλεσμα.",
    search_timed_out: "Η αναζήτηση έληξε χρονικά· αυτό είναι άγνωστο, όχι «δεν βρέθηκε». Δοκίμασε ξανά.",
    search_network_failed: "Αποτυχία δικτύου/σύνδεσης· αυτό είναι άγνωστο, όχι «δεν βρέθηκε».",
    invalid_target: "Μη έγκυρος στόχος για αυτόν τον τύπο αναζήτησης. Διόρθωσέ τον και δοκίμασε ξανά.",
    sources_counter_detail: "Πηγές (κάθε ομάδα ελέγχων μετρά ως μία): {total} σύνολο · {answered} απάντησαν ({partial} μερικώς) · {failed} απέτυχαν/timeout · {auth} σφάλμα κλειδιού · {quota} όριο/credits · {skipped} παραλείφθηκαν · {unknown} άγνωστο · {link} μόνο σύνδεσμος · {local} τοπικοί έλεγχοι",
    platform_counter_detail: "Πλατφόρμες βασικού ελέγχου: {checked} · {found} βρέθηκαν · {notfound} δεν βρέθηκαν · {unknown} άγνωστο/παραλείφθηκε",
    status_found: "βρέθηκε", status_not_found: "δεν βρέθηκε", status_unknown: "άγνωστο",
    status_possible: "πιθανό", status_confirmed: "επιβεβαιωμένο", status_unverified: "ανεπιβεβαίωτο",
    sum_id: "ID έρευνας", sum_case: "Υπόθεση", sum_created_utc: "Δημιουργία (UTC)",
    sum_created_local: "Δημιουργία (τοπική ώρα)", sum_copied_utc: "Αντιγραφή (UTC)",
    sum_copied_local: "Αντιγραφή (τοπική ώρα)", sum_protection: "Επίπεδο προστασίας",
    sum_investigator: "Ερευνητής", sum_sha256: "SHA-256 έρευνας",
    sum_anonymous: "Ανώνυμη σύνοψη", sum_ephemeral: "Εφήμερο αποτέλεσμα — δεν αποθηκεύτηκε",
    image_retry: "Επανάληψη ανάλυσης ίδιας εικόνας",
    image_cancel: "Ακύρωση ανάλυσης εικόνας",
    image_cancelled: "Ακύρωσες την ανάλυση εικόνας· η εικόνα και το crop διατηρήθηκαν για επανάληψη.",
    image_preserved: "Η προηγούμενη εικόνα/crop διατηρήθηκε· μπορείς να επαναλάβεις χωρίς νέα επιλογή αρχείου.",
    image_invalid_preserved: "Το νέο αρχείο δεν αποκωδικοποιήθηκε· διατηρήθηκε η προηγούμενη εικόνα/crop.",
    image_stale_cleared: "Η εικόνα/crop άλλαξε· το προηγούμενο αποτέλεσμα και οι υποψήφιοι καθαρίστηκαν ως μη ισχύοντα.",
    image_crop_failed: "Το crop απέτυχε· η αρχική εικόνα και οι τιμές crop διατηρήθηκαν.",
    image_duplicate_candidate: "Αυτός ο υποψήφιος υπάρχει ήδη· δεν προστέθηκε διπλότυπο.",
    image_analysis_failed_retry: "Η ανάλυση απέτυχε· η ίδια εικόνα/crop είναι έτοιμη για επανάληψη.",
    rphoto_preview_alt: "Προεπισκόπηση εικόνας reverse photo",
    type_domain: "Όνομα τομέα", type_email: "Ηλεκτρονικό ταχυδρομείο", type_username: "Όνομα χρήστη", type_wallet: "Πορτοφόλι",
    manual_field_vehicle_status: "Κατάσταση οχήματος", manual_field_insured: "Ασφαλισμένο",
    manual_field_insurance_from: "Ασφάλιση από", manual_field_insurance_to: "Ασφάλιση έως",
    manual_field_make: "Μάρκα", manual_field_model: "Μοντέλο", manual_field_color: "Χρώμα",
    manual_field_vin: "VIN", manual_field_first_registration: "Πρώτη ταξινόμηση",
    manual_field_kteo_result: "Αποτέλεσμα ΚΤΕΟ", manual_field_kteo_date: "Ημερομηνία ΚΤΕΟ",
    manual_field_kteo_next: "Επόμενο ΚΤΕΟ", manual_field_mileage: "Χιλιόμετρα",
    export_panel_title: "Εξαγωγή έρευνας",
    export_panel_note: "Το panel μένει ανοιχτό για επόμενη μορφή. Η ανωνυμοποιημένη εξαγωγή φέρει banner και πλήθος καλυμμένων πεδίων.",
    user_history: "Ιστορικό συνδέσεων",
    user_expiry_btn: "Λήξη λογαριασμού",
    user_temp_shown: "Προσωρινός κωδικός για {username} (εμφανίζεται μία φορά): {password}",
    user_delete_confirm: "Πληκτρολόγησε το username «{username}» για επιβεβαίωση διαγραφής:",
    user_delete_mode: "Δεδομένα χρήστη: keep=διατήρηση ορφανά, transfer=μεταφορά, delete=διαγραφή ερευνών του. Γράψε μία επιλογή:",
    user_transfer_to: "Μεταφορά υποθέσεων/ερευνών σε username:",
    user_expiry_prompt: "Λήξη λογαριασμού (YYYY-MM-DD, κενό=καμία):",
    user_role_prompt: "Νέος ρόλος (admin/investigator/viewer):",
    user_role_btn: "Ρόλος",
    change_password_title: "Αλλαγή κωδικού",
    change_password_btn: "Αλλαγή κωδικού",
    current_password: "Τρέχων κωδικός",
    new_password: "Νέος κωδικός",
    new_password_again: "Νέος κωδικός ξανά",
    force_change_note: "Χρησιμοποιείς προσωρινό/ληγμένο κωδικό. Άλλαξέ τον για να συνεχίσεις.",
    password_mismatch: "Οι νέοι κωδικοί δεν ταιριάζουν.",
    password_changed: "Ο κωδικός άλλαξε ✓",
    filter_expiring: "Λήγει σύντομα",
    legal_hold: "⚖️ Legal hold",
    legal_hold_release: "⚖️ Άρση legal hold",
    retention_title: "Διατήρηση ερευνών & καθαρισμός",
    retention_intro: "Ανοικτές υποθέσεις, pinned, αστερισμένα και legal hold δεν διαγράφονται ποτέ αυτόματα. Ειδοποίηση πριν τη λήξη, κάδος μετά.",
    retention_enabled: "Ενεργή πολιτική",
    retention_unassigned: "Εκτός υπόθεσης (ημέρες)",
    retention_closed: "Κλειστή υπόθεση (ημέρες)",
    retention_trash_days: "Κάδος (ημέρες)",
    retention_warn: "Προειδοποίηση (ημέρες πριν, π.χ. 30,7)",
    retention_save: "Αποθήκευση διατήρησης",
    retention_preview: "Προεπισκόπηση καθαρισμού",
    retention_run: "Εκτέλεση τώρα",
    retention_saved: "Πολιτική διατήρησης αποθηκεύτηκε ✓",
    retention_preview_result: "Προειδοποίηση: {warning} · προς κάδο: {due} · χάρις: {grace} · κάδος: {trash} · οριστική διαγραφή: {purge}",
    retention_run_result: "Ειδοποιήσεις: {warned} · στον κάδο: {soft} · οριστικά: {purged}",
    retention_banner: "⏳ {count} έρευνες λήγουν σύντομα — εξήγαγε, μετακίνησε σε ανοικτή υπόθεση, καρφίτσωσε ή βάλε legal hold για να διατηρηθούν.",
    retention_expires_in: "λήγει σε {days} ημέρες ({date})",
    trash_title: "Κάδος ερευνών (admin)",
    trash_restore: "Επαναφορά",
    trash_purge: "Οριστική διαγραφή",
    trash_purge_confirm: "Οριστική διαγραφή έρευνας #{id}; Δεν αναιρείται.",
    storage_title: "Χώρος αποθήκευσης",
    storage_line: "DB {db} · uploads {uploads} · evidence {evidence} · σύνολο {total}",
    orphan_cleanup: "Καθαρισμός ορφανών αρχείων",
    orphan_result: "Ορφανά: {count} ({bytes} bytes), αφαιρέθηκαν: {removed}",
    vacuum_btn: "VACUUM βάσης",
    palette_btn: "⌘ Αναζήτηση",
    palette_title: "Γρήγορη πλοήγηση",
    palette_ph: "Υπόθεση, έρευνα, οντότητα, σημείωση, ενέργεια…",
    palette_hint: "↑↓ πλοήγηση · Enter άνοιγμα · Esc κλείσιμο",
    palette_empty: "Κανένα αποτέλεσμα. Δοκίμασε όνομα υπόθεσης, στόχο ή ενέργεια.",
    palette_recent: "Πρόσφατα", palette_actions: "Ενέργειες",
    act_new_inv: "Νέα έρευνα", act_quick: "Γρήγορη αναζήτηση",
    act_new_case: "Νέα υπόθεση", act_settings: "Ρυθμίσεις",
    act_guide: "Οδηγός χρήσης", act_export: "Εξαγωγή / φάκελος",
    act_demo: "Δημιουργία DEMO υπόθεσης εκπαίδευσης",
    tab_summary: "Σύνοψη",
    tab_correlations: "Συσχετίσεις",
    tab_dossier: "Φάκελος", summary_empty: "Επίλεξε υπόθεση για σύνοψη, ετικέτες και γρήγορες ενέργειες.",
    summary_counts: "{inv} έρευνες · {notes} σημειώσεις · {evidence} αποδεικτικά",
    tags_label: "Ετικέτες", tags_ph: "ετικέτα, ετικέτα…",
    tags_save: "Αποθήκευση ετικετών", tags_saved: "Ετικέτες αποθηκεύτηκαν ✓",
    filter_tag: "Ετικέτα", filter_all_tags: "Όλες οι ετικέτες",
    filter_priority: "Προτεραιότητα",
    filter_status: "Κατάσταση",
    saved_searches: "Αποθηκευμένες αναζητήσεις",
    saved_name_ph: "Όνομα αναζήτησης",
    saved_save: "Αποθήκευση φίλτρων",
    saved_none: "Καμία αποθηκευμένη αναζήτηση ακόμη.",
    notes_title_ph: "Τίτλος σημείωσης (προαιρετικά)",
    notes_tags_ph: "ετικέτες, χωρισμένες με κόμμα",
    notes_entity_ph: "Οντότητα π.χ. email:a@b.gr (προαιρετικά)",
    notes_pin: "Καρφίτσωμα",
    notes_search_ph: "Αναζήτηση σημειώσεων…",
    notes_general: "Γενικές σημειώσεις (χωρίς υπόθεση)",
    note_edit: "Επεξεργασία", note_delete: "Διαγραφή",
    note_delete_confirm: "Διαγραφή σημείωσης; Δεν αναιρείται.",
    note_cancel_edit: "Ακύρωση επεξεργασίας",
    notes_format_hint: "Μορφοποίηση: **έντονα**, λίστες με -, σύνδεσμοι https://…",
    demo_btn: "🎓 DEMO υπόθεση εκπαίδευσης",
    demo_case_admin_only: "Η δημιουργία και η διαγραφή της DEMO υπόθεσης εκπαίδευσης απαιτεί ρόλο διαχειριστή.",
    demo_case_failed: "Η ενέργεια στη DEMO υπόθεση δεν ολοκληρώθηκε:",
    demo_delete: "Διαγραφή DEMO", demo_badge: "DEMO",
    demo_confirm_delete: "Διαγραφή ολόκληρης της DEMO υπόθεσης εκπαίδευσης;",
    dossier_intro: "Φάκελος, εξαγωγές και έλεγχοι της επιλεγμένης υπόθεσης.",
    empty_cases_hint: "Δεν υπάρχουν υποθέσεις ακόμη. Δημιούργησε μία ή ξεκίνα με DEMO εκπαίδευσης.",
    empty_inv_hint: "Καμία έρευνα ακόμη. Επικόλλησε στόχο στην κεντρική μπάρα για να ξεκινήσεις.",
    tab_map: "Χάρτης",
    map_intro: "Σημεία από EXIF GPS, IP (κατά προσέγγιση), δηλωμένες τοποθεσίες και χειροκίνητα σημεία. Χωρίς tiles δουλεύει offline με πλέγμα συντεταγμένων.",
    map_tiles: "Tiles OpenStreetMap (online)",
    map_tiles_warn: "⚠️ Με tiles ενεργά, η περιοχή του χάρτη αποκαλύπτεται στον πάροχο OpenStreetMap. Κλειστά από προεπιλογή.",
    map_filter_all: "Όλοι οι τύποι σημείων",
    map_kind_exif: "EXIF GPS",
    map_kind_ip: "IP κατά προσέγγιση",
    map_kind_manual: "Χειροκίνητο",
    map_kind_place: "Τοποθεσία χωρίς συντεταγμένες",
    map_kind_source: "Πηγή",
    map_approx: "κατά προσέγγιση",
    map_unlocated: "Χωρίς συντεταγμένες (δεν εικάζονται)",
    map_add: "Προσθήκη σημείου",
    map_title_ph: "Τίτλος σημείου",
    map_note_ph: "Σημείωση (προαιρετικά)",
    map_place_ph: "Τοποθεσία (προαιρετικά)",
    map_entity_ph: "Οντότητα π.χ. person:… (προαιρετικά)",
    map_click_hint: "Κλικ στον χάρτη συμπληρώνει lat/lon.",
    map_save: "Αποθήκευση σημείου",
    map_delete_confirm: "Διαγραφή σημείου χάρτη;",
    map_none: "Κανένα σημείο ακόμη. Πρόσθεσε χειροκίνητο σημείο ή ανέβασε εικόνα με EXIF GPS.",
    map_open_osm: "OpenStreetMap",
    map_open_gmaps: "Google Maps",
    map_export_geojson: "Εξαγωγή GeoJSON",
    map_export_csv: "Εξαγωγή CSV",
    map_fit: "Προσαρμογή",
    map_open_source: "Άνοιγμα πηγής",
    tl_zoom_all: "Όλα",
    tl_zoom_day: "Ημέρα",
    tl_zoom_week: "Εβδομάδα",
    tl_zoom_month: "Μήνας",
    tl_filter_all: "Όλα τα γεγονότα",
    tl_kind_investigation: "Έρευνες",
    tl_kind_evidence: "Αποδεικτικά",
    tl_kind_watch: "Watch",
    tl_kind_note: "Σημειώσεις",
    tl_kind_audit: "Audit",
    tl_kind_manual: "Χειροκίνητα",
    tl_add: "Νέο χειροκίνητο γεγονός",
    tl_title_ph: "Τίτλος γεγονότος",
    tl_note_ph: "Σημείωση (προαιρετικά)",
    tl_entity_ph: "Οντότητα (προαιρετικά)",
    tl_save: "Αποθήκευση γεγονότος",
    tl_delete_confirm: "Διαγραφή γεγονότος;",
    tl_export_png: "Εξαγωγή εικόνας PNG",
    tl_none: "Κανένα γεγονός με αυτά τα φίλτρα.",
    tl_start: "Αρχή",
    tl_end: "Τέλος (προαιρετικά)",
    gallery_title: "Gallery αποδεικτικών",
    gallery_filter_all: "Όλα",
    gallery_filter_images: "Εικόνες/screenshots",
    gallery_filter_files: "Αρχεία",
    gallery_filter_web: "Καταγραφές web",
    gallery_none: "Δεν υπάρχουν ακόμη καταγραφές web, εικόνες ή αρχεία σε αυτή την υπόθεση.",
    gallery_select_case: "Επίλεξε υπόθεση για να δεις το gallery αποδεικτικών της.",
    gallery_no_match: "Κανένα αποδεικτικό δεν ταιριάζει με αυτό το φίλτρο.",
    gallery_load_failed: "Δεν ήταν δυνατή η φόρτωση του gallery αποδεικτικών.",
    gallery_download: "Λήψη πρωτοτύπου",
    gallery_verify: "Επαλήθευση hash",
    gallery_close: "Κλείσιμο",
    gallery_zoom: "Ζουμ",
    compare_title: "Σύγκριση A/B",
    compare_run: "Σύγκριση",
    compare_same: "Ίδιο hash ✓",
    compare_diff: "Διαφορές κειμένου",
    compare_meta: "Metadata / hashes",
    compare_select: "Επίλεξε A και B",
    template_label: "Πρότυπο υπόθεσης (προαιρετικά)",
    template_none: "Χωρίς πρότυπο",
    template_warnings: "Προειδοποιήσεις",
    template_suggested: "Προτεινόμενες έρευνες",
    template_entities: "Οντότητες-κλειδιά",
    template_checklist: "Βήματα (checklist)",
    mine_filter: "Οι δικές μου / ανατεθειμένες σε εμένα",
    assignee_label: "Ανάθεση σε",
    assignee_none: "— χωρίς ανάθεση —",
    assign_btn: "Ανάθεση",
    assignment_history: "Ιστορικό ανάθεσης",
    collab_title: "🔒 Ιδιωτικότητα & συνεργασία",
    members_title: "🔒 Κοινοποίηση υπόθεσης",
    members_none: "Δεν έχει κοινοποιηθεί σε κανέναν. Μόνο εσύ, ο ανατεθειμένος και ο διαχειριστής τη βλέπετε.",
    member_add: "Κοινοποίηση",
    member_role_viewer: "προβολή μόνο",
    member_role_editor: "επεξεργασία",
    member_remove: "Ανάκληση",
    restricted_badge: "ιδιωτική",
    my_level: "Η πρόσβασή μου",
    comments_title: "Σχόλια ομάδας",
    comment_ph: "Σχόλιο… χρησιμοποίησε @username για αναφορά",
    comment_btn: "Σχολιασμός",
    checklist_progress: "Πρόοδος checklist {percent}% ({done}/{total})",
    checklist_add_ph: "Νέο βήμα…",
    checklist_add: "Προσθήκη βήματος",
    checklist_note_ph: "Σημείωση βήματος",
    checklist_delete: "Διαγραφή βήματος",
    save_template_btn: "Αποθήκευση ως πρότυπο (admin)",
    save_template_name: "Όνομα προτύπου",
    apply_template_btn: "Εφαρμογή προτύπου",
    stix_export: "Εξαγωγή STIX 2.1",
    csv_export: "Εξαγωγή CSV οντοτήτων",
    export_redacted_opt: "Ανωνυμοποίηση (redaction)",
    import_title: "Εισαγωγή STIX / CSV οντοτήτων",
    import_format: "Μορφή",
    import_file: "Αρχείο ή επικόλληση περιεχομένου",
    import_preview_btn: "Προεπισκόπηση",
    import_confirm_btn: "Επιβεβαίωση εισαγωγής",
    import_preview_result: "{count} οντότητες, {notes} σημειώσεις, {links} σχέσεις, {errors} σφάλματα",
    import_done: "Εισήχθησαν {created}, παραλείφθηκαν διπλότυπα {skipped}, σημειώσεις {notes}, σχέσεις {links}.",
    dashboard_team: "Δραστηριότητα ομάδας",
    dashboard_assigned: "Ανατεθειμένες σε εμένα",
    dashboard_none: "Τίποτα ακόμη.",
    guidance_title: "🧭 Επόμενα βήματα — καθοδηγητής έρευνας",
    guidance_intro: "Προτάσεις από κανόνες πάνω στα ευρήματα της υπόθεσης (offline, χωρίς AI). Κάθε πρόταση λέει γιατί και τι θα μάθεις· εσύ αποφασίζεις.",
    guidance_progress: "Πρόοδος έρευνας",
    guidance_stuck: "Κόλλησα — καθοδήγησέ με",
    guidance_goal: "Τι ψάχνεις;",
    guidance_goal_identity: "Ταυτότητα προσώπου",
    guidance_goal_location: "Τοποθεσία",
    guidance_goal_connection: "Σύνδεση / δίκτυο",
    guidance_goal_evidence: "Απόδειξη / φάκελος",
    guidance_goal_monitoring: "Παρακολούθηση αλλαγών",
    guidance_have: "Τι έχεις ήδη στα χέρια σου;",
    guidance_urgency: "Πόσο επείγον;",
    guidance_urgency_low: "Χαμηλό",
    guidance_urgency_normal: "Κανονικό",
    guidance_urgency_high: "Υψηλό",
    guidance_urgency_critical: "Κρίσιμο / αγνοούμενος",
    guidance_plan_btn: "Δώσε μου πλάνο",
    guidance_why: "Γιατί",
    guidance_learn: "Θα μάθεις",
    guidance_effort: "Προσπάθεια",
    guidance_effort_low: "μικρή",
    guidance_effort_medium: "μεσαία",
    guidance_effort_high: "μεγάλη",
    guidance_value: "Αξία",
    guidance_value_high: "υψηλή",
    guidance_value_medium: "μεσαία",
    guidance_value_low: "χαμηλή",
    guidance_run: "Εκτέλεση",
    guidance_open: "Άνοιγμα",
    guidance_done_btn: "Έγινε ✓",
    guidance_dismiss: "Απόρριψη",
    guidance_snooze: "Αναβολή 7 ημ.",
    guidance_restore: "Επαναφορά",
    guidance_dismissed_title: "Απορριφθείσες/αναβληθείσες προτάσεις",
    guidance_none: "Καμία ανοιχτή πρόταση — η υπόθεση φαίνεται πλήρης με βάση τους κανόνες. Έλεγξε το checklist και τον φάκελο.",
    guidance_playbook: "Playbook σεναρίου",
    guidance_next_playbook: "Επόμενο βήμα playbook",
    guidance_loading: "Ανάλυση υπόθεσης…",
    guidance_have_nothing: "Τίποτα ακόμη",
    guidance_have_document: "Έγγραφο/φωτογραφία",
    guidance_step: "Βήμα",
    more_btn: "⋯ Περισσότερα",
    hero_options: "Επιλογές (προαιρετικά — συνήθως δεν χρειάζονται)",
    type_label: "Τι είδους στοιχείο είναι;",
    confidence_label: "Πόσο σίγουρος είσαι για το στοιχείο;",
    delete_inv: "🗑️ Διαγραφή",
    delete_inv_title: "Διαγραφή έρευνας;",
    delete_inv_body: "Η έρευνα «{target}» θα πάει στον κάδο για {days} ημέρες και μετά θα διαγραφεί οριστικά. Μέχρι τότε μπορείς να την επαναφέρεις με «Αναίρεση». Δεν θα φαίνεται σε λίστες, υπόθεση και φάκελο.",
    delete_inv_yes: "Ναι, στον κάδο",
    deleted_toast: "Η έρευνα πήγε στον κάδο ({days} ημέρες).",
    undo_btn: "Αναίρεση",
    restored_toast: "Η έρευνα επαναφέρθηκε.",
    what_found: "Τι βρήκαμε",
    what_next: "Τι να κάνεις τώρα",
    flow_search_elsewhere: "Ψάξε κι αλλού με ένα πάτημα",
    flow_search_note: "Ανοίγει νέο tab με έτοιμη αναζήτηση. Το ερώτημα φεύγει στη μηχανή που πατάς.",
    flow_tools: "Εργαλεία για αυτό το στοιχείο",
    flow_tools_note: "Χειροκίνητοι έλεγχοι σε επίσημες σελίδες τρίτων. Η εφαρμογή δεν παίρνει αποτέλεσμα από εκεί και δεν ταυτοποιεί κάτοχο.",
    flow_copy_number: "Αντιγραφή αριθμού",
    flow_manual_paste: "άνοιξε και επικόλλησε τον αριθμό",
    flow_login_warn: "Μπορεί να ζητήσει σύνδεση/συνδρομή. Χρησιμοποίησε λογαριασμό έρευνας, όχι προσωπικό, και τήρησε τους όρους του.",
    flow_google_desc: "Γενικές δημόσιες αναφορές, αγγελίες, επιχειρήσεις",
    flow_bing_desc: "Άλλες δημόσιες αναφορές που ίσως δεν δείχνει η Google",
    flow_ddg_desc: "Αναζήτηση χωρίς προφίλ Google",
    flow_yandex_desc: "Επιπλέον διεθνείς/ανατολικοευρωπαϊκές αναφορές",
    flow_narrow_ph: "Στένεμα: πόλη ή επάγγελμα (π.χ. Πόλη | επάγγελμα)",
    flow_narrow_note: "Γράψε και οι σύνδεσμοι μηχανών στενεύουν αμέσως.",
    flow_namesake_warn: "Συνωνυμία: ίδιο όνομα ≠ ίδιο πρόσωπο. Επιβεβαίωσε με πόλη/επάγγελμα/φωτογραφία πριν συμπεράνεις.",
    tool_truecaller_desc: "Κοινότητα Truecaller: spam/αναφορές. Χειροκίνητα, συχνά με σύνδεση· κανένα εύρημα δεν έρχεται αυτόματα εδώ.",
    tool_tellows_desc: "Βαθμολογία/σχόλια κοινότητας για spam κλήσεις, παγκοσμίως όπου υπάρχουν αναφορές.",
    tool_syncme_desc: "Αναφορές spam/caller ID. Συνήθως ζητά σύνδεση για λεπτομέρειες.",
    tool_hiya_desc: "Εφαρμογή Hiya: φήμη spam/scam. Άνοιξε την επίσημη σελίδα/εφαρμογή και επικόλλησε αριθμό.",
    tool_numlookup_desc: "Reverse lookup κυρίως ΗΠΑ· μπορεί να ζητήσει λογαριασμό/πληρωμή, έλεγξε όρους.",
    tool_phonevalidator_desc: "Έλεγχος τύπου γραμμής/παρόχου όπως αναφέρεται, 250+ χώρες· δεν αποδεικνύει κάτοχο.",
    tool_foritotita_desc: "Επίσημος έλεγχος τρέχοντος παρόχου Ελλάδας (CAPTCHA, χειροκίνητα).",
    tool_generic_desc: "Επίσημος/δημόσιος χειροκίνητος έλεγχος από τα ευρήματα.",
    details_title: "Λεπτομέρειες ανά πηγή",
    sources_answered: "{answered} πηγές απάντησαν, {failed} δεν απάντησαν (άγνωστο, όχι «δεν βρέθηκε»)",
    checking_sources: "Ελέγχονται οι πηγές… {done}/{total}",
    checking_sources_simple: "Ελέγχονται οι πηγές, περίμενε λίγο…",
    cancel_search: "Ακύρωση αναζήτησης",
    search_cancelled: "Η αναζήτηση ακυρώθηκε. Δεν αποθηκεύτηκε τίποτα.",
    draft_saved: "Πρόχειρο αποθηκεύτηκε {time}",
    result_save_case: "Αποθήκευση σε υπόθεση",
    result_dossier: "Φάκελος", inv_export: "Εξαγωγή έρευνας", inv_export_redacted: "Ανωνυμοποιημένη",
    share_btn: "🔒 Κοινοποίηση",
    share_title: "Κοινοποίηση έρευνας",
    share_note: "Μόνο εσύ και ο διαχειριστής βλέπετε αυτή την έρευνα. Στείλε την σε συγκεκριμένο ερευνητή ή διαχειριστή αν θέλεις· βλέπει μόνο αυτή την έρευνα, όχι τις υπόλοιπές σου.",
    share_none: "Δεν έχει κοινοποιηθεί σε κανέναν.",
    share_level_viewer: "προβολή μόνο",
    share_level_editor: "επεξεργασία",
    share_send: "Αποστολή",
    share_revoke: "Ανάκληση",
    share_done: "Η έρευνα κοινοποιήθηκε.",
    share_revoked: "Η κοινοποίηση ανακλήθηκε.",
    clear_title: "🧹 Καθαρισμός όλων των ερευνών",
    clear_note: "Σβήνει όλες τις έρευνες, αποδεικτικά, pivots, σημειώσεις και ειδοποιήσεις, σαν να ξεκινάμε από την αρχή. Χρήστες, ρυθμίσεις, API keys και 2FA μένουν. Πρώτα γίνεται κρυπτογραφημένο backup, εκτός αν επιλέξεις ρητά παράκαμψη.",
    clear_keep_cases: "Κράτα τις υποθέσεις κενές",
    clear_delete_cases: "Διάγραψε και τις υποθέσεις",
    clear_pass: "Φράση κρυπτογράφησης backup (≥10)",
    clear_skip_backup: "Παράκαμψη backup (επικίνδυνο — δεν αναιρείται)",
    clear_confirm_label: "Γράψε ΚΑΘΑΡΙΣΜΟΣ για επιβεβαίωση",
    clear_btn: "Καθαρισμός όλων",
    clear_preview: "Τώρα υπάρχουν: {investigations} έρευνες, {cases} υποθέσεις, {evidence} αποδεικτικά, {pivots} pivots.",
    clear_done: "Καθαρισμός ολοκληρώθηκε. Διαγράφηκαν {investigations} έρευνες.",
    clear_confirm2: "Σίγουρα; Θα διαγραφούν ΟΛΕΣ οι έρευνες όλων των ερευνητών.",
    help_confidence: "Βεβαιότητα: πόσο σίγουρος είσαι ότι το στοιχείο είναι σωστό. Δεν αλλάζει τα ευρήματα.",
    help_profile: "Βάθος ελέγχου: Πλήρες = όλες οι πηγές, Γρήγορο = βασικές, Μόνο χωρίς επαφή = δεν αγγίζουμε τον στόχο.",
    help_pivot: "Επόμενο στοιχείο: νέο στοιχείο που βρέθηκε μέσα στα ευρήματα και αξίζει δική του έρευνα.",
    cards_title: "Τι είδους στοιχείο έχεις;",
    cards_hint: "Διάλεξε καρτέλα και ο τύπος κλειδώνει. Στο «Όλα» η αναγνώριση είναι μόνο πρόταση και δεν μπλοκάρει ποτέ.",
    card_all: "Όλα — επικόλληση",
    card_what: "Τι ψάχνεις",
    card_find: "Τι θα βρεις",
    card_sources: "Πηγές",
    card_limits: "Όρια — προσοχή",
    card_next: "Επόμενα βήματα",
    card_example: "Βάλε παράδειγμα DEMO",
    card_file_open: "Άνοιξε μεταφόρτωση αρχείου/εικόνας",
    tech_details: "Τεχνικά στοιχεία & ενέργειες",
    manual_step: "Χειροκίνητος έλεγχος (προαιρετικά)",
    step_label: "Βήμα {n}",
    card_phone_title: "📞 Τηλέφωνο",
    card_phone_what: "Αριθμό τηλεφώνου, ελληνικό ή διεθνές, με ή χωρίς +30.",
    card_phone_find: "Εγκυρότητα, χώρα, κινητό/σταθερό, αρχική εκχώρηση προθέματος και — με κλειδί — πάροχο όπως τον αναφέρει η πηγή, VoIP/prepaid, ενδείξεις ρίσκου.",
    card_phone_sources: "Τοπικός έλεγχος, AbstractAPI/IPQualityScore (bonus κλειδιά), Google/Bing/DuckDuckGo/Yandex, Truecaller/tellows/Sync.me/Hiya χειροκίνητα, foritotita.gr για Ελλάδα.",
    card_phone_limits: "Ο πάροχος της πηγής ΔΕΝ εγγυάται τρέχοντα πάροχο/φορητότητα. Για Ελλάδα επιβεβαίωση μόνο foritotita.gr. Δεν δίνει όνομα κατόχου.",
    card_phone_next: "1) Πάτα Έρευνα και διάβασε «1. Τι βρήκαμε». 2) Πάτα Google/Bing/DuckDuckGo στο «2. Ψάξε κι αλλού». 3) Έλεγξε Truecaller/foritotita στο «3. Εργαλεία», μετά ακολούθησε το «4. Τι να κάνεις τώρα».",
    card_phone_ph: "π.χ. +1 202-555-0123 (συνθετικό DEMO)",
    card_email_title: "✉️ Email",
    card_email_what: "Διεύθυνση email ολόκληρη.",
    card_email_find: "Εγκυρότητα/domain, MX, Gravatar/GitHub/Keybase δημόσια προφίλ, παραλλαγές Gmail, dorks, αναφορές διαρροών μόνο ονόματα/ημερομηνίες (με κλειδί).",
    card_email_sources: "DNS/MX, Gravatar, GitHub, Keybase, HIBP προαιρετικά επί πληρωμή, Hudson Rock μεταδεδομένα.",
    card_email_limits: "Email ≠ ταυτότητα κατόχου. Δημόσιο προφίλ μπορεί να είναι άλλου ή παλιό. Ποτέ κωδικοί/περιεχόμενο διαρροής.",
    card_email_next: "1) Άνοιξε domain του email. 2) Δοκίμασε username από το μέρος πριν το @. 3) Επιβεβαίωσε προφίλ χειροκίνητα.",
    card_email_ph: "π.χ. demo@example.com",
    card_username_title: "👤 Username / Social",
    card_username_what: "Όνομα χρήστη (username) όπως εμφανίζεται σε πλατφόρμα, χωρίς @.",
    card_username_find: "Προφίλ σε 46 βασικές πλατφόρμες και εκατοντάδες ακόμη, δημόσια μεταδεδομένα όπου επιτρέπεται.",
    card_username_sources: "Δημόσια API/σελίδες πλατφορμών, Gravatar/GitHub/Keybase, dorks.",
    card_username_limits: "Ίδιο username ≠ ίδιο πρόσωπο. «Πιθανό» θέλει χειροκίνητη επιβεβαίωση (φωτό, bio, σύνδεσμοι) πριν συμπέρασμα.",
    card_username_next: "1) Άνοιξε τα πιθανά προφίλ. 2) Σύγκρινε φωτό/bio. 3) Ψάξε email/domain που αναφέρονται.",
    card_username_ph: "π.χ. demo.user.example",
    card_domain_title: "🌐 Domain / IP",
    card_domain_what: "Domain (example.com), IP ή URL.",
    card_domain_find: "DNS, RDAP/WHOIS δημόσια στοιχεία, πιστοποιητικά, υποdomains, IP/γεωγραφία κατά προσέγγιση, φήμη/ρίσκο με κλειδιά, Wayback.",
    card_domain_sources: "DNS/RDAP, crt.sh, RIPEstat, Wayback, urlscan/Shodan/VirusTotal/AbuseIPDB/OTX/Pulsedive με κλειδιά.",
    card_domain_limits: "IP γεωγραφία είναι κατά προσέγγιση, όχι διεύθυνση. WHOIS συχνά κρυμμένο. «Δεν απάντησε» = άγνωστο, όχι καθαρό.",
    card_domain_next: "1) Καταγραφή web αποδεικτικού. 2) Ψάξε IP και υποdomains. 3) Email/εταιρεία από RDAP/σελίδα.",
    card_domain_ph: "π.χ. example.com ή 192.0.2.1",
    card_person_title: "🪪 Όνομα / Εταιρεία",
    card_person_what: "Απλό όνομα ή επώνυμο μόνο, ονοματεπώνυμο ή επωνυμία εταιρείας· προαιρετικά «| Πόλη | Επάγγελμα» για στένεμα.",
    card_person_find: "Παραλλαγές ονόματος/transliteration, υποψήφια usernames, Διαύγεια, VIES για ΑΦΜ, GEMI χειροκίνητα, dorks.",
    card_person_sources: "Διαύγεια, EU VIES (ζωντανά), GEMI/επίσημα μητρώα χειροκίνητα, δημόσιες αναζητήσεις.",
    card_person_limits: "Συνωνυμία συχνή — όνομα μόνο του δεν ταυτοποιεί. VIES δείχνει μόνο ό,τι δημοσιοποιεί· «---» = δεν δημοσιοποιείται.",
    card_person_next: "1) Πρόσθεσε πόλη/εταιρεία για στένεμα. 2) Δοκίμασε υποψήφια usernames. 3) ΑΦΜ → VIES, μετά domain/email.",
    card_person_ph: "π.χ. ΔΕΙΓΜΑ ή Όνομα Δείγμα | Πόλη",
    card_vehicle_title: "🚗 Όχημα",
    card_vehicle_what: "Πινακίδα κυκλοφορίας ή VIN (αριθμό πλαισίου).",
    card_vehicle_find: "Μορφή/περιοχή έκδοσης πινακίδας, OpenCar/gov.gr χειροκίνητα (Ελλάδα), RDW ζωντανά (Ολλανδία), αποκωδικοποίηση VIN (NHTSA).",
    card_vehicle_sources: "OpenCar/gov.gr χειροκίνητα, RDW open data, NHTSA vPIC για VIN.",
    card_vehicle_limits: "Δεν δίνει ιδιοκτήτη. Χειροκίνητα αποτελέσματα καταχωρούνται από εσένα με ημερομηνία· CAPTCHA δεν παρακάμπτεται.",
    card_vehicle_next: "1) OpenCar έλεγχος + καταχώρηση. 2) VIN αν βρεθεί. 3) Φωτογραφία οχήματος → αρχείο/εικόνα.",
    card_vehicle_ph: "π.χ. ΑΒΓ-1234 (συνθετικό DEMO)",
    card_crypto_title: "🪙 Crypto / IBAN",
    card_crypto_what: "Διεύθυνση crypto wallet (BTC/ETH/TRON-USDT/LTC/DOGE/XRP/SOL) ή IBAN.",
    card_crypto_find: "Εγκυρότητα μορφής/checksum, δημόσιο υπόλοιπο/συναλλαγές wallet από explorer, χώρα/τράπεζα IBAN από δομή.",
    card_crypto_sources: "Δημόσιοι blockchain explorers, έλεγχος IBAN mod-97 τοπικά.",
    card_crypto_limits: "Wallet ≠ ταυτότητα προσώπου. IBAN δεν δίνει όνομα δικαιούχου. Συναλλαγές δείχνουν διευθύνσεις, όχι ποιος τις έκανε.",
    card_crypto_next: "1) Παρακολούθηση wallet για αλλαγές. 2) Αντίπαλες διευθύνσεις ως pivots. 3) Σύνδεση με email/username μόνο με αποδείξεις.",
    card_crypto_ph: "π.χ. bc1… / 0x… / T… (TRON) ή GR16 0110…",
    card_file_title: "🖼️ Αρχείο / Εικόνα",
    card_file_what: "Φωτογραφία ή αρχείο που έχεις στα χέρια σου.",
    card_file_find: "Hash SHA-256, EXIF (ημερομηνία/GPS αν υπάρχουν), αντίστροφη αναζήτηση εικόνας με συνδέσμους, ταύτιση hash με παλιές έρευνες.",
    card_file_sources: "Τοπική ανάλυση αρχείου, EXIF, σύνδεσμοι reverse image search.",
    card_file_limits: "EXIF μπορεί να λείπει ή να έχει αλλαχθεί. Καμία αναγνώριση προσώπου. GPS δείχνει συσκευή, όχι απαραίτητα πρόσωπο.",
    card_file_next: "1) Ανέβασε στην καρτέλα Μαζική/εικόνα. 2) GPS → χάρτης υπόθεσης. 3) Reverse search χειροκίνητα.",
    card_file_ph: "Ανέβασε αρχείο από την καρτέλα Μαζική εισαγωγή & εικόνα",
    card_darkweb_title: "🧅 Dark Web",
    card_darkweb_what: "Αναφορές σε email/username/domain ή διεύθυνση .onion για offline έλεγχο μορφής.",
    card_darkweb_find: "Μόνο αναφορές/μεταδεδομένα από clearnet πηγές σε ξεχωριστή ενότητα: Hudson Rock, χειροκίνητοι σύνδεσμοι Ahmia/Intelligence X/ransomware.live.",
    card_darkweb_sources: "Hudson Rock Cavalier μεταδεδομένα, Ahmia/IntelX/ransomware.live χειροκίνητα κατά τους όρους τους.",
    card_darkweb_limits: "Δεν ανοίγουμε .onion, δεν κατεβάζουμε αρχεία/credentials/διαρροές. Αναφορά ≠ επιβεβαίωση. Επίσκεψη μόνο Tor Browser, απομονωμένο περιβάλλον, νόμιμη βάση.",
    card_darkweb_next: "1) Διάβασε προειδοποίηση ενότητας. 2) Χειροκίνητος έλεγχος συνδέσμου. 3) Καταχώρησε μόνο μεταδεδομένα/ημερομηνία.",
    card_darkweb_ph: "π.χ. … .onion ή email/domain για αναφορές",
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
    global_search_placeholder: "phone, email, username, wallet, IBAN…",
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
    preparing_export: "Preparing export…",
    export_zip: "Case ZIP",
    export_zip_note: "The ZIP contains reports, web evidence and a manifest with a SHA-256 for every file.",
    admin_users_title: "Users (admin)",
    admin_name: "Name",
    admin_role: "Role",
    role_investigator: "investigator",
    role_viewer: "viewer (read-only)",
    role_admin: "admin (administrator)",
    create_user: "Create user",
    new_investigation: "What are you looking for?",
    no_case_active: "No case (investigations are saved without being linked to a case)",
    target_placeholder: "Paste anything…",
    type_auto: "No choice — system suggestion",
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
    tab_pivots: "Next items",
    tab_graph: "Entity graph",
    tab_timeline: "Timeline",
    tab_notes: "Notes",
    tab_bulk: "Bulk import & image",
    tab_audit: "Action history",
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
    rphoto_title: "🔎 Guided reverse photo search",
    rphoto_intro: "Upload a photo for EXIF/GPS/hash, crop a region locally if needed, check Google Lens/Yandex/TinEye/Bing manually and record possible candidates. No face recognition/identification.",
    rphoto_caveat: "⚠️ Every candidate social URL/username is possible only and needs human confirmation with independent evidence. The app does not recognise faces.",
    rphoto_left: "Crop left %",
    rphoto_top: "Crop top %",
    rphoto_width: "Width %",
    rphoto_height: "Height %",
    rphoto_crop_download: "Download crop (locally)",
    rphoto_crop_use: "Use crop for analysis",
    rphoto_step1: "Analyse the image for EXIF/GPS/hash (above).",
    rphoto_step2: "Open each engine and upload the same photo or crop manually.",
    rphoto_step3: "Compare context/background/signs, not the face; note exact or similar image.",
    rphoto_step4: "Record a possible URL/username below and run a social pivot check.",
    rphoto_url_ph: "Possible social URL",
    rphoto_username_ph: "Possible username",
    rphoto_note_ph: "Comparison note",
    rphoto_add: "Record candidate (possible)",
    rphoto_possible: "Possible candidate — needs human confirmation",
    rphoto_pivot_user: "Pivot username/social", rphoto_pivot_url: "Pivot URL",
    rphoto_demo_local: "DEMO ephemeral: photo/candidates only in this session, nothing was stored.",
    rphoto_saved: "Candidate recorded on the investigation as possible.",
    rphoto_need: "Enter a candidate URL or username.",
    rphoto_sample: "🧪 DEMO safe sample image (no person)",
    rphoto_sample_note: "Locally generated image to test reverse photo; in DEMO it is not stored.",
    rphoto_preview_ready: "Preview ready: {width}×{height}px.",
    rphoto_preview_failed: "The preview could not be decoded in this browser; try JPG/PNG/WebP. EXIF/hash analysis can still run.",
    demo_social_note: "🧪 DEMO: the result stays on this screen only. Manual links open in your browser.",
    demo_darkweb_note: "🧪 DEMO: mentions on this screen only; Ahmia/Intelligence X/ransomware.live are manual links only.",
    demo_quick_note: "🧪 DEMO ephemeral: nothing is stored.",
    demo_result_banner: "🧪 DEMO ephemeral result — export it now if you need it.",
    demo_recent_empty: "🧪 DEMO ephemeral: Recent is intentionally empty — no investigation is stored or visible to another tester.",
    demo_activity_empty: "🧪 DEMO ephemeral: Activity is intentionally empty — no investigation is stored or visible to another tester.",
    cap_loading: "⏳ Loading research capability…",
    modules_loading: "⏳ Loading modules & API keys…",
    rphoto_sample_ready: "DEMO sample ready — image analysis enabled.",
    demo_capture_locked: "🔒 DEMO ephemeral: web evidence capture is locked — no evidence/case is created.",
    demo_api_banner: "🧪 DEMO ephemeral: personal API keys are locked and never stored. Investigations use only any admin central keys; no key value is shown.",
    demo_settings_intro: "Read-only source status in DEMO. Only admin changes modules/central keys; personal keys are not stored on a shared test account.",
    demo_image_intro: "DEMO ephemeral: upload an image or the safe sample for EXIF/GPS/hash and reverse photo. The photo is not stored as evidence and is not linked to a case.",
    demo_file_title: "File analysis (DEMO ephemeral)",
    demo_file_intro: "DEMO ephemeral: hashes and reverse-image links for the current session only; the file is not stored as evidence/chain of custody.",
    demo_run_file: "Analyse file (no storage)",
    image_title: "Image analysis (EXIF)",
    image_intro: "Upload an image to extract EXIF/GPS metadata and the file hash. It is stored as evidence.",
    run_image: "Analyse image",
    audit_intro: "Append-only log of actions. It cannot be edited or deleted.",
    audit_refresh: "Refresh",
    footer_text: "Public sources only. Every finding needs verification and documented legal basis before any operational use.",
    error_status: "Error {status}",
    need_target: "Enter an item to investigate first.",
    src_success: "success", src_partial: "partial response", src_local: "local check", src_manual: "manual reference", src_no_result: "no result", src_timeout: "timeout", src_unavailable: "unavailable", src_skipped: "skipped", src_authentication_error: "key/authentication error", src_quota_exceeded: "quota/credits exceeded",
    local_user: "local user",
    no_case: "No case",
    general_investigations: "General investigations",
    case_investigations_count: "{count} investigations",
    edit_close_case: "Edit / close",
    active_case: "Active case: {title}",
    select_case_first: "Select a case first.",
    case_workspace: "Case workspace",
    dossier_empty: "Select a case to see its dossier.",
    select_case: "Select a case.",
    seen_before_label: "Seen before:",
    seen_investigation: "investigation #{id}",
    seen_in_case: "in case “{title}”",
    seen_without_case: "without a case",
    capture_as_evidence: "Capture as evidence →",
    verify_hash: "Verify hash",
    sources_label: "Sources: {sources}",
    suggested_pivots: "Next items to investigate ({count})",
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
        paste_anything: "Paste anything: phone, email, tax ID/VAT, domain, IP, URL, wallet, IBAN, hash, company, person or username…",
    detected_type: "Suggestion: {type}",
    chosen_type: "🔒 Your choice: {type}",
    ambiguous_type: "What is this?",
    type_mismatch_name: "Looks like a name — search as Name",
    type_taxid: "Tax ID / VAT",
    type_company: "Company/name",
    type_person: "Name (person)",
    type_onion: "🧅 .onion (offline check)",
    darkweb_checked: "Mentions checked: {when}",
    type_hash: "Hash",
    case_select_label: "Case",
    quick_case: "+ Quick case",
    quick_case_prompt: "New case title:",
    recent_title: "Recent & favourites",
    pinned_label: "📌 Favourites",
    recent_label: "Recent",
    duplicate_title: "Already investigated (without a case or in the same case)",
    duplicate_open: "Open existing",
    duplicate_rerun: "Run again",
    next_steps: "What to do now",
    already_done: "already investigated",
    source_badges: "Source status",
    src_answered: "answered",
    src_failed: "no answer",
    src_link_only: "link only",
    src_local: "local check",
    profile_label: "Check depth",
    profile_full: "Full",
    profile_fast: "Fast",
    profile_passive: "No contact with the target",
    cancel_btn: "Cancel",
    settings_title: "Source settings (modules)",
    settings_intro: "Source status. Admin changes modules/central keys; each investigator may add personal keys (priority personal → central). Keys are never shown.",
    module_enabled: "enabled",
    module_disabled: "disabled",
    module_passive: "passive",
    module_active: "active",
    module_requires_key: "requires API key",
    module_optional_key: "optional API key",
    module_readonly: "View only — changes by administrator only.",
    apikeys_title: "Central API keys (admin only)",
    my_apikeys_title: "My personal API keys",
    my_apikeys_intro: "Priority: your personal key first, then the admin central key. Stored encrypted, never shown again (only …last 4); admin sees status/usage only, never the value. Quota is counted separately per user/source. DEMO/viewer cannot store keys.",
    apikey_scope_personal: "personal", apikey_scope_central: "central",
    apikey_effective: "in use: {scope}",
    apikey_central_fallback: "central fallback: {state}",
    apikey_personal_users: "Investigator personal keys (status/usage only):",
    usage_title: "API quota remaining",
    usage_used: "Used {used}/{limit}",
    usage_remaining: "~{remaining} remaining",
    usage_remaining_official: "{remaining} remaining (official provider balance)",
    usage_estimate: "estimate from local use in this installation; use of the same key elsewhere is invisible",
    usage_unknown: "Limit unknown/plan-dependent — admin can set a limit. Calls here: today {today}, month {month}.",
    usage_reset: "resets {date} UTC",
    usage_period_day: "per day", usage_period_month: "per month",
    usage_period_hour: "per hour", usage_period_total: "total (no renewal promised)",
    usage_low: "⚠️ Low remaining (<20%)",
    usage_exhausted: "⛔ Quota appears exhausted — source result = unknown, not “not found”",
    usage_429: "HTTP 429 today: {count} — rate limit, result unknown",
    usage_set_limit: "Limit", usage_period: "Period",
    usage_save_limit: "Save limit", usage_clear_limit: "Restore default",
    usage_reset_counter: "Reset counter",
    usage_calls: "Calls here: today {today} · month {month} · total {total} (UTC)",

    apikey_configured: "configured",
    apikey_not_configured: "not configured",
    apikey_env: "from environment (env)",
    apikey_placeholder: "New API key (never shown again)",
    apikey_save: "Save key",
    apikey_test: "Test & save",
    apikey_delete: "Delete key",
    apikey_get: "Get a key",
    apikey_saved: "API key stored encrypted.",
    apikey_deleted: "API key deleted.",
    apikey_product: "AbstractAPI product (separate key per product)",
    apikey_product_note: "Phone Intelligence = main. If your key is Phone Validation, select it or press “Test key” for auto-detection — otherwise HTTP 401.",
    encryption_backend: "Storage encryption",
    src_disabled: "disabled by administrator",
    src_skipped_profile: "outside scan profile",
    src_requires_key: "API key required (settings)",
    bulk_cancelled: "Bulk investigation cancelled by the user.",
    bulk_modules: "modules: {used} used, {skipped} skipped",
    deep_cancelling: "Stopping after the current pivot…",
    deep_budget: "Limits: depth {depth}, up to {runs} lookups, up to {minutes} minutes.",
    deep_depth: "Depth",
    deep_runs: "Lookups",
    deep_minutes: "Minutes",
    deep_progress: "Deep pivot running: {done} lookups done.",
    deep_changed: "The pending pivots changed. Press Deep pivot again.",
    deep_lost: "The run was interrupted on the server.",
    pivot_score: "score {score}",
    deep_stop_done: "Finished.",
    deep_stop_max_depth: "Stopped at the maximum depth ({left} pending).",
    deep_stop_max_runs: "Stopped at the lookup limit ({left} pending).",
    deep_stop_max_seconds: "Stopped at the time limit ({left} pending).",
    deep_stop_cancelled: "Stopped by the user ({left} pending).",
    deep_modules: "Deep pivot ({profile}): {done} done, {failed} failed.",
    copy_summary: "Copy investigator summary", copy_failed: "Copy failed",
    sum_title: "OSINT investigation summary", sum_target: "Target", sum_type: "Type",
    sum_time: "Time (UTC)", sum_findings: "Main findings",
    sum_details: "Details", sum_sources: "Source statuses",
    sum_caveats: "Caveats", sum_version: "Application version",
    sum_demo: "DEMO ephemeral — not stored", sum_redacted: "Redacted summary",
    copied: "Copied ✓",
    pin: "📌 Pin",
    unpin: "Unpin",
    watch: "👁 Watch",
    unwatch: "Stop watching",
    recheck_btn: "Re-check now",
    recheck_running: "Re-checking…",
    watch_history: "Re-check history",
    watch_changed: "changes",
    watch_no_change: "no changes",
    assign_case: "Assign to case",
    assign_btn: "Move",
    star_finding: "Star as key finding",
    unstar_finding: "Unstar",
    filters_title: "History filters",
    filter_search_ph: "Search target/summary…",
    filter_all_types: "All types",
    filter_all_conf: "All confidence levels",
    filter_pinned: "Favourites only",
    filter_watched: "Watched only",
    filter_unassigned: "Without case",
    filter_apply: "Apply",
    foritotita_title: "Current provider — foritotita.gr (manual)",
    foritotita_copy: "Copy 10-digit number",
    foritotita_open: "Open foritotita.gr",
    foritotita_note: "The form has a CAPTCHA and is never called automatically. Record the result:",
    mc_port_provider: "Portability provider",
    mc_orig_provider: "Originally allocated provider",
    mc_ported: "Ported",
    mc_yes: "Yes",
    mc_no: "No",
    mc_unknown: "Unknown",
    mc_date: "Check date",
    mc_note: "Note",
    mc_save: "Record result",
    finding_add: "Record what you found",
    finding_source: "Where you found it (e.g. Google)",
    finding_url: "Link (https://…)",
    finding_found: "Found",
    finding_possible: "Possible",
    finding_not_found: "Not found",
    finding_missing: "Fill in the source and a link or a note.",
    mc_saved: "Recorded ✓",
    manual_checks_title: "Manual checks",
    hash_matches_title: "Matches in stored material",
    hash_no_matches: "No match in stored material.",
    case_priority: "Priority",
    prio_low: "low",
    prio_normal: "normal",
    prio_high: "high",
    investigator_name: "Investigator name",
    investigator_unit: "Service/unit",
    exec_summary: "Executive summary (for dossier)",
    dossier_btn: "Case dossier (HTML/PDF)",
    dossier_redacted: "Redacted dossier",
    zip_redacted: "Redacted ZIP",
    integrity_btn: "Integrity check",
    integrity_running: "Checking…",
    checklist_title: "Dossier completeness checklist",
    deep_pivot_btn: "Deep pivot (all pending)",
    deep_pivot_confirm: "{count} pending pivots will run in this case. Continue?",
    deep_pivot_done: "Deep pivot: {done} run, {failed} failed.",
    bulk_duplicates: "duplicates skipped",
    bulk_progress: "Progress: {done}/{total}",
    file_title: "Upload evidence file",
    file_intro: "Any file up to 15 MB: SHA-256/SHA-1/MD5 hashes, hash-named storage (chain of custody), reverse-image links for images.",
    run_file: "Record file",
    select_file: "Select a file.",
    shortcuts_help: "Shortcuts: / focus investigation bar · ? this help · Esc close/clear",
    loading: "Loading…",
    audit_details: "Details",
    nav_main: "Main navigation",
    nav_new: "New",
    nav_home: "Investigate",
    nav_activity: "Activity",
    nav_tools: "Tools",
    nav_social: "Social Media",
    social_title: "🌐 Social Media",
    social_intro: "Core catalog of 46 platforms (13 automatic + 33 manual), plus an extended check of hundreds more. Availability depends on settings.",
    social_account_title: "Recommendation: a separate research account",
    social_account_body: "For more findings, sign in in your browser with an account you created specifically for investigations — not your personal account. Sign-in happens only in your browser; never give social passwords to this app, which stores no social credentials.",
    social_warn_terms: "Do not violate any platform's terms of use.",
    social_warn_identity: "Do not create a false identity and do not contact or monitor anyone without a legal basis and authorisation.",
    social_warn_same: "The same username on many platforms does not prove the same person; soft-200 platforms are manual-only.",
    social_username_ph: "username without @, e.g. demo-investigator",
    social_run: "Search with active profile",
    social_run_note: "The search runs as a normal username investigation with the same privacy rights. Manual links open in your browser, where you may be signed in with your research account.",
    social_cat_confirmed: "Automatically confirmed",
    social_cat_probable: "Probable — confirm manually",
    social_cat_manual: "Manual only",
    social_cat_confirmed_note: "The platform reliably answers whether a public profile exists. Open the profile and compare photo, bio and links.",
    social_cat_probable_note: "The page answered, but the platform may answer the same for nonexistent names or block bots. Confirm by opening the link, ideally signed in with a research account.",
    social_cat_manual_note: "Not checked automatically: the platform returns 200 for nonexistent profiles too, or needs sign-in/CAPTCHA/numeric ID. Open the link in your browser; a research account may reveal more public details.",
    social_platform_guide: "Guide",
    social_need_username: "Enter a username first.",
    nav_darkweb: "Dark Web",
    nav_activity_short: "Activity",
    nav_social_short: "Social",
    darkweb_title: "🧅 Dark Web — mentions only",
    darkweb_intro: "Central mention search for an email, username, domain, phone, wallet, name or .onion. Public metadata only.",
    darkweb_warn_title: "A mention, not a confirmed finding",
    darkweb_warn_body: "The app does not connect to Tor, open .onion services or download files, credentials or leaks. It does no login, purchase or contact. Every mention needs corroboration and a legal basis.",
    darkweb_step1: "Enter the item you have.",
    darkweb_step2: "Press mention search.",
    darkweb_step3: "Read source, date and confidence in the timeline.",
    darkweb_step4: "Record metadata only; never leak contents.",
    darkweb_ph: "email / username / domain / phone / wallet / name / .onion",
    darkweb_run: "Search mentions",
    darkweb_run_note: "The search runs as a normal investigation with the same privacy rights. For email/username/domain the target is sent automatically to Hudson Rock (a third party); Ahmia/Intelligence X/ransomware.live are manual links only, and the query leaves only on click.",
    darkweb_src_hudson: "Infostealer metadata for email/username/domain. The target is sent to Hudson Rock. Credentials are discarded.",
    third_party_notice: "Transparency: for email, username and domain targets, the target is sent to Hudson Rock (a third party) for infostealer metadata — including in the “No contact with the target” profile. It is not sent in the “Fast” profile or when the administrator disables the module.",
    darkweb_src_ahmia: "Manual search in a public mention index, no API/scraping.",
    darkweb_src_intelx: "Manual selector only where the source accepts it; names/usernames may be rejected.",
    darkweb_src_ransomware: "Manual victim claims. An attacker claim ≠ proof.",
    darkweb_tor_title: "Tor guide — outside the app only",
    darkweb_tor_intro: "If your agency approves a visit, you do it yourself, outside OSINT Investigator and outside the server.",
    darkweb_tor_vm: "Separate computer or VM for research only, with no personal/agency accounts and no case details.",
    darkweb_tor_official: "Official Tor Browser from the Tor Project only, fully updated before every use.",
    darkweb_tor_js: "Security Level Safest where possible (JavaScript off everywhere); otherwise Safer, and record why.",
    darkweb_tor_addons: "No extra add-ons/plugins and no change that makes the browser unique.",
    darkweb_tor_public: "Public mentions only. No login, purchase, message, contact, download or opening files.",
    darkweb_tor_record: "Record only source, date/time, selector, metadata and the SHA-256 of any screenshot/note.",
    darkweb_tor_legal: "Legal basis, authorisation and agency procedure before anything. If you see illegal content, stop and follow agency procedure.",
    darkweb_tor_download: "Official Tor Browser download ↗",
    darkweb_tor_manual: "Tor Browser manual ↗",
    darkweb_tor_security: "Tor Browser security ↗",
    darkweb_need_target: "Enter an item for mention search first.",
    darkweb_queries: "Ready queries",
    darkweb_timeline: "Mention timeline",
    darkweb_source: "Source",
    darkweb_confidence: "Confidence",
    darkweb_mention_not_confirmed: "A mention, not a confirmed finding",
    activity_intro: "What changed, assigned cases and team activity — only what you are entitled to see.",
    nav_cases: "Cases",
    nav_recent: "Recent",
    nav_search: "Search",
    nav_export: "Export",
    graph_view_list: "Entity list",
    graph_view_graph: "Graph",
    graph_relations: "Relations",
    corr_title: "Correlations",
    corr_none: "No correlations yet.",
    corr_note: "Observations, not identity conclusions. “Confirmed” = exact match of a normalized value/hash.",
    corr_filter_all: "All confidence levels",
    corr_evidence: "Evidence investigations",
    corr_cross_case: "across cases",
    graph_search: "Search node…",
    graph_filter_type: "All types",
    graph_filter_conf: "All confidence levels",
    graph_only_connected: "Connected only",
    graph_central: "Central entities",
    graph_bridge: "bridge",
    graph_degree: "degree",
    graph_export_png: "Export PNG",
    graph_export_svg: "Export SVG",
    graph_fit: "Fit",
    graph_new_node: "new node",
    tf_title: "Transforms",
    tf_investigate: "🔎 Investigate entity",
    tf_pivots: "↪ Pivots / next steps",
    tf_cross_case: "🗂 Search other cases",
    tf_watch: "👁 Watch",
    tf_copy: "⧉ Copy value",
    tf_open: "📄 Open investigations",
    tf_link: "🔗 Manual relation",
    tf_copied: "Copied ✓",
    tf_watched: "Now watched ✓",
    tf_no_pivots: "No pending pivots for this entity.",
    tf_no_matches: "Not found in another case.",
    link_note_placeholder: "note (optional)",
    link_edit: "Edit",
    link_delete: "Delete",
    link_save: "Save relation",
    link_confirm_delete: "Delete this manual relation?",
    rel_works: "works with",
    rel_owner: "owner",
    rel_relative: "relative",
    rel_linked: "linked account",
    rel_same: "same person (probable)",
    rel_connected: "connected to",
    rel_other: "other", rel_cooccur: "co-occurrence in investigation",
    mode_investigate: "New investigation",
    mode_quick: "⚡ Quick search",
    quick_note: "Ephemeral result: no case is opened and nothing is stored in history. Save it to a case only if needed.",
    quick_title: "Quick search",
    quick_run: "⚡ Search",
    quick_banner: "⚡ Ephemeral result — not stored anywhere.",
    quick_save_title: "Save to case",
    quick_save_btn: "Save to case",
    quick_save_new: "+ New case & save",
    quick_saved: "Saved to case ✓",
    quick_copy: "Copy summary",
    nav_quick: "Quick",
    type_plate: "Vehicle plate",
    plate_country: "Plate country",
    logo_alt: "OSINT Investigator badge",
    appversion_title: "Application version",
    account_label: "Account",
    example_company: "DEMO COMPANY",
    example_company_value: "DEMO COMPANY",
    example_plate: "ABG-1234 (plate)",
    example_plate_value: "ABG-1234",
    example_taxid_label: "DEMO Tax ID/VAT",
    example_taxid: "EL000000000 (DEMO VAT)",
    plate_cty_GR: "🇬🇷 Greece (GR)",
    plate_cty_NL: "🇳🇱 Netherlands (NL)",
    plate_cty_GB: "🇬🇧 United Kingdom (GB)",
    plate_cty_IT: "🇮🇹 Italy (IT)",
    plate_cty_FR: "🇫🇷 France (FR)",
    plate_cty_DE: "🇩🇪 Germany (DE)",
    plate_cty_ES: "🇪🇸 Spain (ES)",
    plate_cty_PL: "🇵🇱 Poland (PL)",
    plate_cty_SE: "🇸🇪 Sweden (SE)",
    plate_cty_DK: "🇩🇰 Denmark (DK)",
    plate_cty_FI: "🇫🇮 Finland (FI)",
    plate_cty_NO: "🇳🇴 Norway (NO)",
    plate_cty_CY: "🇨🇾 Cyprus (CY)",
    plate_cty_BG: "🇧🇬 Bulgaria (BG)",
    plate_cty_RO: "🇷🇴 Romania (RO)",
    plate_cty_AL: "🇦🇱 Albania (AL)",
    plate_cty_TR: "🇹🇷 Turkey (TR)",
    plate_cty_MK: "🇲🇰 North Macedonia (MK)",
    plate_cty_BE: "🇧🇪 Belgium (BE)",
    plate_cty_AT: "🇦🇹 Austria (AT)",
    plate_cty_CH: "🇨🇭 Switzerland (CH)",
    plate_cty_PT: "🇵🇹 Portugal (PT)",
    plate_cty_IE: "🇮🇪 Ireland (IE)",
    plate_cty_CZ: "🇨🇿 Czechia (CZ)",
    plate_cty_HU: "🇭🇺 Hungary (HU)",
    plate_cty_HR: "🇭🇷 Croatia (HR)",
    opencar_title: "OpenCar gov.gr (manual)",
    opencar_copy: "Copy plate",
    opencar_open: "Open OpenCar",
    opencar_note: "Never called automatically (no verified public API without authentication). Check and record:",
    oc_status: "Status (in circulation/off road/stolen)",
    oc_insured: "Insurance (insured/uninsured)",
    oc_ins_from: "Insurance from",
    oc_ins_to: "Insurance to",
    oc_make: "Make",
    oc_model: "Type/model",
    oc_color: "Colour",
    oc_vin: "VIN (chassis number)",
    oc_first_reg: "First registration",
    oc_kteo_result: "KTEO result",
    oc_kteo_date: "KTEO date",
    oc_kteo_next: "Next KTEO",
    oc_mileage: "KTEO mileage",
    oc_save_hint: "In quick search these stay only here; they are stored when you press “Save to case”.",
    guide_btn: "📖 Guide",
    guide_btn_title: "Full user guide",
    guide_title: "User guide",
    guide_search_ph: "Search the guide…",
    guide_print: "Print / PDF",
    guide_contents: "Contents",
    guide_no_results: "No section matches the search.",
    guide_version: "Version {version} · {date}",
    close_btn: "Close",
    welcome_title: "Welcome to OSINT Investigator",
    welcome_body: "Before you start, read the user guide: what the tool does, confidence levels, scan profiles, graph/correlations, monitoring, external APIs and legal limits. The guide is always available from the “Guide” button at the top.",
    welcome_start: "Start guide",
    welcome_later: "Later",
    welcome_dont: "Do not show again",
    welcome_2fa_body: "Before anything else, enable 2FA on your account: authenticator app on your phone, scan the QR, keep the backup codes. It takes 2 minutes and protects every case if your password is stolen. Then read the user guide from the “Guide” button at the top.",
    welcome_2fa_start: "🔐 Enable 2FA now",
    notif_title: "Notifications",
    notif_read_all: "Mark all as read",
    notif_none: "No notifications.",
    notif_unread: "unread",
    notif_sev_high: "high",
    notif_sev_normal: "normal",
    dashboard_title: "What changed",
    dashboard_changes: "Latest watched changes",
    dashboard_no_changes: "No changes in watched items yet.",
    dashboard_corr: "Pending correlations",
    dashboard_no_corr: "No correlations in recent cases.",
    dashboard_recent_cases: "Recent cases",
    dashboard_recent_invs: "Recent investigations",
    dashboard_corr_count: "{count} correlations ({confirmed} confirmed)",
    mon_title: "Monitoring (automatic re-check)",
    mon_enabled: "Enabled",
    mon_interval: "Interval (hours)",
    mon_max: "Maximum per cycle",
    mon_save: "Save monitoring",
    mon_run_now: "Check now",
    mon_watched: "Watched: {count}",
    mon_last: "Last cycle: {value}",
    mon_next: "Next: {value}",
    mon_never: "never",
    mon_result: "Checked {checked}, changed {changed}, errors {errors}",
    mon_error: "Last error: {value}",
    mon_saved: "Monitoring settings saved ✓",
    mon_running: "Check in progress…",
    smtp_title: "E-mail alerts (SMTP, admin only)",
    smtp_intro: "Optional. The e-mail contains only the case title, change type and a link — never targets/findings. The password is stored encrypted and never shown.",
    smtp_enabled: "Enabled",
    smtp_host: "SMTP host",
    smtp_port: "Port",
    smtp_user: "Username",
    smtp_pass: "Password (blank = keep)",
    smtp_from: "From",
    smtp_to: "To",
    smtp_tls: "STARTTLS",
    smtp_app_url: "App address (link in e-mail)",
    smtp_save: "Save SMTP",
    smtp_test: "Test e-mail",
    smtp_saved: "SMTP settings saved ✓",
    smtp_pass_set: "password set",
    admin_temp_password: "Password (blank = temporary, auto-generated)",
    admin_account_expiry: "Account expiry (optional)",
    settings_btn: "⚙️ Settings",
    settings_btn_title: "Application settings",
    settings_page_title: "⚙️ Settings",
    settings_back: "← Back to research",
    settings_back_generic: "← Back",
    settings_back_social: "← Back to Social Media",
    settings_back_darkweb: "← Back to Dark Web",
    settings_back_tools: "← Back to Tools",
    settings_back_recent: "← Back to Recent",
    settings_back_activity: "← Back to Activity",
    settings_back_cases: "← Back to Cases",
    settings_tab_users: "👥 Users",
    settings_tab_modules: "🧩 Modules & API keys",
    settings_tab_monitoring: "🔔 Monitoring & notifications",
    settings_tab_retention: "🗄️ Retention & cleanup",
    settings_tab_security: "🔐 Security / passwords",
    settings_tab_system: "💾 System / storage",
    settings_tab_capability: "🎯 Research capability",
    cap_title: "🎯 Research capability meter",
    cap_intro: "How fully this installation is configured for research. 100% is reachable without paying anything; paid and free phone-validation keys are bonus only.",
    cap_score: "Research capability",
    cap_bonus: "Bonus (outside score): {earned}/{max}",
    cap_paid_optional: "Optional bonus (outside the score — not needed for 100%)",
    cap_free_keys: "Free keys (count toward the score)",
    apikey_overview_title: "Which sites have an API key?",
    apikey_overview_intro: "At a glance: ✅ we have a key and its test passed · ⚠️ we have a key with no successful test · ❌ no key entered. A key is only ever shown as …last 4.",
    apikey_summary_free: "Free core: {configured}/{total} with key",
    apikey_summary_bonus: "Free bonus: {configured}/{total} with key",
    apikey_summary_paid: "Paid optional: {configured}/{total} with key",
    apikey_filter_all: "All",
    apikey_filter_with: "With key",
    apikey_filter_without: "Without key",
    apikey_search_ph: "Search site…",
    apikey_state_tested: "✅ Has key · tested",
    apikey_state_untested: "⚠️ Has key · no successful test",
    apikey_state_missing: "❌ No key",
    apikey_cat_free: "Free core",
    apikey_cat_bonus: "Free bonus",
    apikey_cat_paid: "Paid optional",
    apikey_last_test: "Last test",
    apikey_last_test_ok: "passed",
    apikey_last_test_fail: "did not pass",
    apikey_never_tested: "never tested",
    apikey_no_match: "No site matches these filters.",
    apikey_col_site: "Site",
    apikey_col_state: "Key status",
    apikey_col_plan: "Plan",
    apikey_col_remaining: "Remaining / use",
    apikey_col_test: "Last test",
    apikey_col_actions: "Actions",
    apikey_details: "Plan & quota details",
    apikey_remaining_short: "~{remaining}/{limit} left {period}",
    apikey_remaining_official_short: "{remaining}/{limit} left {period} (official)",
    cap_plan_checked: "Plan checked",
    cap_pricing: "Official pricing",
    cap_next: "Next steps",
    cap_open_wizard: "🧭 Setup wizard",
    cap_wizard_title: "🧭 Setup wizard — maximum capability",
    cap_wizard_intro: "Step by step: what you gain, where to get a key, test on the spot. Skip anything you do not want; your choice is remembered.",
    cap_step_of: "Step {current} of {total}",
    cap_gain: "You gain +{points} points",
    cap_get_key: "Get a free key (official page)",
    cap_key_ph: "Paste the API key (never shown again)",
    cap_key_save_test: "Test & save",
    cap_skip: "Skip",
    cap_later: "Later",
    cap_restore: "Restore skipped",
    cap_restart: "Restart wizard",
    cap_prev: "← Previous",
    cap_next_btn: "Next →",
    cap_apply: "Apply now",
    cap_goto: "Open the setting",
    cap_done_all: "🎉 Everything is configured — maximum research capability!",
    cap_readonly: "Read-only: the administrator configures sources and keys.",
    cap_points: "{earned}/{weight}",
    user_search_ph: "Search users…",
    user_filter_all_roles: "All roles",
    user_filter_all_status: "All statuses",
    user_action_title: "Action on an account",
    user_action_account: "Account",
    user_action_label: "Action",
    user_action_run: "Run action",
    user_action_none: "No account matches these filters.",
    user_action_self_hint: "You cannot disable, delete or demote yourself.",
    user_action_last_admin_hint: "This is the last active administrator and cannot be removed.",
    user_new_role: "New role",
    user_delete_mode_label: "What happens to their data",
    user_delete_keep: "Keep (orphaned, created_by in audit)",
    user_delete_transfer: "Transfer to another user",
    user_delete_data: "Delete their investigations",
    user_confirm_username: "Type the username to confirm",
    system_version: "Application version",
    system_user: "Signed-in user",
    admin_users_csv: "Export users CSV",
    pw_policy_title: "Password policy",
    pw_min_length: "Minimum length",
    pw_expiry_days: "Password expiry (days, 0=never)",
    pw_policy_save: "Save policy",
        pw_policy_saved: "Password policy saved ✓",
    auth_2fa_note: "Enter the 6-digit code from your authenticator app, or a backup code.",
    auth_2fa_code: "2FA code",
    auth_2fa_verify: "Verify 2FA",
    totp_title: "🔐 Two-factor authentication (2FA)",
    totp_enabled: "2FA is enabled ✓ · backup codes remaining: {count}",
    totp_disabled: "2FA is not enabled.",
    totp_required_grace: "⚠️ Security policy requires 2FA for your role. Enable it by {date}, otherwise sign-in will be restricted to 2FA enrollment only.",
    totp_required_now: "⚠️ You must enable 2FA now to continue.",
    totp_enroll_btn: "Enable 2FA",
    totp_enroll_pass: "Account password (confirmation)",
    totp_scan: "Scan the QR with an authenticator app (e.g. Google/Microsoft Authenticator, Aegis, 2FAS) or type the secret manually:",
    totp_confirm_code: "6-digit code from the app",
    totp_confirm_btn: "Confirm and enable",
    totp_backup_title: "Backup codes — save them now, shown only once:",
    totp_backup_note: "Each code works once if you lose your phone. Keep them off-device (e.g. printed in a folder).",
    totp_disable_btn: "Disable 2FA",
    totp_regen_btn: "New backup codes",
    totp_code_label: "2FA or backup code",
    totp_enroll_now: "🔐 Enable 2FA now",
    totp_what: "With two-factor authentication, sign-in also requires a 6-digit code from an app on your phone, changing every 30 seconds. Even if someone learns your password, they cannot sign in without your phone.",
    totp_step1: "Step 1 — Install a free authenticator app on your phone if you do not have one: Google Authenticator or Microsoft Authenticator (Android/iPhone), Aegis (Android) or 2FAS (Android/iPhone).",
    totp_step2: "Step 2 — Type your account password below and press “Enable 2FA”. A QR code (a square with black shapes) will appear.",
    totp_step3: "Step 3 — Open the authenticator app, tap “+” / “Add” and scan the QR with your phone camera. If you cannot scan, choose “Enter a setup key” in the app and type the secret key shown under the QR.",
    totp_step4: "Step 4 — The app will show a 6-digit code. Type it here to confirm, and keep the 10 backup codes that appear (printed or on paper in a folder, not only on the phone).",
    totp_secret_label: "Secret key (only if you cannot scan the QR):",
    totp_copy_secret: "Copy key",
    totp_copy_codes: "Copy codes",
    totp_download_codes: "Download as .txt file",
    totp_copied: "Copied ✓",
    totp_done_btn: "I saved them — finish",
    totp_success: "✅ Two-factor authentication (2FA) is enabled! From your next sign-in you will also be asked for the 6-digit code from the app.",
    totp_err_empty_password: "Type your account password first.",
    totp_err_empty_code: "Type the 6-digit code the authenticator app shows now.",
    totp_qr_missing: "The QR could not be generated on this server. Use the secret key below with manual entry in the app.",
    totp_status_on: "Enabled ✓",
    totp_status_off: "Not enabled",
    sec_policy_title: "Security policy (admin)",
    sec_totp_mode: "2FA requirement",
    sec_mode_optional: "Optional for everyone",
    sec_mode_admin: "Required for admins",
    sec_mode_all: "Required for everyone",
    sec_grace_days: "Enrollment grace period (days)",
    sec_idle_min: "Idle auto sign-out (minutes)",
    sec_absolute_h: "Absolute session lifetime (hours)",
    sec_policy_save: "Save security policy",
    sec_policy_saved: "Security policy saved ✓",
    sessions_title: "My sessions",
    sessions_current: "current",
    sessions_revoke_others: "Revoke other sessions",
    sessions_revoked: "Revoked {count} sessions.",
    user_reset_2fa: "Reset 2FA",
    user_2fa_on: "2FA ✓",
    integrity_title: "System integrity check",
    integrity_run: "Run check",
    integrity_ok: "All good ✓",
    integrity_problems: "⚠️ Problems found — see below.",
    backup_title: "💾 Backup / Restore (admin)",
    backup_note: "An encrypted backup (passphrase ≥10 chars) includes the database, evidence and .settings_secret. Without a passphrase, .settings_secret is NOT included and API keys/2FA secrets will not decrypt after restore.",
    backup_passphrase: "Encryption passphrase (≥10, empty = unencrypted)",
    backup_create: "Create backup",
    backup_download: "Download",
    backup_delete: "Delete",
    backup_encrypted: "encrypted",
    backup_plain: "unencrypted",
    backup_none: "No backups yet.",
    backup_sched_title: "Scheduled backups",
    backup_sched_enabled: "Enabled",
    backup_sched_interval: "Every (hours)",
    backup_sched_keep: "Keep latest",
    backup_sched_pass: "Scheduled passphrase (empty = unchanged; type - to remove)",
    backup_sched_save: "Save schedule",
    restore_title: "Restore from file",
    restore_file: "File .osintbak",
    restore_pass: "Backup encryption passphrase",
    restore_preview: "Preview / verify",
    restore_confirm_label: "Type RESTORE to confirm (an automatic pre-restore backup is taken and you will be signed out)",
    restore_btn: "Run restore",
    restore_preview_ok: "✓ Manifest OK: {files} files, version {version}, created {date}.",
    user_status_active: "active",
    user_status_disabled: "disabled",
    user_status_locked: "locked",
    user_status_expired: "expired",
    user_last_login: "last login",
    user_sessions: "sessions",
    user_cases_invs: "{cases} cases · {invs} investigations",
    user_reset: "Reset password",
    user_disable: "Disable",
    user_enable: "Enable",
    user_revoke: "Revoke sessions",
    user_unlock: "Unlock",
    user_delete: "Delete profile",
    user_demo_mark: "Mark test/demo (ephemeral)",
    user_demo_unmark: "Remove demo mark",
    user_demo_cleanup_preview: "DEMO cleanup — counts preview",
    user_demo_cleanup: "DEMO history cleanup",
    user_demo_create: "Test/demo account — ephemeral, no research history",
    demo_ephemeral_badge: "DEMO ephemeral",
    demo_ephemeral_banner: "🧪 DEMO account (ephemeral): investigations are not stored, never enter recents/activity/cases and are invisible to other testers. Export the current result if you need it. Password change is locked — contact the administrator for a reset.",
    demo_password_locked: "DEMO account: password change is locked. Contact the administrator for a password reset.",
    demo_no_case: "DEMO ephemeral — no case, nothing is saved",
    demo_locked_action: "DEMO account: this action is locked for a shared test account.",
    type_darkweb: "🧅 Dark Web (mentions only)",
    social_progress: "Checking active profile…",
    demo_cleanup_confirm: "Type the Greek confirmation phrase ΚΑΘΑΡΙΣΜΟΣ DEMO (“DEMO CLEANUP”) to delete the demo account's old history:",
    bulk_demo_title: "🧪 Existing test/demo accounts (bulk)",
    bulk_demo_note: "Select the existing test accounts, mark them DEMO ephemeral, view dry-run counts and clean their old history. Normal accounts are untouched.",
    bulk_demo_mark: "Mark selected DEMO",
    bulk_demo_preview: "Cleanup preview (counts)",
    bulk_demo_phrase: "To clean, type the Greek confirmation phrase ΚΑΘΑΡΙΣΜΟΣ DEMO (“DEMO CLEANUP”)",
    bulk_demo_count: "Number of selected accounts",
    bulk_demo_cleanup: "Clean old history of selected DEMO",
    bulk_demo_selected: "Selected",
    protection_title: "Export protection level",
    protection_standard: "Standard export",
    protection_standard_desc: "All details as stored. Internal/authorised use only.",
    protection_partial: "Partial redaction",
    protection_partial_desc: "Email addresses, phone numbers, IBANs, usernames and other identifiers are masked; banner and masked-field count included.",
    protection_strict: "Strict redaction",
    protection_strict_desc: "Stronger protection for sharing: identifiers masked and case/investigator identifying details removed where supported.",
    protection_applied: "Protection: {protection}",
    export_started: "{format} export started · {protection}",
    social_config_before: "Configuration transparency before search",
    social_config_after: "Configuration transparency after search",
    social_config_summary: "{auto} automatic checks + {manual} manual links = {total} platforms",
    social_config_auto_note: "Only the automatic platforms are contacted now, for a public profile with this username.",
    social_config_manual_note: "Manual platforms were not checked or contacted; the username leaves only if you open a link.",
    social_config_no_credentials: "No social passwords are requested/stored; the same username does not prove the same person.",
    social_after_summary: "Automatic platform checks: {found} found · {notfound} not found · {unknown} unknown/skipped · Manual: {manual} not checked",
    social_manual_not_checked: "not manually checked",
    search_cancelled_user: "You cancelled the search. No new result from this attempt was stored.",
    search_superseded: "The previous search was superseded by a newer one; its old result was discarded.",
    search_cancelled_navigation: "The search stopped because you changed view/card; no stale result is shown.",
    search_timed_out: "The search timed out; this is unknown, not “not found”. Try again.",
    search_network_failed: "Network/connection failure; this is unknown, not “not found”.",
    invalid_target: "Invalid target for this search type. Correct it and try again.",
    sources_counter_detail: "Sources (a group of checks counts once): {total} total · {answered} answered ({partial} partly) · {failed} failed/timeout · {auth} key error · {quota} quota/credits · {skipped} skipped · {unknown} unknown · {link} link only · {local} local checks",
    platform_counter_detail: "Core platform checks: {checked} · {found} found · {notfound} not found · {unknown} unknown/skipped",
    status_found: "found", status_not_found: "not found", status_unknown: "unknown",
    status_possible: "possible", status_confirmed: "confirmed", status_unverified: "unverified",
    sum_id: "Investigation ID", sum_case: "Case", sum_created_utc: "Created (UTC)",
    sum_created_local: "Created (local time)", sum_copied_utc: "Copied (UTC)",
    sum_copied_local: "Copied (local time)", sum_protection: "Protection level",
    sum_investigator: "Investigator", sum_sha256: "Investigation SHA-256",
    sum_anonymous: "Anonymous summary", sum_ephemeral: "Ephemeral result — not stored",
    image_retry: "Retry analysis of the same image",
    image_cancel: "Cancel image analysis",
    image_cancelled: "You cancelled image analysis; the image and crop were preserved for retry.",
    image_preserved: "The previous image/crop was preserved; you can retry without reselecting the file.",
    image_invalid_preserved: "The new file could not be decoded; the previous image/crop was preserved.",
    image_stale_cleared: "The image/crop changed; the previous result and candidates were cleared as stale.",
    image_crop_failed: "Cropping failed; the original image and crop values were preserved.",
    image_duplicate_candidate: "This candidate already exists; no duplicate was added.",
    image_analysis_failed_retry: "Analysis failed; the same image/crop is ready to retry.",
    rphoto_preview_alt: "Reverse-photo image preview",
    type_domain: "Domain", type_email: "Email", type_username: "Username", type_wallet: "Wallet",
    manual_field_vehicle_status: "Vehicle status", manual_field_insured: "Insured",
    manual_field_insurance_from: "Insurance from", manual_field_insurance_to: "Insurance to",
    manual_field_make: "Make", manual_field_model: "Model", manual_field_color: "Colour",
    manual_field_vin: "VIN", manual_field_first_registration: "First registration",
    manual_field_kteo_result: "Inspection result", manual_field_kteo_date: "Inspection date",
    manual_field_kteo_next: "Next inspection", manual_field_mileage: "Mileage",
    export_panel_title: "Export investigation",
    export_panel_note: "This panel stays open for the next format. Redacted exports carry a banner and masked-field count.",
    user_history: "Login history",
    user_expiry_btn: "Account expiry",
    user_temp_shown: "Temporary password for {username} (shown once): {password}",
    user_delete_confirm: "Type the username “{username}” to confirm deletion:",
    user_delete_mode: "User data: keep=keep orphaned, transfer=transfer, delete=delete their investigations. Type one option:",
    user_transfer_to: "Transfer cases/investigations to username:",
    user_expiry_prompt: "Account expiry (YYYY-MM-DD, blank=none):",
    user_role_prompt: "New role (admin/investigator/viewer):",
    user_role_btn: "Role",
    change_password_title: "Change password",
    change_password_btn: "Change password",
    current_password: "Current password",
    new_password: "New password",
    new_password_again: "New password again",
    force_change_note: "You are using a temporary/expired password. Change it to continue.",
    password_mismatch: "The new passwords do not match.",
    password_changed: "Password changed ✓",
    filter_expiring: "Expiring soon",
    legal_hold: "⚖️ Legal hold",
    legal_hold_release: "⚖️ Release legal hold",
    retention_title: "Investigation retention & cleanup",
    retention_intro: "Open cases, pinned, starred and legal-hold items are never auto-deleted. Warning before expiry, trash afterwards.",
    retention_enabled: "Policy enabled",
    retention_unassigned: "Outside a case (days)",
    retention_closed: "Closed case (days)",
    retention_trash_days: "Trash (days)",
    retention_warn: "Warning (days before, e.g. 30,7)",
    retention_save: "Save retention",
    retention_preview: "Cleanup preview",
    retention_run: "Run now",
    retention_saved: "Retention policy saved ✓",
    retention_preview_result: "Warning: {warning} · to trash: {due} · grace: {grace} · trash: {trash} · purge: {purge}",
    retention_run_result: "Warnings: {warned} · to trash: {soft} · purged: {purged}",
    retention_banner: "⏳ {count} investigations expire soon — export, move to an open case, pin or set legal hold to keep them.",
    retention_expires_in: "expires in {days} days ({date})",
    trash_title: "Investigation trash (admin)",
    trash_restore: "Restore",
    trash_purge: "Purge permanently",
    trash_purge_confirm: "Permanently purge investigation #{id}? This cannot be undone.",
    storage_title: "Storage",
    storage_line: "DB {db} · uploads {uploads} · evidence {evidence} · total {total}",
    orphan_cleanup: "Clean orphan files",
    orphan_result: "Orphans: {count} ({bytes} bytes), removed: {removed}",
    vacuum_btn: "Database VACUUM",
    palette_btn: "⌘ Search",
    palette_title: "Quick navigation",
    palette_ph: "Case, investigation, entity, note, action…",
    palette_hint: "↑↓ navigate · Enter open · Esc close",
    palette_empty: "No results. Try a case name, target or action.",
    palette_recent: "Recent", palette_actions: "Actions",
    act_new_inv: "New investigation", act_quick: "Quick search",
    act_new_case: "New case", act_settings: "Settings",
    act_guide: "User guide", act_export: "Export / dossier",
    act_demo: "Create DEMO training case",
    tab_summary: "Summary",
    tab_correlations: "Correlations",
    tab_dossier: "Dossier", summary_empty: "Select a case for summary, tags and quick actions.",
    summary_counts: "{inv} investigations · {notes} notes · {evidence} evidence items",
    tags_label: "Tags", tags_ph: "tag, tag…",
    tags_save: "Save tags", tags_saved: "Tags saved ✓",
    filter_tag: "Tag", filter_all_tags: "All tags",
    filter_priority: "Priority",
    filter_status: "Status",
    saved_searches: "Saved searches",
    saved_name_ph: "Search name",
    saved_save: "Save filters",
    saved_none: "No saved searches yet.",
    notes_title_ph: "Note title (optional)",
    notes_tags_ph: "tags, comma separated",
    notes_entity_ph: "Entity e.g. email:a@b.gr (optional)",
    notes_pin: "Pin",
    notes_search_ph: "Search notes…",
    notes_general: "General notes (no case)",
    note_edit: "Edit", note_delete: "Delete",
    note_delete_confirm: "Delete this note? This cannot be undone.",
    note_cancel_edit: "Cancel editing",
    notes_format_hint: "Formatting: **bold**, lists with -, https:// links",
    demo_btn: "🎓 DEMO training case",
    demo_case_admin_only: "Creating and deleting the DEMO training case requires the administrator role.",
    demo_case_failed: "The DEMO case action could not be completed:",
    demo_delete: "Delete DEMO", demo_badge: "DEMO",
    demo_confirm_delete: "Delete the whole DEMO training case?",
    dossier_intro: "Dossier, exports and checks for the selected case.",
    empty_cases_hint: "No cases yet. Create one or start with the training DEMO.",
    empty_inv_hint: "No investigations yet. Paste a target in the central bar to start.",
    tab_map: "Map",
    map_intro: "Points from EXIF GPS, IP (approximate), declared places and manual points. Without tiles it works offline on a coordinate grid.",
    map_tiles: "OpenStreetMap tiles (online)",
    map_tiles_warn: "⚠️ With tiles on, the map area is revealed to the OpenStreetMap provider. Off by default.",
    map_filter_all: "All point types",
    map_kind_exif: "EXIF GPS",
    map_kind_ip: "IP approximate",
    map_kind_manual: "Manual",
    map_kind_place: "Place without coordinates",
    map_kind_source: "Source",
    map_approx: "approximate",
    map_unlocated: "No coordinates (never guessed)",
    map_add: "Add point",
    map_title_ph: "Point title",
    map_note_ph: "Note (optional)",
    map_place_ph: "Place (optional)",
    map_entity_ph: "Entity e.g. person:… (optional)",
    map_click_hint: "Clicking the map fills lat/lon.",
    map_save: "Save point",
    map_delete_confirm: "Delete map point?",
    map_none: "No points yet. Add a manual point or upload an image with EXIF GPS.",
    map_open_osm: "OpenStreetMap",
    map_open_gmaps: "Google Maps",
    map_export_geojson: "Export GeoJSON",
    map_export_csv: "Export CSV",
    map_fit: "Fit",
    map_open_source: "Open source",
    tl_zoom_all: "All",
    tl_zoom_day: "Day",
    tl_zoom_week: "Week",
    tl_zoom_month: "Month",
    tl_filter_all: "All events",
    tl_kind_investigation: "Investigations",
    tl_kind_evidence: "Evidence",
    tl_kind_watch: "Watch",
    tl_kind_note: "Notes",
    tl_kind_audit: "Audit",
    tl_kind_manual: "Manual",
    tl_add: "New manual event",
    tl_title_ph: "Event title",
    tl_note_ph: "Note (optional)",
    tl_entity_ph: "Entity (optional)",
    tl_save: "Save event",
    tl_delete_confirm: "Delete event?",
    tl_export_png: "Export PNG image",
    tl_none: "No events with these filters.",
    tl_start: "Start",
    tl_end: "End (optional)",
    gallery_title: "Evidence gallery",
    gallery_filter_all: "All",
    gallery_filter_images: "Images/screenshots",
    gallery_filter_files: "Files",
    gallery_filter_web: "Web captures",
    gallery_none: "No web captures, images or files in this case yet.",
    gallery_select_case: "Select a case to see its evidence gallery.",
    gallery_no_match: "No evidence matches this filter.",
    gallery_load_failed: "The evidence gallery could not be loaded.",
    gallery_download: "Download original",
    gallery_verify: "Verify hash",
    gallery_close: "Close",
    gallery_zoom: "Zoom",
    compare_title: "Compare A/B",
    compare_run: "Compare",
    compare_same: "Same hash ✓",
    compare_diff: "Text differences",
    compare_meta: "Metadata / hashes",
    compare_select: "Select A and B",
    template_label: "Case template (optional)",
    template_none: "No template",
    template_warnings: "Warnings",
    template_suggested: "Suggested investigations",
    template_entities: "Key entities",
    template_checklist: "Steps (checklist)",
    mine_filter: "Mine / assigned to me",
    assignee_label: "Assign to",
    assignee_none: "— unassigned —",
    assign_btn: "Assign",
    assignment_history: "Assignment history",
    collab_title: "🔒 Privacy & collaboration",
    members_title: "🔒 Share case",
    members_none: "Not shared with anyone. Only you, the assignee and the administrator can see it.",
    member_add: "Share",
    member_role_viewer: "view only",
    member_role_editor: "can edit",
    member_remove: "Revoke",
    restricted_badge: "private",
    my_level: "My access",
    comments_title: "Team comments",
    comment_ph: "Comment… use @username to mention",
    comment_btn: "Comment",
    checklist_progress: "Checklist progress {percent}% ({done}/{total})",
    checklist_add_ph: "New step…",
    checklist_add: "Add step",
    checklist_note_ph: "Step note",
    checklist_delete: "Delete step",
    save_template_btn: "Save as template (admin)",
    save_template_name: "Template name",
    apply_template_btn: "Apply template",
    stix_export: "Export STIX 2.1",
    csv_export: "Export entities CSV",
    export_redacted_opt: "Redaction",
    import_title: "Import STIX / entity CSV",
    import_format: "Format",
    import_file: "File or paste content",
    import_preview_btn: "Preview",
    import_confirm_btn: "Confirm import",
    import_preview_result: "{count} entities, {notes} notes, {links} relationships, {errors} errors",
    import_done: "Imported {created}, skipped duplicates {skipped}, notes {notes}, relationships {links}.",
    dashboard_team: "Team activity",
    dashboard_assigned: "Assigned to me",
    dashboard_none: "Nothing yet.",
    guidance_title: "🧭 Next steps — investigation guide",
    guidance_intro: "Rule-based suggestions from the case findings (offline, no AI). Each suggestion says why and what you will learn; you decide.",
    guidance_progress: "Investigation progress",
    guidance_stuck: "I'm stuck — guide me",
    guidance_goal: "What are you looking for?",
    guidance_goal_identity: "Person identity",
    guidance_goal_location: "Location",
    guidance_goal_connection: "Connection / network",
    guidance_goal_evidence: "Evidence / dossier",
    guidance_goal_monitoring: "Change monitoring",
    guidance_have: "What do you already have?",
    guidance_urgency: "How urgent?",
    guidance_urgency_low: "Low",
    guidance_urgency_normal: "Normal",
    guidance_urgency_high: "High",
    guidance_urgency_critical: "Critical / missing person",
    guidance_plan_btn: "Give me a plan",
    guidance_why: "Why",
    guidance_learn: "You will learn",
    guidance_effort: "Effort",
    guidance_effort_low: "low",
    guidance_effort_medium: "medium",
    guidance_effort_high: "high",
    guidance_value: "Value",
    guidance_value_high: "high",
    guidance_value_medium: "medium",
    guidance_value_low: "low",
    guidance_run: "Run",
    guidance_open: "Open",
    guidance_done_btn: "Done ✓",
    guidance_dismiss: "Dismiss",
    guidance_snooze: "Snooze 7d",
    guidance_restore: "Restore",
    guidance_dismissed_title: "Dismissed/snoozed suggestions",
    guidance_none: "No open suggestions — the case looks complete by the rules. Check the checklist and dossier.",
    guidance_playbook: "Scenario playbook",
    guidance_next_playbook: "Next playbook step",
    guidance_loading: "Analysing case…",
    guidance_have_nothing: "Nothing yet",
    guidance_have_document: "Document/photo",
    guidance_step: "Step",
    more_btn: "⋯ More",
    hero_options: "Options (optional — usually not needed)",
    type_label: "What kind of item is it?",
    confidence_label: "How sure are you about this item?",
    delete_inv: "🗑️ Delete",
    delete_inv_title: "Delete investigation?",
    delete_inv_body: "Investigation “{target}” will go to the trash for {days} days and then be permanently deleted. Until then you can restore it with Undo. It will not appear in lists, the case or the dossier.",
    delete_inv_yes: "Yes, to trash",
    deleted_toast: "Investigation moved to trash ({days} days).",
    undo_btn: "Undo",
    restored_toast: "Investigation restored.",
    what_found: "What we found",
    what_next: "What to do now",
    flow_search_elsewhere: "Search elsewhere in one tap",
    flow_search_note: "Opens a new tab with a ready-made search. The query goes to the engine you tap.",
    flow_tools: "Tools for this item",
    flow_tools_note: "Manual checks on official third-party pages. The app receives no result from there and identifies no owner.",
    flow_copy_number: "Copy number",
    flow_manual_paste: "open and paste the number",
    flow_login_warn: "May ask for sign-in/subscription. Use a research account, not a personal one, and follow its terms.",
    flow_google_desc: "General public mentions, listings, businesses",
    flow_bing_desc: "Other public mentions Google may not show",
    flow_ddg_desc: "Search without a Google profile",
    flow_yandex_desc: "Extra international/Eastern-European mentions",
    flow_narrow_ph: "Narrow down: city or profession (e.g. City | profession)",
    flow_narrow_note: "Type and the engine links narrow down immediately.",
    flow_namesake_warn: "Namesakes: same name ≠ same person. Confirm with city/profession/photo before concluding.",
    tool_truecaller_desc: "Truecaller community: spam/reports. Manual, often sign-in; no finding comes back here automatically.",
    tool_tellows_desc: "Community score/comments for spam calls, worldwide where reports exist.",
    tool_syncme_desc: "Spam/caller-ID reports. Usually asks for sign-in for details.",
    tool_hiya_desc: "Hiya app: spam/scam reputation. Open the official page/app and paste the number.",
    tool_numlookup_desc: "Reverse lookup mainly for the US; may ask for account/payment, check terms.",
    tool_phonevalidator_desc: "Line-type/carrier-as-reported check, 250+ countries; does not prove an owner.",
    tool_foritotita_desc: "Official current-provider check for Greece (CAPTCHA, manual).",
    tool_generic_desc: "Official/public manual check from the findings.",
    details_title: "Details by source",
    sources_answered: "{answered} sources answered, {failed} did not answer (unknown, not “not found”)",
    checking_sources: "Checking sources… {done}/{total}",
    checking_sources_simple: "Checking sources, please wait…",
    cancel_search: "Cancel search",
    search_cancelled: "Search cancelled. Nothing was saved.",
    draft_saved: "Draft saved {time}",
    result_save_case: "Save to case",
    result_dossier: "Dossier", inv_export: "Export investigation", inv_export_redacted: "Redacted",
    share_btn: "🔒 Share",
    share_title: "Share investigation",
    share_note: "Only you and the administrator can see this investigation. Send it to a specific investigator or administrator if you want; they see only this investigation, not your others.",
    share_none: "Not shared with anyone.",
    share_level_viewer: "view only",
    share_level_editor: "can edit",
    share_send: "Send",
    share_revoke: "Revoke",
    share_done: "Investigation shared.",
    share_revoked: "Sharing revoked.",
    clear_title: "🧹 Clear all investigations",
    clear_note: "Deletes all investigations, evidence, pivots, notes and notifications, like starting fresh. Users, settings, API keys and 2FA stay. An encrypted backup is taken first unless you explicitly skip it.",
    clear_keep_cases: "Keep cases empty",
    clear_delete_cases: "Delete cases too",
    clear_pass: "Backup encryption passphrase (≥10)",
    clear_skip_backup: "Skip backup (dangerous — cannot be undone)",
    clear_confirm_label: "Type the Greek word ΚΑΘΑΡΙΣΜΟΣ (“CLEAR”) to confirm",
    clear_btn: "Clear everything",
    clear_preview: "Currently: {investigations} investigations, {cases} cases, {evidence} evidence items, {pivots} pivots.",
    clear_done: "Clear complete. {investigations} investigations deleted.",
    clear_confirm2: "Are you sure? ALL investigations of ALL investigators will be deleted.",
    help_confidence: "Confidence: how sure you are the item is correct. It does not change the findings.",
    help_profile: "Check depth: Full = all sources, Fast = basic ones, No-contact only = we do not touch the target.",
    help_pivot: "Next item: a new item found inside the findings that deserves its own investigation.",
    cards_title: "What kind of item do you have?",
    cards_hint: "Pick a card and the type is locked. In “All”, detection is only a suggestion and never blocks you.",
    card_all: "All — paste anything",
    card_what: "What you search",
    card_find: "What you will find",
    card_sources: "Sources",
    card_limits: "Limits — careful",
    card_next: "Next steps",
    card_example: "Insert DEMO example",
    card_file_open: "Open file/image upload",
    tech_details: "Technical details & actions",
    manual_step: "Manual check (optional)",
    step_label: "Step {n}",
    card_phone_title: "📞 Phone",
    card_phone_what: "A phone number, Greek or international, with or without +30.",
    card_phone_find: "Validity, country, mobile/landline, original prefix allocation and — with a key — carrier as reported by the source, VoIP/prepaid, risk hints.",
    card_phone_sources: "Local check, AbstractAPI/IPQualityScore (bonus keys), Google/Bing/DuckDuckGo/Yandex, Truecaller/tellows/Sync.me/Hiya manually, foritotita.gr for Greece.",
    card_phone_limits: "The source carrier does NOT guarantee the current carrier/porting. For Greece confirm only via foritotita.gr. No owner name.",
    card_phone_next: "1) Press Investigate and read “1. What we found”. 2) Tap Google/Bing/DuckDuckGo in “2. Search elsewhere”. 3) Check Truecaller/foritotita in “3. Tools”, then follow “4. What to do now”.",
    card_phone_ph: "e.g. +1 202-555-0123 (synthetic DEMO)",
    card_email_title: "✉️ E-mail",
    card_email_what: "A full e-mail address.",
    card_email_find: "Validity/domain, MX, Gravatar/GitHub/Keybase public profiles, Gmail variants, dorks, breach names/dates only (with a key).",
    card_email_sources: "DNS/MX, Gravatar, GitHub, Keybase, HIBP optional paid, Hudson Rock metadata.",
    card_email_limits: "E-mail ≠ owner identity. A public profile may belong to someone else or be old. Never passwords/leaked content.",
    card_email_next: "1) Open the e-mail domain. 2) Try the username before @. 3) Verify profiles manually.",
    card_email_ph: "e.g. demo@example.com",
    card_username_title: "👤 Username / Social",
    card_username_what: "A username as shown on a platform, without @.",
    card_username_find: "Profiles on 46 core platforms and hundreds more, public metadata where allowed.",
    card_username_sources: "Public platform APIs/pages, Gravatar/GitHub/Keybase, dorks.",
    card_username_limits: "Same username ≠ same person. “Probable” needs manual verification (photo, bio, links) before any conclusion.",
    card_username_next: "1) Open the possible profiles. 2) Compare photo/bio. 3) Search any e-mail/domain mentioned.",
    card_username_ph: "e.g. demo.user.example",
    card_domain_title: "🌐 Domain / IP",
    card_domain_what: "A domain (example.com), IP or URL.",
    card_domain_find: "DNS, RDAP/WHOIS public data, certificates, subdomains, approximate IP geography, reputation/risk with keys, Wayback.",
    card_domain_sources: "DNS/RDAP, crt.sh, RIPEstat, Wayback, urlscan/Shodan/VirusTotal/AbuseIPDB/OTX/Pulsedive with keys.",
    card_domain_limits: "IP geography is approximate, not an address. WHOIS is often hidden. “No answer” = unknown, not clean.",
    card_domain_next: "1) Capture web evidence. 2) Search the IP and subdomains. 3) E-mail/company from RDAP/page.",
    card_domain_ph: "e.g. example.com or 192.0.2.1",
    card_person_title: "🪪 Name / Company",
    card_person_what: "A bare first name or surname, a full name or a company name; optionally “| City | Profession” to narrow down.",
    card_person_find: "Name variants/transliteration, candidate usernames, Diavgeia, VIES for VAT, GEMI manually, dorks.",
    card_person_sources: "Diavgeia, EU VIES (live), GEMI/official registries manually, public searches.",
    card_person_limits: "Namesakes are common — a name alone does not identify. VIES shows only what it discloses; “---” = not disclosed.",
    card_person_next: "1) Add city/company to narrow down. 2) Try candidate usernames. 3) VAT → VIES, then domain/e-mail.",
    card_person_ph: "e.g. Sample or Demo Person | City",
    card_vehicle_title: "🚗 Vehicle",
    card_vehicle_what: "A licence plate or VIN.",
    card_vehicle_find: "Plate format/issuing area, OpenCar/gov.gr manually (Greece), RDW live (Netherlands), VIN decoding (NHTSA).",
    card_vehicle_sources: "OpenCar/gov.gr manually, RDW open data, NHTSA vPIC for VIN.",
    card_vehicle_limits: "No owner identity. Manual results are recorded by you with a date; CAPTCHAs are not bypassed.",
    card_vehicle_next: "1) OpenCar check + record it. 2) VIN if found. 3) Vehicle photo → file/image.",
    card_vehicle_ph: "e.g. ABG-1234 (synthetic DEMO)",
    card_crypto_title: "🪙 Crypto / IBAN",
    card_crypto_what: "A crypto wallet address (BTC/ETH/TRON-USDT/LTC/DOGE/XRP/SOL) or an IBAN.",
    card_crypto_find: "Format/checksum validity, public wallet balance/transactions from an explorer, IBAN country/bank from structure.",
    card_crypto_sources: "Public blockchain explorers, local IBAN mod-97 check.",
    card_crypto_limits: "Wallet ≠ person identity. An IBAN gives no beneficiary name. Transactions show addresses, not who made them.",
    card_crypto_next: "1) Watch the wallet for changes. 2) Counterparty addresses as pivots. 3) Link to e-mail/username only with evidence.",
    card_crypto_ph: "e.g. bc1… / 0x… or GR16 0110…",
    card_file_title: "🖼️ File / Image",
    card_file_what: "A photo or file you already have.",
    card_file_find: "SHA-256 hash, EXIF (date/GPS if present), reverse image search links, hash match with past investigations.",
    card_file_sources: "Local file analysis, EXIF, reverse image search links.",
    card_file_limits: "EXIF may be missing or altered. No face recognition. GPS points to a device, not necessarily a person.",
    card_file_next: "1) Upload in the Bulk/image tab. 2) GPS → case map. 3) Reverse search manually.",
    card_file_ph: "Upload a file from the Bulk import & image tab",
    card_darkweb_title: "🧅 Dark Web",
    card_darkweb_what: "Mentions of an e-mail/username/domain, or a .onion address for offline format check.",
    card_darkweb_find: "Mentions/metadata only from clearnet sources in a separate section: Hudson Rock, manual Ahmia/Intelligence X/ransomware.live links.",
    card_darkweb_sources: "Hudson Rock Cavalier metadata, Ahmia/IntelX/ransomware.live manually per their terms.",
    card_darkweb_limits: "We never open .onion, never download files/credentials/leaks. A mention ≠ confirmation. Any visit only with Tor Browser, isolated environment, legal basis.",
    card_darkweb_next: "1) Read the section warning. 2) Check the link manually. 3) Record metadata/date only.",
    card_darkweb_ph: "e.g. … .onion or e-mail/domain for mentions",
  },
};

let lang = "en"; // Public/Europol edition: English first-run; saved EL/EN choice wins.
try {
  const savedLang = localStorage.getItem("osint-lang");
  if (savedLang === "el" || savedLang === "en") lang = savedLang;
} catch { /* storage unavailable */ }

// UI text in the current language, falling back to Greek. {name} placeholders
// are filled from `vars`.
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
  unverified: "conf_unverified",
  probable: "conf_probable", possible: "status_possible",
  confirmed: "conf_confirmed", found: "status_found",
  "not-found": "status_not_found", unknown: "status_unknown",
};
const CONFIDENCE_CANONICAL = {
  unverified: "ανεπιβεβαίωτο",
  probable: "πιθανό",
  confirmed: "επιβεβαιωμένο",
};
const confidenceCanonical = (v) => CONFIDENCE_CANONICAL[v] || v;
const confidenceLabel = (v) => (CONFIDENCE_KEYS[v] ? t(CONFIDENCE_KEYS[v]) : v);
const CASE_STATUS_KEYS = {
  "ανοικτή": "status_open", "σε εξέλιξη": "status_in_progress",
  "κλειστή": "status_closed", "αρχειοθετημένη": "status_archived",
};
const caseStatusLabel = (v) => (CASE_STATUS_KEYS[v] ? t(CASE_STATUS_KEYS[v]) : v);

/* QA-009/QA-012/export/clipboard shared frontend contracts. */
const EXPORT_PROTECTIONS = ["standard", "partial", "strict"];
// --- Export protection levels: standard, partial, strict ---
function normalizeProtection(value, fallback = "standard") {
  const v = String(value || "").trim().toLowerCase();
  if (EXPORT_PROTECTIONS.includes(v)) return v;
  if (["true", "1", "yes"].includes(v)) return "partial";
  return EXPORT_PROTECTIONS.includes(fallback) ? fallback : "standard";
}
function protectionLabel(value) {
  return t("protection_" + normalizeProtection(value));
}
function protectionQuery(value) {
  const protection = normalizeProtection(value);
  /* Backend contract: protection=standard|partial|strict. Legacy
     redacted=true is sent for both protected levels so older backends
     still mask instead of silently exporting full data. */
  return `protection=${protection}&redacted=${protection === "standard" ? "false" : "true"}`;
}
function protectionBody(value) {
  const protection = normalizeProtection(value);
  return { protection, redacted: protection !== "standard" };
}
function exportProtectionSelectorHtml(name, selected = "standard", dataName = "") {
  const current = normalizeProtection(selected);
  const attr = dataName ? ` data-export-protection="${esc(dataName)}"` : "";
  return `<fieldset class="export-protection"${attr}>
    <legend>${esc(t("protection_title"))}</legend>
    <div class="export-protection-grid">${EXPORT_PROTECTIONS.map((value) => `
      <label class="export-protection-option${value === current ? " selected" : ""}">
        <input type="radio" name="${esc(name)}" value="${value}"${value === current ? " checked" : ""}>
        <span><b>${esc(t("protection_" + value))}</b>
        <small>${esc(t("protection_" + value + "_desc"))}</small></span>
      </label>`).join("")}</div></fieldset>`;
}
function selectedExportProtection(root, name) {
  if (!root || !root.querySelector) return "standard";
  const checked = root.querySelector(
    `input[type="radio"][name="${name}"]:checked`);
  return normalizeProtection(checked && checked.value);
}
// --- Labels: stored values are turned into translated text for display only
// ---
function canonicalStatus(value) {
  return String(value || "unknown").trim().toLowerCase()
    .replace(/[\s_]+/g, "-");
}
function sourceStatusLabel(value) {
  const status = canonicalStatus(value);
  const key = "src_" + status.replace(/-/g, "_");
  if (I18N[lang] && I18N[lang][key]) return t(key);
  const generic = { found: "status_found", "not-found": "status_not_found",
    unknown: "status_unknown", possible: "status_possible",
    confirmed: "status_confirmed", unverified: "status_unverified" }[status];
  return generic ? t(generic) : t("status_unknown");
}
function localizedConfidence(value) {
  const v = canonicalStatus(value);
  if (["possible", "probable", "πιθανό"].includes(v)) return t("status_possible");
  if (["confirmed", "επιβεβαιωμένο"].includes(v)) return t("status_confirmed");
  if (["unverified", "ανεπιβεβαίωτο"].includes(v)) return t("status_unverified");
  if (["found", "βρέθηκε"].includes(v)) return t("status_found");
  if (["not-found", "δεν-βρέθηκε"].includes(v)) return t("status_not_found");
  return confidenceLabel(value) || t("status_unknown");
}
function roleLabel(role) {
  const key = "role_" + canonicalStatus(role).replace(/-/g, "_");
  return (I18N[lang] && I18N[lang][key]) ? t(key) : role;
}
function profileLabel(profile) {
  const key = "profile_" + canonicalStatus(profile).replace(/-/g, "_");
  return (I18N[lang] && I18N[lang][key]) ? t(key) : profile;
}
function manualFieldLabel(key) {
  const i18nKey = "manual_field_" + key;
  return (I18N[lang] && I18N[lang][i18nKey]) ? t(i18nKey) : key;
}
function sourceCounters(statuses) {
  const c = { total: 0, answered: 0, partial: 0, failed: 0, auth: 0, quota: 0,
    skipped: 0, unknown: 0, link: 0, local: 0 };
  for (const row of (statuses || [])) {
    c.total += 1;
    const status = canonicalStatus(row && row.status);
    if (status === "partial") c.partial += 1;
    if (["success", "partial", "no-result", "answered", "found", "not-found"].includes(status)) c.answered += 1;
    else if (["failed", "timeout", "unavailable", "error"].includes(status)) c.failed += 1;
    else if (status === "authentication-error") c.auth += 1;
    else if (status === "quota-exceeded") c.quota += 1;
    else if (["skipped", "disabled", "skipped-profile", "requires-key"].includes(status)) c.skipped += 1;
    else if (["link-only", "manual"].includes(status)) c.link += 1;
    else if (status === "local") c.local += 1;
    else c.unknown += 1;
  }
  return c;
}
// Outcome per platform of the core username checks.
function platformCounts(result, platforms) {
  const byPlatform = new Map();
  for (const item of (result.sections || []).flatMap((sec) => sec.items || [])) {
    // "X — public data" rows describe the API, not the platform check.
    const name = platforms.find((platform) =>
      String(item.label || "").toLowerCase() === platform.toLowerCase());
    if (!name) continue;
    const status = canonicalStatus(item.status);
    const rank = { found: 3, "not-found": 2, unknown: 1 }[status] || 0;
    if (!byPlatform.has(name) || rank > byPlatform.get(name).rank) {
      byPlatform.set(name, { status, rank });
    }
  }
  const rows = [...byPlatform.values()];
  const found = rows.filter((i) => i.status === "found").length;
  const notfound = rows.filter((i) => i.status === "not-found").length;
  return { checked: rows.length, found, notfound,
           unknown: rows.length - found - notfound };
}
// The source counters count a whole group of platform checks as one source,
// so a username result also states the outcome platform by platform.
function platformCounterText(inv, result) {
  if (inv.type !== "username") return "";
  const counts = platformCounts(result, SOCIAL_PLATFORMS.confirmed);
  return counts.checked ? t("platform_counter_detail", counts) : "";
}
function sourceCounterText(statuses) {
  return t("sources_counter_detail", sourceCounters(statuses));
}
// --- Dates: the server stores UTC ---
function parseUtcDate(value) {
  if (!value) return null;
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? null : value;
  let text = String(value).trim();
  if (/^\d{4}-\d{2}-\d{2} \d{2}:\d{2}(:\d{2})?$/.test(text)) {
    text = text.replace(" ", "T") + "Z";
  }
  const d = new Date(text);
  return Number.isNaN(d.getTime()) ? null : d;
}
function formatUtcDate(value) {
  const d = parseUtcDate(value);
  return d ? d.toISOString().replace("T", " ").replace(/\.\d{3}Z$/, " UTC") : "";
}
function formatLocalDate(value) {
  const d = parseUtcDate(value);
  if (!d) return "";
  try {
    return new Intl.DateTimeFormat(lang === "en" ? "en-GB" : "el-GR", {
      year: "numeric", month: "2-digit", day: "2-digit",
      hour: "2-digit", minute: "2-digit", second: "2-digit",
      hour12: false, timeZoneName: "short",
    }).format(d);
  } catch { return d.toLocaleString(); }
}

// Translates the static markup of index.html (data-i18n attributes).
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
  document.querySelectorAll("[data-i18n-aria]").forEach((el) => {
    el.setAttribute("aria-label", t(el.dataset.i18nAria));
  });
  document.querySelectorAll("[data-i18n-alt]").forEach((el) => {
    el.alt = t(el.dataset.i18nAlt);
  });
  document.querySelectorAll("[data-type-label]").forEach((el) => {
    el.textContent = typeLabel(el.dataset.typeLabel);
  });
  $("langselect").value = lang;
  /* Default relation follows the UI language; a custom value is left alone. */
  const rel = $("link_rel");
  if (rel.value === I18N.el.link_rel_default || rel.value === I18N.en.link_rel_default) {
    rel.value = t("link_rel_default");
  }
  try { renderSearchCards(); renderSocialPlatforms(); } catch { /* cards not defined yet on first load */ }
  try { renderDarkwebQueries(); } catch { /* darkweb helpers not defined yet */ }
  try { renderCaseExportProtection(); } catch { /* export helpers not defined yet */ }
  try {
    const dossier = $("dossierbox");
    if (dossier && dossier.querySelector(".export-protection")) renderDossierTab();
  } catch { /* dossier not rendered yet */ }
  try { renderRphotoCandidates(); syncImageControls(); } catch { /* image helpers not defined yet */ }
  const previewAlt = $("rphoto_preview");
  if (previewAlt) previewAlt.alt = t("rphoto_preview_alt");
}

async function setLang(next) {
  lang = next === "en" ? "en" : "el";
  try { localStorage.setItem("osint-lang", lang); } catch { /* storage unavailable */ }
  clearToasts();
  applyStaticI18n();
  const templates = $("case_template");
  for (const option of templates.options) {
    if (option.dataset[lang]) option.textContent = option.dataset[lang];
  }
  updateTypeBadge();
  renderDraftSaved();
  // Redraw what is already on screen before any request: on a slow server the
  // refresh below takes long and the page would stay in two languages.
  renderCaseSelect(casesCache);
  renderCaseList(casesCache);
  renderInvestigationList();
  rerenderResultsForLang();
  renderAuthState();
  renderUserbox();
  updateActiveCaseLabel();
  if (me && !me.auth_enabled) showAuthDisabledBanner();
  checkConnectivity(true);
  if ($("app").classList.contains("hidden")) return;
  await Promise.allSettled([loadCases(), loadInvestigations(), loadTemplates()]);
  const jobs = [loadEvidence(), loadPivots(), loadGraph(),
                loadTimeline(), loadNotes(), loadAudit(), loadChecklist()];
  if (!$("settingsview").classList.contains("hidden")) {
    jobs.push(loadSettings());
    if (me && me.user && me.user.role === "admin") jobs.push(loadUsers());
    renderSettingsTabs();
  }
  jobs.push(loadDashboard(), refreshNotifBadge(), loadRecent());
  if (!$("guidepanel").classList.contains("hidden")) jobs.push(openGuide(guideSection));
  await Promise.allSettled(jobs);
  if ($("searchresults").innerHTML.trim()
      && $("globalsearch").value.trim().length >= 2) await runGlobalSearch();
}

applyStaticI18n();
/* The static markup carries Greek defaults; styles.css keeps the page hidden
   (with a 3 s CSS fail-safe) until the first translation pass is done, so a
   reload after sign-in/sign-out never flashes Greek in English mode. */
try { document.documentElement.classList.add("i18n-ready"); } catch { /* stub DOM */ }
$("langselect").onchange = (e) => setLang(e.target.value);

function normalizeApiError(data, status) {
  const fallback = t("error_status", { status: status || "" });
  const clean = (v) => typeof v === "string" && v.trim() && v.trim() !== "[object Object]"
    ? v.trim() : "";
  const fromValue = (v, depth = 0) => {
    if (depth > 4 || v == null) return "";
    if (typeof v === "string") return clean(v);
    if (typeof v === "number" || typeof v === "boolean") return String(v);
    if (Array.isArray(v)) {
      return [...new Set(v.map((x) => fromValue(x, depth + 1)).filter(Boolean))].join("; ");
    }
    if (typeof v === "object") {
      const msg = clean(v.msg) || clean(v.message) || clean(v.title)
        || fromValue(v.detail, depth + 1) || fromValue(v.error, depth + 1)
        || fromValue(v.errors, depth + 1);
      if (!msg) return "";
      const rawLoc = Array.isArray(v.loc)
        ? v.loc.filter((x) => x !== "body" && x !== "query").join(".") : clean(v.field);
      const fieldLabels = { target: t("sum_target"), type: t("sum_type"),
        username: t("type_username"), value: t("sum_target"),
        query: t("sum_target"), url: "URL", file: t("file_title") };
      const loc = fieldLabels[rawLoc] || "";
      return loc && !msg.includes(loc) ? `${loc}: ${msg}` : msg;
    }
    return "";
  };
  const message = fromValue(data && data.detail) || fromValue(data && data.error)
    || fromValue(data && data.errors) || clean(data && data.message) || fallback;
  if (status === 422 && /^(target|type|username|value|query|sum_target|sum_type|type_username)[:.]/i.test(message)) {
    return t("invalid_target");
  }
  return message;
}
// The single wrapper around fetch() for the JSON API: sends the session cookie
// and turns error responses into exceptions.
async function api(path, options = {}) {
  const { headers, ...rest } = options;
  const res = await fetch(path, {
    credentials: "same-origin",
    headers: { "Content-Type": "application/json", "X-Lang": lang, ...(headers || {}) },
    ...rest,
  });
  let data = null;
  try { data = await res.json(); } catch { /* empty */ }
  if (!res.ok) {
    const err = new Error(normalizeApiError(data, res.status));
    err.status = res.status; err.payload = data;
    throw err;
  }
  return data;
}


/* ------------------------------------------------ v2.19.0 simple UI helpers */
function showToast(message, actionLabel, actionFn) {
  const box = $("toastbox"); if (!box) return;
  const el = document.createElement("div");
  el.className = "toast"; el.setAttribute("role", "status");
  const span = document.createElement("span"); span.textContent = message;
  el.appendChild(span);
  if (actionLabel && actionFn) {
    const b = document.createElement("button");
    b.type = "button"; b.textContent = actionLabel; b.className = "toast-action";
    b.onclick = async () => { el.remove(); await actionFn(); };
    el.appendChild(b);
  }
  const close = document.createElement("button");
  close.type = "button"; close.textContent = "✕"; close.className = "toast-close";
  close.setAttribute("aria-label", t("close_btn"));
  close.onclick = () => el.remove();
  el.appendChild(close);
  box.appendChild(el);
  setTimeout(() => el.remove(), actionFn ? 12000 : 6000);
}
function clearToasts() {
  const box = $("toastbox"); if (box) box.innerHTML = "";
}
// Removes results of a previous search so they are not mistaken for the
// current one.
function clearStaleResults(exceptId = "") {
  ["result", "social_result", "darkweb_result", "fileresult", "imageresult"]
    .forEach((id) => { if (id !== exceptId && $(id)) { $(id).innerHTML = ""; renderedInvestigations.delete(id); } });
}
function clearAllStaleResults() {
  clearStaleResults("");
  if (typeof clearRunMessages === "function") clearRunMessages();
}
/* QA001: a search owns an immutable routing context captured at start.
   Rendering never reads mutable globals at completion time. Switching
   view/card or starting another search aborts + generation-invalidates
   the previous request, so a late response cannot paint a hidden view. */
const RESULT_ROUTES = {
  home: { view: "home", resultBoxId: "result",
    duplicateBoxId: "duplicatebox", runErrorId: "runerror", inputId: "target",
    buttonId: "run", labelKey: "run_btn", busyKey: "run_in_progress" },
  social: { view: "social", resultBoxId: "social_result",
    duplicateBoxId: "social_duplicatebox", runErrorId: "social_error",
    inputId: "social_username", buttonId: "social_run",
    labelKey: "social_run", busyKey: "social_progress" },
  darkweb: { view: "darkweb", resultBoxId: "darkweb_result",
    duplicateBoxId: "darkweb_duplicatebox", runErrorId: "darkweb_error",
    inputId: "darkweb_target", buttonId: "darkweb_run",
    labelKey: "darkweb_run", busyKey: "run_in_progress" },
};
let activeRun = null;
let runGeneration = 0;
let runAbort = null;
function setLegacyRunRoute(route) {
  const r = RESULT_ROUTES[route] || RESULT_ROUTES.home;
  resultBoxId = r.resultBoxId; duplicateBoxId = r.duplicateBoxId;
  runErrorId = r.runErrorId;
}
/* QA004: one generation-safe lifecycle owns every search button.
   begin/invalidate/finish/settle all funnel through syncRunButtons();
   a stale settle can never re-enable or relabel a newer run. */
function syncRunButtons() {
  Object.values(RESULT_ROUTES).forEach((r) => {
    const btn = $(r.buttonId); if (!btn) return;
    const busy = !!activeRun;
    const mine = busy && activeRun.buttonId === r.buttonId;
    btn.disabled = busy;
    btn.setAttribute("aria-disabled", busy ? "true" : "false");
    btn.setAttribute("aria-busy", mine ? "true" : "false");
    const idleKey = r.view === "home" && typeof heroMode !== "undefined" && heroMode === "quick"
      ? "quick_run" : r.labelKey;
    btn.textContent = t(mine ? r.busyKey : idleKey);
  });
}
function restoreRunButtons() { if (!activeRun) syncRunButtons(); }
// --- Search run lifecycle: one active run at a time ---
function cancelRun(ctx, reason = "user") {
  if (!ctx) return false;
  ctx.cancelReason = reason;
  if (ctx.controller && !ctx.controller.signal.aborted) ctx.controller.abort();
  return true;
}
function runCancellationMessage(ctx, error) {
  const reason = (ctx && ctx.cancelReason) || "";
  if (reason === "user") return t("search_cancelled_user");
  if (reason === "superseded") return t("search_superseded");
  if (reason === "navigation") return t("search_cancelled_navigation");
  if (error && (error.name === "TimeoutError" || /timed? ?out/i.test(error.message || ""))) {
    return t("search_timed_out");
  }
  if (error && (error.name === "TypeError" || /failed to fetch|network/i.test(error.message || ""))) {
    return t("search_network_failed");
  }
  return "";
}
// Starts a new run and cancels the previous one. The returned context says
// where its output belongs.
function beginRun(route) {
  if (activeRun) cancelRun(activeRun, "superseded");
  const r = RESULT_ROUTES[route] || RESULT_ROUTES.home;
  const ctx = { id: ++runGeneration, route: r.view, ...r,
    controller: new AbortController(), cancelReason: "" };
  activeRun = ctx; runAbort = ctx.controller; setLegacyRunRoute(r.view);
  syncRunButtons();
  return ctx;
}
// Check after every await: a late answer must not overwrite a newer search or
// another view.
function isCurrentRun(ctx) {
  return !!ctx && activeRun === ctx && ctx.id === runGeneration
    && currentView === ctx.view;
}
function invalidateRun(reason = "navigation") {
  runGeneration += 1;
  if (activeRun) cancelRun(activeRun, reason);
  activeRun = null; runAbort = null;
  syncRunButtons();
}
function finishRun(ctx) {
  if (!ctx || activeRun !== ctx || ctx.id !== runGeneration) return false;
  activeRun = null; runAbort = null;
  syncRunButtons();
  return true;
}
function settleRunButtons(ctx) { return finishRun(ctx); }
function validateRunTarget(ctx, value) {
  if (String(value ?? "").trim()) return true;
  /* QA-013: empty/invalid input must not leave the previous result in
     its own box (the old exceptId preserved exactly that stale result). */
  clearAllStaleResults();
  if ($(ctx.runErrorId)) $(ctx.runErrorId).textContent = t("need_target");
  showToast(t("need_target"));
  if ($(ctx.inputId)) $(ctx.inputId).focus();
  finishRun(ctx);
  return false;
}
let confirmResolve = null;
// Own confirmation dialog; resolves to true or false.
function askConfirm(title, body, yesLabel) {
  return new Promise((resolve) => {
    confirmResolve = resolve;
    $("confirmtitle").textContent = title;
    $("confirmbody").textContent = body;
    $("confirmyes").textContent = yesLabel;
    $("confirmpanel").classList.remove("hidden");
    $("confirmno").focus();
  });
}
function closeConfirm(value) {
  $("confirmpanel").classList.add("hidden");
  if (confirmResolve) { confirmResolve(value); confirmResolve = null; }
}
$("confirmyes").onclick = () => closeConfirm(true);
$("confirmno").onclick = () => closeConfirm(false);
$("confirmpanel").addEventListener("click", (e) => {
  if (e.target === $("confirmpanel")) closeConfirm(false);
});
function deleteInvBtn(inv) {
  if (!inv || !inv.id || !canWrite()) return "";
  return `<button type="button" class="delete-inv-btn" data-delete-inv="${inv.id}"
    data-delete-target="${esc(inv.target || "")}">${esc(t("delete_inv"))}</button>`;
}
async function refreshAfterDelete() {
  await Promise.allSettled([loadInvestigations(), loadRecent(), loadCases(),
    loadPivots(), loadGraph(), loadTimeline(), loadDashboard()]);
}
function bindDeleteButtons(container) {
  container.querySelectorAll("[data-delete-inv]").forEach((btn) => {
    btn.onclick = async (e) => {
      e.stopPropagation(); e.preventDefault();
      const id = Number(btn.dataset.deleteInv);
      const target = btn.dataset.deleteTarget || ("#" + id);
      let days = 30;
      try {
        const st = await api("/api/retention/summary");
        if (st && st.settings && st.settings.trash_days) days = st.settings.trash_days;
      } catch { /* default 30 */ }
      const ok = await askConfirm(t("delete_inv_title"),
        t("delete_inv_body", { target, days }), t("delete_inv_yes"));
      if (!ok) return;
      btn.disabled = true;
      try {
        const r = await api(`/api/investigations/${id}`, { method: "DELETE" });
        const row = btn.closest(".invitem");
        if (row && row.closest("#result")) $("result").innerHTML = "";
        else if (row) row.remove();
        showToast(t("deleted_toast", { days: r.trash_days || days }),
          t("undo_btn"), async () => {
            try {
              await api(`/api/investigations/${id}/restore`, { method: "POST" });
              showToast(t("restored_toast"));
              await refreshAfterDelete();
            } catch (err) { showToast(err.message); }
          });
        await refreshAfterDelete();
      } catch (err) {
        btn.disabled = false;
        showToast(err.message);
      }
    };
  });
}
/* ------------------------------------------------ v2.21.1 menu auto-close
   Every menu/dropdown/popover closes as soon as a choice is made, on a
   tap outside it, on Esc and on any screen/tab change; opening one menu
   closes the others. Covers: header "⋯ Περισσότερα", case-tabs
   "⋯ Περισσότερα", result "⋯ Περισσότερα" (details.more-actions),
   share panel, sidebar accordion choices (phone) and the overlays
   (guide / notifications / palette / welcome / change-password).
   Form controls that are only a step towards a choice (selects inside
   share/assign, filters, case form) do not close their container
   before the choice is actually made. */
function closeHeaderMenu() {
  const menu = $("headermore");
  if (menu) menu.classList.remove("open");
  const btn = $("headermenu");
  if (btn) btn.setAttribute("aria-expanded", "false");
}
function closeTabsMore() {
  const nav = $("section-tabs");
  if (nav) nav.classList.remove("show-advanced");
  const btn = $("tabs-more");
  if (btn) btn.setAttribute("aria-expanded", "false");
}
function closeDetailMenus(except) {
  document.querySelectorAll("details.more-actions[open], details.share-panel[open]")
    .forEach((det) => { if (det !== except) det.open = false; });
}
// --- Menus and views ---
function closeAllMenus(except) {
  if (except !== "header") closeHeaderMenu();
  if (except !== "tabs") closeTabsMore();
  closeDetailMenus(except && except.nodeType === 1 ? except : null);
}
/* v2.23.0 clean home: one top-level section at a time. Home shows only
   the search cards + investigation box; cases/recent/activity/tools are
   separate sections reached from the main nav (desktop) / bottom nav. */
const APP_VIEWS = ["home", "cases", "recent", "activity", "social", "darkweb", "tools"];
let currentView = "home";
// Switches the single visible top-level section.
function showView(name, opts = {}) {
  if (!APP_VIEWS.includes(name)) name = "home";
  const changedView = name !== currentView;
  if (changedView && !opts.keepResults) invalidateRun();
  currentView = name;
  if (changedView && !opts.keepResults) {
    clearToasts(); clearStaleResults(); clearRunMessages();
    setLegacyRunRoute(RESULT_ROUTES[name] ? name : "home");
  }
  closeAllMenus();
  if (typeof closeSettings === "function") closeSettings(false);
  const app = $("app");
  if (app) app.dataset.view = name;
  document.querySelectorAll("[data-view-btn]").forEach((b) => {
    const on = b.dataset.viewBtn === name;
    b.classList.toggle("active", on);
    b.setAttribute("aria-current", on ? "page" : "false");
  });
  const acc = { cases: "cases", recent: "recent", tools: "export" }[name];
  if (acc && typeof openAccordion === "function") openAccordion(acc);
  if (name === "activity" && typeof loadDashboard === "function") loadDashboard();
  if (name === "recent" && typeof loadRecent === "function") loadRecent();
  if (name === "social" && typeof renderSocialPlatforms === "function") renderSocialPlatforms();

/* ---- v2.26.0 dedicated Dark Web section: mentions only + Tor guide ---- */
function darkwebReadyQueries(value, type) {
  const v = String(value || "").trim();
  if (!v) return [];
  let values = [v];
  if (type === "phone") {
    const digits = v.replace(/\D/g, "").replace(/^0030/, "30");
    const national = digits.startsWith("30") && digits.length === 12 ? digits.slice(2) : digits;
    values.push("+" + digits, "00" + digits, national,
      national.length === 10 ? `${national.slice(0,3)} ${national.slice(3,6)} ${national.slice(6)}` : "");
  } else if (type === "email" && v.includes("@")) {
    values.push(v.split("@")[0], v.split("@").slice(1).join("@"));
  } else if (type === "person" || type === "company") {
    const plain = v.normalize("NFD").replace(/[\u0300-\u036f]/g, "");
    values.push(plain);
    const parts = plain.split(/\s+/);
    if (parts.length >= 2) values.push(parts.reverse().join(" "));
  } else if (type === "username") values.push(v.replace(/^@/, ""));
  return [...new Set(values.map((x) => x.trim()).filter(Boolean))]
    .slice(0, 6).map((x) => `"${x}"`);
}
function renderDarkwebQueries() {
  const box = $("darkweb_queries"); if (!box) return;
  const value = ($("darkweb_target")?.value || "").trim();
  if (!value) { box.innerHTML = ""; return; }
  const type = detectTypeJS(value);
  const queries = darkwebReadyQueries(value, type);
  box.innerHTML = `<h3>${esc(t("darkweb_queries"))}</h3>
    <div class="darkweb-query-grid">${queries.map((q) => `<code>${esc(q)}</code>`).join("")}</div>
    <p class="muted">${esc(t("darkweb_mention_not_confirmed"))} · ${esc(typeLabel(type))}</p>`;
}
function runDarkwebSearch() {
  const value = ($("darkweb_target").value || "").trim();
  if (!value) {
    invalidateRun("navigation"); clearToasts(); clearAllStaleResults();
    renderDarkwebQueries();
    if ($("darkweb_error")) $("darkweb_error").textContent = t("darkweb_need_target");
    showToast(t("darkweb_need_target")); $("darkweb_target").focus(); return;
  }
  clearToasts(); clearAllStaleResults();
  const ctx = beginRun("darkweb");
  selectSearchCard("darkweb", false, { keepResult: true });
  $("target").value = value;
  explicitType = "darkweb"; $("type").value = "darkweb";
  $("target").dispatchEvent(new Event("input"));
  runInvestigation(false, ctx);
}
if ($("darkweb_demo")) $("darkweb_demo").onclick = () => {
  $("darkweb_target").value = "demo@example.com";
  renderDarkwebQueries(); runDarkwebSearch();
};
if ($("darkweb_run")) $("darkweb_run").onclick = runDarkwebSearch;
if ($("darkweb_target")) {
  $("darkweb_target").addEventListener("input", renderDarkwebQueries);
  $("darkweb_target").addEventListener("keydown", (e) => {
    if (e.key === "Enter") runDarkwebSearch();
  });
}
  if (name === "darkweb" && typeof renderDarkwebQueries === "function") renderDarkwebQueries();
  if (opts.scroll !== false) window.scrollTo({ top: 0 });
  if (opts.focus && $(opts.focus))
    setTimeout(() => $(opts.focus).focus({ preventScroll: true }), 60);
}
document.querySelectorAll("[data-view-btn]").forEach((btn) => {
  btn.onclick = () => showView(btn.dataset.viewBtn,
    btn.dataset.viewBtn === "home" ? { focus: "target" } : {});
});
const OVERLAY_IDS = ["guidepanel", "notifpanel", "palettepanel",
  "welcomepanel", "changepasspanel"];
function closeOverlays(exceptId) {
  OVERLAY_IDS.forEach((id) => {
    if (id === exceptId) return;
    const el = $(id);
    if (!el || el.classList.contains("hidden")) return;
    if (id === "changepasspanel" && $("cp_close")
        && $("cp_close").style.display === "none") return; // forced change
    el.classList.add("hidden");
  });
  if (!OVERLAY_IDS.some((id) => {
    const el = $(id);
    return el && !el.classList.contains("hidden")
      && ["guidepanel", "notifpanel"].includes(id);
  })) document.body.classList.remove("overlay-open");
}
$("headermenu").onclick = () => {
  const willOpen = !$("headermore").classList.contains("open");
  closeAllMenus("header");
  $("headermore").classList.toggle("open", willOpen);
  $("headermenu").setAttribute("aria-expanded", String(willOpen));
};
const tabsMoreBtn = $("tabs-more");
if (tabsMoreBtn) tabsMoreBtn.onclick = () => {
  const nav = $("section-tabs");
  const willOpen = !nav.classList.contains("show-advanced");
  closeAllMenus("tabs");
  nav.classList.toggle("show-advanced", willOpen);
  tabsMoreBtn.setAttribute("aria-expanded", String(willOpen));
};
/* Choice made / tap outside: capture phase so the menu is already gone
   when the choice's own handler navigates; the handler still runs. */
document.addEventListener("click", (e) => {
  const target = e.target;
  if (!target || !target.closest) return;
  /* Backdrop tap closes an overlay (confirm has its own handler). */
  if (target.classList && target.classList.contains("overlay")
      && OVERLAY_IDS.includes(target.id)) {
    if (target.id === "changepasspanel" && $("cp_close")
        && $("cp_close").style.display === "none") return;
    target.classList.add("hidden");
    document.body.classList.remove("overlay-open");
    return;
  }
  const summary = target.closest(
    "details.more-actions > summary, details.share-panel > summary");
  if (summary) { // opening this one closes every other menu
    closeHeaderMenu(); closeTabsMore();
    closeDetailMenus(summary.parentElement);
    return;
  }
  if (target.closest("#headermenu") || target.closest("#tabs-more")) return;
  if (target.closest("#headermore")) {
    if (target.closest("button, a")) closeHeaderMenu();
  } else closeHeaderMenu();
  if (target.closest("#section-tabs")) {
    if (target.closest("button[data-tab]")) closeTabsMore();
  } else closeTabsMore();
  const det = target.closest("details.more-actions, details.share-panel, details.export-panel");
  if (det) {
    // Export panel stays open: downloading one format must not hide
    // the next format / redacted toggle.
    if (target.closest("button, a") && !det.classList.contains("export-panel")
        && !target.closest("[data-invexport], [data-ephemeral-export]"))
      det.open = false;
  } else closeDetailMenus();
  /* Sidebar accordion choices on phone: picking a case/recent item or an
     export format collapses the accordion so the result is visible.
     Forms/filters/search inside it stay open while in use. */
  if (window.innerWidth <= 900 && typeof openAccordion === "function") {
    const caseItem = target.closest("#caselist [data-case]");
    const recentItem = target.closest("#recentbox [data-recent]");
    // Export choices keep the export panel/accordion open.
    if ((caseItem && !target.closest("[data-edit]"))
        || (recentItem && !target.closest("[data-delete-inv]")))
      openAccordion("");
  }
}, true);
/* Select choices close their menu once the value is actually chosen
   (closing on the opening tap would make choosing impossible). */
document.addEventListener("change", (e) => {
  if (e.target.id === "langselect") closeHeaderMenu();
  const det = e.target.closest && e.target.closest("details.more-actions");
  if (det && e.target.matches("[data-conf]")) det.open = false;
});
document.addEventListener("keydown", (e) => {
  if (e.key !== "Escape") return;
  closeAllMenus();
  const confirm = $("confirmpanel");
  if (confirm && !confirm.classList.contains("hidden")) { closeConfirm(false); return; }
  if (!$("palettepanel").classList.contains("hidden")) { closePalette(); return; }
  if (!$("guidepanel").classList.contains("hidden")) { closeGuide(true); return; }
  if (!$("notifpanel").classList.contains("hidden")) {
    $("notifpanel").classList.add("hidden");
    document.body.classList.remove("overlay-open");
    return;
  }
  const cp = $("changepasspanel");
  if (cp && !cp.classList.contains("hidden") && $("cp_close")
      && $("cp_close").style.display !== "none") cp.classList.add("hidden");
  const welcome = $("welcomepanel");
  if (welcome && !welcome.classList.contains("hidden"))
    welcome.classList.add("hidden");
  const lightbox = $("lightbox");
  if (lightbox && !lightbox.classList.contains("hidden"))
    lightbox.classList.add("hidden");
});
/* Autosave drafts (target + note), per user, cleared on logout/success. */
function draftKey(name) {
  const u = (me && me.user && me.user.username) || "local";
  return `osint-draft-${u}-${name}`;
}
// --- DEMO accounts: nothing is stored, so history features are hidden ---
function isDemoUser() {
  return !!(me && me.user && me.user.is_demo);
}
function renderDemoBanner(extra = "") {
  if (!isDemoUser()) return false;
  const banner = $("banner"); if (!banner) return false;
  banner.textContent = t("demo_ephemeral_banner") + (extra ? " " + extra : "");
  banner.classList.remove("hidden");
  banner.classList.add("demo-banner");
  return true;
}
function applyDemoRestrictions() {
  if (!isDemoUser()) return;
  // Shared demo: no stored history anywhere in copy or controls.
  const hide = (id) => { const el = $(id); if (el) { el.classList.add("hidden"); el.disabled = true; } };
  ["quickcasebtn", "newcasebtn", "democasebtn", "exportzip",
   "exportzipredacted", "dossierredacted", "exportstix", "exportcsv",
   "integritybtn", "deeppivotbtn"].forEach(hide);
  document.querySelectorAll("[data-report]").forEach((b) => {
    b.classList.add("hidden"); b.disabled = true; });
  document.querySelectorAll('[data-view-btn="cases"]')
    .forEach((b) => b.classList.add("hidden"));
  ["section-cases", "section-export"]
    .forEach((id) => { const el = $(id); if (el) el.classList.add("hidden"); });
  // Recent/Activity stay reachable with an explicit DEMO empty state,
  // never a blank screen or another tester's history.
  if ($("recentbox")) $("recentbox").innerHTML =
    `<div class="empty-state demo-empty-state"><p>${esc(t("demo_recent_empty"))}</p></div>`;
  if ($("recent-count")) $("recent-count").textContent = "0";
  if ($("dashboardbox")) $("dashboardbox").innerHTML =
    `<div class="empty-state demo-empty-state"><p>${esc(t("demo_activity_empty"))}</p></div>`;
  const sel = $("case_select");
  if (sel) { sel.innerHTML = `<option value="">${esc(t("demo_no_case"))}</option>`; sel.disabled = true; }
  if ($("activecase")) $("activecase").textContent = t("demo_no_case");
  const sn = document.querySelector('[data-i18n="social_run_note"]');
  if (sn) sn.textContent = t("demo_social_note");
  const dn = document.querySelector('[data-i18n="darkweb_run_note"]');
  if (dn) dn.textContent = t("demo_darkweb_note");
  const qn = $("quick-note"); if (qn) qn.classList.add("hidden"); // one global DEMO banner only
  document.body.classList.add("demo-user");
  const tabs = $("section-tabs"); if (tabs) tabs.classList.add("hidden");
  document.querySelectorAll(".demo-hide").forEach((el) => el.classList.add("hidden"));
  const capLock = $("demo-capture-locked");
  if (capLock) capLock.classList.add("hidden"); // capture intro below is the only local note
  ["captureurl", "capturenote", "runcapture"].forEach((id) => {
    const el = $(id); if (el) el.disabled = true; });
  const capIntro = document.querySelector('[data-i18n="capture_intro"]');
  if (capIntro) capIntro.textContent = t("demo_capture_locked");
  const imgIntro = document.querySelector('[data-i18n="image_intro"]');
  if (imgIntro) imgIntro.textContent = t("demo_image_intro");
  const fileTitle = document.querySelector('[data-i18n="file_title"]');
  if (fileTitle) fileTitle.textContent = t("demo_file_title");
  const fileIntro = document.querySelector('[data-i18n="file_intro"]');
  if (fileIntro) fileIntro.textContent = t("demo_file_intro");
  const runFile = $("runfile"); if (runFile) runFile.textContent = t("demo_run_file");
  const bulkTab = $("tab-bulk"); if (bulkTab) bulkTab.classList.remove("hidden");
}
// Drafts are kept in localStorage per user, and never for demo accounts.
function saveDraft(name, value) {
  if (isDemoUser()) { clearDrafts(); return; }
  try {
    if (value) localStorage.setItem(draftKey(name), value);
    else localStorage.removeItem(draftKey(name));
    if (value) {
      draftSavedAt = new Date();
      renderDraftSaved();
    }
  } catch { /* storage unavailable */ }
}
function renderDraftSaved() {
  const el = $("draftsaved");
  if (el && draftSavedAt) el.textContent = t("draft_saved",
    { time: draftSavedAt.toLocaleTimeString(lang === "en" ? "en-GB" : "el-GR",
                                            { hour: "2-digit", minute: "2-digit" }) });
}
function loadDraft(name) {
  if (isDemoUser()) { clearDrafts(); return ""; }
  try { return localStorage.getItem(draftKey(name)) || ""; } catch { return ""; }
}
function clearDrafts() {
  try {
    Object.keys(localStorage).filter((k) => k.startsWith("osint-draft-"))
      .forEach((k) => localStorage.removeItem(k));
  } catch { /* ignore */ }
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
      if (!renderDemoBanner("⚠️ " + r.message)) {
        $("banner").textContent = "⚠️ " + r.message;
        $("banner").classList.remove("hidden");
      }
    } else if (!renderDemoBanner() && me && me.auth_enabled) {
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

// --- Authentication and first-run setup ---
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

function showTotpBanner(text) {
  const banner = $("banner");
  banner.innerHTML = `<span class="banner-text">${esc(text)}</span>
    <button id="banner_totp_btn" class="primary banner-btn" type="button">${esc(t("totp_enroll_now"))}</button>`;
  banner.classList.remove("hidden");
  $("banner_totp_btn").onclick = () => gotoTotpEnrollment();
}
async function gotoTotpEnrollment() {
  await openSettings("security");
  const card = $("totpcard") || $("totpbox");
  if (card) {
    card.scrollIntoView({ behavior: "smooth", block: "start" });
    card.classList.add("totp-highlight");
    setTimeout(() => card.classList.remove("totp-highlight"), 2600);
  }
  const pw = $("totp_pw");
  if (pw) setTimeout(() => pw.focus({ preventScroll: true }), 450);
}
function userDisplayName(name) {
  return name === I18N.el.local_user ? t("local_user") : name;
}

function renderUserbox() {
  if (!me || !me.user) return;
  const u = me.user;
  $("userbox").innerHTML = `<span class="badge userbadge" title="${esc(userDisplayName(u.username))} · ${esc(roleLabel(u.role))}">👤 <span class="username">${esc(userDisplayName(u.username))}</span><span class="userrole"> · ${esc(roleLabel(u.role))}</span></span>`
    + (u.is_demo ? ` <span class="badge possible">🧪 ${esc(t("demo_ephemeral_badge"))}</span>` : "");
  if (me.version) {
    if ($("appversion")) $("appversion").textContent = "v" + me.version;
    if ($("footerversion")) $("footerversion").textContent = "v" + me.version;
  }
  if (u.is_demo) {
    clearDrafts();
    renderDemoBanner();
    applyDemoRestrictions();
  }
  applyDemoCaseAvailability();
  $("accountactions").innerHTML = me.auth_enabled
    ? `${u.is_demo ? "" : `<button id="changepwbtn" class="logoutbtn">${esc(t("change_password_btn"))}</button>`}<button id="logout" class="logoutbtn">${esc(t("logout"))}</button>` : "";
  const securityPw = $("security_changepw");
  if (securityPw) {
    securityPw.classList.toggle("hidden", !!u.is_demo);
    securityPw.disabled = !!u.is_demo;
    securityPw.title = u.is_demo ? t("demo_password_locked") : "";
  }
  if (me.auth_enabled) {
    $("logout").onclick = async () => { clearDrafts(); await api("/api/auth/logout", { method: "POST" }); location.reload(); };
    if (!u.is_demo) $("changepwbtn").onclick = () => openChangePassword(false);
  }
}

// Start-up: asks the server who we are, then shows setup, login or the app.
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
  showView("home", { scroll: false });
  restoreDrafts();
  const u = me.user;
  renderUserbox();
  $("settingsbtn").classList.remove("hidden");
  $("palettebtn").classList.remove("hidden");
  $("guidebtn").classList.remove("hidden");
  $("notifbtn").classList.remove("hidden");
  refreshNotifBadge(); loadDashboard(); loadTemplates();
  if (me.security && me.security.enrollment_required && !isDemoUser()) {
    showTotpBanner((u.scope === "enroll_only" || !me.security.in_grace)
      ? t("totp_required_now")
      : t("totp_required_grace", { date: (me.security.grace_until || "").slice(0, 10) }));
  }
  if (u.scope === "enroll_only") openSettings("security");
  if (u.force_password_change && !u.is_demo) openChangePassword(true);
  if (location.hash.startsWith("#settings")) {
    openSettings(location.hash.split("/")[1] || "");
  } else if (location.hash.startsWith("#guide")) {
    openGuide(location.hash.split("/")[1] || "");
  } else if (me.guide_should_show) {
    if (me.security && me.security.enrollment_required && !isDemoUser()) {
      welcomeNeeds2fa = true;
      const body = document.querySelector("#welcomepanel [data-i18n='welcome_body']");
      if (body) body.textContent = t("welcome_2fa_body");
      $("welcomestart").textContent = t("welcome_2fa_start");
    }
    $("welcomepanel").classList.remove("hidden");
  }
  await loadCases();
  await loadInvestigations();
  loadEvidence(); loadPivots(); loadRecent();
}

let pending2faChallenge = "";
$("authbtn").onclick = async () => {
  $("autherror").textContent = "";
  try {
    if (pending2faChallenge) {
      await api("/api/auth/login/2fa", { method: "POST",
        body: JSON.stringify({ challenge: pending2faChallenge,
                               code: $("auth2fa").value.trim() }) });
      pending2faChallenge = "";
      $("auth2fabox").classList.add("hidden");
      $("auth2fa").value = "";
      await init();
      return;
    }
    const body = JSON.stringify({ username: $("authuser").value, password: $("authpass").value });
    if (me && me.needs_setup) await api("/api/auth/setup", { method: "POST", body });
    const r = await api("/api/auth/login", { method: "POST", body });
    if (r && r.requires_2fa) {
      pending2faChallenge = r.challenge;
      $("auth2fabox").classList.remove("hidden");
      $("authbtn").textContent = t("auth_2fa_verify");
      $("auth2fa").focus();
      return;
    }
    await init();
  } catch (e) { $("autherror").textContent = e.message; }
};
$("authpass").addEventListener("keydown", (e) => { if (e.key === "Enter") $("authbtn").click(); });
$("auth2fa").addEventListener("keydown", (e) => { if (e.key === "Enter") $("authbtn").click(); });

// --- Account and user administration ---
function openChangePassword(forced) {
  if (me && me.user && me.user.is_demo) {
    showToast(t("demo_password_locked"));
    return;
  }
  closeAllMenus(); closeOverlays("changepasspanel");
  $("changepassnote").textContent = forced ? t("force_change_note") : "";
  $("cp_error").textContent = "";
  $("changepasspanel").classList.remove("hidden");
  $("cp_close").style.display = forced ? "none" : "";
}
$("cp_close").onclick = () => $("changepasspanel").classList.add("hidden");
$("cp_save").onclick = async () => {
  if ($("cp_new").value !== $("cp_new2").value) {
    $("cp_error").textContent = t("password_mismatch"); return;
  }
  try {
    await api("/api/auth/change-password", { method: "POST", body: JSON.stringify({
      current_password: $("cp_current").value, new_password: $("cp_new").value }) });
    $("cp_current").value = $("cp_new").value = $("cp_new2").value = "";
    $("changepasspanel").classList.add("hidden");
    showToast(t("password_changed"));
    await init();
  } catch (e) { $("cp_error").textContent = e.message; }
};

let usersCache = [];
let selectedUserId = null;

function isAdminUser() {
  return !!(me && me.user && me.user.role === "admin" && me.auth_enabled);
}
// The UI blocks removing the last administrator; the server enforces it too.
function lastActiveAdmin(u) {
  return u.role === "admin" && u.active &&
    usersCache.filter((x) => x.role === "admin" && x.active).length <= 1;
}
function filteredUsers() {
  const q = ($("user_search").value || "").trim().toLowerCase();
  const role = $("user_filter_role").value;
  const status = $("user_filter_status").value;
  return usersCache.filter((u) =>
    (!q || u.username.toLowerCase().includes(q)) &&
    (!role || u.role === role || (role === "demo" && u.is_demo)) &&
    (!status || u.status === status));
}
function renderUsers() {
  const users = filteredUsers();
  if (!users.some((u) => u.id === selectedUserId))
    selectedUserId = users.length ? users[0].id : null;
  $("userlist").innerHTML = users.length ? users.map((u) => `
    <button type="button" class="userrow ${u.id === selectedUserId ? "active" : ""}"
            data-select-user="${u.id}">
      <span class="userrow-main"><b>${esc(u.username)}</b>
        <span class="badge">${esc(roleLabel(u.role))}</span>
        <span class="badge ${u.status === "active" ? "found" : "not-found"}">${esc(t("user_status_" + u.status))}</span>
        ${u.force_password_change ? '<span class="badge possible">🔑</span>' : ""}
        ${u.totp_enabled ? `<span class="badge found">${esc(t("user_2fa_on"))}</span>` : ""}
        ${u.is_demo ? `<span class="badge possible">🧪 ${esc(t("demo_ephemeral_badge"))}</span>` : ""}</span>
      <span class="meta">${esc(t("user_last_login"))}: ${esc(u.last_login_at || "—")}
        · ${u.active_sessions} ${esc(t("user_sessions"))}
        · ${esc(t("user_cases_invs", { cases: u.case_count, invs: u.investigation_count }))}
        ${u.expires_at ? ` · ⏳ ${esc(u.expires_at.slice(0, 10))}` : ""}</span>
    </button>`).join("")
    : `<p class="muted">${esc(t("user_action_none"))}</p>`;
  $("userlist").querySelectorAll("[data-select-user]").forEach((el) => {
    el.onclick = () => {
      selectedUserId = Number(el.dataset.selectUser);
      renderUsers();
    };
  });
  $("user_action_account").innerHTML = users.map((u) =>
    `<option value="${u.id}" ${u.id === selectedUserId ? "selected" : ""}>${esc(u.username)} · ${esc(roleLabel(u.role))} · ${esc(t("user_status_" + u.status))}</option>`).join("");
  updateUserActionPanel();
  renderBulkDemo();
}
let bulkDemoSelected = new Set();
function renderBulkDemo() {
  const box = $("bulk_demo_list");
  if (!box) return;
  const candidates = usersCache.filter((u) => u.role !== "admin");
  box.innerHTML = candidates.length ? candidates.map((u) => `
    <label class="row"><input type="checkbox" data-bulk-demo="${u.id}"
      ${bulkDemoSelected.has(u.id) ? "checked" : ""}>
      <b>${esc(u.username)}</b> <span class="badge">${esc(roleLabel(u.role))}</span>
      ${u.is_demo ? `<span class="badge possible">🧪 ${esc(t("demo_ephemeral_badge"))}</span>` : ""}
      <span class="muted">${esc(t("user_cases_invs", { cases: u.case_count, invs: u.investigation_count }))}</span>
    </label>`).join("")
    : `<p class="muted">—</p>`;
  box.querySelectorAll("[data-bulk-demo]").forEach((el) => {
    el.onchange = () => {
      const id = Number(el.dataset.bulkDemo);
      if (el.checked) bulkDemoSelected.add(id); else bulkDemoSelected.delete(id);
      const count = $("bulk_demo_count");
      if (count) count.value = bulkDemoSelected.size || "";
    };
  });
}
function bulkDemoIds() { return [...bulkDemoSelected]; }
async function bulkDemoAction(kind) {
  const ids = bulkDemoIds();
  const msg = $("bulk_demo_msg");
  if (!ids.length) { msg.textContent = t("bulk_demo_selected") + ": 0"; return; }
  try {
    let r;
    if (kind === "mark") {
      r = await api("/api/admin/users/demo-bulk", { method: "PUT",
        body: JSON.stringify({ user_ids: ids, is_demo: true }) });
      msg.textContent = "🧪 DEMO: " + r.usernames.join(", ")
        + " · cleanup counts: " + JSON.stringify(r.cleanup_preview_totals);
    } else if (kind === "preview") {
      r = await api("/api/admin/users/demo-cleanup/preview",
        { method: "POST", body: JSON.stringify({ user_ids: ids }) });
      msg.textContent = "Dry-run " + r.usernames.join(", ") + ": "
        + JSON.stringify(r.counts) + " (total " + r.total + ")";
      return;
    } else {
      r = await api("/api/admin/users/demo-cleanup", { method: "POST",
        body: JSON.stringify({ user_ids: ids,
          confirm_phrase: $("bulk_demo_phrase").value.trim(),
          confirm_count: Number($("bulk_demo_count").value || 0) }) });
      msg.textContent = "✓ " + r.usernames.join(", ") + ": "
        + JSON.stringify(r.deleted_counts);
    }
    await loadUsers();
  } catch (e) { msg.textContent = e.message; }
}
function selectedUser() {
  return usersCache.find((u) => u.id === selectedUserId) || null;
}
function updateUserActionPanel() {
  const u = selectedUser();
  const act = $("user_action").value;
  const extra = $("user_action_extra");
  const hint = $("user_action_hint");
  const run = $("user_action_run");
  if (!u) { extra.innerHTML = ""; hint.textContent = t("user_action_none"); run.disabled = true; return; }
  run.disabled = false;
  hint.textContent = "";
  if (act === "role") {
    extra.innerHTML = `<label>${esc(t("user_new_role"))}
      <select id="user_action_role">
        ${["investigator", "viewer", "admin"].map((r) =>
          `<option value="${r}" ${r === u.role ? "selected" : ""}>${esc(roleLabel(r))}</option>`).join("")}
      </select></label>`;
    $("user_action_role").onchange = updateUserActionPanel;
  } else if (act === "expiry") {
    extra.innerHTML = `<label>${esc(t("admin_account_expiry"))}
      <input id="user_action_expiry" type="date"
             value="${esc((u.expires_at || "").slice(0, 10))}"></label>`;
  } else if (act === "demo-cleanup") {
    extra.innerHTML = `
      <label>${esc(t("user_confirm_username"))} «${esc(u.username)}»
        <input id="user_demo_cleanup_confirm_input" autocomplete="off" autocapitalize="none"></label>
      <label>${esc(t("demo_cleanup_confirm"))}
        <input id="user_demo_cleanup_phrase" autocomplete="off"></label>`;
  } else if (act === "delete") {
    extra.innerHTML = `
      <label>${esc(t("user_delete_mode_label"))}
        <select id="user_delete_mode_sel">
          <option value="keep">${esc(t("user_delete_keep"))}</option>
          <option value="transfer">${esc(t("user_delete_transfer"))}</option>
          <option value="delete">${esc(t("user_delete_data"))}</option>
        </select></label>
      <label id="user_transfer_wrap" class="hidden">${esc(t("user_transfer_to"))}
        <select id="user_transfer_sel">${usersCache
          .filter((x) => x.id !== u.id && x.active)
          .map((x) => `<option value="${esc(x.username)}">${esc(x.username)}</option>`).join("")}</select></label>
      <label>${esc(t("user_confirm_username"))} «${esc(u.username)}»
        <input id="user_delete_confirm_input" autocomplete="off" autocapitalize="none"></label>`;
    $("user_delete_mode_sel").onchange = () =>
      $("user_transfer_wrap").classList.toggle("hidden",
        $("user_delete_mode_sel").value !== "transfer");
  } else {
    extra.innerHTML = "";
  }
  const self = me && me.user && me.user.username === u.username;
  const demoting = act === "role" && $("user_action_role") &&
    $("user_action_role").value !== "admin" && u.role === "admin";
  if (self && (act === "disable" || act === "delete" || demoting)) {
    hint.textContent = t("user_action_self_hint"); run.disabled = true;
  } else if (lastActiveAdmin(u) && (act === "disable" || act === "delete" || demoting)) {
    hint.textContent = t("user_action_last_admin_hint"); run.disabled = true;
  }
}
async function runUserAction() {
  const u = selectedUser();
  if (!u) return;
  const act = $("user_action").value;
  try {
    if (act === "reset") {
      const r = await api(`/api/users/${u.id}/reset-password`, { method: "POST" });
      $("usermsg").textContent = t("user_temp_shown",
        { username: r.username, password: r.temporary_password });
    } else if (act === "role") {
      await api(`/api/users/${u.id}/role`, { method: "PUT",
        body: JSON.stringify({ role: $("user_action_role").value }) });
    } else if (act === "expiry") {
      const value = $("user_action_expiry").value;
      await api(`/api/users/${u.id}/expiry`, { method: "PUT",
        body: JSON.stringify({ expires_at: value ? value + "T23:59:59Z" : "" }) });
    } else if (act === "demo-mark" || act === "demo-unmark") {
      const r = await api(`/api/users/${u.id}/demo`, { method: "PUT",
        body: JSON.stringify({ is_demo: act === "demo-mark" }) });
      if (r.cleanup_preview)
        $("usermsg").textContent = "DEMO cleanup counts: " +
          JSON.stringify(r.cleanup_preview.counts);
    } else if (act === "demo-cleanup-preview") {
      const r = await api(`/api/users/${u.id}/demo-cleanup/preview`);
      $("usermsg").textContent = "DEMO cleanup counts: " +
        JSON.stringify(r.counts);
      return;
    } else if (act === "demo-cleanup") {
      const r = await api(`/api/users/${u.id}/demo-cleanup`, {
        method: "POST", body: JSON.stringify({
          confirm_username: $("user_demo_cleanup_confirm_input").value.trim(),
          confirm_phrase: $("user_demo_cleanup_phrase").value.trim() }) });
      $("usermsg").textContent = "DEMO cleanup: " +
        JSON.stringify(r.deleted_counts);
    } else if (act === "history") {
      const rows = await api(`/api/users/${u.id}/login-history`);
      $("usermsg").textContent = rows.map((r) => `${r.ts} ${r.action}`).join(" · ") || "—";
      return;
    } else if (act === "delete") {
      const mode = $("user_delete_mode_sel").value;
      await api(`/api/users/${u.id}`, { method: "DELETE", body: JSON.stringify({
        confirm_username: $("user_delete_confirm_input").value.trim(),
        data_mode: mode,
        transfer_to: mode === "transfer" ? $("user_transfer_sel").value : "" }) });
      selectedUserId = null;
    } else if (act === "revoke") {
      await api(`/api/users/${u.id}/revoke-sessions`, { method: "POST" });
    } else {
      await api(`/api/users/${u.id}/${act}`, { method: "POST" });
    }
    await loadUsers();
  } catch (e) { alert(e.message); }
}
async function loadPasswordPolicy() {
  try {
    const policy = await api("/api/settings/password-policy");
    $("pw_min").value = policy.min_length;
    $("pw_expiry").value = policy.expiry_days;
  } catch { /* not admin */ }
}
async function loadUsers() {
  try {
    usersCache = await api("/api/users");
    renderUsers();
    await loadPasswordPolicy();
  } catch { /* not admin */ }
}
$("user_search").addEventListener("input", renderUsers);
$("user_filter_role").onchange = renderUsers;
$("user_filter_status").onchange = renderUsers;
$("user_action_account").onchange = () => {
  selectedUserId = Number($("user_action_account").value);
  renderUsers();
};
$("user_action").onchange = updateUserActionPanel;
$("user_action_run").onclick = runUserAction;
$("createuser").onclick = async () => {
  try {
    const expiry = $("new_expiry").value;
    const r = await api("/api/users", { method: "POST",
    body: JSON.stringify({
      username: $("new_username").value, password: $("new_password").value,
      role: $("new_role").value,
      is_demo: !!($("new_is_demo") && $("new_is_demo").checked),
      expires_at: expiry ? expiry + "T23:59:59Z" : "" }) });
    if (r.temporary_password) {
      $("usermsg").textContent = t("user_temp_shown",
        { username: r.username, password: r.temporary_password });
    }
    $("new_username").value = ""; $("new_password").value = ""; $("new_expiry").value = "";
    loadUsers();
  } catch (e) { alert(e.message); }
};
if ($("bulk_demo_mark")) $("bulk_demo_mark").onclick = () => bulkDemoAction("mark");
if ($("bulk_demo_preview")) $("bulk_demo_preview").onclick = () => bulkDemoAction("preview");
if ($("bulk_demo_cleanup")) $("bulk_demo_cleanup").onclick = () => bulkDemoAction("cleanup");
$("userscsv").onclick = () => { window.location = "/api/admin/users.csv"; };
$("pwpolicy_save").onclick = async () => {
  try {
    await api("/api/settings/password-policy", { method: "PUT", body: JSON.stringify({
      min_length: Number($("pw_min").value),
      expiry_days: Number($("pw_expiry").value) }) });
    $("settingsmsg").textContent = t("pw_policy_saved");
  } catch (e) { alert(e.message); }
};
$("security_changepw").onclick = () => openChangePassword(false);

/* ---------------------------------------------------- settings: modules */
function scanProfile(id) {
  const el = $(id || "profile");
  return el ? el.value : "standard";
}
let settingsCanEdit = false;
// --- Settings: modules, API keys and usage ---
async function loadSettings() {
  const moduleList = $("modulelist");
  if (moduleList) {
    moduleList.setAttribute("aria-busy", "true");
    moduleList.innerHTML = `<div class="cap-loading modules-loading" role="status"><span class="spinner" aria-hidden="true"></span>${esc(t("modules_loading"))}</div>`;
  }
  for (const id of ["myapikeybox", "apikeybox"]) {
    const box = $(id);
    if (box && !box.innerHTML.trim()) {
      box.setAttribute("aria-busy", "true");
      box.innerHTML = `<div class="cap-loading modules-loading" role="status"><span class="spinner" aria-hidden="true"></span>${esc(t("modules_loading"))}</div>`;
    }
  }
  try {
    const data = await api("/api/settings/modules");
    if (me) me.social_enabled = data.modules.find(m => m.id === "username_probes")?.enabled;
    settingsCanEdit = !!data.can_edit;
    const groups = {};
    for (const m of data.modules) (groups[m.category] ||= []).push(m);
    $("modulelist").innerHTML =
      (settingsCanEdit ? "" : `<p class="muted">${esc(t("module_readonly"))}</p>`) +
      Object.entries(groups).map(([cat, mods]) => `
        <h3>${esc((data.categories[cat] || {})[lang] || cat)}</h3>
        ${mods.map((m) => `
          <div class="moduleitem">
            <label class="modtoggle">
              <input type="checkbox" data-module="${esc(m.id)}"
                     ${m.enabled ? "checked" : ""} ${settingsCanEdit ? "" : "disabled"}>
              <span><b>${esc(m.name)}</b>
                <span class="badge">${esc(t(m.mode === "passive" ? "module_passive" : "module_active"))}</span>
                ${m.requires_key && !m.key_optional ? `<span class="badge possible">${esc(t("module_requires_key"))}: ${esc(m.requires_key)}</span>` : ""}
                ${m.key_optional && m.requires_key ? `<span class="badge">${esc(t("module_optional_key"))}: ${esc(m.requires_key)}</span>` : ""}
                <span class="badge ${m.enabled ? "found" : "unknown"}">${esc(t(m.enabled ? "module_enabled" : "module_disabled"))}</span>
              </span>
            </label>
            <div class="muted">${esc(m.description)}</div>
          </div>`).join("")}`).join("");
    $("modulelist").querySelectorAll("[data-module]").forEach((box) => {
      box.onchange = async () => {
        try {
          await api(`/api/settings/modules/${box.dataset.module}`, {
            method: "PUT", body: JSON.stringify({ enabled: box.checked }) });
          loadSettings();
        } catch (e) { alert(e.message); box.checked = !box.checked; }
      };
    });
    const role = me && me.user ? me.user.role : "";
    if (me && me.user && !me.user.is_demo && role !== "viewer")
      await loadApiKeys(data.encryption_backend, "personal");
    else $("myapikeybox").innerHTML = ""; // global DEMO banner + settings intro only
    if (isDemoUser()) {
      const si = document.querySelector('[data-i18n="settings_intro"]');
      if (si) si.textContent = t("demo_settings_intro");
    }
    if (settingsCanEdit) await loadApiKeys(data.encryption_backend, "central");
    else $("apikeybox").innerHTML = "";
    await loadMonitoring(settingsCanEdit);
    await loadRetention(settingsCanEdit);
  } catch { /* not logged in yet */
    if (moduleList && moduleList.querySelector(".modules-loading"))
      moduleList.innerHTML = "";
    for (const id of ["myapikeybox", "apikeybox"]) {
      const box = $(id);
      if (box && box.querySelector(".modules-loading")) box.innerHTML = "";
    }
  } finally {
    if (moduleList) moduleList.removeAttribute("aria-busy");
    for (const id of ["myapikeybox", "apikeybox"]) {
      const box = $(id); if (box) box.removeAttribute("aria-busy");
    }
  }
}

function usageHtml(u, editable) {
  if (!u) return "";
  const h = u.headline;
  let main;
  if (!h) {
    main = `<div class="muted">${esc(t("usage_unknown", { today: u.calls_today, month: u.calls_month }))}</div>`;
  } else {
    const pct = Math.max(0, Math.min(100, h.percent_remaining));
    const rem = h.kind === "official"
      ? t("usage_remaining_official", { remaining: h.remaining })
      : t("usage_remaining", { remaining: h.remaining });
    main = `<div class="capbar usagebar ${u.low ? "usage-low" : ""}" role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100"><div class="capbar-fill" style="width:${pct}%"></div></div>
      <div>${esc(t("usage_used", { used: h.used, limit: h.limit }))} ${esc(t("usage_period_" + h.period))} · <b>${esc(rem)}</b>${h.reset_at ? " · " + esc(t("usage_reset", { date: String(h.reset_at).slice(0, 16).replace("T", " ") })) : ""}</div>
      ${h.kind === "estimate" ? `<div class="muted">${esc(t("usage_estimate"))}</div>` : ""}`;
  }
  const warn = u.exhausted ? `<div class="usage-warn">${esc(t("usage_exhausted"))}</div>`
    : u.low ? `<div class="usage-warn">${esc(t("usage_low"))}</div>` : "";
  const r429 = u.rate_limited_today ? `<div class="usage-warn">${esc(t("usage_429", { count: u.rate_limited_today }))}</div>` : "";
  const admin = editable ? `<div class="row usage-admin">
      <label>${esc(t("usage_set_limit"))} <input type="number" min="1" data-usage-limit="${esc(u.provider)}" value="${h ? h.limit : ""}" style="width:7rem"></label>
      <label>${esc(t("usage_period"))} <select data-usage-period="${esc(u.provider)}">
        ${["day", "month", "hour", "total"].map((x) => `<option value="${x}" ${h && h.period === x ? "selected" : ""}>${esc(t("usage_period_" + x))}</option>`).join("")}
      </select></label>
      <button data-usage-save="${esc(u.provider)}">${esc(t("usage_save_limit"))}</button>
      <button data-usage-clear="${esc(u.provider)}">${esc(t("usage_clear_limit"))}</button>
      <button data-usage-reset="${esc(u.provider)}">${esc(t("usage_reset_counter"))}</button>
    </div>` : "";
  return `<div class="apiusage"><b>${esc(t("usage_title"))}</b>${main}${warn}${r429}
    <div class="muted">${esc(t("usage_calls", { today: u.calls_today, month: u.calls_month, total: u.calls_total }))}</div>${admin}</div>`;
}
function bindUsageAdmin(root) {
  if (!root) return;
  root.querySelectorAll("[data-usage-save]").forEach((btn) => btn.onclick = async () => {
    const id = btn.dataset.usageSave;
    const limit = Number(root.querySelector(`[data-usage-limit="${id}"]`).value);
    const period = root.querySelector(`[data-usage-period="${id}"]`).value;
    try { await api(`/api/settings/api-usage/${id}/limit`, { method: "PUT", body: JSON.stringify({ limit, period }) }); loadSettings(); }
    catch (e) { alert(e.message); }
  });
  root.querySelectorAll("[data-usage-clear]").forEach((btn) => btn.onclick = async () => {
    try { await api(`/api/settings/api-usage/${btn.dataset.usageClear}/limit`, { method: "PUT", body: JSON.stringify({ limit: null, period: "day" }) }); loadSettings(); }
    catch (e) { alert(e.message); }
  });
  root.querySelectorAll("[data-usage-reset]").forEach((btn) => btn.onclick = async () => {
    try { await api(`/api/settings/api-usage/${btn.dataset.usageReset}/reset`, { method: "POST" }); loadSettings(); }
    catch (e) { alert(e.message); }
  });
}

function apiKeyStateBadge(pr) {
  const cls = pr.state === "tested" ? "found" : pr.state === "untested" ? "possible" : "unknown";
  return `<span class="badge ${cls}">${esc(t("apikey_state_" + pr.state))}${pr.masked ? " · " + esc(pr.masked) : ""}${pr.source === "env" ? " · " + esc(t("apikey_env")) : ""}</span>`;
}
function apiKeyLastTest(pr) {
  if (!pr.last_test) return esc(t("apikey_never_tested"));
  const when = String(pr.last_test.at || "").slice(0, 16).replace("T", " ");
  return `${esc(when)} · ${esc(t(pr.last_test.ok ? "apikey_last_test_ok" : "apikey_last_test_fail"))}`;
}
function apiKeySummaryHtml(summary) {
  if (!summary) return "";
  return `<div class="apikey-summary" role="status">
    <span class="badge found">${esc(t("apikey_summary_free", summary.free))}</span>
    <span class="badge">${esc(t("apikey_summary_bonus", summary.bonus))}</span>
    <span class="badge possible">${esc(t("apikey_summary_paid", summary.paid))}</span>
  </div>`;
}
function apiKeyPlanShort(pr) {
  const full = String(lang === "en" ? (pr.limits_en || "") : (pr.limits_el || ""));
  const first = full.split(/(?<=[.!])\s|·/)[0].trim();
  return first.length > 110 ? first.slice(0, 107).trimEnd() + "…" : first;
}
function apiKeyUsageShort(pr) {
  const u = pr.usage;
  if (!u) return "";
  const h = u.headline;
  if (!h) return `<div class="apikey-usage-short muted">${esc(t("usage_unknown", { today: u.calls_today, month: u.calls_month }))}</div>`;
  const pct = Math.max(0, Math.min(100, h.percent_remaining));
  const label = t(h.kind === "official" ? "apikey_remaining_official_short" : "apikey_remaining_short",
    { remaining: h.remaining, limit: h.limit, period: t("usage_period_" + h.period) });
  const warn = u.exhausted ? t("usage_exhausted") : u.low ? t("usage_low")
    : u.rate_limited_today ? t("usage_429", { count: u.rate_limited_today }) : "";
  return `<div class="apikey-usage-short">
    <div class="capbar usagebar ${u.low || u.exhausted ? "usage-low" : ""}" role="progressbar"
         aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100" aria-label="${esc(label)}">
      <div class="capbar-fill" style="width:${pct}%"></div></div>
    <span>${esc(label)}</span>${warn ? `<span class="usage-warn">${esc(warn)}</span>` : ""}
  </div>`;
}
function apiKeyOverviewHtml(overview, editable, scope) {
  if (!overview || !overview.providers) return "";
  const cards = overview.providers.map((pr) => `
    <article class="apikey-card apikey-state-${esc(pr.state)}" data-apikey-row="${esc(pr.id)}"
         data-apikey-configured="${pr.configured ? "1" : "0"}"
         data-apikey-name="${esc((pr.name + " " + pr.id).toLowerCase())}">
      <div class="apikey-card-head">
        <div class="apikey-site"><b>${esc(pr.name)}</b>
          <span class="badge">${esc(t("apikey_cat_" + pr.category))}</span></div>
        ${apiKeyStateBadge(pr)}
      </div>
      <p class="apikey-plan-short muted">${esc(apiKeyPlanShort(pr))}</p>
      <div class="apikey-meta"><span class="badge ${pr.effective_source ? "found" : "unknown"}">${esc(pr.effective_source ? t("apikey_effective", { scope: t("apikey_scope_" + pr.effective_source) }) : t("apikey_not_configured"))}</span>
      ${scope === "personal" ? `<span class="muted">${esc(t("apikey_central_fallback", { state: pr.central_configured ? (pr.central_masked || t("apikey_configured")) : t("apikey_not_configured") }))}</span>` : ""}</div>
      ${apiKeyUsageShort(pr)}
      <div class="apikey-meta muted">${esc(t("apikey_last_test"))}: ${apiKeyLastTest(pr)}
        · <a href="${esc(safeHref(pr.signup_url))}" target="_blank" rel="noopener noreferrer">${esc(t("apikey_get"))}</a></div>
      ${editable ? `
      <div class="apikey-actions">
        ${pr.id === "abstractapi" && pr.products ? `<label class="apikey-product">${esc(t("apikey_product"))}
          <select data-apikey-product="${esc(pr.id)}">${pr.products.map((x) => `<option value="${esc(x.id)}" ${x.id === pr.product ? "selected" : ""}>${esc(x.name)} — ${esc(x.endpoint)}</option>`).join("")}</select></label>
          <div class="muted">${esc(t("apikey_product_note"))}</div>` : ""}
        <input type="password" autocomplete="off" data-apikey="${esc(pr.id)}"
               placeholder="${esc(t("apikey_placeholder"))}" aria-label="${esc(pr.name)} API key">
        <div class="apikey-btns">
          <button class="primary" data-apikey-save="${esc(pr.id)}">${esc(t("apikey_save"))}</button>
          <button data-apikey-test="${esc(pr.id)}">${esc(t("apikey_test"))}</button>
          <button data-apikey-delete="${esc(pr.id)}" ${(scope === "personal" ? !pr.personal_configured : !pr.central_configured) ? "disabled" : ""}>${esc(t("apikey_delete"))}</button>
        </div>
        <div class="muted apikey-msg" data-apikey-msg="${esc(pr.id)}"></div>
      </div>` : ""}
      <details class="apikey-details">
        <summary>${esc(t("apikey_details"))}</summary>
        ${tierLine(pr)}
        ${usageHtml(pr.usage, editable && scope === "central")}
        ${scope === "personal" && pr.personal_configured ? `<button data-myusage-reset="${esc(pr.id)}">${esc(t("usage_reset_counter"))}</button>` : ""}
        ${pr.personal_users && pr.personal_users.length ? `<div class="muted"><b>${esc(t("apikey_personal_users"))}</b><ul>${pr.personal_users.map((u) => `<li>${esc(u.username)} · ${esc(t("apikey_configured"))} · ${esc(t("usage_calls", { today: u.usage.calls_today, month: u.usage.calls_month, total: u.usage.calls_total }))}${u.last_test ? " · " + esc(String(u.last_test.at || "").slice(0, 16).replace("T", " ")) : ""}</li>`).join("")}</ul></div>` : ""}
      </details>
    </article>`).join("");
  return `<section class="apikey-overview">
    <h3>${esc(t("apikey_overview_title"))}</h3>
    <p class="muted">${esc(t("apikey_overview_intro"))}</p>
    ${apiKeySummaryHtml(overview.summary)}
    <div class="row apikey-filters" role="group" aria-label="${esc(t("apikey_overview_title"))}">
      <button type="button" class="primary" data-apikey-filter="all">${esc(t("apikey_filter_all"))}</button>
      <button type="button" data-apikey-filter="with">${esc(t("apikey_filter_with"))}</button>
      <button type="button" data-apikey-filter="without">${esc(t("apikey_filter_without"))}</button>
      <input type="search" data-apikey-search placeholder="${esc(t("apikey_search_ph"))}" aria-label="${esc(t("apikey_search_ph"))}">
    </div>
    <div class="apikey-grid">
      ${cards}
      <p class="muted hidden" data-apikey-nomatch>${esc(t("apikey_no_match"))}</p>
    </div>
  </section>`;
}
function bindApiKeyOverview(root) {
  if (!root) return;
  let filter = "all";
  const apply = () => {
    const q = (root.querySelector("[data-apikey-search]")?.value || "").trim().toLowerCase();
    let visible = 0;
    root.querySelectorAll("[data-apikey-row]").forEach((row) => {
      const has = row.dataset.apikeyConfigured === "1";
      const show = (filter === "all" || (filter === "with") === has) &&
        (!q || row.dataset.apikeyName.includes(q));
      row.classList.toggle("hidden", !show);
      if (show) visible += 1;
    });
    root.querySelector("[data-apikey-nomatch]")?.classList.toggle("hidden", visible > 0);
  };
  root.querySelectorAll("[data-apikey-filter]").forEach((btn) => {
    btn.onclick = () => {
      filter = btn.dataset.apikeyFilter;
      root.querySelectorAll("[data-apikey-filter]").forEach((b) =>
        b.classList.toggle("primary", b === btn));
      apply();
    };
  });
  const search = root.querySelector("[data-apikey-search]");
  if (search) search.oninput = apply;
}

async function loadApiKeys(backend, scope) {
  scope = scope || "central";
  const root = $(scope === "personal" ? "myapikeybox" : "apikeybox");
  const base = scope === "personal" ? "/api/my-api-keys" : "/api/settings/api-keys";
  const data = await api(base);
  root.innerHTML = `
    <h3>${esc(t(scope === "personal" ? "my_apikeys_title" : "apikeys_title"))}</h3>
    ${scope === "personal" ? `<p class="muted">${esc(t("my_apikeys_intro"))}</p>` : ""}
    <p class="muted">${esc(t("encryption_backend"))}: ${esc(backend || data.encryption_backend)}</p>
    ${apiKeyOverviewHtml(data, true, scope)}`;
  bindApiKeyOverview(root);
  if (scope === "central") bindUsageAdmin(root);
  root.querySelectorAll("[data-myusage-reset]").forEach((btn) => {
    btn.onclick = async () => {
      try { await api(`/api/my-api-usage/${btn.dataset.myusageReset}/reset`, { method: "POST" }); loadSettings(); }
      catch (e) { alert(e.message); }
    };
  });
  const msg = (id, text) => {
    const el = root.querySelector(`[data-apikey-msg="${id}"]`);
    if (el) el.textContent = text;
  };
  const input = (id) => root.querySelector(`[data-apikey="${id}"]`);
  root.querySelectorAll("[data-apikey-save]").forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.dataset.apikeySave;
      try {
        const productEl = root.querySelector(`[data-apikey-product="${id}"]`);
        await api(`${base}/${id}`, { method: "PUT",
          body: JSON.stringify({ key: input(id).value,
            product: productEl ? productEl.value : "" }) });
        input(id).value = "";
        $("settingsmsg").textContent = t("apikey_saved");
        loadSettings();
      } catch (e) { msg(id, e.message); }
    };
  });
  root.querySelectorAll("[data-apikey-test]").forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.dataset.apikeyTest;
      try {
        const r = await api(`${base}/${id}/test`, {
          method: "POST", body: JSON.stringify({ key: input(id).value }) });
        if (r.product) {
          const productEl = root.querySelector(`[data-apikey-product="${id}"]`);
          if (productEl) productEl.value = r.product;
        }
        msg(id, r.message);
        if (r.saved || !input(id).value) loadSettings();
      } catch (e) { msg(id, e.message); }
    };
  });
  root.querySelectorAll("[data-apikey-delete]").forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.dataset.apikeyDelete;
      try {
        await api(`${base}/${id}`, { method: "DELETE" });
        $("settingsmsg").textContent = t("apikey_deleted");
        loadSettings();
      } catch (e) { msg(id, e.message); }
    };
  });
}

/* ----------------------------------------------------------------- cases */
let caseListRequest = 0;
async function loadCases() {
  const request = ++caseListRequest;
  const cp = new URLSearchParams();
  if ($("case_filter_priority") && $("case_filter_priority").value) cp.set("priority", $("case_filter_priority").value);
  if ($("case_filter_status") && $("case_filter_status").value) cp.set("status", $("case_filter_status").value);
  if ($("case_filter_tag") && $("case_filter_tag").value.trim()) cp.set("tag", $("case_filter_tag").value.trim());
  if ($("case_filter_mine") && $("case_filter_mine").checked) cp.set("mine", "true");
  const cases = await api("/api/cases" + (cp.toString() ? `?${cp}` : ""));
  if (request !== caseListRequest) return;
  casesCache = cases;
  renderCaseList(cases);
  updateActiveCaseLabel();
  renderCaseSelect(cases);
  loadChecklist();
}

function renderCaseList(cases) {
  if ($("cases-count")) $("cases-count").textContent = cases.length || "";
  $("caselist").innerHTML =
    `<div class="caseitem ${activeCaseId === null ? "active" : ""}" data-case="">
       <b>${esc(t("no_case"))}</b><div class="meta">${esc(t("general_investigations"))}</div></div>` +
    cases.map((c) => `
      <div class="caseitem ${activeCaseId === c.id ? "active" : ""}" data-case="${c.id}">
        <b>${esc(c.title)}</b> ${c.is_demo ? `<span class="badge possible">${esc(t("demo_badge"))}</span>` : ""} <span class="badge">${esc(caseStatusLabel(c.status))}</span> ${tagChips(c.tags)}
        ${c.priority && c.priority !== "κανονική" ? `<span class="badge possible">${esc(priorityLabel(c.priority))}</span>` : ""}
        <div class="meta">${esc(c.reference || "")} · ${esc(t("case_investigations_count", { count: c.investigation_count }))} · ${esc(userDisplayName(c.created_by))}${c.assignee ? ` · 👤 ${esc(userDisplayName(c.assignee))}` : ""}${c.checklist_progress && c.checklist_progress.total ? ` · ☑ ${c.checklist_progress.percent}%` : ""}</div>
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
      $("case_priority").value = c.priority || "κανονική";
      $("case_inv_name").value = c.investigator_name || "";
      $("case_inv_unit").value = c.investigator_unit || "";
      $("case_exec").value = c.executive_summary || "";
      $("caseform").classList.remove("hidden");
    };
  });
}

function renderCaseSelect(cases) {
  const sel = $("case_select");
  if (!sel) return;
  sel.innerHTML = `<option value="">${esc(t("no_case"))}</option>` +
    (cases || []).map((c) => `<option value="${c.id}">${esc(c.title)}</option>`).join("");
  sel.value = activeCaseId === null ? "" : String(activeCaseId);
}

function priorityLabel(p) {
  return { "χαμηλή": t("prio_low"), "κανονική": t("prio_normal"), "υψηλή": t("prio_high") }[p] || p;
}

// --- Cases ---
async function loadChecklist() {
  const box = $("checklistbox");
  if (!box) return;
  // The dossier tab shows a copy; both must follow every reload.
  const show = (html) => {
    box.innerHTML = html;
    const copy = $("dossier-checklist");
    if (copy) copy.innerHTML = html;
  };
  if (activeCaseId === null) { show(""); return; }
  try {
    const r = await api(`/api/cases/${activeCaseId}/checklist?lang=${lang}`);
    show(`<h3>${esc(t("checklist_title"))}</h3>` + r.items.map((i) =>
      `<div class="checklist-item">${i.done ? "✅" : "⬜"} ${esc(i.label)}</div>`).join(""));
  } catch { show(""); }
}

function updateActiveCaseLabel() {
  if (isDemoUser()) { $("activecase").textContent = t("demo_no_case"); return; }
  if (activeCaseId === null) {
    $("activecase").textContent = t("no_case_active");
  } else {
    const c = casesCache.find((x) => x.id === activeCaseId);
    if (c) $("activecase").textContent = t("active_case", { title: c.title })
      + (c.reference ? " · " + c.reference : "");
  }
}

// Reloads every panel that depends on the selected case.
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
    priority: $("case_priority").value,
    investigator_name: $("case_inv_name").value,
    investigator_unit: $("case_inv_unit").value,
    executive_summary: $("case_exec").value,
    template_id: editingCaseId ? "" : ($("case_template") ? $("case_template").value : ""),
    lang,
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

function renderCaseExportProtection() {
  const box = $("case_export_protection"); if (!box) return;
  const selected = selectedExportProtection(box, "case-export-protection");
  box.innerHTML = exportProtectionSelectorHtml(
    "case-export-protection", selected, "case");
}
function caseExportProtection() {
  return selectedExportProtection(document, "case-export-protection");
}
function setExportProtection(root, name, value) {
  if (value === "partial" && selectedExportProtection(root, name) === "strict") return "strict";
  const protection = normalizeProtection(value);
  if (!root || !root.querySelectorAll) return protection;
  root.querySelectorAll(`input[type="radio"][name="${name}"]`).forEach((input) => {
    input.checked = input.value === protection;
    const label = input.closest(".export-protection-option");
    if (label) label.classList.toggle("selected", input.checked);
  });
  return protection;
}
renderCaseExportProtection();
document.querySelectorAll("[data-report]").forEach((btn) => {
  btn.onclick = () => {
    if (isDemoUser()) { showToast(t("demo_locked_action")); return; }
    if (activeCaseId === null) { alert(t("select_case_first")); return; }
    window.open(`/api/cases/${activeCaseId}/report?format=${btn.dataset.report}&lang=${lang}&${protectionQuery(caseExportProtection())}`, "_blank");
  };
});
async function downloadCaseZip(button, protection) {
  const id = activeCaseId;
  const status = document.createElement("p");
  status.setAttribute("role", "status");
  status.textContent = t("preparing_export");
  button.after(status);
  button.disabled = true;
  try {
    const res = await fetch(`/api/cases/${id}/export.zip?lang=${lang}&${protectionQuery(protection)}`);
    if (!res.ok) {
      let detail = await res.text();
      try { detail = JSON.parse(detail); } catch { /* Plain server error. */ }
      throw new Error(normalizeApiError(typeof detail === "string" ? {detail} : detail, res.status));
    }
    const url = URL.createObjectURL(await res.blob());
    const link = document.createElement("a");
    link.href = url;
    link.download = `case-${id}-export${protection === "standard" ? "" : "-" + protection}.zip`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  } catch (error) {
    alert(error.message);
  } finally {
    button.disabled = false;
    status.remove();
  }
}

$("exportzip").onclick = () => {
  if (isDemoUser()) { showToast(t("demo_locked_action")); return; }
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  downloadCaseZip($("exportzip"), caseExportProtection());
};
$("dossierredacted").onclick = () => {
  if (isDemoUser()) { showToast(t("demo_locked_action")); return; }
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  const protection = setExportProtection(document, "case-export-protection", "partial");
  window.open(`/api/cases/${activeCaseId}/report?format=dossier&lang=${lang}&${protectionQuery(protection)}`, "_blank");
};
$("exportzipredacted").onclick = () => {
  if (isDemoUser()) { showToast(t("demo_locked_action")); return; }
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  const protection = setExportProtection(document, "case-export-protection", "partial");
  downloadCaseZip($("exportzipredacted"), protection);
};
$("integritybtn").onclick = async () => {
  if (isDemoUser()) { showToast(t("demo_locked_action")); return; }
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  $("exportmsg").textContent = t("integrity_running");
  try {
    const r = await api(`/api/cases/${activeCaseId}/integrity?lang=${lang}`, { method: "POST" });
    $("exportmsg").innerHTML = `<span class="badge ${r.ok ? "found" : "unknown"}">${esc(r.summary)}</span>`;
    loadChecklist();
  } catch (e) { $("exportmsg").textContent = e.message; }
};
let deepRunCase = null;
let deepStopping = false;
// Polls a background pivot run; a few failed polls in a row end the wait.
async function waitForPivotRun(caseId) {
  let failures = 0;
  for (;;) {
    await new Promise((resolve) => setTimeout(resolve, 2000));
    let status;
    try {
      status = await api(`/api/cases/${caseId}/deep-pivot/status`);
    } catch (e) {
      if (++failures >= 5) throw e;
      continue;
    }
    failures = 0;
    if (status.running) {
      $("exportmsg").textContent = deepStopping
        ? t("deep_cancelling") : t("deep_progress", { done: status.done });
    } else if (status.outcome) {
      return status.outcome;
    } else {
      throw new Error(status.error || t("deep_lost"));
    }
  }
}
$("deepcancelbtn").onclick = async () => {
  if (deepRunCase === null) return;
  deepStopping = true;
  $("exportmsg").textContent = t("deep_cancelling");
  try {
    await api(`/api/cases/${deepRunCase}/deep-pivot/cancel`, { method: "POST" });
  } catch (e) { $("exportmsg").textContent = e.message; }
};
function resetPivotControls() {
  deepRunCase = null;
  $("deepcancelbtn").classList.add("hidden");
  $("deeppivotbtn").disabled = false;
}
$("deeppivotbtn").onclick = async () => {
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  const profile = scanProfile("deep_profile");
  const budget = {
    max_depth: Number($("deep_depth").value),
    max_runs: Number($("deep_runs").value),
    max_seconds: Number($("deep_minutes").value) * 60,
  };
  try {
    const plan = await api(`/api/cases/${activeCaseId}/deep-pivot`, {
      method: "POST",
    body: JSON.stringify({ confirm_count: -1, lang, profile }) });
    if (!plan.pending_count) { $("exportmsg").textContent = t("no_pivots"); return; }
    const first = plan.pivots.slice(0, 5)
      .map((p, i) => `${i + 1}. ${p.type}: ${p.value} (${p.why})`).join("\n");
    const question = t("deep_pivot_confirm", { count: plan.pending_count }) + "\n" +
      t("deep_budget", { depth: budget.max_depth, runs: budget.max_runs,
                         minutes: budget.max_seconds / 60 });
    if (!confirm(`${question}\n\n${first}`)) return;
    $("exportmsg").textContent = t("run_in_progress");
    deepRunCase = activeCaseId;
    deepStopping = false;
    $("deepcancelbtn").classList.remove("hidden");
    $("deeppivotbtn").disabled = true;
    const started = await api(`/api/cases/${activeCaseId}/deep-pivot`, {
      method: "POST",
    body: JSON.stringify({ confirm_count: plan.pending_count, lang, profile,
                           background: true, ...budget }) });
    // The list changed between the question and the answer: nothing ran.
    if (!started.started) {
      $("exportmsg").textContent = t("deep_changed");
      return;
    }
    const r = await waitForPivotRun(deepRunCase);
    // Release the buttons now; refreshing a large case below takes a while.
    resetPivotControls();
    // Before the status line: it states how many leads are left, and the
    // "Next items" count must already agree with it.
    await loadPivots();
    const used = (r.results || []).reduce((n, x) => n + (x.modules_used || []).length, 0);
    const skipped = (r.results || []).reduce((n, x) => n + (x.modules_skipped || []).length, 0);
    $("exportmsg").textContent =
      t("deep_modules", { profile: r.profile || profile, done: r.done, failed: r.failed })
      + " · " + t("bulk_modules", { used, skipped })
      + " · " + t(`deep_stop_${r.stop_reason}`, { left: r.pending_count });
    await loadInvestigations(); loadGraph(); loadTimeline(); loadCases(); loadEvidence();
    loadSummary();
  } catch (e) {
    $("exportmsg").textContent = e.message;
    loadInvestigations(); loadPivots();
  } finally {
    resetPivotControls();
  }
};
$("case_select").onchange = () => {
  activeCaseId = $("case_select").value ? Number($("case_select").value) : null;
  refreshCaseViews();
};
$("quickcasebtn").onclick = async () => {
  if (isDemoUser()) { showToast(t("demo_locked_action")); return; }
  const title = prompt(t("quick_case_prompt"));
  if (!title || !title.trim()) return;
  try {
    const created = await api("/api/cases", { method: "POST",
      body: JSON.stringify({ title: title.trim() }) });
    activeCaseId = created.id;
    await refreshCaseViews();
  } catch (e) { alert(e.message); }
};

/* ------------------------------------------------------------ investigate */
document.querySelectorAll("[data-example]").forEach((btn) => {
  btn.onclick = () => {
    /* The company and plate samples follow the UI language; every other
       sample is a fixed, language-neutral value. */
    $("target").value = btn.dataset.exampleKey ? t(btn.dataset.exampleKey + "_value") : btn.dataset.example;
    explicitType = ""; $("type").value = "";
    $("target").dispatchEvent(new Event("input")); };
});
$("main-search").addEventListener("submit", (event) => {
  event.preventDefault();
  $("run").click();
});

// Guesses the target type while typing, as a preview of the server's
// detect_type().
function detectTypeJS(raw) {
  const v = (raw || "").trim();
  if (!v) return "";
  if (/^(https?:\/\/)?([a-z0-9-]+\.)*([a-z2-7]{56}|[a-z2-7]{16})\.onion(\/|$|:)/i.test(v)) return "onion";
  if (/^https?:\/\//i.test(v)) return "url";
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return "email";
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v) || /^[0-9a-f]*:[0-9a-f:]+$/i.test(v)) return "ip";
  const wv = v.replace(/\s+/g, "").replace(/^(bitcoin|ethereum|litecoin|dogecoin|tron|solana|ripple):/i, "").split("?")[0];
  if (/^(0x[0-9a-f]{40}|bc1[0-9a-z]{11,71}|ltc1[0-9a-z]{11,71}|[13LMDT][a-km-zA-HJ-NP-Z1-9]{25,34}|r[1-9A-HJ-NP-Za-km-z]{24,34})$/i.test(wv)) return "wallet";
  const compact = v.replace(/[\s-]/g, "");
  if (/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$|^[0-9a-f]{128}$/i.test(compact)) return "hash";
  if (/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/i.test(compact)) return "iban";
  if (/^(EL|GR)\d{9}$/i.test(compact)) return "taxid";
  if (/^[A-Z]{2}[0-9A-Z]{8,14}$/.test(compact) && /\d/.test(compact)) return "taxid";
  if (/^\d{9}$/.test(compact)) return "taxid";
  const greekPlate = "ΑΒΓΔΕΖΗΘΙΚΛΜΝΞΟΠΡΣΤΥΦΧΨΩαβγδεζηθικλμνξοπρστυφχψω";
  const latin = v.replace(/[\s-.]/g, "").replace(/[Α-Ωα-ω]/g,
    (c) => "ABGDEZHQIKLMNJOPPPSTYFXCWABGDEZHQIKLMNJOPPPSTYFXCW"[greekPlate.indexOf(c)] || c).toUpperCase();
  if (/^[A-Z]{2}:[A-Z0-9]{4,10}$/.test(latin)) return "plate";
  if (/^[A-Z]{3}\d{4}$/.test(latin)) return "plate";
  if (/^[A-HJ-NPR-Z0-9]{17}$/.test(latin) && /[A-Z]/.test(latin)) return "vin";
  if (/^[A-Z]{2}\d{2}[A-Z]{3}$/.test(latin)) return "plate";
  if (/^\d{4}[BCDFGHJKLMNPRSTVWXYZ]{3}$/.test(latin)) return "plate";
  if (/^(\d{2}[A-Z]{3}\d|[A-Z]{2}\d{3}[A-Z]|\d[A-Z]{3}\d{2})$/.test(latin)) return "plate";
  if (/^\+?[\d\s().-]{7,}$/.test(v) && (v.replace(/\D/g, "").length >= 10)) return "phone";
  if (/^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$/i.test(v)) return "domain";
  if (/\|/.test(v)) return "person";
  if (/\s/.test(v)) return COMPANY_WORD.test(v) ? "company" : "person";
  // v2.25.1: bare name/surname = person, never username error. Greek any
  // case; Latin Titlecase/ALL-CAPS/accented/apostrophe/hyphen-capitalised.
  // Lowercase Latin without spaces stays username (card forces it).
  if (/^[\p{L}\p{M}]+(?:[-'\u2019][\p{L}\p{M}]+)*$/u.test(v) &&
      [...v].some((c) => c.codePointAt(0) > 127 && /\p{L}/u.test(c))) return "person";
  if (/^[\p{L}\p{M}]+(?:[-'\u2019][\p{L}\p{M}]+)*$/u.test(v)) {
    const letters = v.replace(/[^\p{L}]/gu, "");
    const accented = /[^\x00-\x7f]/.test(letters);
    const capitalised = /^\p{Lu}/u.test(v) &&
      (v.slice(1) === v.slice(1).toLowerCase() || v === v.toUpperCase() ||
       /[-'\u2019]/.test(v));
    if (letters.length >= 2 && (accented || capitalised)) return "person";
  }
  return "username";
}
// Legal forms. Unicode lookarounds, because \b does not work with Greek.
const COMPANY_WORD = /(?<![\p{L}])(ΑΕ|Α\.Ε\.|ΟΕ|ΕΕ|ΙΚΕ|ΕΠΕ|ΕΤΑΙΡΕΙΑ|LTD|LIMITED|LLC|PLC|INC|CORP|GMBH|AG|AKTIENGESELLSCHAFT|SARL|S\.A\.|SPA|BV|NV|GROUP|HOLDINGS?)(?![\p{L}])/iu;
function typeLabel(type) {
  return { taxid: t("type_taxid"), company: t("type_company"), hash: t("type_hash"),
           phone: t("type_phone"), plate: t("type_plate"), person: t("type_person"), onion: t("type_onion"), darkweb: t("type_darkweb"),
           ip: "IP", iban: "IBAN", wallet: t("type_wallet"), domain: t("type_domain"),
           email: t("type_email"), username: t("type_username"),
           url: "URL", file: t("file_title"), image: t("image_title") }[type]
           || String(type || "").toUpperCase();
}
function lockedShownType(explicit, suggested) {
  // Paired cards: Domain/IP, Crypto/IBAN, Name/Company/ΑΦΜ, Dark Web
  // selector. The lock chip must name the real resolved type.
  const pairs = {
    domain: ["domain", "ip"], ip: ["domain", "ip"],
    wallet: ["wallet", "iban"], iban: ["wallet", "iban"],
    person: ["person", "company", "taxid"],
    company: ["company", "taxid"],
    onion: ["onion", "email", "username", "domain", "ip", "phone",
            "wallet", "iban", "person", "company"],
    darkweb: ["darkweb"],
  };
  if (explicit && suggested && (pairs[explicit] || []).includes(suggested))
    return suggested;
  return explicit || suggested;
}
/* v2.29.0: investigator choice locks the type; autodetect is only a
   suggestion badge and never blocks. Ambiguous bare Latin word gets
   Name/Username chips instead of an error. Greek name => person. */
let explicitType = "";
let draftSavedAt = null;
function isAmbiguousNameUsername(v) {
  return /^[a-z]{2,64}$/.test((v || "").trim());
}
// A type chosen by the investigator overrides autodetection.
function setExplicitType(type) {
  explicitType = type || "";
  $("type").value = explicitType;
  $("target").dispatchEvent(new Event("input"));
}
function shouldOfferPersonType(value, suggested) {
  return suggested === "person" &&
    /^[\p{L}\p{M}'’\-]+(?:\s+[\p{L}\p{M}'’\-]+)+$/u.test(value);
}
function updateTypeBadge() {
  const badge = $("detectedtype");
  const value = $("target").value.trim();
  const suggested = detectTypeJS(value);
  const shown = lockedShownType(explicitType, suggested);
  if (!shown) { badge.classList.add("hidden"); badge.innerHTML = "";
    $("plate_country").classList.add("hidden"); return; }
  badge.className = "badge possible type-badge";
  let html = esc(t(explicitType ? "chosen_type" : "detected_type",
    { type: typeLabel(shown) }));
  const greekName = [...value].some((c) => c.codePointAt(0) > 127) &&
    suggested === "person";
  if (explicitType === "username" && greekName) {
    html += ` <button type="button" class="type-chip" data-choose-type="person">${esc(t("type_mismatch_name"))}</button>`;
  } else if (!explicitType && isAmbiguousNameUsername(value)) {
    html += ` <span>${esc(t("ambiguous_type"))}</span>` +
      ` <button type="button" class="type-chip" data-choose-type="person">${esc(t("type_person"))}</button>` +
      ` <button type="button" class="type-chip" data-choose-type="username">Username</button>`;
  } else if (!explicitType && shouldOfferPersonType(value, suggested)) {
    html += ` <button type="button" class="type-chip" data-choose-type="person">${esc(t("type_person"))}</button>`;
  }
  badge.innerHTML = html;
  badge.querySelectorAll("[data-choose-type]").forEach((b) => {
    b.onclick = () => {
      const card = b.dataset.chooseType === "person" ? "person" : "username";
      if (typeof selectSearchCard === "function") selectSearchCard(card, false);
      else setExplicitType(b.dataset.chooseType);
    };
  });
  $("plate_country").classList.toggle("hidden", shown !== "plate");
  badge.dataset.shownType = shown;
}
$("target").addEventListener("input", updateTypeBadge);
$("type").addEventListener("change", () => {
  explicitType = $("type").value || "";
  updateTypeBadge();
});


/* ---- v2.23.0 dedicated Social Media section (46 platforms) ---- */
const SOCIAL_PLATFORMS = {
  confirmed: ["GitHub","GitLab","Codeberg","Dev.to","Hacker News","Keybase","Mastodon (mastodon.social)","Tumblr","WordPress.com","Docker Hub","Patreon","Chess.com","Roblox"],
  manual: ["Bluesky","Reddit","X (Twitter)","Instagram","TikTok","YouTube","Telegram","Twitch","Pinterest","Medium","Steam","Spotify","SoundCloud","Flickr","Gravatar","About.me","Facebook","LinkedIn","Snapchat","Threads","VK","OK.ru","Discord","Strava","Untappd","Linktree","Beacons","OnlyFans","Fansly","Bitbucket","npm","PyPI","Behance"],
};
// --- Social Media section ---
function socialConfigSnapshot() {
  return { auto: [...SOCIAL_PLATFORMS.confirmed],
    manual: [...SOCIAL_PLATFORMS.manual],
    total: SOCIAL_PLATFORMS.confirmed.length + SOCIAL_PLATFORMS.manual.length };
}
function socialConfigHtml(phase = "before", inv = null) {
  const cfg = socialConfigSnapshot();
  const profile = scanProfile();
  const available = profile === "passive" || me?.social_enabled === false ? 0
    : me?.social_enabled === true ? cfg.auto.length : "?";
  const reason = profile === "passive" ? t("profile_passive")
    : me?.social_enabled === false ? t("module_disabled") : t("profile_" + profile);
  let after = "";
  if (phase === "after" && inv) {
    const counts = platformCounts(displayResult(inv), cfg.auto);
    after = `<p><b>${esc(t("social_after_summary", {
      ...counts, manual: cfg.manual.length }))}</b></p><p>${lang === "el" ? "Χωρίς καταγεγραμμένο έλεγχο" : "No recorded check"}: ${cfg.auto.length - counts.checked}</p>`;
  }
  return `<section class="social-config-transparency" data-social-config="${phase}">
    <h3>${esc(t(phase === "after" ? "social_config_after" : "social_config_before"))}</h3>
    <p><b>${esc(t("social_config_summary", {
      auto: cfg.auto.length, manual: cfg.manual.length, total: cfg.total }))}</b></p>
    ${after}
    ${phase === "before" ? `<p>${esc(reason)} · ${lang === "el" ? "Διαθέσιμοι αυτόματοι έλεγχοι" : "Available automatic checks"}: ${available}</p>` : ""}
    <p class="muted">${esc(t("social_config_manual_note"))}</p>
    <p class="muted">${esc(t("social_config_no_credentials"))}</p>
    <details><summary>${esc(t("social_cat_confirmed"))} (${cfg.auto.length})</summary>
      <div class="social-platform-grid">${cfg.auto.map((name) =>
        `<span class="social-platform">${esc(name)}</span>`).join("")}</div></details>
    <details><summary>${esc(t("social_cat_manual"))} (${cfg.manual.length}) · ${esc(t("social_manual_not_checked"))}</summary>
      <div class="social-platform-grid">${cfg.manual.map((name) =>
        `<span class="social-platform">${esc(name)}</span>`).join("")}</div></details>
  </section>`;
}
function renderSocialPlatforms() {
  const before = $("social_config_before");
  if (before) before.innerHTML = socialConfigHtml("before");
  const box = $("social_platforms"); if (!box) return;
  const group = (cat) => `<section class="social-group social-${cat}">
    <h3>${esc(t(`social_cat_${cat}`))} (${SOCIAL_PLATFORMS[cat].length})</h3>
    <p class="muted"><b>${esc(t("social_platform_guide"))}:</b> ${esc(t(`social_cat_${cat}_note`))}</p>
    <div class="social-platform-grid">${SOCIAL_PLATFORMS[cat].map((name) =>
      `<span class="social-platform">${esc(name)}</span>`).join("")}</div></section>`;
  box.innerHTML = ["confirmed", "manual"].map(group).join("");
}
async function runSocialSearch() {
  const username = ($("social_username").value || "").trim().replace(/^@/, "");
  if (!username) {
    invalidateRun("navigation"); clearToasts(); clearAllStaleResults();
    if ($("social_error")) $("social_error").textContent = t("social_need_username");
    showToast(t("social_need_username")); $("social_username").focus(); return;
  }
  clearToasts(); clearAllStaleResults();
  const ctx = beginRun("social");
  try {
    selectSearchCard("username", false, { keepResult: true });
    $("target").value = username;
    explicitType = "username"; $("type").value = "username";
    $("target").dispatchEvent(new Event("input"));
    await runInvestigation(false, ctx);
  } finally {
    settleRunButtons(ctx);
  }
}
if ($("social_run")) $("social_run").onclick = runSocialSearch;
if ($("social_username")) $("social_username").addEventListener("keydown", (e) => {
  if (e.key === "Enter") runSocialSearch();
});
renderSocialPlatforms();

/* ---- v2.22.0 search-type cards: guidance per kind, paste-anything stays ---- */
const SEARCH_CARDS = [
  { id: "all", type: "", example: "" },
  { id: "phone", type: "phone", example: "+1 202-555-0123" },
  { id: "email", type: "email", example: "demo@example.com" },
  { id: "username", type: "username", example: "demo-investigator" },
  { id: "domain", type: "domain", example: "example.com" },
  { id: "person", type: "person", example: "Demo Person", example2: "EL000000000", example2LabelKey: "example_taxid_label" },
  { id: "vehicle", type: "plate", exampleKey: "example_plate_value" },
  { id: "crypto", type: "wallet", example: "1111111111111111111114oLvT2", exampleLabel: "DEMO BTC burn/inert", example2: "GR1601101250000000012300695", example2Label: "DEMO IBAN" },
  { id: "file", type: "", example: "" },
  { id: "darkweb", type: "darkweb", example: "demo@example.com" },
];
let activeSearchCard = "all";
// --- Search-type cards on the home page ---
function renderSearchCards() {
  const box = $("search-cards"); if (!box) return;
  box.innerHTML = SEARCH_CARDS.map((c) =>
    `<button type="button" role="tab" data-search-card="${c.id}"
      class="search-card-btn${c.id === activeSearchCard ? " active" : ""}"
      aria-selected="${c.id === activeSearchCard}">${esc(c.id === "all" ? t("card_all") : t(`card_${c.id}_title`))}</button>`).join("");
  box.querySelectorAll("[data-search-card]").forEach((btn) => {
    btn.onclick = () => selectSearchCard(btn.dataset.searchCard, true);
  });
  const detail = $("search-card-detail"); if (!detail) return;
  const c = SEARCH_CARDS.find((x) => x.id === activeSearchCard);
  const example = c && (c.exampleKey ? t(c.exampleKey) : c.example);
  if ($("target")) $("target").placeholder =
    (!c || c.id === "all") ? t("target_placeholder") : t(`card_${c.id}_ph`);
  if (!c || c.id === "all") { detail.innerHTML = ""; return; }
  const row = (label, key) => `<div class="search-card-row"><b>${esc(t(label))}:</b> ${esc(t(key))}</div>`;
  detail.innerHTML = `<div class="search-card-detail${c.id === "darkweb" ? " darkweb-card" : ""}">
    <h3>${esc(t(`card_${c.id}_title`))}</h3>
    ${row("card_what", `card_${c.id}_what`)}${row("card_find", `card_${c.id}_find`)}
    ${row("card_sources", `card_${c.id}_sources`)}${row("card_limits", `card_${c.id}_limits`)}
    ${row("card_next", `card_${c.id}_next`)}
    <div class="row search-card-actions">
      ${example ? `<button type="button" data-card-example="${esc(example)}">${esc(c.exampleLabel || t("card_example"))}</button>` : ""}
      ${c.example2 ? `<button type="button" data-card-example="${esc(c.example2)}">${esc(c.example2LabelKey ? t(c.example2LabelKey) : (c.example2Label || t("card_example")))}</button>` : ""}
      ${c.id === "file" ? `<button type="button" class="primary" data-card-file>${esc(t("card_file_open"))}</button><button type="button" data-card-demo-file>DEMO osint-demo.txt</button><button type="button" data-card-demo-photo>${esc(t("rphoto_sample"))}</button>` : ""}
    </div></div>`;
  detail.querySelectorAll("[data-card-example]").forEach((ex) => {
    ex.onclick = () => { $("target").value = ex.dataset.cardExample;
      $("target").dispatchEvent(new Event("input")); $("target").focus(); };
  });
  const fileBtn = detail.querySelector("[data-card-file]");
  const demoPhoto = detail.querySelector("[data-card-demo-photo]");
  if (demoPhoto) demoPhoto.onclick = () => loadDemoSamplePhoto(true);
  if (fileBtn) fileBtn.onclick = () => { if (isDemoUser()) showView("tools"); else activateCaseTab("bulk", true);
    setTimeout(() => { const f = $("evidencefile"); if (f) { f.scrollIntoView({behavior:"smooth", block:"center"}); f.focus(); } }, 50); };
  const demoFile = detail.querySelector("[data-card-demo-file]");
  if (demoFile) demoFile.onclick = async () => {
    demoFile.disabled = true;
    clearToasts(); clearStaleResults();
    try {
      const file = new File(["OSINT Investigator DEMO file\nSafe test content only.\n"],
        "osint-demo.txt", { type: "text/plain" });
      const form = new FormData(); form.append("file", file); form.append("lang", lang);
      if (activeCaseId !== null) form.append("case_id", activeCaseId);
      const res = await fetch("/api/file", { method: "POST", body: form,
        credentials: "same-origin", headers: { "X-Lang": lang } });
      const data = await res.json();
      if (!res.ok) throw new Error(normalizeApiError(data, res.status));
      $("result").innerHTML = renderInvestigation(data);
      bindInvestigationActions($("result"));
      showToast("DEMO osint-demo.txt ✓");
      await loadInvestigations(); loadCases(); loadRecent();
      scrollToResult();
    } catch (e) { $("result").innerHTML = `<p class="error">${esc(e.message)}</p>`; }
    demoFile.disabled = false;
  };
}
function clearRunMessages() {
  ["runerror","social_error","darkweb_error"].forEach((id) => { if ($(id)) $(id).textContent = ""; });
  ["duplicatebox","social_duplicatebox","darkweb_duplicatebox"].forEach((id) => { if ($(id)) $(id).innerHTML = ""; });
}
function selectSearchCard(id, focusInput, opts = {}) {
  const c = SEARCH_CARDS.find((x) => x.id === id) || SEARCH_CARDS[0];
  if (c.id !== activeSearchCard && !opts.keepResult) {
    invalidateRun("navigation"); clearToasts(); clearStaleResults();
    setLegacyRunRoute(RESULT_ROUTES[currentView] ? currentView : "home");
  }
  const currentValue = $("target").value;
  cardInputs[activeSearchCard] = currentValue;
  activeSearchCard = c.id;
  clearRunMessages();
  $("target").value = currentValue || cardInputs[c.id] || "";
  explicitType = c.type || "";
  $("type").value = explicitType;
  $("target").placeholder = c.id === "all" ? t("target_placeholder") : t(`card_${c.id}_ph`);
  renderSearchCards();
  $("target").dispatchEvent(new Event("input"));
  if (focusInput && c.id !== "file") $("target").focus({ preventScroll: true });
}
renderSearchCards();


/* On phones the report sits below the hero controls: scroll to it, not top. */
function scrollToResult() {
  showView("home", { scroll: false, keepResults: true });
  if (window.matchMedia("(max-width: 900px)").matches) {
    $("result").scrollIntoView({ behavior: "smooth", block: "start" });
  }
}


/* v2.24.0 simple flow: 1 found -> 2 search elsewhere -> 3 tools -> 4 next.
   Links are manual only; nothing is scraped and no owner is identified. */
// Lets the investigator keep what a search or a link showed, with an audit entry.
function findingFormHtml(invId, sources) {
  const listId = `finding-sources-${invId}`;
  return `<details class="finding-form" data-findingform="${invId}">
    <summary>${esc(t("finding_add"))}</summary>
    <div class="manual-grid">
      <input data-fn="source" list="${listId}" placeholder="${esc(t("finding_source"))}" maxlength="100">
      <datalist id="${listId}">${sources.map((s) => `<option value="${esc(s)}">`).join("")}</datalist>
      <input data-fn="finding_url" type="url" placeholder="${esc(t("finding_url"))}" maxlength="2048">
      <select data-fn="finding_result">
        ${["possible", "found", "not-found"].map((v) =>
          `<option value="${v}">${esc(findingResultLabel(v))}</option>`).join("")}</select>
      <input data-fn="note" placeholder="${esc(t("mc_note"))}" maxlength="2000">
    </div>
    <div class="row"><button type="button" data-fnsave="${invId}" class="primary">${esc(t("mc_save"))}</button></div>
  </details>`;
}
function findingResultLabel(value) {
  return t({ found: "finding_found", possible: "finding_possible",
             "not-found": "finding_not_found" }[value] || "finding_possible");
}
function manualCheckHtml(m) {
  const vehicle = ["vehicle_status","insured","insurance_from","insurance_to","make","model","color","vin","first_registration","kteo_result","kteo_date","kteo_next","mileage"];
  const parts = [];
  if (m.kind === "finding") {
    parts.push(`<b>${esc(findingResultLabel(m.finding_result))}</b>`);
    if (m.finding_url) parts.push(`<a href="${esc(safeHref(m.finding_url))}" target="_blank" rel="noopener">${esc(m.finding_url)}</a>`);
  }
  if (m.portability_provider || m.original_provider) {
    parts.push(`${esc(t("mc_port_provider"))}: <b>${esc(m.portability_provider || "—")}</b>`,
      `${esc(t("mc_orig_provider"))}: ${esc(m.original_provider || "—")}`,
      `${esc(t("mc_ported"))}: ${esc(m.ported === true ? t("mc_yes") : m.ported === false ? t("mc_no") : (m.ported || "—"))}`);
  }
  if (m.checked_date) parts.push(esc(m.checked_date));
  vehicle.filter((k) => m[k]).forEach((k) => parts.push(`${esc(manualFieldLabel(k))}: <b>${esc(m[k])}</b>`));
  if (m.candidate_username) parts.push(`👤 <b>${esc(m.candidate_username)}</b> (${esc(localizedConfidence(m.candidate_confidence || "possible"))})`);
  if (m.candidate_url) parts.push(`<a href="${esc(safeHref(m.candidate_url))}" target="_blank" rel="noopener">${esc(m.candidate_url)}</a>`);
  if (m.note) parts.push(esc(m.note));
  return `<div class="pivotitem">${esc(m.source || "")} · ${parts.join(" · ")}
    <span class="muted">(${esc(m.by || "")} ${esc(m.at || "")})</span></div>`;
}
function simpleFlowLinks(inv, featuredLink) {
  const type = inv.type, target = String(inv.target || "");
  if (!["phone","email","username","domain","ip","wallet","iban","person","company"].includes(type)) return "";
  let variants;
  if (type === "phone") {
    const e164 = target.replace(/[^\d+]/g, "");
    const digits = e164.replace(/\D/g, "");
    const national = digits.startsWith("30") && digits.length === 12 ? digits.slice(2) : digits;
    const spaced = national.length === 10 ? national.replace(/(\d{3})(\d{3})(\d{4})/, "$1 $2 $3") : national;
    variants = [...new Set([e164, "00" + digits, national, spaced].filter(Boolean))];
  } else if (type === "person" || type === "company") {
    variants = (inv.result && inv.result.name_queries && inv.result.name_queries.length)
      ? inv.result.name_queries : [`"${target}"`];
  } else variants = [target];
  const query = (type === "person" || type === "company")
    ? variants.join(" OR ")
    : variants.map((v) => `"${v}"`).join(" OR ");
  const q = encodeURIComponent(query);
  const engines = [
    ["Google", `https://www.google.com/search?q=${q}`, "flow_google_desc"],
    ["Bing", `https://www.bing.com/search?q=${q}`, "flow_bing_desc"],
    ["DuckDuckGo", `https://duckduckgo.com/?q=${q}`, "flow_ddg_desc"],
    ["Yandex", `https://yandex.com/search/?text=${q}`, "flow_yandex_desc"],
  ];
  const card = (name, url, desc, extra="") =>
    `<a class="flow-card" href="${esc(safeHref(url))}" target="_blank" rel="noopener"${type === "person" ? ` data-engine-url="${esc(url)}" data-name-query="${esc(query)}"` : ""}><b>${esc(name)} ↗</b><span>${esc(desc)}</span>${extra}</a>`;
  const narrowBox = type === "person"
    ? `<div class="row" style="flex-wrap:wrap;margin:.4rem 0">
        <input data-name-narrow placeholder="${esc(t("flow_narrow_ph"))}" style="flex:2">
        <span class="muted">${esc(t("flow_narrow_note"))}</span></div>
       <p class="muted">⚠️ ${esc(t("flow_namesake_warn"))}</p>` : "";
  const searchBox = `<div class="simple-flow"><h3>2. ${esc(t("flow_search_elsewhere"))}</h3>
    <p class="muted">${esc(t("flow_search_note"))}</p>${narrowBox}
    <div class="flow-grid">${engines.map(([n,u,d]) => card(n,u,t(d))).join("")}</div>
    ${inv.id ? findingFormHtml(inv.id, engines.map(([name]) => name)) : ""}</div>`;
  let tools = [];
  if (type === "phone") {
    const e164 = target.replace(/[^\d+]/g, "");
    tools = [
      ["Truecaller", "https://www.truecaller.com/reverse-phone-number-lookup", t("tool_truecaller_desc") + " " + t("flow_login_warn")],
      ["tellows", `https://www.tellows.com/num/${encodeURIComponent(e164)}`, t("tool_tellows_desc")],
      ["Sync.me", `https://sync.me/search/?number=${encodeURIComponent(e164)}`, t("tool_syncme_desc") + " " + t("flow_login_warn")],
      ["Hiya", "https://spamblocker-support.hiya.com/en/articles/37-how-to-look-up-a-phone-number", t("tool_hiya_desc") + " " + t("flow_login_warn")],
      ["NumLookup", "https://www.numlookup.com/", t("tool_numlookup_desc") + " " + t("flow_login_warn")],
      ["PhoneValidator", "https://www.phonevalidator.com/", t("tool_phonevalidator_desc")],
    ];
    if (inv.result && inv.result.foritotita) tools.unshift(
      ["foritotita.gr", inv.result.foritotita.url, t("tool_foritotita_desc")]);
  } else {
    const seen = new Set();
    for (const sec of (inv.result.sections || [])) {
      if (sec.kind === "darkweb") continue;
      for (const l of (sec.links || [])) {
        if (!l.url || l === featuredLink || seen.has(l.url)) continue;
        if (/google\.|bing\.|duckduckgo|yandex|wa\.me|t\.me|viber:|signal\.me/.test(l.url)) continue;
        seen.add(l.url); tools.push([l.label, l.url, t("tool_generic_desc")]);
        if (tools.length >= 8) break;
      }
      if (tools.length >= 8) break;
    }
  }
  const copyBtn = type === "phone"
    ? `<button type="button" data-copytext="${esc(target)}">${esc(t("flow_copy_number"))}: ${esc(target)}</button>` : "";
  const toolsBox = tools.length ? `<div class="simple-flow"><h3>3. ${esc(t("flow_tools"))}</h3>
    <p class="muted">${esc(t("flow_tools_note"))}</p>${copyBtn}
    <div class="flow-grid">${tools.map(([n,u,d]) => card(n,u,d)).join("")}</div></div>` : "";
  return { html: searchBox + toolsBox, hasTools: tools.length > 0 };
}

// Picks the stored result in the current UI language, when a translated copy
// exists.
function displayResult(inv) {
  return (inv && inv.result_i18n && inv.result_i18n[lang]) || (inv && inv.result) || {};
}
function rerenderResultsForLang() {
  for (const [id, inv] of [...renderedInvestigations.entries()]) {
    const box = $(id);
    if (!box || !box.innerHTML.trim()) { renderedInvestigations.delete(id); continue; }
    const openStates = [...box.querySelectorAll("details")].map((d) => d.open);
    /* QA-009: language rerender is local and must not erase manual-check
       inputs, export protection, share/confidence selections or focus data. */
    const controls = [...box.querySelectorAll("input, select, textarea")];
    const saved = controls.map((el) => ({
      key: el.name || el.id || [...el.attributes]
        .filter((a) => a.name.startsWith("data-"))
        .map((a) => `${a.name}=${a.value}`).join("|"),
      value: el.value, checked: !!el.checked, type: el.type || "",
    }));
    box.innerHTML = renderInvestigation(inv);
    bindInvestigationActions(box);
    const fresh = [...box.querySelectorAll("input, select, textarea")];
    fresh.forEach((el, index) => {
      const key = el.name || el.id || [...el.attributes]
        .filter((a) => a.name.startsWith("data-"))
        .map((a) => `${a.name}=${a.value}`).join("|");
      const match = saved.find((x) => x.key && x.key === key
        && (x.type !== "radio" || x.value === el.value)) || saved[index];
      if (!match) return;
      if (el.type === "checkbox" || el.type === "radio") el.checked = !!match.checked;
      else if (match.value !== undefined) el.value = match.value;
    });
    [...box.querySelectorAll("details")].forEach((d, i) => {
      if (openStates[i] !== undefined) d.open = openStates[i];
    });
  }
}
/* QA-006: structured clipboard summary from the investigation model,
   never DOM text extraction. No hidden UI, no credentials, no invented
   values; redaction masks target/contact identifiers on request. */
function maskSensitiveText(text, protection = "partial") {
  let out = String(text ?? "")
    .replace(/[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g, "[email]")
    .replace(/\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b/g, "[IBAN]")
    .replace(/\+?\d[\d\s().-]{7,}\d/g, "[phone]")
    .replace(/@[A-Za-z0-9_.-]{2,}/g, "@[username]");
  if (normalizeProtection(protection) === "strict") {
    out = out.replace(/https?:\/\/[^\s)]+/gi, "[url]")
      .replace(/\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b/gi, "[domain]");
  }
  return out;
}
async function copyInvestigation(btn, inv, protection, label) {
  if (btn.disabled) return;
  btn.disabled = true;
  try {
    let record = inv;
    if (protection !== "standard") {
      const { result_i18n, ...fields } = inv;
      const response = await api("/api/investigations/protected-summary", {
        method: "POST", body: JSON.stringify({protection, redacted: true,
          investigation: {...fields, result: displayResult(inv)}})
      });
      if (response?.mode !== protection || !response.record?.result) throw new Error();
      record = response.record;
    }
    if (!btn.isConnected) return;
    const container = btn.closest("[id=result],[id=imageresult],[id=fileresult],[id=darkweb_result],[id=social_result]");
    if (container && selectedExportProtection(container,
        `export-protection-${inv.id || "ephemeral"}`) !== protection) return;
    await copyWithFeedback(btn, buildInvestigationSummary(record, {protection, prepared: true}), label);
  } catch {
    showToast(t("copy_failed"));
  } finally { btn.disabled = false; }
}

// Text for the clipboard, honouring the chosen export protection.
function buildInvestigationSummary(inv, opts = {}) {
  const r = displayResult(inv);
  const protection = normalizeProtection(opts.protection,
    opts.redacted ? "partial" : "standard");
  const protectedMode = protection !== "standard";
  const clean = (v) => {
    const text = String(v ?? "").trim();
    return protectedMode && !opts.prepared ? maskSensitiveText(text, protection) : text;
  };
  const identity = (v) => protection === "strict" ? "[anonymous]" : clean(v);
  const secretLabel = /(api.?key|password|passwd|secret|token|credential|authorization)/i;
  const lines = [t("sum_title"), "=".repeat(24)];
  if (inv.demo_ephemeral || inv.ephemeral) {
    lines.push(inv.demo_ephemeral ? t("sum_demo") : t("sum_ephemeral"));
  }
  if (protection === "partial") lines.push(t("sum_redacted"));
  if (protection === "strict") lines.push(t("sum_anonymous"));
  lines.push(`${t("sum_protection")}: ${protectionLabel(protection)} (${protection})`);
  if (inv.id) lines.push(`${t("sum_id")}: ${inv.id}`);
  if (inv.case_id || inv.case_title) {
    lines.push(`${t("sum_case")}: ${identity(inv.case_title || inv.case_id)}${inv.case_id && protection !== "strict" ? ` (#${inv.case_id})` : ""}`);
  }
  lines.push(`${t("sum_target")}: ${identity(inv.target || r.target || "—")}`);
  lines.push(`${t("sum_type")}: ${clean(typeLabel(inv.type || r.type || "—"))} (${inv.type || r.type || "—"})`);
  if (inv.created_at) {
    lines.push(`${t("sum_created_utc")}: ${formatUtcDate(inv.created_at) || inv.created_at + " UTC"}`);
    const local = formatLocalDate(inv.created_at);
    if (local) lines.push(`${t("sum_created_local")}: ${local}`);
  }
  const copiedAt = opts.copiedAt || new Date();
  lines.push(`${t("sum_copied_utc")}: ${formatUtcDate(copiedAt)}`);
  lines.push(`${t("sum_copied_local")}: ${formatLocalDate(copiedAt)}`);
  if (inv.created_by) lines.push(`${t("sum_investigator")}: ${identity(inv.created_by)}`);
  if (inv.sha256) lines.push(`${t("sum_sha256")}: ${inv.sha256}`);
  if (me && me.version) lines.push(`${t("sum_version")}: ${me.version}`);
  lines.push("", `${t("sum_findings")}:`);
  lines.push(clean(r.summary || "—"));
  const kv = [];
  for (const sec of (r.sections || [])) {
    for (const item of (sec.items || [])) {
      if (!item.label || item.value === undefined || item.value === "") continue;
      if (secretLabel.test(item.label)) continue;
      kv.push(`- ${clean(item.label)}: ${clean(item.value)}`);
    }
  }
  if (kv.length) lines.push("", `${t("sum_details")}:`, ...kv.slice(0, 60));
  if ((r.source_status || []).length) {
    lines.push("", `${t("sum_sources")}:`, `- ${sourceCounterText(r.source_status)}`);
    for (const src of r.source_status) {
      lines.push(`- ${clean(src.name)}: ${sourceStatusLabel(src.status)}${src.http_status ? ` (HTTP ${src.http_status})` : ""}`);
    }
  }
  if ((r.caveats || []).length) {
    lines.push("", `${t("sum_caveats")}:`,
      ...r.caveats.map((c) => `- ${clean(c)}`));
  }
  return lines.join("\n");
}
/* QA-007: one copy-feedback lifecycle. Success label only after the
   clipboard write resolves; original localized label restored ~2s
   later; repeated clicks reset the single per-button timer. */
async function copyWithFeedback(btn, text, labelKey) {
  const original = labelKey ? t(labelKey) : btn.textContent;
  if (btn._copyTimer) { clearTimeout(btn._copyTimer); btn._copyTimer = null; }
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = t("copied");
    showToast(t("copied"));
  } catch {
    btn.textContent = t("copy_failed");
    showToast(t("copy_failed"));
    prompt("", text);
  }
  btn._copyTimer = setTimeout(() => {
    btn.textContent = labelKey ? t(labelKey) : original;
    btn._copyTimer = null;
  }, 2000);
}
// Builds the HTML of one investigation report. All data must pass through
// esc() or safeHref().
function renderInvestigation(inv) {
  if (inv && inv.ephemeral) currentEphemeralInvestigation = inv;
  pendingRenderedInvestigation = inv;
  const r = displayResult(inv);
  const interpol = inv.type === "person" && (r.sections || [])
    .flatMap(s => s.links || []).find(l => l.url ===
      "https://www.interpol.int/How-we-work/Notices/Red-Notices/View-Red-Notices");
  const renderSection = (s) => {
    const rows = (s.items || []).map((i) => {
      const starred = (inv.starred_findings || []).some(
        (f) => f.label === i.label && f.value === i.value);
      return `<tr><td>${esc(i.label)}</td><td>
      ${i.status ? `<span class="badge ${esc(i.status)}">${esc(i.value)}</span>` : esc(i.value)}
      ${i.url ? ` <a href="${esc(safeHref(i.url))}" target="_blank" rel="noopener">↗</a>` : ""}
      ${i.source || i.caveat ? `<div class="meta">${esc(t("darkweb_source"))}: ${esc(i.source || "—")} · ${esc(t("darkweb_confidence"))}: ${esc(localizedConfidence(i.confidence || i.status || "unknown"))} · ${esc(i.caveat || t("darkweb_mention_not_confirmed"))}</div>` : ""}
      ${inv.id ? `<button data-star="${inv.id}" data-starlabel="${esc(i.label)}" data-starvalue="${esc(i.value)}" title="${esc(starred ? t("unstar_finding") : t("star_finding"))}">${starred ? "⭐" : "☆"}</button>` : ""}
      </td></tr>`;
    }).join("");
    const links = (s.links || []).filter(l => l !== interpol).map((l) =>
      `<li><a href="${esc(safeHref(l.url))}" target="_blank" rel="noopener">${esc(l.label)}</a></li>`).join("");
    if (s.kind === "darkweb") {
      const queries = (s.ready_queries || []).length
        ? `<h4>${esc(t("darkweb_queries"))}</h4><div class="darkweb-query-grid">${s.ready_queries.map((q) =>
            `<code>${esc(q)}</code>`).join("")}</div>` : "";
      const timeline = (s.timeline || []).length
        ? `<h4>${esc(t("darkweb_timeline"))}</h4><ol class="darkweb-timeline">${s.timeline.map((row) =>
            `<li><b>${esc(row.date || "—")}</b> · ${esc(row.source || "—")} · ${esc(row.label || "")}<div class="meta">${esc(t("darkweb_confidence"))}: ${esc(localizedConfidence(row.confidence || "unknown"))} · ${esc(row.caveat || t("darkweb_mention_not_confirmed"))}</div></li>`).join("")}</ol>` : "";
      const torLinks = (s.tor_links || []).length
        ? `<div class="row darkweb-tor-links">${s.tor_links.map((l) =>
            `<a href="${esc(safeHref(l.url))}" target="_blank" rel="noopener">${esc(l.label)} ↗</a>`).join("")}</div>` : "";
      return `<section class="darkweb-section"><h3>${esc(s.title)}</h3>`
        + (s.warning ? `<div class="darkweb-warning">${esc(s.warning)}</div>` : "")
        + (s.checked_at ? `<div class="meta">${esc(t("darkweb_checked", { when: s.checked_at }))}</div>` : "")
        + `${queries}${timeline}${rows ? `<table class="report-table">${rows}</table>` : ""}${links ? `<ul class="report-links">${links}</ul>` : ""}${torLinks}</section>`;
    }
    return `<details class="finding-section"><summary>${esc(s.title)}</summary>${rows ? `<table class="report-table">${rows}</table>` : ""}${links ? `<ul class="report-links">${links}</ul>` : ""}</details>`;
  };
  const sections = (r.sections || []).filter((x) => x.kind !== "darkweb").map(renderSection).join("");
  const darkwebSections = (r.sections || []).filter((x) => x.kind === "darkweb").map(renderSection).join("");
  const caveats = (r.caveats || []).map((c) => `<div class="caveat">⚠️ ${esc(c)}</div>`).join("");
  const seen = (inv.seen_before || []).length ? `<div class="seenbefore">
    🔁 <b>${esc(t("seen_before_label"))}</b> ${inv.seen_before.map((s) =>
      `${esc(t("seen_investigation", { id: s.id }))} ${s.case_id ? esc(t("seen_in_case", { title: s.case_title || s.case_id })) : esc(t("seen_without_case"))} (${esc(s.created_at)} UTC)`).join(" · ")}
    </div>` : "";
  const badges = (r.source_status || []).length ? `<div class="row" style="flex-wrap:wrap;margin:.3rem 0">
    <span class="muted">${esc(t("source_badges"))}:</span>
    ${r.source_status.map((x) => `<span class="badge ${["answered","success","no-result"].includes(x.status) ? "found" : ["failed","timeout","unavailable","authentication-error","quota-exceeded"].includes(x.status) ? "unknown" : ""}">${esc(x.name)} · ${esc(sourceStatusLabel(x.status))}${x.http_status ? ` (HTTP ${esc(x.http_status)})` : ""}${x.verified ? ` · ✓ ${esc(x.verified)}` : ""}</span>`).join("")}
    </div>` : "";
  const stepItems = (r.next_steps || []).map((n) => `<b>${esc(n.title || n.label || "")}</b>
      <span class="muted">${esc(n.detail || "")}</span>
      ${n.already ? `<span class="badge found">${esc(t("already_done"))}</span>` : ""}
      ${n.pivot_type && !n.already ? `<button data-nextpivot="${esc(n.pivot_type)}" data-nextvalue="${esc(n.pivot_value)}" class="primary">${esc(t("run_btn"))}</button>` : ""}`);
  const foritotita = r.foritotita ? `<div class="seenbefore"><h3>${esc(t("foritotita_title"))}</h3>
    <p class="muted">${esc(t("foritotita_note"))}</p>
    <div class="row"><b>${esc(r.foritotita.national)}</b>
      <button data-copytext="${esc(r.foritotita.national)}">${esc(t("foritotita_copy"))}</button>
      <a href="${esc(safeHref(r.foritotita.url))}" target="_blank" rel="noopener"><button type="button">${esc(t("foritotita_open"))}</button></a>
    </div>
    <div class="row" style="flex-wrap:wrap">
      <input data-mc="portability_provider" placeholder="${esc(t("mc_port_provider"))}" style="flex:2">
      <input data-mc="original_provider" placeholder="${esc(t("mc_orig_provider"))}" style="flex:2">
      <select data-mc="ported"><option value="">${esc(t("mc_ported"))}: ${esc(t("mc_unknown"))}</option>
        <option value="yes">${esc(t("mc_ported"))}: ${esc(t("mc_yes"))}</option>
        <option value="no">${esc(t("mc_ported"))}: ${esc(t("mc_no"))}</option></select>
      <input data-mc="checked_date" type="date">
      <input data-mc="note" placeholder="${esc(t("mc_note"))}" style="flex:2">
      <button data-mcsave="${inv.id}" class="primary">${esc(t("mc_save"))}</button>
      <span data-mcmsg="${inv.id}"></span>
    </div></div>` : "";

  const opencar = r.opencar ? `<div class="seenbefore"><h3>${esc(t("opencar_title"))}</h3>
    <p class="muted">${esc(t("opencar_note"))}</p>
    <div class="row"><b>${esc(r.opencar.display || r.opencar.plate)}</b>
      <button data-copytext="${esc(r.opencar.plate)}">${esc(t("opencar_copy"))}</button>
      <a href="${esc(safeHref(r.opencar.url))}" target="_blank" rel="noopener"><button type="button">${esc(t("opencar_open"))}</button></a>
      <a href="${esc(safeHref(r.opencar.url_alt))}" target="_blank" rel="noopener"><button type="button">gov.gr</button></a>
    </div>
    <div class="manual-grid">
      <input data-oc="vehicle_status" placeholder="${esc(t("oc_status"))}">
      <input data-oc="insured" placeholder="${esc(t("oc_insured"))}">
      <input data-oc="insurance_from" type="date" title="${esc(t("oc_ins_from"))}">
      <input data-oc="insurance_to" type="date" title="${esc(t("oc_ins_to"))}">
      <input data-oc="make" placeholder="${esc(t("oc_make"))}">
      <input data-oc="model" placeholder="${esc(t("oc_model"))}">
      <input data-oc="color" placeholder="${esc(t("oc_color"))}">
      <input data-oc="vin" placeholder="${esc(t("oc_vin"))}" autocapitalize="characters">
      <input data-oc="first_registration" type="date" title="${esc(t("oc_first_reg"))}">
      <input data-oc="kteo_result" placeholder="${esc(t("oc_kteo_result"))}">
      <input data-oc="kteo_date" type="date" title="${esc(t("oc_kteo_date"))}">
      <input data-oc="kteo_next" type="date" title="${esc(t("oc_kteo_next"))}">
      <input data-oc="mileage" inputmode="numeric" placeholder="${esc(t("oc_mileage"))}">
      <input data-oc="checked_date" type="date" title="${esc(t("mc_date"))}">
      <input data-oc="note" placeholder="${esc(t("mc_note"))}">
    </div>
    ${inv.id ? `<div class="row" style="margin-top:.6rem"><button data-ocsave="${inv.id}" class="primary">${esc(t("mc_save"))}</button><span data-ocmsg="${inv.id}"></span></div>`
             : `<p class="muted">${esc(t("oc_save_hint"))}</p>`}
    </div>` : "";
  const manualChecks = (inv.manual_checks || []).length ? `<h3>${esc(t("manual_checks_title"))}</h3>` +
    inv.manual_checks.map(manualCheckHtml).join("") : "";
  const hashMatches = inv.hash_matches ? `<h3>${esc(t("hash_matches_title"))}</h3>` +
    (inv.hash_matches.length
      ? inv.hash_matches.map((m) => `<div class="pivotitem">#${m.id} ${esc(m.type)} — ${esc(m.target)}
          <span class="muted">${esc(m.created_at)} UTC</span></div>`).join("")
      : `<p class="muted">${esc(t("hash_no_matches"))}</p>`) : "";
  const watchHistory = (inv.watch_history || []).length ? `<h3>${esc(t("watch_history"))}</h3>` +
    inv.watch_history.map((w) => `<div class="pivotitem">${esc(w.checked_at)} UTC ·
      <span class="badge ${w.changed ? "possible" : "found"}">${esc(w.changed ? t("watch_changed") : t("watch_no_change"))}</span>
      ${esc(w.summary || "")}</div>`).join("") : "";
  const assignOptions = `<option value="">${esc(t("no_case"))}</option>` +
    casesCache.map((c) => `<option value="${c.id}" ${c.id === inv.case_id ? "selected" : ""}>${esc(c.title)}</option>`).join("");
  const quickBox = inv.ephemeral ? `${inv.demo_ephemeral ? "" : `<div class="quick-banner">${esc(t("quick_banner"))}</div>`}
    ${inv.demo_ephemeral ? `<div class="quick-save"><div class="row">
        <button data-quickcopy>${esc(t("quick_copy"))}</button>
        <span data-quicksavemsg></span></div></div>` : `<div class="quick-save"><h3>${esc(t("quick_save_title"))}</h3>
      <div class="row">
        <select data-quicksave-case><option value="">${esc(t("no_case"))}</option>
          ${casesCache.map((c) => `<option value="${c.id}" ${c.id === activeCaseId ? "selected" : ""}>${esc(c.title)}</option>`).join("")}</select>
        <button data-quicksave class="primary">${esc(t("quick_save_btn"))}</button>
        <button data-quicksavenew>${esc(t("quick_save_new"))}</button>
        <button data-quickcopy>${esc(t("quick_copy"))}</button>
        <span data-quicksavemsg></span>
      </div></div>`}` : "";
  const ephemeralStepItems = inv.ephemeral && (inv.pivots || []).length
    ? inv.pivots.map((p) => `<span class="badge">${esc(typeLabel(p.type))}</span>
        <b>${esc(p.value)}</b>${p.reason ? ` <span class="muted">— ${esc(p.reason)}</span>` : ""}
        <button data-quickpivot="${esc(p.type)}" data-quickvalue="${esc(p.value)}" class="primary">${esc(t("quick_run"))}</button>`)
    : [];
  const counters = sourceCounters(r.source_status || []);
  const simpleType = ["phone","email","username","domain","ip","wallet","iban","person","company"].includes(inv.type);
  const allItems = simpleType ? (r.sections || []).filter((x) => x.kind !== "darkweb")
    .filter((x) => !/προφίλ σάρωσης|scan profile|modules|dork/i.test(x.title || ""))
    .flatMap((x) => x.items || [])
    .filter((i) => i.label && i.value && !i.compact && !/^modules/i.test(i.label)) : [];
  const priority = /(zerion|alchemy|etherscan|portfolio|token|usd|σύνολο|υπόλοιπο|balance|δίκτυο|network|διεύθυνση|address|συναλλαγ|transaction|checksum|χώρα|country|τύπος|type|πάροχ|carrier|εκχώρηση|εγκυρότητα|valid|voip|prepaid|risk|ρίσκ|spam|fraud|περιοχή|location|ζώνη|timezone|mx|domain|προφίλ|profile|όνομα|λατιν|υποψήφια|στένεμα|name|latin|candidate|narrow)/i;
  // Answers of profile APIs carry the most detail; hundreds of platform hits
  // must not push them out of the box.
  const isProfileData = (i) => i.module === "profile_apis" && i.provider_status === "success";
  const rankOf = (i) => (isProfileData(i) ? 0 : priority.test(i.label + " " + i.value) ? 1 : 2);
  const keyItems = [...allItems].sort((a, b) => rankOf(a) - rankOf(b))
    .slice(0, inv.type === "username" ? 40 : 18);
  const whatFound = `<div class="what-found"><h3>${simpleType ? "1. " : ""}${esc(t("what_found"))}</h3>
    <p>${esc(r.summary || "")}</p>
    ${keyItems.length ? `<table class="report-table">${keyItems.map((i) =>
      `<tr><td>${esc(i.label)}</td><td>${esc(i.value)}</td></tr>`).join("")}</table>` : ""}
    ${(r.source_status || []).length ? `<p class="muted" data-source-counters="${counters.total}">${esc(sourceCounterText(r.source_status || []))}</p>` : ""}
    ${platformCounterText(inv, r) ? `<p class="muted">${esc(platformCounterText(inv, r))}</p>` : ""}
    ${seen}</div>`;
  const pivotStepItems = inv.id && (inv.pivots || []).length
    ? inv.pivots.map((p) => pivotRow(p)) : [];
  const allStepItems = [...stepItems, ...ephemeralStepItems, ...pivotStepItems];
  const manualFlow = (foritotita || opencar)
    ? `<details class="manual-flow"><summary>${esc(t("manual_step"))}</summary>${foritotita}${opencar}</details>` : "";
  const flow = simpleFlowLinks({ ...inv, result: r }, interpol);
  const flowHtml = typeof flow === "string" ? flow : flow.html;
  const nextNumber = simpleType ? ((flow && flow.hasTools) ? "4. " : "3. ") : "";
  const whatNext = (allStepItems.length || manualFlow)
    ? `<div class="what-next"><h3>${nextNumber}${esc(t("what_next"))}</h3>
      ${allStepItems.length ? `<ol class="next-steps-list">${allStepItems.map((item, i) =>
        `<li class="next-step"><span class="next-step-num" aria-label="${esc(t("step_label", { n: i + 1 }))}">${i + 1}</span><div class="next-step-body">${item}</div></li>`).join("")}</ol>` : ""}
      ${manualFlow}</div>` : "";
  const detailsBox = `<details class="details-box"><summary>${esc(t("details_title"))}</summary>
    ${badges}${sections}${caveats}${manualChecks}${hashMatches}${watchHistory}
    <p class="muted">${esc(t("sources_label", { sources: (r.sources || inv.sources || []).map((x) => (typeof x === "string" ? x : (x.name || x.id || ""))).filter(Boolean).join(", ") }))}</p>
    </details>`;
  const sharePanel = inv.id && inv.can_share ? `<details class="share-panel" data-share-panel="${inv.id}">
      <summary>${esc(t("share_btn"))}</summary>
      <p class="muted">${esc(t("share_note"))}</p>
      <div data-share-list="${inv.id}">${(inv.shares || []).length
        ? inv.shares.map((sh) => `<div class="row"><b>${esc(sh.username)}</b>
            <span class="badge">${esc(sh.level === "editor" ? t("share_level_editor") : t("share_level_viewer"))}</span>
            <button type="button" data-share-revoke="${inv.id}" data-share-user="${esc(sh.username)}">${esc(t("share_revoke"))}</button></div>`).join("")
        : `<p class="muted">${esc(t("share_none"))}</p>`}</div>
      <div class="row">
        <select data-share-user-sel="${inv.id}"></select>
        <select data-share-level="${inv.id}">
          <option value="viewer">${esc(t("share_level_viewer"))}</option>
          <option value="editor">${esc(t("share_level_editor"))}</option>
        </select>
        <button type="button" class="primary" data-share-send="${inv.id}">${esc(t("share_send"))}</button>
        <span data-share-msg="${inv.id}"></span>
      </div>
    </details>` : "";
  const protectionName = `export-protection-${inv.id || "ephemeral"}`;
  const exportPanel = `<details class="export-panel" open>
      <summary>${esc(t("export_panel_title"))}</summary>
      <p class="muted">${esc(t("export_panel_note"))}</p>
      ${exportProtectionSelectorHtml(protectionName, "standard", inv.id || "ephemeral")}
      <div class="row report-actions">
        ${["html","pdf","json","txt"].map((f) => inv.id
          ? `<button type="button" data-invexport="${inv.id}" data-format="${f}">${f.toUpperCase()}</button>`
          : `<button type="button" data-ephemeral-export data-format="${f}">${f.toUpperCase()}</button>`).join("")}
        <span data-export-msg role="status"></span>
      </div></details>`;
  const socialAfter = inv.type === "username" && typeof socialConfigHtml === "function"
    ? socialConfigHtml("after", inv) : "";
  const resultActions = inv.id ? `<div class="result-actions">
      <button type="button" data-result-case="${inv.id}">${esc(t("result_save_case"))}</button>
      <button type="button" data-result-dossier="${inv.id}">${esc(t("result_dossier"))}</button>
      ${inv.can_share ? `<button type="button" data-result-share="${inv.id}">${esc(t("share_btn"))}</button>` : ""}
      ${deleteInvBtn(inv)}
    </div>` : "";
  return `<div class="invitem result-findings" style="cursor:default">
    <div class="result-target"><b>${inv.ephemeral ? "⚡ " : ""}${esc(inv.target)}</b>
    ${inv.pinned ? '<span class="badge">📌</span>' : ""}${inv.watched ? '<span class="badge">👁</span>' : ""}${inv.legal_hold ? '<span class="badge possible">⚖️</span>' : ""}</div>
    ${interpol ? `<p><a href="${esc(interpol.url)}" target="_blank" rel="noopener noreferrer"><strong>${esc(interpol.label)} ↗</strong></a></p>` : ""}
    ${whatFound}
    ${socialAfter}
    ${flowHtml}
    ${((r.scan || {}).api_usage_warnings || []).map((w) => `<div class="usage-warn">⚠️ ${esc(w.name)}: ${w.headline ? esc(t("usage_remaining", { remaining: w.headline.remaining })) + " / " + esc(String(w.headline.limit)) : ""}${w.rate_limited_today ? " · " + esc(t("usage_429", { count: w.rate_limited_today })) : ""}</div>`).join("")}
    ${whatNext}
    ${darkwebSections}
    ${detailsBox}
    ${quickBox}
    ${exportPanel}
    ${sharePanel}
    ${resultActions}
    ${inv.id ? `<details class="more-actions"><summary>${esc(t("more_btn"))} — ${esc(t("tech_details"))}</summary><div class="tech-meta muted">${inv.id ? `#${inv.id} · ` : ""}${esc(typeLabel(inv.type))} · ${esc(inv.created_at)} UTC · ${esc(inv.created_by)} · ${esc(confidenceLabel(inv.confidence))}${inv.sha256 ? `<div class="hash">SHA-256: ${esc(inv.sha256)}</div>` : ""}</div><div class="row report-actions" style="margin:.5rem 0">
      ${inv.type === "url" ? `<button data-capturefill="${esc(inv.target)}" class="primary">${esc(t("capture_as_evidence"))}</button>` : ""}
      <button data-verify="${inv.id}">${esc(t("verify_hash"))}</button>
      <select data-conf="${inv.id}">
        ${["ανεπιβεβαίωτο", "πιθανό", "επιβεβαιωμένο"].map((c) =>
          `<option value="${c}" ${c === confidenceCanonical(inv.confidence) ? "selected" : ""}>${esc(confidenceLabel(c))}</option>`).join("")}
      </select>
      <span data-verifyresult="${inv.id}"></span>
      <button data-pin="${inv.id}">${esc(inv.pinned ? t("unpin") : t("pin"))}</button>
      <button data-watch="${inv.id}">${esc(inv.watched ? t("unwatch") : t("watch"))}</button>
      <button data-recheck="${inv.id}">${esc(t("recheck_btn"))}</button>
      <button data-legalhold="${inv.id}">${esc(inv.legal_hold ? t("legal_hold_release") : t("legal_hold"))}</button>
      <button data-copysummary="${inv.id}">${esc(t("copy_summary"))}</button>
      <label>${esc(t("assign_case"))} <select data-assign="${inv.id}">${assignOptions}</select></label>
      <button data-assignbtn="${inv.id}">${esc(t("assign_btn"))}</button>
      <span data-actionmsg="${inv.id}"></span>
    </div></details>` : ""}
    ${inv.case_id ? `<div data-guidance-case="${inv.case_id}"></div>` : ""}
  </div>`;
}

function pivotRow(p) {
  const statusBadge = p.status === "pending" ? `<span class="badge possible">${esc(t("pivot_pending"))}</span>`
    : p.status === "investigated" ? `<span class="badge found">${esc(t("pivot_investigated"))}</span>`
    : `<span class="badge not-found">${esc(t("pivot_dismissed"))}</span>`;
  return `<div class="pivotitem" data-pivotrow="${p.id}">
    <span class="badge">${esc(typeLabel(p.type))}</span> <b>${esc(p.value)}</b> ${statusBadge}
    <span class="muted">${esc(t("pivot_from", { source: p.source_entity || "—" }))}</span>
    ${p.score !== undefined ? `<span class="muted">· ${esc(t("pivot_score", { score: p.score }))} (${esc(p.why)})</span>` : ""}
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
        const r = await api(`/api/pivots/${btn.dataset.pivotrun}/investigate`, {
          method: "POST", body: JSON.stringify({ profile: scanProfile(), lang }) });
        const row = container.querySelector(`[data-pivotrow="${btn.dataset.pivotrun}"]`);
        if (row) row.outerHTML = pivotRow(r.pivot);
        if (r.investigation) {
          $("result").innerHTML = renderInvestigation(r.investigation);
          bindInvestigationActions($("result"));
          scrollToResult();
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
    // Pending first, best score on top.
    pivots.sort((a, b) => (b.score ?? -Infinity) - (a.score ?? -Infinity));
    $("pivotlist").innerHTML = pivots.length
      ? pivots.map((p) => pivotRow(p)).join("")
      : `<p class="muted">${esc(t("no_pivots"))}</p>`;
    bindPivotActions($("pivotlist"));
  } catch { /* viewer/auth transitions */ }
}

if (!window.__exportProtectionWired) {
  window.__exportProtectionWired = true;
  document.addEventListener("change", (event) => {
    const input = event.target;
    if (!input.matches || !input.matches('.export-protection input[type="radio"]')) return;
    const fieldset = input.closest(".export-protection");
    if (fieldset) fieldset.querySelectorAll(".export-protection-option")
      .forEach((label) => label.classList.toggle(
        "selected", label.contains(input) && input.checked));
    if (input.name === "case-export-protection" && activeCaseId !== null) {
      const query = protectionQuery(input.value);
      if ($("map_geojson")) $("map_geojson").href =
        `/api/cases/${activeCaseId}/map/export?format=geojson&lang=${lang}&${query}`;
      if ($("map_csv")) $("map_csv").href =
        `/api/cases/${activeCaseId}/map/export?format=csv&lang=${lang}&${query}`;
    }
  });
}
// Attaches the button handlers after the report HTML is in the page.
function bindInvestigationActions(container) {
  if (container.id && pendingRenderedInvestigation) {
    renderedInvestigations.set(container.id, pendingRenderedInvestigation);
    pendingRenderedInvestigation = null;
  }
  bindPivotActions(container);
  container.querySelectorAll("[data-name-narrow]").forEach((inp) => {
    inp.addEventListener("input", () => {
      const extra = inp.value.trim();
      container.querySelectorAll("[data-engine-url]").forEach((a) => {
        const base = a.dataset.engineUrl;
        const q = a.dataset.nameQuery + (extra ? " " + extra : "");
        a.href = base.replace(/([?&](?:q|text)=)[^&]*/,
          "$1" + encodeURIComponent(q));
      });
    });
  });
  bindDeleteButtons(container);
  container.querySelectorAll("[data-result-dossier]").forEach((btn) => {
    btn.onclick = () => {
      const tab = document.querySelector('[data-tab="dossier"]');
      if (tab) { tab.click(); $("section-tabs").scrollIntoView({ behavior: "smooth" }); }
    };
  });
  container.querySelectorAll("[data-result-case]").forEach((btn) => {
    btn.onclick = () => {
      const det = container.querySelector(".more-actions");
      if (det) det.open = true;
      const sel = container.querySelector(`[data-assign="${btn.dataset.resultCase}"]`);
      if (sel) { sel.scrollIntoView({ behavior: "smooth", block: "center" }); sel.focus(); }
    };
  });
  container.querySelectorAll("[data-result-share]").forEach((btn) => {
    btn.onclick = () => {
      const panel = container.querySelector(
        `[data-share-panel="${btn.dataset.resultShare}"]`);
      if (panel) { panel.open = true;
        panel.scrollIntoView({ behavior: "smooth", block: "center" }); }
    };
  });
  container.querySelectorAll("[data-share-user-sel]").forEach(async (sel) => {
    await loadUsersLite();
    sel.innerHTML = userOptions("", false);
  });
  container.querySelectorAll("[data-share-send]").forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.dataset.shareSend;
      const username = container.querySelector(
        `[data-share-user-sel="${id}"]`).value;
      const level = container.querySelector(
        `[data-share-level="${id}"]`).value;
      try {
        await api(`/api/investigations/${id}/shares`, { method: "POST",
          body: JSON.stringify({ username, level }) });
        showToast(t("share_done"));
        const fresh = await api(`/api/investigations/${id}`);
        $("result").innerHTML = renderInvestigation(fresh);
        bindInvestigationActions($("result"));
      } catch (e) { showToast(e.message); }
    };
  });
  container.querySelectorAll("[data-share-revoke]").forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.dataset.shareRevoke;
      try {
        await api(`/api/investigations/${id}/shares/` +
          encodeURIComponent(btn.dataset.shareUser), { method: "DELETE" });
        showToast(t("share_revoked"));
        const fresh = await api(`/api/investigations/${id}`);
        $("result").innerHTML = renderInvestigation(fresh);
        bindInvestigationActions($("result"));
      } catch (e) { showToast(e.message); }
    };
  });
  container.querySelectorAll("[data-guidance-case]").forEach((box) => {
    if (!box.dataset.guidanceLoaded) {
      box.dataset.guidanceLoaded = "1";
      loadGuidance(box, Number(box.dataset.guidanceCase));
    }
  });
  container.querySelectorAll("[data-capturefill]").forEach((btn) => {
    btn.onclick = () => {
      $("captureurl").value = btn.dataset.capturefill;
      showView("tools", { scroll: false });
      $("captureurl").scrollIntoView({ behavior: "smooth",
    block: "center" });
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
        showToast(t(v.match ? "hash_match" : "hash_mismatch"));
      } catch (e) { out.textContent = e.message; showToast(e.message); }
    };
  });
  bindUsageAdmin($("apikeybox"));
  const msg = (id, text) => {
    const el = container.querySelector(`[data-actionmsg="${id}"]`);
    if (el) el.textContent = text;
  };
  container.querySelectorAll("[data-copytext]").forEach((btn) => {
    btn.onclick = () => copyWithFeedback(btn, btn.dataset.copytext, null);
  });
  container.querySelectorAll("[data-nextpivot]").forEach((btn) => {
    btn.onclick = async () => {
      btn.disabled = true;
      try {
        if (heroMode === "quick") { await runQuick(btn.dataset.nextvalue, btn.dataset.nextpivot); return; }
        const inv = await api("/api/investigate", { method: "POST",
    body: JSON.stringify({
          target: btn.dataset.nextvalue, type: btn.dataset.nextpivot,
          case_id: activeCaseId, lang, country: $("plate_country").value,
          profile: scanProfile() }) });
        $("result").innerHTML = renderInvestigation(inv);
        bindInvestigationActions($("result"));
        scrollToResult();
        await loadInvestigations(); loadCases(); loadPivots(); loadGraph(); loadTimeline();
      } catch (e) {
        if (e.status === 409 && e.payload && e.payload.existing) {
          $("result").innerHTML = renderInvestigation(e.payload.existing);
          bindInvestigationActions($("result"));
        } else { alert(e.message); btn.disabled = false; }
      }
    };
  });
  container.querySelectorAll("[data-star]").forEach((btn) => {
    btn.onclick = async () => {
      const starred = btn.textContent.includes("⭐");
      try {
        await api(`/api/investigations/${btn.dataset.star}/star`, { method: "PUT",
          body: JSON.stringify({ label: btn.dataset.starlabel,
                                 value: btn.dataset.starvalue, starred: !starred }) });
        btn.textContent = starred ? "☆" : "⭐";
        btn.title = starred ? t("star_finding") : t("unstar_finding");
        loadChecklist();
      } catch (e) { showToast(e.message); }
    };
  });
  container.querySelectorAll("[data-pin]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const r = await api(`/api/investigations/${btn.dataset.pin}/pin`, { method: "PUT",
          body: JSON.stringify({ value: btn.textContent === t("pin") }) });
        btn.textContent = r.pinned ? t("unpin") : t("pin"); showToast(btn.textContent);
        loadInvestigations(); loadRecent();
      } catch (e) { alert(e.message); }
    };
  });
  container.querySelectorAll("[data-watch]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const r = await api(`/api/investigations/${btn.dataset.watch}/watch`, { method: "PUT",
          body: JSON.stringify({ value: btn.textContent === t("watch") }) });
        btn.textContent = r.watched ? t("unwatch") : t("watch"); showToast(btn.textContent);
        loadInvestigations();
      } catch (e) { alert(e.message); }
    };
  });
  container.querySelectorAll("[data-legalhold]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const r = await api(`/api/investigations/${btn.dataset.legalhold}/legal-hold`,
          { method: "PUT", body: JSON.stringify({
            value: btn.textContent === t("legal_hold") }) });
        btn.textContent = r.legal_hold ? t("legal_hold_release") : t("legal_hold"); showToast(btn.textContent);
        loadInvestigations();
      } catch (e) { alert(e.message); }
    };
  });
  container.querySelectorAll("[data-recheck]").forEach((btn) => {
    btn.onclick = async () => {
      btn.disabled = true; btn.textContent = t("recheck_running");
      try {
        const r = await api(`/api/investigations/${btn.dataset.recheck}/recheck?lang=${lang}`,
          { method: "POST" });
        msg(btn.dataset.recheck, r.summary); showToast(r.summary);
        const inv = await api(`/api/investigations/${btn.dataset.recheck}`);
        $("result").innerHTML = renderInvestigation(inv);
        bindInvestigationActions($("result"));
      } catch (e) { msg(btn.dataset.recheck, e.message); }
      btn.disabled = false; btn.textContent = t("recheck_btn");
    };
  });
  container.querySelectorAll("[data-invexport]").forEach((btn) => {
    btn.onclick = () => {
      const id = btn.dataset.invexport;
      const protection = selectedExportProtection(
        container, `export-protection-${id}`);
      window.open(`/api/investigations/${id}/export?format=${btn.dataset.format}&lang=${lang}&${protectionQuery(protection)}`, "_blank");
      const panel = btn.closest("details.export-panel");
      if (panel) panel.open = true;
      const msg = container.querySelector("[data-export-msg]");
      if (msg) msg.textContent = t("export_started", {
        format: btn.dataset.format.toUpperCase(),
        protection: protectionLabel(protection) });
    };
  });
  container.querySelectorAll("[data-ephemeral-export]").forEach((btn) => {
    btn.onclick = async () => {
      const panel = btn.closest("details.export-panel");
      if (panel) panel.open = true;
      const msg = container.querySelector("[data-export-msg]");
      const protection = selectedExportProtection(
        container, "export-protection-ephemeral");
      try {
        const res = await fetch("/api/investigations/ephemeral/export", {
          method: "POST", credentials: "same-origin",
          headers: { "Content-Type": "application/json", "X-Lang": lang },
          body: JSON.stringify({
            investigation: currentEphemeralInvestigation,
            format: btn.dataset.format, lang,
            ...protectionBody(protection) }) });
        if (!res.ok) {
          const data = await res.json().catch(() => ({}));
          throw new Error(normalizeApiError(data, res.status));
        }
        const blob = await res.blob();
        const url = URL.createObjectURL(blob);
        const a = document.createElement("a");
        a.href = url;
        a.download = `investigation-ephemeral${protection === "standard" ? "" : "-" + protection}.${btn.dataset.format}`;
        document.body.appendChild(a); a.click(); a.remove();
        setTimeout(() => URL.revokeObjectURL(url), 4000);
        if (msg) msg.textContent = t("export_started", {
          format: btn.dataset.format.toUpperCase(),
          protection: protectionLabel(protection) });
      } catch (e) { if (msg) msg.textContent = e.message; }
      if (panel) panel.open = true;
    };
  });
  container.querySelectorAll("[data-copysummary]").forEach((btn) => {
    btn.onclick = () => {
      const inv = renderedInvestigations.get(container.id)
        || investigationsCache.find((i) => i.id === Number(btn.dataset.copysummary));
      if (!inv) return;
      const protection = selectedExportProtection(container,
        `export-protection-${inv.id || "ephemeral"}`);
      copyInvestigation(btn, inv, protection,
        "copy_summary");
    };
  });
  container.querySelectorAll("[data-assignbtn]").forEach((btn) => {
    btn.onclick = async () => {
      const sel = container.querySelector(`[data-assign="${btn.dataset.assignbtn}"]`);
      try {
        await api(`/api/investigations/${btn.dataset.assignbtn}/case`, { method: "PUT",
          body: JSON.stringify({ case_id: sel.value ? Number(sel.value) : null }) });
        msg(btn.dataset.assignbtn, t("mc_saved")); showToast(t("mc_saved"));
        await loadInvestigations(); loadCases();
      } catch (e) { alert(e.message); }
    };
  });
  container.querySelectorAll("[data-fnsave]").forEach((btn) => {
    btn.onclick = async () => {
      const body = {};
      btn.closest("[data-findingform]").querySelectorAll("[data-fn]")
        .forEach((el) => { body[el.dataset.fn] = el.value.trim(); });
      if (!body.source || !(body.finding_url || body.note)) {
        showToast(t("finding_missing"));
        return;
      }
      try {
        const inv = await api(`/api/investigations/${btn.dataset.fnsave}/manual-checks`,
          { method: "POST", body: JSON.stringify(body) });
        container.innerHTML = renderInvestigation(inv);
        bindInvestigationActions(container);
        showToast(t("mc_saved"));
        loadChecklist();
      } catch (e) { alert(e.message); }
    };
  });
  container.querySelectorAll("[data-mcsave]").forEach((btn) => {
    btn.onclick = async () => {
      const body = {};
      container.querySelectorAll("[data-mc]").forEach((el) => { body[el.dataset.mc] = el.value; });
      try {
        await api(`/api/investigations/${btn.dataset.mcsave}/manual-checks`,
          { method: "POST",
    body: JSON.stringify(body) });
        const out = container.querySelector(`[data-mcmsg="${btn.dataset.mcsave}"]`);
        if (out) out.textContent = t("mc_saved");
        const inv = await api(`/api/investigations/${btn.dataset.mcsave}`);
        $("result").innerHTML = renderInvestigation(inv);
        bindInvestigationActions($("result"));
        loadChecklist();
      } catch (e) { alert(e.message); }
    };
  });
  container.querySelectorAll("[data-conf]").forEach((sel) => {
    sel.onchange = async () => {
      try {
        await api(`/api/investigations/${sel.dataset.conf}/confidence`,
          { method: "PUT",
    body: JSON.stringify({ confidence: sel.value }) });
        loadInvestigations();
      } catch (e) { alert(e.message); }
    };
  });
  container.querySelectorAll("[data-quickpivot]").forEach((btn) => {
    btn.onclick = () => runQuick(btn.dataset.quickvalue, btn.dataset.quickpivot);
  });
  container.querySelectorAll("[data-quickcopy]").forEach((btn) => {
    btn.onclick = () => {
      const inv = renderedInvestigations.get(container.id)
        || currentEphemeralInvestigation;
      if (!inv) return;
      const protection = selectedExportProtection(container,
        `export-protection-${inv.id || "ephemeral"}`);
      copyInvestigation(btn, inv, protection,
        "quick_copy");
    };
  });
  const collectOpenCar = () => {
    const body = { source: "OpenCar (opencar.data.gov.gr)" };
    let any = false;
    container.querySelectorAll("[data-oc]").forEach((el) => {
      if (el.value && el.value.trim()) { body[el.dataset.oc] = el.value.trim(); any = true; }
    });
    return any ? body : null;
  };
  container.querySelectorAll("[data-ocsave]").forEach((btn) => {
    btn.onclick = async () => {
      const body = collectOpenCar();
      if (!body) { alert(t("oc_status")); return; }
      try {
        await api(`/api/investigations/${btn.dataset.ocsave}/manual-checks`,
          { method: "POST", body: JSON.stringify(body) });
        const inv = await api(`/api/investigations/${btn.dataset.ocsave}`);
        $("result").innerHTML = renderInvestigation(inv);
        bindInvestigationActions($("result"));
        loadChecklist();
      } catch (e) { alert(e.message); }
    };
  });
  const doQuickSave = async (newCase) => {
    if (!lastQuick) return;
    const msgEl = container.querySelector("[data-quicksavemsg]");
    let newTitle = "";
    if (newCase) {
      newTitle = prompt(t("quick_case_prompt")) || "";
      if (!newTitle.trim()) return;
    }
    const sel = container.querySelector("[data-quicksave-case]");
    const oc = collectOpenCar();
    try {
      const inv = await api("/api/quick/save", { method: "POST",
        body: JSON.stringify({
          target: lastQuick.target, type: lastQuick.type,
          country: lastQuick.country, lang,
          profile: lastQuick.profile || scanProfile(),
          case_id: newCase ? null : (sel && sel.value ? Number(sel.value) : null),
          new_case_title: newTitle.trim(),
          manual_checks: oc ? [oc] : [] }) });
      if (inv.case_id) activeCaseId = inv.case_id;
      heroMode = "investigate"; applyHeroMode();
      $("result").innerHTML = renderInvestigation(inv);
      bindInvestigationActions($("result"));
      if (msgEl) msgEl.textContent = t("quick_saved");
      await loadInvestigations(); loadCases(); loadPivots(); loadGraph();
      loadTimeline(); loadRecent();
    } catch (e) { alert(e.message); }
  };
  container.querySelectorAll("[data-quicksave]").forEach((btn) => {
    btn.onclick = () => doQuickSave(false);
  });
  container.querySelectorAll("[data-quicksavenew]").forEach((btn) => {
    btn.onclick = () => doQuickSave(true);
  });
}


function showRunProgress(ctx) {
  const started = Date.now();
  const box = $(ctx.resultBoxId);
  box.innerHTML = `<div class="run-progress" role="status">
    <p><b>${esc(t("checking_sources_simple"))}</b>
    <span class="muted" data-run-elapsed>0s</span></p>
    <div class="progress"><div class="progress-indeterminate"></div></div>
    <button type="button" data-run-cancel>${esc(t("cancel_search"))}</button></div>`;
  const timer = setInterval(() => {
    const el = box.querySelector("[data-run-elapsed]");
    if (el && isCurrentRun(ctx)) el.textContent = Math.round((Date.now() - started) / 1000) + "s";
    else clearInterval(timer);
  }, 500);
  const btn = box.querySelector("[data-run-cancel]");
  if (btn) btn.onclick = () => { if (isCurrentRun(ctx)) cancelRun(ctx, "user"); };
  return ctx.controller.signal;
}
function isAbortError(e) {
  return e && (e.name === "AbortError" || /abort/i.test(e.message || ""));
}
// --- Quick search and full investigation ---
// The Name/Company card locks "person"; a legal form or a VAT number says
// which of the two it really is.
function selectedType(value) {
  const chosen = $("type").value || null;
  if (chosen !== "person" || activeSearchCard !== "person") return chosen;
  const detected = detectTypeJS(value);
  return ["company", "taxid"].includes(detected) ? detected : chosen;
}
async function runQuick(target, type, suppliedCtx = null) {
  const ctx = suppliedCtx || beginRun("home");
  const value = String(target ?? $("target").value ?? "").trim();
  if (!validateRunTarget(ctx, value)) return;
  clearToasts(); clearAllStaleResults();
  const signal = showRunProgress(ctx);
  const country = $("plate_country").value || "GR";
  const typeValue = type ?? selectedType(value);
  const profile = scanProfile();
  try {
    const inv = await api("/api/quick", { method: "POST", signal,
      body: JSON.stringify({ target: value, type: typeValue, country, lang,
        profile }) });
    if (!isCurrentRun(ctx)) return;
    lastQuick = { target: inv.target, type: inv.type,
                  country: inv.result.plate_country || country, profile };
    $(ctx.resultBoxId).innerHTML = renderInvestigation(inv);
    bindInvestigationActions($(ctx.resultBoxId));
    scrollToResult();
  } catch (e) {
    if (!isCurrentRun(ctx)) return; // superseded/navigation: discard silently
    $(ctx.resultBoxId).innerHTML = "";
    renderedInvestigations.delete(ctx.resultBoxId);
    if ($(ctx.duplicateBoxId)) $(ctx.duplicateBoxId).innerHTML = "";
    const message = isAbortError(e)
      ? runCancellationMessage(ctx, e)
      : (runCancellationMessage(ctx, e) || e.message);
    $(ctx.runErrorId).textContent = message;
    if (isAbortError(e) && ctx.cancelReason === "user") showToast(message);
  } finally {
    settleRunButtons(ctx);
  }
}

function applyHeroMode() {
  const quick = heroMode === "quick";
  $("mode-investigate").classList.toggle("active", !quick);
  $("mode-quick").classList.toggle("active", quick);
  $("hero-title").textContent = t(quick ? "quick_title" : "new_investigation");
  $("quick-note").classList.toggle("hidden", !quick);
  $("activecase").classList.toggle("hidden", quick);
  $("confidence").classList.toggle("hidden", quick);
  document.querySelector(".case-row").classList.toggle("hidden", quick);
  syncRunButtons();
}
function clearNewInvestigation() {
  invalidateRun("navigation");
  setLegacyRunRoute("home");
  Object.keys(cardInputs).forEach((k) => delete cardInputs[k]);
  $("target").value = ""; explicitType = ""; $("type").value = "";
  clearRunMessages();
  clearToasts(); clearStaleResults();
  saveDraft("target", "");
  selectSearchCard("all", false);
  $("target").dispatchEvent(new Event("input"));
}
$("mode-investigate").onclick = () => { heroMode = "investigate"; applyHeroMode(); clearNewInvestigation(); $("target").focus(); };
$("mode-quick").onclick = () => {
  invalidateRun("navigation"); clearToasts(); clearStaleResults(); clearRunMessages();
  setLegacyRunRoute("home");
  heroMode = "quick"; applyHeroMode(); $("target").focus();
};

// Full investigation. A 409 answer means the target was already searched;
// `force` runs it again.
async function runInvestigation(force = false, suppliedCtx = null) {
  if (heroMode === "quick" && !suppliedCtx) { await runQuick(); return; }
  const ctx = suppliedCtx || beginRun("home");
  const value = String($("target").value ?? "").trim();
  if (!validateRunTarget(ctx, value)) return;
  clearToasts(); clearAllStaleResults();
  const signal = showRunProgress(ctx);
  const payload = {
    target: value, type: selectedType(value),
    case_id: activeCaseId, confidence: $("confidence").value, lang, force,
    country: $("plate_country").value, profile: scanProfile() };
  try {
    const inv = await api("/api/investigate", { method: "POST", signal,
      body: JSON.stringify(payload) });
    if (!isCurrentRun(ctx)) return;
    saveDraft("target", "");
    $(ctx.resultBoxId).innerHTML = renderInvestigation(inv);
    bindInvestigationActions($(ctx.resultBoxId));
    await loadInvestigations(); loadGraph(); loadTimeline(); loadCases(); loadPivots(); loadRecent();
  } catch (e) {
    if (!isCurrentRun(ctx)) return; // superseded/navigation: discard silently
    $(ctx.resultBoxId).innerHTML = "";
    renderedInvestigations.delete(ctx.resultBoxId);
    if (isAbortError(e)) {
      const message = runCancellationMessage(ctx, e);
      $(ctx.runErrorId).textContent = message;
      if (ctx.cancelReason === "user") showToast(message);
    }
    if (e.status === 409 && e.payload && e.payload.existing) {
      const ex = e.payload.existing;
      $(ctx.duplicateBoxId).innerHTML = `<div class="seenbefore"><b data-i18n="duplicate_title">${esc(t("duplicate_title"))}</b>
        [${ex.id}] <span data-type-label="${esc(ex.type)}">${esc(typeLabel(ex.type))}</span> — ${esc(ex.target)} <span class="muted">${esc(ex.created_at)} UTC</span>
        <div class="row"><button type="button" data-dup-open class="primary" data-i18n="duplicate_open">${esc(t("duplicate_open"))}</button>
        <button type="button" data-dup-rerun data-i18n="duplicate_rerun">${esc(t("duplicate_rerun"))}</button></div></div>`;
      const dupBox = $(ctx.duplicateBoxId);
      dupBox.querySelector("[data-dup-open]").onclick = () => {
        if (currentView !== ctx.view) return;
        $(ctx.resultBoxId).innerHTML = renderInvestigation(ex);
        bindInvestigationActions($(ctx.resultBoxId));
      };
      dupBox.querySelector("[data-dup-rerun]").onclick = () => {
        if (currentView !== ctx.view) return;
        runInvestigation(true, beginRun(ctx.route));
      };
    } else if (!isAbortError(e)) {
      if ($(ctx.duplicateBoxId)) $(ctx.duplicateBoxId).innerHTML = "";
      $(ctx.runErrorId).textContent =
        runCancellationMessage(ctx, e) || e.message;
    }
  } finally {
    settleRunButtons(ctx);
  }
}
$("run").onclick = () => runInvestigation(false);

/* v2.19.0 autosave + plain-language help */
(function wireSimpleUi() {
  const hero = $("section-new");
  if (hero && !$("draftsaved")) {
    const el = document.createElement("span");
    el.id = "draftsaved"; el.className = "muted draft-saved";
    const caseRow = hero.querySelector(".case-row");
    if (caseRow) caseRow.appendChild(el);
  }
  const target = $("target");
  if (target) {
    target.addEventListener("input", () => saveDraft("target", target.value));
  }
  ["notetitle", "notebody"].forEach((id) => {
    const el = $(id);
    if (el) el.addEventListener("input", () => saveDraft(id, el.value));
  });
  const helpFor = (selectId, key) => {
    const sel = $(selectId); if (!sel) return;
    const label = sel.closest("label"); if (!label) return;
    const b = document.createElement("button");
    b.type = "button"; b.className = "help-btn"; b.textContent = "?";
    b.title = t(key); b.setAttribute("aria-label", t(key));
    b.dataset.i18nTitle = key; b.dataset.i18nAria = key;
    b.onclick = (e) => { e.preventDefault(); showToast(t(key)); };
    label.appendChild(b);
  };
  helpFor("confidence", "help_confidence");
  helpFor("profile", "help_profile");
})();
function restoreDrafts() {
  const target = $("target");
  if (target && !target.value) target.value = loadDraft("target");
  ["notetitle", "notebody"].forEach((id) => {
    const el = $(id);
    if (el && !el.value) el.value = loadDraft(id);
  });
}


async function loadInvestigations() {
  const params = new URLSearchParams();
  if (activeCaseId) params.set("case_id", activeCaseId);
  const fq = $("f_q"), ft = $("f_type"), fc = $("f_conf");
  if (fq && fq.value.trim()) params.set("q", fq.value.trim());
  if (ft && ft.value) params.set("type", ft.value);
  if (fc && fc.value) params.set("confidence", fc.value);
  if ($("f_pinned") && $("f_pinned").checked) params.set("pinned", "true");
  if ($("f_watched") && $("f_watched").checked) params.set("watched", "true");
  if ($("f_unassigned") && $("f_unassigned").checked) params.set("unassigned", "true");
  if ($("f_expiring") && $("f_expiring").checked) params.set("expiring", "true");
  if ($("f_tag") && $("f_tag").value.trim()) params.set("tag", $("f_tag").value.trim());
  const qs = params.toString();
  const path = "/api/investigations" + (qs ? `?${qs}` : "");
  investigationsCache = await api(path);
  renderInvestigationList();
}

function renderInvestigationList() {
  $("invlist").innerHTML = investigationsCache.length
    ? investigationsCache.map((inv) => `
      <div class="invitem" data-inv="${inv.id}">
        <b>${entityIcon(inv.type)} [${inv.id}] ${esc(typeLabel(inv.type))} — ${esc(inv.target)}</b> ${tagChips(inv.tags)}
        ${inv.pinned ? '<span class="badge">📌</span>' : ""}${inv.watched ? '<span class="badge">👁</span>' : ""}${inv.legal_hold ? '<span class="badge possible">⚖️</span>' : ""}
        ${inv.retention && inv.retention.days_remaining <= 30 ? `<span class="badge possible">⏳ ${esc(t("retention_expires_in", { days: Math.max(0, inv.retention.days_remaining), date: inv.retention.expires_at.slice(0, 10) }))}</span>` : ""}
        <span class="badge ${esc(confidenceCanonical(inv.confidence))}">${esc(confidenceLabel(inv.confidence))}</span>
        <div class="meta">${esc(inv.created_at)} UTC · ${esc(userDisplayName(inv.created_by))} · ${esc(displayResult(inv).summary || "")}</div>
        <div class="invitem-actions">${deleteInvBtn(inv)}</div>
      </div>`).join("")
    : `<div class="empty-state">🔎<p>${esc(t("empty_inv_hint"))}</p></div>`;
  bindDeleteButtons($("invlist"));
  document.querySelectorAll("[data-inv]").forEach((el) => {
    el.onclick = async (e) => {
      if (e.target.closest("[data-delete-inv]")) return;
      let inv = investigationsCache.find((i) => i.id === Number(el.dataset.inv));
      try { inv = await api(`/api/investigations/${el.dataset.inv}`); } catch { /* cached */ }
      $("result").innerHTML = renderInvestigation(inv);
      bindInvestigationActions($("result"));
      scrollToResult();
    };
  });
}

$("f_q").addEventListener("keydown", (event) => {
  if (event.key === "Enter" && !event.isComposing) $("f_apply").click();
});
$("f_apply").onclick = () => loadInvestigations();

async function loadRecent() {
  const box = $("recentbox");
  if (isDemoUser()) {
    if (box) box.innerHTML =
      `<div class="empty-state demo-empty-state"><p>${esc(t("demo_recent_empty"))}</p></div>`;
    if ($("recent-count")) $("recent-count").textContent = "0";
    return;
  }
  if (!box) return;
  try {
    const all = await api("/api/investigations");
    if ($("recent-count")) $("recent-count").textContent = all.length || "";
    const pinned = all.filter((i) => i.pinned).slice(0, 5);
    const recent = all.slice(0, 5);
    const row = (inv) => `<div class="invitem" data-recent="${inv.id}">
      <b>[${inv.id}] ${esc(typeLabel(inv.type))} — ${esc(inv.target)}</b>
      <div class="meta">${esc(inv.created_at)} UTC · ${esc(displayResult(inv).summary || "")}</div>
      <div class="invitem-actions">${deleteInvBtn(inv)}</div></div>`;
    box.innerHTML = (!pinned.length && !recent.length)
      ? `<p class="muted">${esc(t("no_investigations"))}</p>`
      : (pinned.length ? `<h3>${esc(t("pinned_label"))}</h3><div class="recentgrid">` + pinned.map(row).join("") + "</div>" : "") +
        (recent.length ? `<h3>${esc(t("recent_label"))}</h3><div class="recentgrid">` + recent.map(row).join("") + "</div>" : "");
    bindDeleteButtons(box);
    box.querySelectorAll("[data-recent]").forEach((el) => {
      el.onclick = async (e) => {
        if (e.target.closest("[data-delete-inv]")) return;
        try {
          const inv = await api(`/api/investigations/${el.dataset.recent}`);
          $("result").innerHTML = renderInvestigation(inv);
          bindInvestigationActions($("result"));
          scrollToResult();
        } catch (e) { alert(e.message); }
      };
    });
  } catch { /* auth transitions */ }
}

/* Case tabs are wired once, in activateCaseTab below (v2.21.1: a second
   handler here also fired for the "⋯ Περισσότερα" button, which has no
   data-tab, and hid every pane). */

/* ----------------------------------------------------------------- graph */
const TYPE_COLORS = { username: "#2f81f7", email: "#3fb950", domain: "#d29922",
                      ip: "#f85149",
    phone: "#bc8cff",
    image: "#39c5cf",
    url: "#ff7b72",
                      wallet: "#e3b341",
    iban: "#79c0ff",
    taxid: "#ffa657",
                      company: "#7ee787",
    hash: "#a5d6ff",
    file: "#d2a8ff", plate: "#f778ba", vin: "#ffa657", person: "#ff9e64", onion: "#bc8cff" };
function relationLabel(rel) {
  const map = { "συνεργάζεται με": "rel_works", "ιδιοκτήτης": "rel_owner",
    "συγγενής": "rel_relative", "συνδεδεμένος λογαριασμός": "rel_linked",
    "ίδιο πρόσωπο (πιθανό)": "rel_same", "συνδέεται με": "rel_connected",
    "άλλο": "rel_other", "συνεμφάνιση σε έρευνα": "rel_cooccur" };
  return map[rel] ? t(map[rel]) : rel;
}
const TRANSFORM_LABELS = { investigate: "tf_investigate", pivots: "tf_pivots",
  cross_case: "tf_cross_case", watch: "tf_watch", copy: "tf_copy",
  open_investigations: "tf_open", manual_link: "tf_link" };

function renderGraphDetail() {
  const node = graphCache && graphCache.nodes.find((n) => n.id === selectedGraphNodeId);
  if (!node) { $("graphdetail").innerHTML = ""; return; }
  const invs = investigationsCache.filter((i) => node.investigations.includes(i.id));
  const transforms = (node.transforms || []).map((a) =>
    `<button type="button" class="tf-btn" data-transform="${esc(a)}">${esc(t(TRANSFORM_LABELS[a] || a))}</button>`).join("");
  $("graphdetail").innerHTML = `<div class="tf-sheet">
    <h3><span class="entitydot" style="background:${TYPE_COLORS[node.type] || "#888"}"></span>
    ${esc(node.type)}: ${esc(node.value)}
    ${graphNewNodeIds.has(node.id) ? `<span class="badge newnode">${esc(t("graph_new_node"))}</span>` : ""}
    ${node.bridge ? `<span class="badge">${esc(t("graph_bridge"))}</span>` : ""}</h3>
    <p class="meta">${esc(t("graph_degree"))}: ${node.degree || 0} · centrality ${node.degree_centrality || 0} · betweenness ${node.betweenness || 0}</p>
    <h4>${esc(t("tf_title"))}</h4>
    <div class="tf-grid">${transforms}</div>
    <div id="tfresult"></div>` +
    (invs.length ? invs.map((i) => `<div class="invitem" data-openinv="${i.id}"><b>[${i.id}] ${esc(typeLabel(i.type))} — ${esc(i.target)}</b>
      <div class="meta">${esc(i.created_at)} UTC · ${esc(confidenceLabel(i.confidence))}</div></div>`).join("")
                 : `<p class="muted">${esc(t("graph_manual_no_inv"))}</p>`) + "</div>";
  $("graphdetail").querySelectorAll("[data-transform]").forEach((btn) => {
    btn.onclick = () => runTransform(node, btn.dataset.transform);
  });
  $("graphdetail").querySelectorAll("[data-openinv]").forEach((el) => {
    el.onclick = () => openInvestigation(Number(el.dataset.openinv));
  });
}

// --- Stored investigations, relations and graph ---
async function openInvestigation(id) {
  try {
    const inv = await api(`/api/investigations/${id}`);
    $("result").innerHTML = renderInvestigation(inv);
    bindInvestigationActions($("result"));
    scrollToResult();
  } catch (e) { alert(e.message); }
}

async function runTransform(node, action) {
  const out = $("tfresult");
  try {
    if (action === "copy") {
      await navigator.clipboard.writeText(node.value);
      out.innerHTML = `<p class="muted">${esc(t("tf_copied"))}</p>`; return;
    }
    if (action === "manual_link") {
      $("link_src").value = node.id;
      $("link_dst").focus();
      $("link_src").scrollIntoView({ behavior: "smooth", block: "center" });
      return;
    }
    if (action === "open_investigations") {
      if (node.investigations.length) openInvestigation(node.investigations[0]);
      return;
    }
    const before = new Set((graphCache.nodes || []).map((n) => n.id));
    const res = await api(`/api/cases/${activeCaseId}/transform`, {
      method: "POST",
      body: JSON.stringify({ entity_id: node.id, action, lang,
                             profile: scanProfile() }) });
    if (action === "investigate") {
      graphNewNodeIds = new Set((res.graph.nodes || [])
        .map((n) => n.id).filter((id) => !before.has(id)));
      await loadInvestigations();
      await loadGraph();
      selectedGraphNodeId = node.id; renderGraphDetail();
      if (res.investigation) {
        $("result").innerHTML = renderInvestigation(res.investigation);
        bindInvestigationActions($("result"));
      }
      return;
    }
    if (action === "pivots") {
      out.innerHTML = res.pivots.length ? res.pivots.map((p) =>
        `<div class="pivotitem"><b>${esc(p.type)}: ${esc(p.value)}</b>
         <span class="muted">${esc(p.source_entity || "")}</span></div>`).join("")
        : `<p class="muted">${esc(t("tf_no_pivots"))}</p>`;
    } else if (action === "cross_case") {
      const others = (res.matches || []).filter((m) => m.case_id !== activeCaseId);
      out.innerHTML = others.length ? others.map((m) =>
        `<div class="invitem" data-openinv="${m.id}"><b>[${m.id}] ${esc(m.type)} — ${esc(m.target)}</b>
         <div class="meta">${esc(m.case_title || "")} · ${esc(m.created_at)} UTC</div></div>`).join("")
        : `<p class="muted">${esc(t("tf_no_matches"))}</p>`;
      out.querySelectorAll("[data-openinv]").forEach((el) => {
        el.onclick = () => openInvestigation(Number(el.dataset.openinv));
      });
    } else if (action === "watch") {
      out.innerHTML = `<p class="muted">${esc(t("tf_watched"))}</p>`;
      loadInvestigations();
    }
  } catch (e) { out.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
}

async function loadCorrelations(confidence = "") {
  const boxes = [$("correlations"), $("correlations-tab")];
  const caseId = activeCaseId;
  const label = (key) => lang === "en" ? key.replaceAll("_", " ") : ({
    vin: "Αριθμός πλαισίου", bridge: "Γέφυρα", shared_entity: "Κοινή οντότητα", similar_name: "Παρόμοιο όνομα",
    same_hash: "Ίδιο αποτύπωμα", avatar_url: "Εικόνα προφίλ", profile_url: "Σύνδεσμος προφίλ",
    target: "Στόχος", reported: "Αναφορά πηγής", extracted: "Εξαγωγή από κείμενο",
    candidate: "Υποψήφιο στοιχείο"
  }[key] || typeLabel(key));
  if (activeCaseId === null) { boxes.forEach((box) => { box.innerHTML = ""; }); return; }
  try {
    const data = await api(`/api/cases/${activeCaseId}/correlations` +
      (confidence ? `?confidence=${encodeURIComponent(confidence)}` : ""));
    if (caseId !== activeCaseId) return;
    correlationsCache = data.correlations;
    const rows = data.correlations.map((c) => {
      const ents = c.entities.map((e) => `${label(e.type)}: ${e.value}`).join(" · ");
      const expl = lang === "en" ? c.explanation_en : c.explanation_el;
      const evidence = c.evidence.map((ev) =>
        `<div class="invitem" data-openinv="${ev.investigation_id}">
           <b>[${ev.investigation_id}] ${esc(label(ev.type))} — ${esc(ev.target)}</b>
           <div class="meta">${esc(ev.case_title || "")} · ${esc(ev.created_at)} UTC · ${esc(label(ev.via))}</div></div>`).join("");
      return `<details class="corritem">
        <summary><span class="badge ${esc(confidenceCanonical(c.confidence))}">${esc(confidenceLabel(c.confidence))}</span>
        <b>${esc(ents)}</b>${c.cross_case ? ` <span class="badge">${esc(t("corr_cross_case"))}</span>` : ""}
        <span class="muted">${esc(label(c.kind))}</span></summary>
        <p>${esc(expl)}</p>
        <h4>${esc(t("corr_evidence"))}</h4>${evidence}</details>`;
    }).join("");
    const html = `<h3>${esc(t("corr_title"))} <span class="badge">${data.count}</span></h3>
      <p class="muted">${esc(t("corr_note"))}</p>
      <div class="row">
        <select class="corrfilter">
          <option value="">${esc(t("corr_filter_all"))}</option>
          ${["επιβεβαιωμένο", "πιθανό"].map((c) =>
            `<option value="${c}" ${c === confidence ? "selected" : ""}>${esc(confidenceLabel(c))}</option>`).join("")}
        </select>
      </div>` + (rows || `<p class="muted">${esc(t("corr_none"))}</p>`);
    for (const box of boxes) {
      box.innerHTML = html;
      box.querySelector(".corrfilter").onchange = (event) => loadCorrelations(event.target.value);
      box.querySelectorAll("[data-openinv]").forEach((el) => {
        el.onclick = () => openInvestigation(Number(el.dataset.openinv));
      });
    }
    setBadge("badge-correlations", data.count);
  } catch (e) {
    if (caseId === activeCaseId) boxes.forEach((box) => {
      box.innerHTML = `<p class="error">${esc(e.message)}</p>`;
    });
  }
}

function renderLinkList() {
  const box = $("linklist");
  const links = (graphCache && graphCache.links) || [];
  box.innerHTML = links.length ? `<h4>${esc(t("graph_relations"))}</h4>` + links.map((l) =>
    `<div class="pivotitem linkitem">
       <span><b>${esc(l.source_entity)}</b> — ${esc(relationLabel(l.relation))} → <b>${esc(l.target_entity)}</b>
       <span class="badge ${esc(confidenceCanonical(l.confidence))}">${esc(confidenceLabel(l.confidence))}</span>
       ${l.note ? `<div class="meta">${esc(l.note)}</div>` : ""}
       <div class="meta">${esc(l.created_by)} · ${esc(l.created_at)} UTC</div></span>
       <span class="row">
         <button type="button" data-editlink="${l.id}">${esc(t("link_edit"))}</button>
         <button type="button" data-deletelink="${l.id}">${esc(t("link_delete"))}</button>
       </span></div>`).join("") : "";
  box.querySelectorAll("[data-editlink]").forEach((btn) => {
    btn.onclick = () => {
      const l = links.find((x) => x.id === Number(btn.dataset.editlink));
      if (!l) return;
      editingLinkId = l.id;
      $("link_src").value = l.source_entity;
      $("link_dst").value = l.target_entity;
      $("link_rel").value = l.relation;
      $("link_conf").value = confidenceCanonical(l.confidence);
      $("link_note").value = l.note || "";
      $("addlink").textContent = t("link_save");
      $("link_src").scrollIntoView({ behavior: "smooth", block: "center" });
    };
  });
  box.querySelectorAll("[data-deletelink]").forEach((btn) => {
    btn.onclick = async () => {
      if (!confirm(t("link_confirm_delete"))) return;
      try {
        await api(`/api/cases/${activeCaseId}/links/${btn.dataset.deletelink}`,
          { method: "DELETE" });
        loadGraph();
      } catch (e) { alert(e.message); }
    };
  });
}

function graphSvgMarkup(g, nodes, edges, W, H, pos) {
  const edgeSvg = edges.map((e) => {
    const [x1, y1] = pos[e.source], [x2, y2] = pos[e.target];
    const mx = (x1 + x2) / 2, my = (y1 + y2) / 2;
    return `<line x1="${x1}" y1="${y1}" x2="${x2}" y2="${y2}"
      class="${e.manual ? "edge-manual" : "edge-auto"}"
      stroke="${e.manual ? "#f778ba" : "#4d9fff"}"
      stroke-width="${e.manual ? 3 : 1.2}" ${e.manual ? 'stroke-dasharray="6 3"' : ""}>
      <title>${esc(relationLabel(e.relation))}${e.note ? " — " + esc(e.note) : ""}</title></line>` +
      (e.manual ? `<text x="${mx}" y="${my - 4}" text-anchor="middle" class="edge-label">${esc(relationLabel(e.relation))}</text>` : "");
  }).join("");
  const nodeSvg = nodes.map((n) => {
    const [x, y] = pos[n.id];
    const label = n.value.length > 26 ? n.value.slice(0, 25) + "…" : n.value;
    const isNew = graphNewNodeIds.has(n.id);
    return `<g data-node="${esc(n.id)}" style="cursor:pointer" class="${isNew ? "node-new" : ""}">
      ${isNew ? `<circle cx="${x}" cy="${y}" r="20" fill="none" stroke="#3fb950" stroke-width="2.5"></circle>` : ""}
      <circle cx="${x}" cy="${y}" r="${13 + Math.min(8, (n.degree || 0) * 1.5)}" fill="${TYPE_COLORS[n.type] || "#888"}"></circle>
      <text x="${x}" y="${y + 30}" text-anchor="middle">${esc(label)}</text>
      <text x="${x}" y="${y + 43}" text-anchor="middle" fill="#8b949e">${esc(n.type)}${n.bridge ? " · " + esc(t("graph_bridge")) : ""}</text></g>`;
  }).join("");
  const vb = graphViewBox || `0 0 ${W} ${H}`;
  return `<svg id="graphsvg" viewBox="${vb}" style="width:100%;height:auto;touch-action:none">${edgeSvg}${nodeSvg}</svg>`;
}

function downloadBlob(blob, name) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 2000);
}

// Draws the case's entity graph as SVG.
async function loadGraph() {
  const box = $("graph");
  if (activeCaseId === null) {
    graphCache = null; renderGraphDetail();
    box.innerHTML = `<p class="muted">${esc(t("graph_select_case"))}</p>`;
    loadCorrelations(); $("linklist").innerHTML = ""; return;
  }
  const g = await api(`/api/cases/${activeCaseId}/graph`);
  graphCache = g;
  loadCorrelations();
  if (!g.nodes.length) {
    renderGraphDetail(); renderLinkList();
    box.innerHTML = `<p class="muted">${esc(t("graph_no_entities"))}</p>`; return;
  }
  const types = [...new Set(g.nodes.map((n) => n.type))].sort();
  const mobile = window.matchMedia("(max-width: 900px)").matches;
  box.innerHTML = `
    <div class="row graph-controls">
      <input id="graphsearch" type="search" placeholder="${esc(t("graph_search"))}">
      <select id="graphfiltertype"><option value="">${esc(t("graph_filter_type"))}</option>
        ${types.map((ty) => `<option value="${esc(ty)}">${esc(ty)}</option>`).join("")}</select>
      <select id="graphfilterconf"><option value="">${esc(t("graph_filter_conf"))}</option>
        ${["επιβεβαιωμένο", "πιθανό", "ανεπιβεβαίωτο"].map((c) =>
          `<option value="${c}">${esc(confidenceLabel(c))}</option>`).join("")}</select>
      <label class="checkrow"><input type="checkbox" id="graphonlyconnected">
        ${esc(t("graph_only_connected"))}</label>
      <button type="button" id="graphfit">${esc(t("graph_fit"))}</button>
      <button type="button" id="graphexportsvg">${esc(t("graph_export_svg"))}</button>
      <button type="button" id="graphexportpng">${esc(t("graph_export_png"))}</button>
      <span class="badge">${esc(t("corr_title"))}: ${g.correlations_count || 0}</span>
    </div>
    <div class="graph-toggle row" role="group">
      <button type="button" data-graphview="list" class="${mobile ? "primary" : ""}">${esc(t("graph_view_list"))}</button>
      <button type="button" data-graphview="graph" class="${mobile ? "" : "primary"}">${esc(t("graph_view_graph"))}</button>
    </div>
    <div id="graphbody"></div>
    <div id="graphcentral"></div>`;
  const renderBody = () => {
    const q = $("graphsearch").value.trim().toLowerCase();
    const ftype = $("graphfiltertype").value;
    const fconf = $("graphfilterconf").value;
    const onlyConn = $("graphonlyconnected").checked;
    let nodes = g.nodes.filter((n) =>
      (!q || n.value.toLowerCase().includes(q) || n.id.toLowerCase().includes(q)) &&
      (!ftype || n.type === ftype) && (!onlyConn || (n.degree || 0) > 0));
    let edges = g.edges.filter((e) =>
      nodes.some((n) => n.id === e.source) && nodes.some((n) => n.id === e.target));
    if (fconf) {
      edges = edges.filter((e) => e.manual &&
        confidenceCanonical(e.confidence) === fconf);
      const keep = new Set(edges.flatMap((e) => [e.source, e.target]));
      nodes = nodes.filter((n) => keep.has(n.id));
    }
    const W = 820, H = Math.max(360, nodes.length * 34), cx = W / 2, cy = H / 2;
    const R = Math.max(60, Math.min(cx, cy) - 90);
    const pos = {};
    nodes.forEach((n, i) => {
      const a = (2 * Math.PI * i) / Math.max(1, nodes.length) - Math.PI / 2;
      pos[n.id] = nodes.length === 1 ? [cx, cy] : [cx + R * Math.cos(a), cy + R * Math.sin(a)];
    });
    const byId = {}; g.nodes.forEach((n) => { byId[n.id] = n; });
    const entityList = nodes.map((n) => `
      <button type="button" class="entityitem" data-node="${esc(n.id)}">
        <span class="entitydot" style="background:${TYPE_COLORS[n.type] || "#888"}"></span>
        <span class="entitymain"><b>${esc(n.value)}</b>
        ${graphNewNodeIds.has(n.id) ? `<span class="badge newnode">${esc(t("graph_new_node"))}</span>` : ""}
        <span class="meta">${esc(n.type)} · ${esc(t("graph_degree"))} ${n.degree || 0}${n.bridge ? " · " + esc(t("graph_bridge")) : ""} · ${esc(t("case_investigations_count", { count: (n.investigations || []).length }))}</span></span>
      </button>`).join("");
    const relations = edges.length ? `<h3>${esc(t("graph_relations"))}</h3>` + edges.map((e) =>
      `<div class="pivotitem"><b>${esc(byId[e.source] ? byId[e.source].value : e.source)}</b>
       <span class="muted">— ${esc(relationLabel(e.relation || ""))} →</span>
       <b>${esc(byId[e.target] ? byId[e.target].value : e.target)}</b>
       ${e.manual ? `<span class="badge">${esc(confidenceLabel(e.confidence))}</span>` : ""}</div>`).join("") : "";
    const listFirst = box.querySelector("[data-graphview='list']").classList.contains("primary");
    $("graphbody").innerHTML = `
      <div class="graph-list ${listFirst ? "" : "hidden"}">${entityList}${relations}</div>
      <div class="graph-svg ${listFirst ? "hidden" : ""}">
        ${graphSvgMarkup(g, nodes, edges, W, H, pos)}
        <p class="muted">${Object.entries(TYPE_COLORS).map(([ty, c]) =>
          `<span style="color:${c}">●</span> ${ty}`).join(" · ")}</p>
      </div>`;
    $("graphbody").querySelectorAll("[data-node]").forEach((el) => {
      let pressTimer = null;
      const select = () => {
        selectedGraphNodeId = el.dataset.node; renderGraphDetail();
        if (window.matchMedia("(max-width: 900px)").matches)
          $("graphdetail").scrollIntoView({ behavior: "smooth", block: "start" });
      };
      el.onclick = select;
      el.onpointerdown = () => { pressTimer = setTimeout(select, 550); };
      el.onpointerup = el.onpointerleave = () => clearTimeout(pressTimer);
    });
    const svg = $("graphsvg");
    if (svg) {  // pan + wheel zoom on viewBox
      let drag = null;
      svg.onpointerdown = (ev) => {
        if (ev.target.closest("[data-node]")) return;
        drag = { x: ev.clientX, y: ev.clientY, vb: svg.viewBox.baseVal };
        svg.setPointerCapture(ev.pointerId);
      };
      svg.onpointermove = (ev) => {
        if (!drag) return;
        const scale = drag.vb.width / svg.clientWidth;
        const vb = { x: drag.vb.x - (ev.clientX - drag.x) * scale,
                     y: drag.vb.y - (ev.clientY - drag.y) * scale,
                     width: drag.vb.width, height: drag.vb.height };
        graphViewBox = `${vb.x} ${vb.y} ${vb.width} ${vb.height}`;
        svg.setAttribute("viewBox", graphViewBox);
      };
      svg.onpointerup = () => { drag = null; };
      svg.onwheel = (ev) => {
        ev.preventDefault();
        const vb = svg.viewBox.baseVal;
        const factor = ev.deltaY > 0 ? 1.15 : 0.87;
        const w = Math.min(4000, Math.max(150, vb.width * factor));
        const h = vb.height * (w / vb.width);
        graphViewBox = `${vb.x + (vb.width - w) / 2} ${vb.y + (vb.height - h) / 2} ${w} ${h}`;
        svg.setAttribute("viewBox", graphViewBox);
      };
    }
    $("graphcentral").innerHTML = (g.central || []).length ?
      `<h3>${esc(t("graph_central"))}</h3>` + g.central.map((c) =>
        `<div class="pivotitem"><span class="entitydot" style="background:${TYPE_COLORS[c.type] || "#888"}"></span>
         <b>${esc(c.value)}</b> <span class="muted">${esc(c.type)} · ${esc(t("graph_degree"))} ${c.degree}
         · centrality ${c.degree_centrality} · betweenness ${c.betweenness}${c.bridge ? " · " + esc(t("graph_bridge")) : ""}</span></div>`).join("") : "";
  };
  ["graphsearch", "graphfiltertype", "graphfilterconf", "graphonlyconnected"]
    .forEach((id) => { $(id).oninput = renderBody; $(id).onchange = renderBody; });
  box.querySelectorAll("[data-graphview]").forEach((btn) => {
    btn.onclick = () => {
      box.querySelectorAll("[data-graphview]").forEach((b) =>
        b.classList.toggle("primary", b === btn));
      renderBody();
    };
  });
  $("graphfit").onclick = () => { graphViewBox = null; renderBody(); };
  $("graphexportsvg").onclick = () => {
    const svg = $("graphsvg");
    if (!svg) return;
    const clone = svg.cloneNode(true);
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    clone.setAttribute("style", "background:#0b0f14");
    downloadBlob(new Blob([clone.outerHTML], { type: "image/svg+xml" }),
      `case-${activeCaseId}-graph.svg`);
  };
  $("graphexportpng").onclick = () => {
    const svg = $("graphsvg");
    if (!svg) return;
    const clone = svg.cloneNode(true);
    clone.setAttribute("xmlns", "http://www.w3.org/2000/svg");
    const img = new Image();
    img.onload = () => {
      const canvas = document.createElement("canvas");
      canvas.width = img.width * 2; canvas.height = img.height * 2;
      const ctx = canvas.getContext("2d");
      ctx.fillStyle = "#0b0f14"; ctx.fillRect(0, 0, canvas.width, canvas.height);
      ctx.drawImage(img, 0, 0, canvas.width, canvas.height);
      canvas.toBlob((blob) => downloadBlob(blob, `case-${activeCaseId}-graph.png`));
    };
    img.src = "data:image/svg+xml;charset=utf-8," +
      encodeURIComponent(clone.outerHTML);
  };
  renderBody();
  renderGraphDetail();
  renderLinkList();
}
$("addlink").onclick = async () => {
  if (activeCaseId === null) { alert(t("select_case")); return; }
  const body = {
    source_entity: $("link_src").value.trim(),
    target_entity: $("link_dst").value.trim(),
    relation: $("link_rel").value,
    confidence: $("link_conf").value,
    note: $("link_note").value.trim() };
  try {
    if (editingLinkId) {
      await api(`/api/cases/${activeCaseId}/links/${editingLinkId}`,
        { method: "PUT", body: JSON.stringify(body) });
      editingLinkId = null;
      $("addlink").textContent = t("link_btn");
    } else {
      await api(`/api/cases/${activeCaseId}/links`,
        { method: "POST", body: JSON.stringify(body) });
    }
    $("link_note").value = "";
    loadGraph();
  } catch (e) { alert(e.message); }
};

/* ------------------------------------------------------- timeline / notes */
/* ------------------------------------------------------------- bulk/image */
let bulkCancelled = false;
$("cancelbulk").onclick = () => { bulkCancelled = true; };
$("runbulk").onclick = async () => {
  const lines = $("bulktext").value.split("\n").map((x) => x.trim()).filter(Boolean).slice(0, 50);
  if (!lines.length) return;
  bulkCancelled = false;
  $("runbulk").disabled = true;
  $("cancelbulk").classList.remove("hidden");
  const profile = scanProfile("bulk_profile");
  let done = 0, ok = 0, duplicates = 0;
  const rows = [];
  const render = () => {
    $("bulkresult").innerHTML =
      `<p><b>${esc(t("bulk_progress", { done, total: lines.length }))}</b> · ${ok} ${esc(t("bulk_successful"))} · ${duplicates} ${esc(t("bulk_duplicates"))}</p>` +
      rows.join("");
  };
  render();
  for (const line of lines) {
    if (bulkCancelled) {
      rows.push(`<div class="invitem" style="cursor:default">⏹ ${esc(t("bulk_cancelled"))}</div>`);
      render();
      break;
    }
    const parts = line.split(",");
    const target = parts[0].trim();
    const type = parts.length > 1 ? parts[parts.length - 1].trim() : null;
    try {
      const inv = await api("/api/investigate", { method: "POST",
    body: JSON.stringify({
        target, type: type || null, case_id: activeCaseId, lang, profile }) });
      ok += 1;
      const scan = inv.result.scan || {};
      rows.push(`<div class="invitem" style="cursor:default">✓ ${esc(target)}
        <span class="badge">${esc(typeLabel(inv.type))}</span> <span class="badge">${esc(profileLabel(scan.profile || profile))}</span>
        <span class="muted">${esc(displayResult(inv).summary || "")}</span>
        <div class="muted">${esc(t("bulk_modules", {
          used: (scan.modules_used || []).length,
          skipped: (scan.modules_skipped || []).length }))}</div>
        ${(inv.seen_before || []).length ? `<div class="seenbefore">${esc(t("bulk_seen_before", { count: inv.seen_before.length }))}</div>` : ""}</div>`);
    } catch (e) {
      if (e.status === 409) {
        duplicates += 1;
        rows.push(`<div class="invitem" style="cursor:default">🔁 ${esc(target)}
          <span class="muted" data-i18n="duplicate_title">${esc(t("duplicate_title"))}</span></div>`);
      } else {
        rows.push(`<div class="invitem" style="cursor:default">✗ ${esc(target)}
          <span class="error">${esc(e.message)}</span></div>`);
      }
    }
    done += 1; render();
  }
  await loadInvestigations(); loadGraph(); loadTimeline(); loadCases(); loadPivots(); loadRecent();
  $("runbulk").disabled = false;
  $("cancelbulk").classList.add("hidden");
};
/* QA-017 image recovery state machine. The File object lives in state,
   not only in the <input>, so the input can be cleared after selection
   and choosing the exact same file again still fires change/retry. */
let lastImageInvId = null;
let imageAnalysisRunning = false; // compatibility alias, synced from imageState
const rphotoCandidates = [];
let rphotoPreviewUrl = "";
const imageState = {
  file: null, signature: "", previewUrl: "", width: 0, height: 0,
  crop: { x: 0, y: 0, w: 100, h: 100 }, generation: 0,
  running: false, controller: null, cancelReason: "", failed: false,
  statusKey: "", statusVars: {}, suppressCropInvalidation: false,
};
// --- Image analysis: the chosen file is held in imageState ---
function imageSignature(file) {
  return file ? [file.name || "", file.size || 0, file.lastModified || 0,
    file.type || ""].join("|") : "";
}
function readCropValues() {
  const val = (id, fallback) => {
    const n = Number($(id) && $(id).value);
    return Number.isFinite(n) ? n : fallback;
  };
  return { x: val("rphoto_x", 0), y: val("rphoto_y", 0),
    w: val("rphoto_w", 100), h: val("rphoto_h", 100) };
}
function writeCropValues(crop) {
  imageState.suppressCropInvalidation = true;
  [["rphoto_x", crop.x], ["rphoto_y", crop.y],
   ["rphoto_w", crop.w], ["rphoto_h", crop.h]].forEach(([id, value]) => {
    if ($(id)) $(id).value = value;
  });
  imageState.crop = { ...crop };
  imageState.suppressCropInvalidation = false;
}
function setImageStatus(key, vars = {}) {
  imageState.statusKey = key; imageState.statusVars = vars;
  const status = $("rphoto_preview_status");
  if (status) status.textContent = key ? t(key, vars) : "";
}
function syncImageControls() {
  imageAnalysisRunning = imageState.running;
  const hasFile = !!imageState.file;
  const runBtn = $("runimage");
  if (runBtn) {
    runBtn.disabled = !hasFile || imageState.running;
    runBtn.setAttribute("aria-disabled", runBtn.disabled ? "true" : "false");
    if (imageState.running) runBtn.setAttribute("aria-busy", "true");
    else runBtn.setAttribute("aria-busy", "false");
    runBtn.textContent = t(imageState.failed ? "image_retry" : "run_image");
  }
  const retry = $("image_retry");
  if (retry) {
    retry.classList.toggle("hidden", !hasFile || imageState.running || !imageState.failed);
    retry.disabled = !hasFile || imageState.running;
    retry.textContent = t("image_retry");
  }
  const cancel = $("image_cancel");
  if (cancel) {
    cancel.classList.toggle("hidden", !imageState.running);
    cancel.disabled = !imageState.running;
    cancel.textContent = t("image_cancel");
  }
  ["imagefile", "rphoto_demo_sample", "rphoto_crop_download",
   "rphoto_crop_use", "rphoto_x", "rphoto_y", "rphoto_w", "rphoto_h"]
    .forEach((id) => { if ($(id)) $(id).disabled = imageState.running
      || (id.startsWith("rphoto_") && id !== "rphoto_demo_sample" && !hasFile); });
  const add = $("rphoto_add");
  if (add) add.disabled = imageState.running;
  if (imageState.statusKey) setImageStatus(imageState.statusKey, imageState.statusVars);
  const img = $("rphoto_preview");
  if (img) img.alt = t("rphoto_preview_alt");
}
function invalidateImageResult(messageKey = "image_stale_cleared") {
  lastImageInvId = null;
  rphotoCandidates.length = 0;
  renderRphotoCandidates();
  if ($("imageresult")) $("imageresult").innerHTML = "";
  renderedInvestigations.delete("imageresult");
  if ($("rphoto_msg")) $("rphoto_msg").textContent = "";
  imageState.failed = false;
  if (messageKey) setImageStatus(messageKey);
}
function restoreImagePreview() {
  const img = $("rphoto_preview"); if (!img) return;
  if (imageState.previewUrl) {
    img.src = imageState.previewUrl;
    img.classList.remove("hidden");
  } else {
    img.removeAttribute("src"); img.classList.add("hidden");
  }
  writeCropValues(imageState.crop);
}
function rphotoFileDataUrl(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result || ""));
    reader.onerror = () => reject(reader.error || new Error("read"));
    reader.readAsDataURL(file);
  });
}
async function decodeImagePreview(url) {
  const probe = new Image();
  probe.src = url;
  if (typeof probe.decode === "function") await probe.decode();
  else await new Promise((resolve, reject) => {
    probe.onload = resolve; probe.onerror = reject;
    if (probe.complete && probe.naturalWidth) resolve();
  });
  if (!probe.naturalWidth || !probe.naturalHeight) throw new Error("decode");
  return { width: probe.naturalWidth, height: probe.naturalHeight };
}
// Single entry point for a new image (file picker, paste, demo sample).
async function setImageFile(file, suppliedDataUrl = "", opts = {}) {
  if (!file || imageState.running) return false;
  const signature = imageSignature(file);
  if (imageState.file === file && signature === imageState.signature && !opts.force) {
    /* Same image reselected: preserve preview, crop, result, candidates. */
    restoreImagePreview();
    setImageStatus(imageState.failed ? "image_preserved" : "rphoto_preview_ready",
      imageState.failed ? {} : { width: imageState.width, height: imageState.height });
    syncImageControls();
    return true;
  }
  const generation = ++imageState.generation;
  const previous = { ...imageState, crop: { ...imageState.crop } };
  try {
    const url = suppliedDataUrl || await rphotoFileDataUrl(file);
    if (!url.startsWith("data:image/")) throw new Error("mime");
    const dims = await decodeImagePreview(url);
    if (generation !== imageState.generation) return false; // stale preview
    imageState.file = file; imageState.signature = signature;
    imageState.previewUrl = url; rphotoPreviewUrl = url;
    imageState.width = dims.width; imageState.height = dims.height;
    imageState.failed = false;
    if (!opts.preserveCrop) writeCropValues({ x: 0, y: 0, w: 100, h: 100 });
    else writeCropValues(previous.crop);
    restoreImagePreview();
    invalidateImageResult("");
    setImageStatus("rphoto_preview_ready", dims);
    syncImageControls();
    return true;
  } catch {
    if (generation !== imageState.generation) return false;
    /* Invalid new file: previous image/crop/result remain usable. */
    Object.assign(imageState, previous);
    restoreImagePreview();
    setImageStatus(previous.file ? "image_invalid_preserved" : "rphoto_preview_failed");
    syncImageControls();
    return false;
  }
}
async function rphotoPreview(file, suppliedDataUrl = "") {
  return setImageFile(file, suppliedDataUrl);
}
async function runImageAnalysis() {
  if (imageState.running) return false; // no duplicate analysis
  const file = imageState.file;
  if (!file) { alert(t("select_image")); syncImageControls(); return false; }
  const generation = imageState.generation;
  const controller = new AbortController();
  imageState.running = true; imageState.controller = controller;
  imageState.cancelReason = ""; imageState.failed = false;
  // File and crop changes already invalidate the rendered record.
  const previous = renderedInvestigations.get("imageresult");
  syncImageControls();
  const form = new FormData();
  form.append("file", file); form.append("lang", lang);
  if (activeCaseId !== null) form.append("case_id", activeCaseId);
  try {
    const res = await fetch("/api/image", { method: "POST", body: form,
      credentials: "same-origin", headers: { "X-Lang": lang },
      signal: controller.signal });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error(normalizeApiError(data, res.status));
    if (generation !== imageState.generation) return false; // stale response
    lastImageInvId = data.id || null;
    $("imageresult").innerHTML = renderInvestigation(data);
    bindInvestigationActions($("imageresult"));
    Promise.allSettled([loadInvestigations(), loadCases()]);
    return true;
  } catch (e) {
    if (generation !== imageState.generation) return false;
    imageState.failed = true;
    const cancelled = e && e.name === "AbortError";
    const message = cancelled ? t("image_cancelled")
      : `${runCancellationMessage(null, e) || e.message} ${t("image_analysis_failed_retry")}`;
    const box = $("imageresult");
    if (box && previous && renderedInvestigations.get(box.id) === previous) {
      box.querySelector("[data-retry-error]")?.remove();
      const notice = document.createElement("p");
      notice.dataset.retryError = "1";
      notice.className = "error";
      notice.setAttribute("role", "alert");
      notice.textContent = message + (lang === "el"
        ? " Εμφανίζεται η τελευταία επιτυχής ανάλυση της ίδιας εικόνας."
        : " Showing the last successful analysis of this image.");
      box.prepend(notice);
    } else if (box) {
      box.innerHTML = `<p class="error">${esc(message)}</p>`;
    }
    setImageStatus(cancelled ? "image_cancelled" : "image_preserved");
    return false;
  } finally {
    if (imageState.controller === controller) {
      imageState.running = false; imageState.controller = null;
    }
    syncImageControls();
  }
}
if ($("runimage")) $("runimage").onclick = () => runImageAnalysis();
if ($("image_retry")) $("image_retry").onclick = () => runImageAnalysis();
if ($("image_cancel")) $("image_cancel").onclick = () => {
  if (imageState.controller) {
    imageState.cancelReason = "user";
    imageState.controller.abort();
  }
};
if ($("imagefile")) $("imagefile").addEventListener("change", async (event) => {
  const file = event.target.files && event.target.files[0];
  event.target.value = ""; // same-file reselection must fire again
  if (!file) { restoreImagePreview(); syncImageControls(); return; }
  await setImageFile(file);
});
["rphoto_x", "rphoto_y", "rphoto_w", "rphoto_h"].forEach((id) => {
  if (!$(id)) return;
  $(id).addEventListener("input", () => {
    if (imageState.suppressCropInvalidation || imageState.running) return;
    const next = readCropValues();
    const changed = JSON.stringify(next) !== JSON.stringify(imageState.crop);
    imageState.crop = next;
    if (changed && imageState.file) invalidateImageResult();
    syncImageControls();
  });
});
async function rphotoCropBlob() {
  const file = imageState.file; if (!file) return null;
  const bmp = await createImageBitmap(file);
  try {
    const crop = readCropValues();
    const x = Math.min(90, Math.max(0, crop.x)) / 100 * bmp.width;
    const y = Math.min(90, Math.max(0, crop.y)) / 100 * bmp.height;
    const w = Math.max(10, Math.min(100, crop.w)) / 100 * bmp.width;
    const h = Math.max(10, Math.min(100, crop.h)) / 100 * bmp.height;
    const canvas = document.createElement("canvas");
    canvas.width = Math.max(1, Math.round(Math.min(w, bmp.width - x)));
    canvas.height = Math.max(1, Math.round(Math.min(h, bmp.height - y)));
    canvas.getContext("2d").drawImage(bmp, x, y, canvas.width, canvas.height,
      0, 0, canvas.width, canvas.height);
    return await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
  } finally { if (bmp.close) bmp.close(); }
}
if ($("rphoto_crop_download")) $("rphoto_crop_download").onclick = async () => {
  if (!imageState.file) { alert(t("select_image")); return; }
  try {
    const blob = await rphotoCropBlob();
    if (!blob) throw new Error("crop");
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob); a.download = "reverse-photo-crop.png"; a.click();
    setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  } catch { setImageStatus("image_crop_failed"); syncImageControls(); }
};
if ($("rphoto_crop_use")) $("rphoto_crop_use").onclick = async () => {
  if (!imageState.file || imageState.running) { alert(t("select_image")); return; }
  const previousCrop = { ...imageState.crop };
  try {
    const blob = await rphotoCropBlob();
    if (!blob) throw new Error("crop");
    const file = new File([blob], "reverse-photo-crop.png", { type: "image/png" });
    const ok = await setImageFile(file, "", { force: true });
    if (!ok) writeCropValues(previousCrop);
  } catch {
    writeCropValues(previousCrop);
    setImageStatus("image_crop_failed"); syncImageControls();
  }
};
function renderRphotoCandidates() {
  const box = $("rphoto_candidates"); if (!box) return;
  box.innerHTML = rphotoCandidates.map((c, i) =>
    `<div class="pivotitem"><span class="badge possible">${esc(t("rphoto_possible"))}</span>
     <b>${esc(c.username || c.url)}</b> · ${esc(c.source)}
     ${c.url ? `<a href="${esc(safeHref(c.url))}" target="_blank" rel="noopener">${esc(c.url)}</a>` : ""}
     ${c.note ? `<div class="muted">${esc(c.note)}</div>` : ""}
     <div class="row">
       ${c.username ? `<button type="button" data-rphoto-user="${i}">${esc(t("rphoto_pivot_user"))}</button>` : ""}
       ${c.url ? `<button type="button" data-rphoto-url="${i}">${esc(t("rphoto_pivot_url"))}</button>` : ""}
     </div></div>`).join("");
  box.querySelectorAll("[data-rphoto-user]").forEach((b) => b.onclick = () => {
    const c = rphotoCandidates[Number(b.dataset.rphotoUser)];
    showView("social"); $("social_username").value = c.username; runSocialSearch();
  });
  box.querySelectorAll("[data-rphoto-url]").forEach((b) => b.onclick = () => {
    const c = rphotoCandidates[Number(b.dataset.rphotoUrl)];
    showView("home"); $("target").value = c.url;
    explicitType = "url"; $("type").value = "url"; runInvestigation(false);
  });
}
async function loadDemoSamplePhoto(runAnalysis) {
  if (imageState.running) return false;
  const canvas = document.createElement("canvas");
  canvas.width = 640; canvas.height = 400;
  const ctx = canvas.getContext("2d");
  const grad = ctx.createLinearGradient(0, 0, 640, 400);
  grad.addColorStop(0, "#123a5f"); grad.addColorStop(1, "#7b2d5b");
  ctx.fillStyle = grad; ctx.fillRect(0, 0, 640, 400);
  ctx.fillStyle = "#ffd166"; ctx.beginPath(); ctx.arc(500, 95, 52, 0, Math.PI * 2); ctx.fill();
  ctx.fillStyle = "#2ec4b6"; ctx.fillRect(55, 245, 530, 90);
  ctx.fillStyle = "#ffffff"; ctx.font = "bold 42px sans-serif";
  ctx.fillText("OSINT DEMO", 55, 120);
  ctx.font = "28px sans-serif"; ctx.fillText("Safe sample image — no person", 55, 170);
  ctx.font = "22px sans-serif"; ctx.fillText("Reverse photo test · ephemeral in DEMO", 55, 300);
  const blob = await new Promise((resolve) => canvas.toBlob(resolve, "image/png"));
  if (!blob) { setImageStatus("image_crop_failed"); syncImageControls(); return false; }
  const file = new File([blob], "osint-demo-sample.png", { type: "image/png" });
  const ok = await setImageFile(file, canvas.toDataURL("image/png"), { force: true });
  if (!ok) return false;
  clearToasts();
  if (isDemoUser()) showView("tools");
  else activateCaseTab("bulk", true);
  const panel = $("reverse-photo-panel");
  if (panel) panel.scrollIntoView({ behavior: "smooth", block: "center" });
  syncImageControls();
  if (runAnalysis) return runImageAnalysis();
  return true;
}
if ($("rphoto_demo_sample")) $("rphoto_demo_sample").onclick = () => loadDemoSamplePhoto(true);
let rphotoAddRunning = false;
if ($("rphoto_add")) $("rphoto_add").onclick = async () => {
  if (rphotoAddRunning || imageState.running) return;
  const cand = { url: $("rphoto_url").value.trim(),
    username: $("rphoto_username").value.trim().replace(/^@/, ""),
    source: $("rphoto_source").value, note: $("rphoto_note").value.trim(),
    confidence: "possible" };
  if (!cand.url && !cand.username) { showToast(t("rphoto_need")); return; }
  const norm = (v) => String(v || "").trim().toLowerCase().replace(/\/$/, "");
  const duplicate = rphotoCandidates.some((c) =>
    norm(c.url) === norm(cand.url)
    && norm(c.username) === norm(cand.username)
    && norm(c.source) === norm(cand.source));
  if (duplicate) {
    $("rphoto_msg").textContent = t("image_duplicate_candidate");
    showToast(t("image_duplicate_candidate")); return;
  }
  rphotoAddRunning = true; syncImageControls();
  rphotoCandidates.push(cand); renderRphotoCandidates();
  try {
    if (isDemoUser() || !lastImageInvId) {
      $("rphoto_msg").textContent = t("rphoto_demo_local"); return;
    }
    await api(`/api/investigations/${lastImageInvId}/manual-checks`, {
      method: "POST", body: JSON.stringify({
        source: cand.source, note: cand.note,
        candidate_url: cand.url, candidate_username: cand.username,
        candidate_confidence: "possible" }) });
    $("rphoto_msg").textContent = t("rphoto_saved");
  } catch (e) {
    /* Roll back the optimistic local row so retry cannot duplicate it. */
    const index = rphotoCandidates.indexOf(cand);
    if (index >= 0) rphotoCandidates.splice(index, 1);
    renderRphotoCandidates();
    $("rphoto_msg").textContent = runCancellationMessage(null, e) || e.message;
  } finally {
    rphotoAddRunning = false; syncImageControls();
  }
};
syncImageControls();

/* ------------------------------------------------------------ web evidence */
function renderEvidence(ev) {
  const shot = ev.ephemeral
    ? ""
    : ev.has_screenshot
    ? `<img class="thumb" alt="Screenshot" src="/api/evidence/${ev.id}/files/screenshot.png">`
    : `<div class="caveat">${esc(t("screenshot_unavailable", { reason: ev.screenshot_status ? sourceStatusLabel(ev.screenshot_status) : t("screenshot_unknown_reason") }))}</div>`;
  const chain = (ev.redirect_chain || []).map((h) =>
    `${esc(h.status)} ${esc(h.url)}`).join(" → ");
  return `<div class="invitem" style="cursor:default">
    <b>${ev.id ? `[${ev.id}] ` : "🧪 "}${esc(t("evidence_title", { title: ev.title || ev.final_url }))}</b>
    <div class="meta">${esc(ev.captured_at)} UTC · ${esc(ev.captured_by)} · HTTP ${esc(ev.status_code)}
      · ${esc(ev.size_bytes)} bytes</div>
    <div>${esc(t("evidence_requested"))} <a href="${esc(safeHref(ev.url))}" target="_blank" rel="noopener">${esc(ev.url)}</a><br>
    ${esc(t("evidence_final_url"))} <a href="${esc(safeHref(ev.final_url))}" target="_blank" rel="noopener">${esc(ev.final_url)}</a></div>
    ${chain ? `<div class="muted">${esc(t("evidence_redirects"))} ${chain}</div>` : ""}
    ${ev.note ? `<div>${esc(t("evidence_note", { note: ev.note }))}</div>` : ""}
    ${shot}
    <div class="hash">SHA-256 HTML: ${esc(ev.html_sha256)}<br>
    SHA-256 screenshot: ${esc(ev.screenshot_sha256 || "—")}<br>
    ${esc(t("hash_text_label"))} ${esc(ev.text_sha256)}<br>
    SHA-256 manifest: ${esc(ev.manifest_sha256)}</div>
    ${ev.ephemeral ? "" : `<div class="row evidence-actions" style="margin:.5rem 0">
      <button data-evverify="${ev.id}">${esc(t("verify_hashes"))}</button>
      <a href="/api/evidence/${ev.id}/files/page.html"><button>page.html</button></a>
      ${ev.has_screenshot ? `<a href="/api/evidence/${ev.id}/files/screenshot.png"><button>screenshot.png</button></a>` : ""}
      <a href="/api/evidence/${ev.id}/files/text.txt"><button>text.txt</button></a>
      <a href="/api/evidence/${ev.id}/files/metadata.json"><button>metadata.json</button></a>
      <span data-evverifyresult="${ev.id}"></span>
    </div>`}
    <details><summary>${esc(t("evidence_text_excerpt"))}</summary>
      <pre class="excerpt">${esc(ev.text_excerpt || "")}</pre></details>
    ${(ev.pivots || []).length ? `<h3>${esc(t("suggested_pivots", { count: ev.pivots.length }))}</h3>
      ${ev.ephemeral
        ? ev.pivots.map((p) => `<div class="pivotitem"><span class="badge">${esc(p.type)}</span> <b>${esc(p.value)}</b>
            <button data-quickpivot="${esc(p.type)}" data-quickvalue="${esc(p.value)}" class="primary">${esc(t("quick_run"))}</button></div>`).join("")
        : ev.pivots.map((p) => pivotRow(p)).join("")}` : ""}
  </div>`;
}

function bindEvidenceActions(container) {
  bindPivotActions(container);
  container.querySelectorAll("[data-quickpivot]").forEach((btn) => {
    btn.onclick = () => runQuick(btn.dataset.quickvalue, btn.dataset.quickpivot);
  });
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

let evidenceRequestSeq = 0;
// --- Web evidence ---
async function loadEvidence() {
  /* The gallery has its own request: it must not depend on (or be skipped
     by) the evidence-list request below. */
  try { bindGalleryControls(); } catch { /* controls not in the DOM yet */ }
  loadGallery();
  const seq = ++evidenceRequestSeq;
  const caseId = activeCaseId;
  try {
    const rows = await api(caseId
      ? `/api/evidence?case_id=${caseId}` : "/api/evidence");
    if (seq !== evidenceRequestSeq || caseId !== activeCaseId) return;  /* stale */
    $("evidencelist").innerHTML = rows.length
      ? rows.map((ev) => renderEvidence(ev)).join("")
      : `<p class="muted">${esc(t("no_evidence"))}</p>`;
    bindEvidenceActions($("evidencelist"));
  } catch { /* viewer/auth transitions */ }
}

$("runcapture").onclick = async () => {
  $("captureerror").textContent = "";
  if (!$("captureurl").value.trim()) {
    $("captureresult").innerHTML = "";
    $("captureerror").textContent = t("invalid_target");
    $("captureurl").focus(); return;
  }
  $("captureresult").innerHTML = "";
  $("runcapture").disabled = true; $("runcapture").textContent = t("capture_running");
  try {
    const ev = await api("/api/capture", { method: "POST",
    body: JSON.stringify({
      url: $("captureurl").value, case_id: activeCaseId,
      note: $("capturenote").value, lang, profile: scanProfile() }) });
    $("captureresult").innerHTML = renderEvidence(ev);
    bindEvidenceActions($("captureresult"));
    loadEvidence(); loadPivots(); loadGraph(); loadTimeline(); loadCases();
  } catch (e) {
    $("captureresult").innerHTML = "";
    $("captureerror").textContent = runCancellationMessage(null, e) || e.message;
  }
  $("runcapture").disabled = false; $("runcapture").textContent = t("capture_btn");
};
$("captureurl").addEventListener("keydown", (e) => { if (e.key === "Enter") $("runcapture").click(); });

/* ---------------------------------------------------------- global search */
const SEARCH_KIND_KEYS = { case: "kind_case", investigation: "kind_investigation",
                           note: "kind_note",
    web_evidence: "kind_web_evidence",
                           pivot: "kind_pivot" };
const searchKindLabel = (kind) => (SEARCH_KIND_KEYS[kind] ? t(SEARCH_KIND_KEYS[kind]) : kind);
// --- Global search ---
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
  $("auditlist").innerHTML = `<table class="audit-table"><tr><th>${esc(t("audit_time"))}</th><th>${esc(t("audit_user"))}</th><th>${esc(t("audit_action"))}</th><th>${esc(t("audit_details"))}</th></tr>` +
    rows.map((a) => `<tr><td data-label="${esc(t("audit_time"))}">${esc(a.ts)}</td><td data-label="${esc(t("audit_user"))}">${esc(a.actor)}</td>
      <td data-label="${esc(t("audit_action"))}">${esc(a.action)}</td><td data-label="${esc(t("audit_details"))}">${esc(a.details)}</td></tr>`).join("") + "</table>";
}
$("loadaudit").onclick = loadAudit;


/* Main navigation is wired by showView above (desktop mainnav +
   phone bottomnav share data-view-btn); choosing a section closes
   every menu and shows only that section. */


/* ------------------------------------------- settings page + sidebar accordion */
const SETTINGS_TABS = ["capability", "users", "modules", "monitoring", "retention", "security", "system"];
let settingsTab = "capability";
let settingsReturnState = null;
// --- Settings page ---
function allowedSettingsTabs() {
  return isAdminUser() ? SETTINGS_TABS
    : ["capability", "modules", "monitoring", "retention", "security"];
}
function renderSettingsTabs() {
  const allowed = allowedSettingsTabs();
  if (!allowed.includes(settingsTab)) settingsTab = allowed[0];
  document.querySelectorAll("[data-settings-tab]").forEach((btn) => {
    const tab = btn.dataset.settingsTab;
    btn.classList.toggle("hidden", !allowed.includes(tab));
    btn.classList.toggle("active", tab === settingsTab);
    btn.setAttribute("aria-selected", tab === settingsTab ? "true" : "false");
  });
  document.querySelectorAll("[data-settings-pane]").forEach((pane) =>
    pane.classList.toggle("hidden", pane.dataset.settingsPane !== settingsTab));
  $("pwpolicybox").classList.toggle("hidden", !isAdminUser());
  if ($("systembox") && me && me.user) {
    $("systembox").innerHTML =
      `<div>${esc(t("system_version"))}: <b>${esc(me.version || "")}</b></div>
       <div>${esc(t("system_user"))}: <b>${esc(me.user.username)}</b> · ${esc(roleLabel(me.user.role))}</div>
       <div id="systemstorage"></div>`;
  }
}
async function loadSettingsTab(tab) {
  renderSettingsTabs();
  if (tab === "capability") await loadCapability();
  else if (tab === "users" && isAdminUser()) await loadUsers();
  else if (tab === "security") {
    if (isAdminUser()) await loadPasswordPolicy();
    await loadSecurity();
  }
  else if (tab === "system" && isAdminUser()) await loadSystem();
  else await loadSettings();
}
function openSettings(tab) {
  closeAllMenus();
  if ($("settingsview").classList.contains("hidden"))
    settingsReturnState = { view: currentView, scrollY: window.scrollY };
  const backBtn = $("settingsback");
  if (backBtn) {
    const returnView = (settingsReturnState && settingsReturnState.view) || "home";
    backBtn.textContent = t(returnView === "home" ? "settings_back" :
      ["social","darkweb","tools","recent","activity","cases"].includes(returnView)
        ? `settings_back_${returnView}` : "settings_back_generic");
  }
  if (tab && SETTINGS_TABS.includes(tab)) settingsTab = tab;
  else if (!isAdminUser()) settingsTab = "capability";
  $("app").classList.add("hidden");
  $("settingsview").classList.remove("hidden");
  history.replaceState(null, "", `#settings/${settingsTab}`);
  window.scrollTo({ top: 0 });
  return loadSettingsTab(settingsTab);
}
function closeSettings(updateHash = true, restore = false) {
  closeAllMenus();
  if ($("settingsview").classList.contains("hidden")) return;
  $("settingsview").classList.add("hidden");
  $("app").classList.remove("hidden");
  renderDemoBanner();
  if (updateHash && location.hash.startsWith("#settings"))
    history.replaceState(null, "", location.pathname);
  if (restore) {
    // Return to the exact section/result the investigator left; result DOM
    // is never cleared by opening Settings.
    const state = settingsReturnState || { view: "home", scrollY: 0 };
    settingsReturnState = null;
    showView(state.view, { scroll: false, keepResults: true });
    requestAnimationFrame(() => window.scrollTo({ top: state.scrollY || 0 }));
  }
}
$("settingsbtn").onclick = () => {
  if ($("settingsview").classList.contains("hidden")) openSettings();
  else closeSettings(true, true);
};
$("settingsback").onclick = () => closeSettings(true, true);
document.querySelectorAll("[data-settings-tab]").forEach((btn) => {
  btn.onclick = () => {
    closeAllMenus();
    settingsTab = btn.dataset.settingsTab;
    history.replaceState(null, "", `#settings/${settingsTab}`);
    loadSettingsTab(settingsTab);
  };
});
window.addEventListener("hashchange", () => {
  if (location.hash.startsWith("#settings") && me && me.user)
    openSettings(location.hash.split("/")[1] || "");
  else if (!location.hash.startsWith("#settings"))
    closeSettings(false, true);
});

let openAcc = "cases";
try {
  const savedAcc = localStorage.getItem("osint-sidebar-acc");
  if (["cases", "search", "recent", "export", ""].includes(savedAcc)) openAcc = savedAcc;
} catch { /* storage unavailable */ }
function openAccordion(acc) {
  openAcc = acc;
  try { localStorage.setItem("osint-sidebar-acc", acc); } catch { /* ignore */ }
  document.querySelectorAll("[data-acc]").forEach((sec) => {
    const isOpen = sec.dataset.acc === acc;
    sec.classList.toggle("acc-open", isOpen);
    const head = sec.querySelector("[data-acc-toggle]");
    if (head) head.setAttribute("aria-expanded", isOpen ? "true" : "false");
  });
}
document.querySelectorAll("[data-acc-toggle]").forEach((head) => {
  // Toggle: pressing the open section's arrow closes it again.
  head.onclick = () => openAccordion(
    openAcc === head.dataset.accToggle ? "" : head.dataset.accToggle);
});
openAccordion(openAcc);

init().catch((e) => { document.body.insertAdjacentHTML("beforeend",
  `<p class="error" style="padding:1rem">${esc(e.message)}</p>`); });


/* ------------------------------------------- security: 2FA, policy, sessions */
function backupCodesHtml(codes) {
  return `<div class="card totp-codes"><h4>${esc(t("totp_backup_title"))}</h4>
    <pre class="backupcodes">${esc(codes.join("\n"))}</pre>
    <p class="muted">${esc(t("totp_backup_note"))}</p>
    <div class="row">
      <button id="totp_copy_codes" type="button">${esc(t("totp_copy_codes"))}</button>
      <button id="totp_download_codes" type="button">${esc(t("totp_download_codes"))}</button>
      <button id="totp_codes_done" class="primary" type="button">${esc(t("totp_done_btn"))}</button>
    </div><span id="totp_copy_msg" class="muted"></span></div>`;
}
async function copyTextFallback(text) {
  try { await navigator.clipboard.writeText(text); return true; }
  catch {
    const ta = document.createElement("textarea");
    ta.value = text; ta.style.position = "fixed"; ta.style.opacity = "0";
    document.body.appendChild(ta); ta.select();
    let ok = false;
    try { ok = document.execCommand("copy"); } catch { ok = false; }
    ta.remove(); return ok;
  }
}
function wireBackupCodeButtons(codes) {
  const copyBtn = $("totp_copy_codes");
  if (copyBtn) copyBtn.onclick = async () => {
    if (await copyTextFallback(codes.join("\n")))
      $("totp_copy_msg").textContent = t("totp_copied");
  };
  const dlBtn = $("totp_download_codes");
  if (dlBtn) dlBtn.onclick = () => {
    const text = "OSINT Investigator — 2FA backup codes\n" +
      new Date().toISOString().slice(0, 10) + "\n\n" + codes.join("\n") + "\n";
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([text], { type: "text/plain" }));
    a.download = "osint-investigator-2fa-backup-codes.txt";
    a.click(); setTimeout(() => URL.revokeObjectURL(a.href), 2000);
  };
  const doneBtn = $("totp_codes_done");
  if (doneBtn) doneBtn.onclick = () => loadSecurity();
}
function totpStepsHtml() {
  return `<ol class="totp-steps">
    <li>${esc(t("totp_step1"))}</li>
    <li>${esc(t("totp_step2"))}</li>
    <li>${esc(t("totp_step3"))}</li>
    <li>${esc(t("totp_step4"))}</li></ol>`;
}
// --- Security: 2FA, policy, sessions ---
async function loadSecurity() {
  const box = $("totpbox");
  if (!box || !me || !me.user) return;
  if (isDemoUser()) {
    box.innerHTML = `<div class="totp-card"><h3>${esc(t("totp_title"))}</h3><p class="muted">${esc(t("demo_locked_action"))}</p></div>`;
    const sb = $("sessionsbox"); if (sb) sb.innerHTML = "";
    const pb = $("secpolicybox"); if (pb) pb.classList.add("hidden");
    return;
  }
  let st;
  try { st = await api("/api/auth/totp"); } catch { return; }
  let html = `<div class="totp-card" id="totpcard">
    <div class="totp-head"><h3>${esc(t("totp_title"))}</h3>
    <span class="badge ${st.enabled ? "found" : ""}">${esc(t(st.enabled ? "totp_status_on" : "totp_status_off"))}</span></div>
    <p class="muted">${esc(t("totp_what"))}</p>`;
  if (st.enabled) {
    html += `<p>${esc(t("totp_enabled", { count: st.backup_codes_remaining }))}</p>
      <label><span>${esc(t("totp_enroll_pass"))}</span>
        <input id="totp_pw" type="password" autocomplete="current-password"></label>
      <label><span>${esc(t("totp_code_label"))}</span>
        <input id="totp_code" autocomplete="one-time-code" autocapitalize="none"></label>
      <div class="row">
        <button id="totp_regen">${esc(t("totp_regen_btn"))}</button>
        ${st.required ? "" : `<button id="totp_disable">${esc(t("totp_disable_btn"))}</button>`}
      </div><p id="totp_error" class="error"></p><div id="totp_result"></div>`;
  } else {
    if (st.enrollment_required) {
      html += `<p class="error">${esc(st.in_grace
        ? t("totp_required_grace", { date: (st.grace_until || "").slice(0, 10) })
        : t("totp_required_now"))}</p>`;
    } else {
      html += `<p>${esc(t("totp_disabled"))}</p>`;
    }
    html += totpStepsHtml() +
      `<label><span>${esc(t("totp_enroll_pass"))}</span>
        <input id="totp_pw" type="password" autocomplete="current-password"></label>
      <button id="totp_enroll" class="primary totp-bigbtn">${esc(t("totp_enroll_now"))}</button>
      <p id="totp_error" class="error"></p>
      <div id="totp_result"></div>`;
  }
  html += `</div>`;
  box.innerHTML = html;
  const showErr = (msg) => { const e = $("totp_error"); if (e) e.textContent = msg; };
  const enrollBtn = $("totp_enroll");
  if (enrollBtn) enrollBtn.onclick = async () => {
    showErr("");
    if (!$("totp_pw").value) { showErr(t("totp_err_empty_password")); $("totp_pw").focus(); return; }
    enrollBtn.disabled = true;
    try {
      const r = await api("/api/auth/totp/enroll", { method: "POST",
        body: JSON.stringify({ password: $("totp_pw").value }) });
      $("totp_result").innerHTML =
        `<p><b>${esc(t("totp_step3"))}</b></p>` +
        (r.qr_svg ? `<div class="qrbox">${r.qr_svg}</div>`
                  : `<p class="error">${esc(t("totp_qr_missing"))}</p>`) +
        `<p class="muted">${esc(t("totp_secret_label"))}<br>
           <code class="totp-secret">${esc(r.secret)}</code>
           <button id="totp_copy_secret" type="button">${esc(t("totp_copy_secret"))}</button>
           <span id="totp_secret_msg" class="muted"></span></p>
         <p><b>${esc(t("totp_step4"))}</b></p>
         <label><span>${esc(t("totp_confirm_code"))}</span>
           <input id="totp_confirm_code" inputmode="numeric" maxlength="6"
                  pattern="[0-9]*" autocomplete="one-time-code"></label>
         <button id="totp_confirm" class="primary totp-bigbtn">${esc(t("totp_confirm_btn"))}</button>
         <div id="totp_codes"></div>`;
      $("totp_result").scrollIntoView({ behavior: "smooth", block: "center" });
      const copySecret = $("totp_copy_secret");
      if (copySecret) copySecret.onclick = async () => {
        if (await copyTextFallback((r.secret || "").replace(/\s+/g, "")))
          $("totp_secret_msg").textContent = t("totp_copied");
      };
      const confirmInput = $("totp_confirm_code");
      confirmInput.focus();
      confirmInput.onkeydown = (ev) => {
        if (ev.key === "Enter") $("totp_confirm").click();
      };
      $("totp_confirm").onclick = async () => {
        showErr("");
        const code = confirmInput.value.trim();
        if (!/^\d{6}$/.test(code)) { showErr(t("totp_err_empty_code")); confirmInput.focus(); return; }
        try {
          const done = await api("/api/auth/totp/confirm", { method: "POST",
            body: JSON.stringify({ code }) });
          $("totp_result").innerHTML =
            `<p class="totp-success">${esc(t("totp_success"))}</p>` +
            backupCodesHtml(done.backup_codes || []);
          wireBackupCodeButtons(done.backup_codes || []);
          me = await api("/api/me");
          if (!renderDemoBanner() && me.user && me.user.scope !== "enroll_only")
            $("banner").classList.add("hidden");
          $("totp_result").scrollIntoView({ behavior: "smooth", block: "center" });
        } catch (e) { showErr(e.message); }
      };
    } catch (e) { showErr(e.message); }
    finally { enrollBtn.disabled = false; }
  };
  const regenBtn = $("totp_regen");
  if (regenBtn) regenBtn.onclick = async () => {
    showErr("");
    try {
      const r = await api("/api/auth/totp/backup-codes/regenerate",
        { method: "POST", body: JSON.stringify({
          password: $("totp_pw").value, code: $("totp_code").value.trim() }) });
      $("totp_result").innerHTML = backupCodesHtml(r.backup_codes || []);
      wireBackupCodeButtons(r.backup_codes || []);
    } catch (e) { showErr(e.message); }
  };
  const disableBtn = $("totp_disable");
  if (disableBtn) disableBtn.onclick = async () => {
    showErr("");
    try {
      await api("/api/auth/totp/disable", { method: "POST",
        body: JSON.stringify({ password: $("totp_pw").value,
                               code: $("totp_code").value.trim() }) });
      await loadSecurity();
    } catch (e) { showErr(e.message); }
  };
  // Admin security policy
  const polBox = $("secpolicybox");
  if (polBox) {
    polBox.classList.toggle("hidden", !isAdminUser());
    if (isAdminUser()) {
      const pol = st.policy || {};
      polBox.innerHTML = `<h3>${esc(t("sec_policy_title"))}</h3>
        <label><span>${esc(t("sec_totp_mode"))}</span>
          <select id="sec_mode">
            <option value="optional" ${pol.totp_mode === "optional" ? "selected" : ""}>${esc(t("sec_mode_optional"))}</option>
            <option value="admin_required" ${pol.totp_mode === "admin_required" ? "selected" : ""}>${esc(t("sec_mode_admin"))}</option>
            <option value="all_required" ${pol.totp_mode === "all_required" ? "selected" : ""}>${esc(t("sec_mode_all"))}</option>
          </select></label>
        <div class="row">
          <label><span>${esc(t("sec_grace_days"))}</span>
            <input id="sec_grace" type="number" min="0" max="90" value="${esc(pol.grace_days ?? 7)}"></label>
          <label><span>${esc(t("sec_idle_min"))}</span>
            <input id="sec_idle" type="number" min="5" max="10080" value="${esc(pol.session_idle_minutes ?? 480)}"></label>
          <label><span>${esc(t("sec_absolute_h"))}</span>
            <input id="sec_absolute" type="number" min="1" max="8760" value="${esc(pol.session_absolute_hours ?? 168)}"></label>
        </div>
        <button id="sec_policy_save" class="primary">${esc(t("sec_policy_save"))}</button>`;
      $("sec_policy_save").onclick = async () => {
        try {
          await api("/api/settings/security", { method: "PUT",
            body: JSON.stringify({
              totp_mode: $("sec_mode").value,
              grace_days: Number($("sec_grace").value),
              session_idle_minutes: Number($("sec_idle").value),
              session_absolute_hours: Number($("sec_absolute").value) }) });
          $("settingsmsg").textContent = t("sec_policy_saved");
          await loadSecurity();
        } catch (e) { alert(e.message); }
      };
    }
  }
  // My sessions
  const sessBox = $("sessionsbox");
  if (sessBox) {
    try {
      const data = await api("/api/auth/sessions");
      sessBox.innerHTML = `<h3>${esc(t("sessions_title"))}</h3>` +
        (data.sessions || []).map((x) =>
          `<div class="muted">${esc(x.created_at)} · ${esc(x.last_seen_at || "")}
           ${x.current ? `<span class="badge found">${esc(t("sessions_current"))}</span>` : ""}</div>`).join("") +
        `<button id="sessions_revoke">${esc(t("sessions_revoke_others"))}</button>
         <span id="sessions_msg" class="muted"></span>`;
      $("sessions_revoke").onclick = async () => {
        try {
          const r = await api("/api/auth/sessions/revoke-others",
            { method: "POST" });
          $("sessions_msg").textContent =
            t("sessions_revoked", { count: r.revoked });
          await loadSecurity();
        } catch (e) { alert(e.message); }
      };
    } catch { sessBox.innerHTML = ""; }
  }
}

/* ------------------------------------------- system: integrity + backup */
async function loadSystem() {
  const ibox = $("integritybox"), bbox = $("backupbox");
  if (!ibox || !bbox || !isAdminUser()) return;
  ibox.innerHTML = `<h3>${esc(t("integrity_title"))}</h3>
    <button id="integrity_run">${esc(t("integrity_run"))}</button>
    <div id="integrity_result"></div>`;
  $("integrity_run").onclick = async () => {
    try {
      const r = await api("/api/admin/integrity");
      $("integrity_result").innerHTML =
        `<p class="${r.ok ? "" : "error"}">${esc(r.ok ? t("integrity_ok") : t("integrity_problems"))}
         · v${esc(r.version)} · ${esc(r.checked_at)}</p>` +
        r.checks.map((c) => `<div>${c.ok ? "✓" : "✗"}
          ${esc(lang === "en" ? c.name_en : c.name_el)}
          <span class="muted">${esc(c.detail)}</span></div>`).join("");
    } catch (e) { alert(e.message); }
  };
  let data;
  try { data = await api("/api/admin/backups"); } catch { return; }
  const st = data.settings || {};
  bbox.innerHTML = `<h3>${esc(t("backup_title"))}</h3>
    <p class="muted">${esc(t("backup_note"))}</p>
    <label><span>${esc(t("backup_passphrase"))}</span>
      <input id="backup_pass" type="password" autocomplete="new-password"></label>
    <button id="backup_create" class="primary">${esc(t("backup_create"))}</button>
    <div id="backup_list">${(data.backups || []).length
      ? data.backups.map((b) => `<div class="row">
          <span>${esc(b.filename)} · ${esc(b.created_at || "")} ·
            ${Math.round((b.size || 0) / 1024)} KB ·
            ${esc(b.encrypted ? t("backup_encrypted") : t("backup_plain"))}</span>
          <button data-backup-dl="${esc(b.filename)}">${esc(t("backup_download"))}</button>
          <button data-backup-del="${esc(b.filename)}">${esc(t("backup_delete"))}</button>
        </div>`).join("")
      : `<p class="muted">${esc(t("backup_none"))}</p>`}</div>
    <h4>${esc(t("backup_sched_title"))}</h4>
    <label><input id="backup_sched_enabled" type="checkbox" ${st.enabled ? "checked" : ""}>
      ${esc(t("backup_sched_enabled"))}</label>
    <div class="row">
      <label><span>${esc(t("backup_sched_interval"))}</span>
        <input id="backup_sched_interval" type="number" min="1" max="720" value="${esc(st.interval_hours ?? 24)}"></label>
      <label><span>${esc(t("backup_sched_keep"))}</span>
        <input id="backup_sched_keep" type="number" min="1" max="100" value="${esc(st.keep ?? 7)}"></label>
    </div>
    <label><span>${esc(t("backup_sched_pass"))}</span>
      <input id="backup_sched_pass" type="password" autocomplete="new-password"></label>
    <button id="backup_sched_save">${esc(t("backup_sched_save"))}</button>
    <h4>${esc(t("restore_title"))}</h4>
    <label><span>${esc(t("restore_file"))}</span>
      <input id="restore_file" type="file" accept=".osintbak"></label>
    <label><span>${esc(t("restore_pass"))}</span>
      <input id="restore_pass" type="password" autocomplete="current-password"></label>
    <button id="restore_preview">${esc(t("restore_preview"))}</button>
    <div id="restore_result"></div>
    <label><span>${esc(t("restore_confirm_label"))}</span>
      <input id="restore_confirm" autocapitalize="characters" autocomplete="off"></label>
    <button id="restore_run" class="primary">${esc(t("restore_btn"))}</button>`;
  $("backup_create").onclick = async () => {
    try {
      await api("/api/admin/backups", { method: "POST",
        body: JSON.stringify({ passphrase: $("backup_pass").value }) });
      $("backup_pass").value = "";
      await loadSystem();
    } catch (e) { alert(e.message); }
  };
  bbox.querySelectorAll("[data-backup-dl]").forEach((btn) => {
    btn.onclick = () => {
      window.location = `/api/admin/backups/${encodeURIComponent(btn.dataset.backupDl)}/download`;
    };
  });
  bbox.querySelectorAll("[data-backup-del]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        await api(`/api/admin/backups/${encodeURIComponent(btn.dataset.backupDel)}`,
          { method: "DELETE" });
        await loadSystem();
      } catch (e) { alert(e.message); }
    };
  });
  $("backup_sched_save").onclick = async () => {
    const pass = $("backup_sched_pass").value;
    try {
      await api("/api/admin/backups/settings", { method: "PUT",
        body: JSON.stringify({
          enabled: $("backup_sched_enabled").checked,
          interval_hours: Number($("backup_sched_interval").value),
          keep: Number($("backup_sched_keep").value),
          passphrase: pass === "" ? null : (pass === "-" ? "" : pass) }) });
      await loadSystem();
    } catch (e) { alert(e.message); }
  };
  const cbox = $("clearbox");
  if (cbox) {
    let preview = null;
    try { preview = await api("/api/admin/clear-all/preview"); } catch { /* admin only */ }
    const counts = (preview && preview.counts) || {};
    cbox.innerHTML = `<div class="danger-zone">
      <h3>${esc(t("clear_title"))}</h3>
      <p class="muted">${esc(t("clear_note"))}</p>
      <p><b>${esc(t("clear_preview", {
        investigations: counts.investigations ?? "?",
        cases: counts.cases ?? "?",
        evidence: counts.web_evidence ?? "?",
        pivots: counts.pivots ?? "?" }))}</b></p>
      <label><input type="radio" name="clear_cases" value="keep" checked>
        ${esc(t("clear_keep_cases"))}</label>
      <label><input type="radio" name="clear_cases" value="delete">
        ${esc(t("clear_delete_cases"))}</label>
      <label><span>${esc(t("clear_pass"))}</span>
        <input id="clear_pass" type="password" autocomplete="new-password"></label>
      <label><input id="clear_skip" type="checkbox">
        ${esc(t("clear_skip_backup"))}</label>
      <label><span>${esc(t("clear_confirm_label"))}</span>
        <input id="clear_confirm" autocapitalize="characters" autocomplete="off"></label>
      <button id="clear_run" class="danger">${esc(t("clear_btn"))}</button>
      <div id="clear_result"></div>
    </div>`;
    $("clear_run").onclick = async () => {
      if (!confirm(t("clear_confirm2"))) return;
      try {
        const r = await api("/api/admin/clear-all", { method: "POST",
          body: JSON.stringify({
            confirm: $("clear_confirm").value.trim(),
            keep_cases: document.querySelector(
              'input[name="clear_cases"]:checked').value === "keep",
            backup_passphrase: $("clear_pass").value,
            skip_backup: $("clear_skip").checked }) });
        $("clear_pass").value = "";
        showToast(t("clear_done", {
          investigations: (r.deleted_counts || {}).investigations ?? 0 }));
        await loadSystem(); loadCases(); loadInvestigations();
        loadRecent(); loadDashboard(); loadPivots(); loadEvidence();
      } catch (e) { alert(e.message); }
    };
  }
  const restoreForm = () => {
    const file = $("restore_file").files[0];
    if (!file) { alert(t("restore_file")); return null; }
    const form = new FormData();
    form.append("file", file);
    form.append("passphrase", $("restore_pass").value);
    return form;
  };
  $("restore_preview").onclick = async () => {
    const form = restoreForm();
    if (!form) return;
    try {
      const res = await fetch("/api/admin/backups/preview",
        { method: "POST", body: form, credentials: "same-origin",
          headers: { "X-Lang": lang } });
      const data = await res.json();
      if (!res.ok) throw new Error(normalizeApiError(data, res.status));
      $("restore_result").textContent = t("restore_preview_ok", {
        files: data.files, version: data.app_version,
        date: data.created_at });
    } catch (e) { alert(e.message); }
  };
  $("restore_run").onclick = async () => {
    const form = restoreForm();
    if (!form) return;
    form.append("confirm", $("restore_confirm").value.trim());
    try {
      const res = await fetch("/api/admin/backups/restore",
        { method: "POST", body: form, credentials: "same-origin",
          headers: { "X-Lang": lang } });
      const data = await res.json();
      if (!res.ok) throw new Error(normalizeApiError(data, res.status));
      location.reload();
    } catch (e) { alert(e.message); }
  };
}

/* ------------------------------------------------------- file + shortcuts */
$("runfile").onclick = async () => {
  const file = $("evidencefile").files[0];
  if (!file) {
    clearAllStaleResults(); alert(t("select_file")); return;
  }
  clearAllStaleResults();
  const form = new FormData();
  form.append("file", file);
  form.append("lang", lang);
  if (activeCaseId !== null) form.append("case_id", activeCaseId);
  $("runfile").disabled = true;
  try {
    const res = await fetch("/api/file", { method: "POST",
    body: form,
      credentials: "same-origin",
    headers: { "X-Lang": lang } });
    const data = await res.json();
    if (!res.ok) throw new Error(normalizeApiError(data, res.status));
    $("fileresult").innerHTML = renderInvestigation(data);
    bindInvestigationActions($("fileresult"));
    await loadInvestigations(); loadCases(); loadRecent();
  } catch (e) {
    renderedInvestigations.delete("fileresult");
    $("fileresult").innerHTML = `<p class="error">${esc(runCancellationMessage(null, e) || e.message)}</p>`;
  }
  $("runfile").disabled = false;
};

document.addEventListener("keydown", (e) => {
  const tag = (e.target && e.target.tagName) || "";
  const typing = ["INPUT", "TEXTAREA", "SELECT"].includes(tag);
  if (e.key === "Escape") {
    $("duplicatebox").innerHTML = "";
    $("caseform").classList.add("hidden");
    if (typing) e.target.blur();
    return;
  }
  if (typing) return;
  if (e.key === "/") { e.preventDefault(); $("target").focus(); $("target").select(); }
  if (e.key === "?") { alert(t("shortcuts_help")); }
});

/* ------------------------------------------- Sprint 9: guide/notifications */
let guideCache = null;
let guideSection = "";

function guideBlockHtml(block) {
  const c = block.content;
  if (block.type === "p") return `<p>${esc(c)}</p>`;
  if (block.type === "warn") return `<div class="caveat">⚠️ ${esc(c)}</div>`;
  if (block.type === "tip") return `<div class="quick-banner">💡 ${esc(c)}</div>`;
  if (block.type === "ul") return `<ul>${c.map((i) => `<li>${esc(i)}</li>`).join("")}</ul>`;
  if (block.type === "steps") return `<ol>${c.map((i) => `<li>${esc(i)}</li>`).join("")}</ol>`;
  if (block.type === "links") return `<ul class="report-links">${c.map((l) =>
    `<li><a href="${esc(safeHref(l.url))}" target="_blank" rel="noopener noreferrer">${esc(l.label)} ↗</a></li>`).join("")}</ul>`;
  if (block.type === "table") {
    const [head, ...rows] = c;
    return `<div class="guide-table-wrap"><table class="guide-table"><thead><tr>${
      head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${
      rows.map((r) => `<tr>${r.map((cell) => `<td>${esc(cell)}</td>`).join("")}</tr>`).join("")
      }</tbody></table></div>`;
  }
  return "";
}

// --- User guide and notifications ---
function renderGuide(filter = "") {
  if (!guideCache) return;
  const q = filter.trim().toLowerCase();
  const sections = guideCache.sections.filter((sec) => {
    if (!q) return true;
    const norm = (x) => x.toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "");
    const hay = sec.title + " " + JSON.stringify(sec.blocks);
    return hay.toLowerCase().includes(q) || norm(hay).includes(norm(q));
  });
  $("guidetoc").innerHTML = `<h3>${esc(t("guide_contents"))}</h3>` +
    sections.map((sec) => `<a href="#guide/${esc(sec.id)}" data-guide-link="${esc(sec.id)}">${esc(sec.title)}</a>`).join("");
  $("guidebody").innerHTML = sections.length ? sections.map((sec) => `
    <details class="guide-section" id="guide-${esc(sec.id)}" ${q || sec.id === guideSection || sec.id === "welcome" ? "open" : ""}>
      <summary>${esc(sec.title)}</summary>
      <div class="guide-section-body">${sec.blocks.map(guideBlockHtml).join("")}</div>
    </details>`).join("")
    : `<p class="muted">${esc(t("guide_no_results"))}</p>`;
  $("guidetoc").querySelectorAll("[data-guide-link]").forEach((a) => {
    a.onclick = (e) => {
      e.preventDefault();
      guideSection = a.dataset.guideLink;
      history.replaceState(null, "", `#guide/${guideSection}`);
      const el = $(`guide-${guideSection}`);
      if (el) { el.open = true; el.scrollIntoView({ behavior: "smooth", block: "start" }); }
    };
  });
}

async function openGuide(sectionId = "") {
  closeAllMenus(); closeOverlays("guidepanel");
  guideSection = sectionId || guideSection;
  $("guidepanel").classList.remove("hidden");
  document.body.classList.add("overlay-open");
  try {
    guideCache = await api(`/api/guide?lang=${lang}`);
    $("guideversion").textContent = t("guide_version",
      { version: guideCache.version, date: guideCache.date });
    renderGuide($("guidesearch").value);
    if (guideSection) {
      const el = $(`guide-${guideSection}`);
      if (el) { el.open = true; el.scrollIntoView({ block: "start" }); }
    }
  } catch (e) { $("guidebody").innerHTML = `<p class="error">${esc(e.message)}</p>`; }
}

function closeGuide(markSeen) {
  $("guidepanel").classList.add("hidden");
  document.body.classList.remove("overlay-open");
  if (location.hash.startsWith("#guide")) history.replaceState(null, "", location.pathname);
  if (markSeen) api("/api/guide/seen", { method: "POST" }).catch(() => {});
}

$("guidebtn").onclick = () => openGuide();
$("guideclose").onclick = () => closeGuide(true);
$("guidesearch").addEventListener("input", (e) => renderGuide(e.target.value));
$("guideprint").onclick = () => {
  document.querySelectorAll(".guide-section").forEach((d) => { d.open = true; });
  document.body.classList.add("printing-guide");
  window.print();
  setTimeout(() => document.body.classList.remove("printing-guide"), 500);
};
let welcomeNeeds2fa = false;
$("welcomestart").onclick = () => {
  $("welcomepanel").classList.add("hidden");
  if (welcomeNeeds2fa) gotoTotpEnrollment();
  else openGuide("first-steps");
};
$("welcomelater").onclick = () => $("welcomepanel").classList.add("hidden");
$("welcomedont").onclick = async () => {
  $("welcomepanel").classList.add("hidden");
  try { await api("/api/guide/seen", { method: "POST" }); } catch { /* ignore */ }
};

async function refreshNotifBadge() {
  try {
    const data = await api("/api/notifications?limit=1");
    const unread = Number((data && data.unread) || 0);
    const badge = $("notifbadge");
    badge.textContent = unread > 99 ? "99+" : String(unread);
    badge.classList.toggle("hidden", !unread);
  } catch { /* not logged in */ }
}

async function loadNotifications() {
  const data = await api("/api/notifications?limit=100");
  const notifications = Array.isArray(data && data.notifications)
    ? data.notifications : [];
  const unread = Number((data && data.unread) || 0);
  const badge = $("notifbadge");
  badge.textContent = unread > 99 ? "99+" : String(unread);
  badge.classList.toggle("hidden", !unread);
  $("notiflist").innerHTML = notifications.length
    ? notifications.map((n) => `
      <div class="notifitem ${n.is_read ? "" : "unread"}" data-notif="${n.id}"
           data-inv="${n.investigation_id || ""}" data-case="${n.case_id || ""}">
        <div><b>${esc(lang === "en" ? n.title_en : n.title_el)}</b>
          <span class="badge ${n.severity === "high" ? "possible" : ""}">${esc(t(n.severity === "high" ? "notif_sev_high" : "notif_sev_normal"))}</span>
          ${n.is_read ? "" : `<span class="badge found">${esc(t("notif_unread"))}</span>`}</div>
        <div class="muted">${esc(lang === "en" ? n.summary_en : n.summary_el)}</div>
        <div class="meta muted">${esc(n.target || "")} · ${esc(n.created_at)}</div>
      </div>`).join("")
    : `<p class="muted">${esc(t("notif_none"))}</p>`;
  $("notiflist").querySelectorAll("[data-notif]").forEach((el) => {
    el.onclick = async () => {
      try { await api(`/api/notifications/${el.dataset.notif}/read`, { method: "POST" }); } catch { /* ignore */ }
      $("notifpanel").classList.add("hidden");
      document.body.classList.remove("overlay-open");
      refreshNotifBadge();
      if (el.dataset.case) {
        activeCaseId = Number(el.dataset.case);
        await loadCases(); await refreshCaseViews(casesCache);
      }
      if (el.dataset.inv) await openInvestigation(Number(el.dataset.inv));
      else if (el.dataset.case) showView("cases");
    };
  });
}

$("notifbtn").onclick = async () => {
  closeAllMenus(); closeOverlays("notifpanel");
  $("notifpanel").classList.remove("hidden");
  document.body.classList.add("overlay-open");
  try { await loadNotifications(); } catch (e) { $("notiflist").innerHTML = `<p class="error">${esc(e.message)}</p>`; }
};
$("notifclose").onclick = () => {
  $("notifpanel").classList.add("hidden");
  document.body.classList.remove("overlay-open");
};
$("notifreadall").onclick = async () => {
  try { await api("/api/notifications/read-all", { method: "POST" }); await loadNotifications(); }
  catch (e) { alert(e.message); }
};
setInterval(() => { if (!$("app").classList.contains("hidden")) refreshNotifBadge(); }, 120000);

/* ------------------------------------------- capability meter + wizard */
let capWizard = null;
let capStepIdx = 0;
const capName = (o) => (lang === "en" ? o.name_en : o.name_el) || o.name_el || "";
const capTitle = (o) => (lang === "en" ? o.title_en : o.title_el) || "";
const capDetail = (o) => (lang === "en" ? o.detail_en : o.detail_el) || "";
const tierBadge = (o) => o && o.tier ? `<span class="badge ${o.tier === "paid" ? "possible" : "found"}">${esc(lang === "en" ? o.tier_label_en : o.tier_label_el)}</span>` : "";
const tierLine = (o) => o && o.tier ? `<div class="muted">${tierBadge(o)} ${esc(lang === "en" ? o.limits_en : o.limits_el)} · ${esc(t("cap_plan_checked"))}: ${esc(o.plan_checked || "")} · <a href="${esc(safeHref(o.pricing_url))}" target="_blank" rel="noopener noreferrer">${esc(t("cap_pricing"))}</a></div>` : "";
function capBar(percent) {
  const pct = Math.max(0, Math.min(100, Number(percent) || 0));
  return `<div class="capbar" role="progressbar" aria-valuenow="${pct}" aria-valuemin="0" aria-valuemax="100"><div class="capbar-fill" style="width:${pct}%"></div></div>`;
}
async function loadCapabilityCard() {
  const box = $("capabilitycard");
  if (!box) return;
  box.setAttribute("aria-busy", "true");
  box.innerHTML = `<div class="cap-loading" role="status"><span class="spinner" aria-hidden="true"></span>${esc(t("cap_loading"))}</div>`;
  try {
    const c = await api("/api/capability");
    const next = (c.next_steps || []).slice(0, 3).map((i) =>
      `<li>${esc(capTitle(i))} <span class="badge">+${esc(String(Math.round((i.weight - i.earned) * 10) / 10))}</span></li>`).join("");
    box.innerHTML = `<div class="capcard">
      <div class="capcard-head"><b>🎯 ${esc(t("cap_score"))}: ${esc(String(c.score))}%</b>
      <span class="muted">${esc(t("cap_bonus", { earned: c.bonus_earned, max: c.bonus_max }))}</span></div>
      ${capBar(c.score)}
      ${next ? `<div class="muted">${esc(t("cap_next"))}:</div><ul class="capnext">${next}</ul>` : ""}
      ${c.can_edit ? `<button id="cap_open_wizard" class="primary" type="button">${esc(t("cap_open_wizard"))}</button>` : ""}
    </div>`;
    const btn = $("cap_open_wizard");
    if (btn) btn.onclick = () => openSettings("capability");
  } catch { box.innerHTML = ""; }
  finally { box.removeAttribute("aria-busy"); }
}
// --- Capability meter and setup wizard ---
async function loadCapability() {
  const box = $("capabilitybox");
  if (!box) return;
  box.setAttribute("aria-busy", "true");
  box.innerHTML = `<div class="cap-loading" role="status"><span class="spinner" aria-hidden="true"></span>${esc(t("cap_loading"))}</div>`;
  if ($("capabilitywizard")) $("capabilitywizard").innerHTML = "";
  try {
    const c = await api("/api/capability");
    box.innerHTML = `
      <p class="muted">${esc(t("cap_intro"))}</p>
      <div class="capcard-head"><b>🎯 ${esc(t("cap_score"))}: ${esc(String(c.score))}%</b>
      <span class="muted">${esc(t("cap_bonus", { earned: c.bonus_earned, max: c.bonus_max }))}</span></div>
      ${capBar(c.score)}
      <p class="muted">${esc(lang === "en" ? c.note_en : c.note_el)}</p>
      ${(c.categories || []).map((cat) => `
        <div class="capcat">
          <div class="capcard-head"><b>${esc(capName(cat))}</b>
          <span>${esc(String(cat.percent))}% · ${esc(t("cap_points", { earned: cat.earned, weight: cat.weight }))}</span></div>
          ${capBar(cat.percent)}
          ${(cat.items || []).map((i) => `
            <div class="capitem ${i.done ? "cap-done" : ""}">
              <span>${i.done ? "✅" : (i.partial ? "🟡" : "⬜")} ${esc(capTitle(i))}</span>
              <span class="muted">${esc(t("cap_points", { earned: i.earned, weight: i.weight }))}</span>
              <div class="muted">${esc(capDetail(i))}</div>${tierLine(i)}${i.usage ? usageHtml(i.usage, false) : ""}
            </div>`).join("")}
        </div>`).join("")}
      ${(c.bonus_items || []).length ? `<div class="capcat"><b>${esc(t("cap_paid_optional"))}</b>
        ${c.bonus_items.map((i) => `<div class="capitem"><span>${i.done ? "✅" : "⬜"} ${esc(capTitle(i))}</span>
        <div class="muted">${esc(capDetail(i))}</div>${tierLine(i)}${i.usage ? usageHtml(i.usage, false) : ""}</div>`).join("")}</div>` : ""}
      ${c.can_edit ? "" : `<p class="muted">${esc(t("cap_readonly"))}</p>`}`;
    if (c.can_edit) await loadCapabilityWizard();
    else $("capabilitywizard").innerHTML = "";
  } catch { box.innerHTML = ""; }
  finally { box.removeAttribute("aria-busy"); }
}
async function loadCapabilityWizard() {
  capWizard = await api("/api/settings/capability-wizard");
  capStepIdx = 0;
  renderCapabilityWizard();
}
function capActiveSteps() {
  return (capWizard.steps || []).filter((s) => !s.skipped && !s.later);
}
function renderCapabilityWizard(msg) {
  const box = $("capabilitywizard");
  if (!box || !capWizard) return;
  const active = capActiveSteps();
  const skippedCount = (capWizard.skipped || []).length + (capWizard.later || []).length;
  const overviewHtml = apiKeyOverviewHtml(capWizard.api_key_overview, false);
  if (!active.length) {
    box.innerHTML = overviewHtml + `<div class="capwizard"><h3>${esc(t("cap_wizard_title"))}</h3>
      <p>${esc(t("cap_done_all"))}</p>
      ${msg ? `<p class="muted">${esc(msg)}</p>` : ""}
      <div class="row">
        ${skippedCount ? `<button id="cap_restore" type="button">${esc(t("cap_restore"))} (${skippedCount})</button>` : ""}
        <button id="cap_restart" type="button">${esc(t("cap_restart"))}</button>
      </div></div>`;
  } else {
    capStepIdx = Math.max(0, Math.min(capStepIdx, active.length - 1));
    const step = active[capStepIdx];
    const gain = Math.round((step.weight - step.earned) * 10) / 10;
    const gotoTab = { goto_monitoring: "monitoring", goto_security: "security",
      goto_users: "users", goto_system: "system" }[step.action];
    const applyActions = ["enable_modules", "enable_monitoring",
      "set_2fa_all", "schedule_backup", "enable_retention"];
    box.innerHTML = overviewHtml + `<div class="capwizard">
      <h3>${esc(t("cap_wizard_title"))}</h3>
      <p class="muted">${esc(t("cap_wizard_intro"))}</p>
      <div class="capcard-head"><b>${esc(t("cap_step_of", { current: capStepIdx + 1, total: active.length }))}</b>
      <span class="badge found">${esc(t("cap_gain", { points: gain }))}</span></div>
      ${capBar(100 * (capStepIdx + 1) / active.length)}
      <h4>${esc(capTitle(step))} ${tierBadge(step)}</h4>
      <p>${esc(capDetail(step))}</p>${tierLine(step)}${step.usage ? usageHtml(step.usage, false) : ""}
      ${msg ? `<p class="muted" id="cap_wizard_msg">${esc(msg)}</p>` : `<p class="muted" id="cap_wizard_msg"></p>`}
      ${step.provider ? `
        <p><a href="${esc(safeHref(step.signup_url))}" target="_blank" rel="noopener noreferrer">${esc(t("cap_get_key"))} — ${esc(step.provider_name || step.provider)}</a></p>
        <div class="row">
          <input type="password" id="cap_key_input" autocomplete="off" style="flex:2"
                 placeholder="${esc(t("cap_key_ph"))}">
          <button id="cap_key_save" class="primary" type="button">${esc(t("cap_key_save_test"))}</button>
        </div>` : ""}
      ${applyActions.includes(step.action) ? `<div class="row"><button id="cap_apply" class="primary" type="button">${esc(t("cap_apply"))}</button></div>` : ""}
      ${gotoTab ? `<div class="row"><button id="cap_goto" type="button">${esc(t("cap_goto"))}</button></div>` : ""}
      <div class="row capwizard-nav">
        <button id="cap_prev" type="button" ${capStepIdx === 0 ? "disabled" : ""}>${esc(t("cap_prev"))}</button>
        <button id="cap_skip" type="button">${esc(t("cap_skip"))}</button>
        <button id="cap_later" type="button">${esc(t("cap_later"))}</button>
        <button id="cap_next" type="button" ${capStepIdx >= active.length - 1 ? "disabled" : ""}>${esc(t("cap_next_btn"))}</button>
      </div>
      <div class="row">
        ${skippedCount ? `<button id="cap_restore" type="button">${esc(t("cap_restore"))} (${skippedCount})</button>` : ""}
        <button id="cap_restart" type="button">${esc(t("cap_restart"))}</button>
      </div>
    </div>`;
    const prev = $("cap_prev"), next = $("cap_next");
    if (prev) prev.onclick = () => { capStepIdx -= 1; renderCapabilityWizard(); };
    if (next) next.onclick = () => { capStepIdx += 1; renderCapabilityWizard(); };
    const skipBtn = $("cap_skip"), laterBtn = $("cap_later");
    if (skipBtn) skipBtn.onclick = () => capWizardSkip(step.step_id, "skip");
    if (laterBtn) laterBtn.onclick = () => capWizardSkip(step.step_id, "later");
    const gotoBtn = $("cap_goto");
    if (gotoBtn) gotoBtn.onclick = () => openSettings(gotoTab);
    const applyBtn = $("cap_apply");
    if (applyBtn) applyBtn.onclick = async () => {
      try {
        capWizard = await api("/api/settings/capability-wizard/action", {
          method: "POST", body: JSON.stringify({ action: step.action }) });
        capStepIdx = 0; renderCapabilityWizard(); loadCapability();
      } catch (e) { renderCapabilityWizard(e.message); }
    };
    const keyBtn = $("cap_key_save");
    if (keyBtn) keyBtn.onclick = async () => {
      const value = $("cap_key_input").value;
      try {
        const r = await api(`/api/settings/capability-wizard/api-key/${step.provider}`, {
          method: "POST", body: JSON.stringify({ key: value }) });
        $("cap_key_input").value = "";
        capWizard = r.wizard; capStepIdx = 0;
        renderCapabilityWizard(r.message); loadCapability();
      } catch (e) { renderCapabilityWizard(e.message); }
    };
  }
  bindApiKeyOverview(box);
  const restore = $("cap_restore"), restart = $("cap_restart");
  if (restore) restore.onclick = async () => {
    capWizard = await api("/api/settings/capability-wizard/reset", { method: "POST" });
    capStepIdx = 0; renderCapabilityWizard();
  };
  if (restart) restart.onclick = async () => {
    capWizard = await api("/api/settings/capability-wizard/reset", { method: "POST" });
    capStepIdx = 0; renderCapabilityWizard();
  };
}
async function capWizardSkip(stepId, mode) {
  try {
    capWizard = await api("/api/settings/capability-wizard/skip", {
      method: "POST", body: JSON.stringify({ step_id: stepId, mode }) });
    renderCapabilityWizard();
  } catch (e) { renderCapabilityWizard(e.message); }
}

async function loadDashboard() {
  loadCapabilityCard();
  const box = $("dashboardbox");
  if (!box || $("app").classList.contains("hidden")) return;
  if (isDemoUser()) {
    box.innerHTML =
      `<div class="empty-state demo-empty-state"><p>${esc(t("demo_activity_empty"))}</p></div>`;
    return;
  }
  try {
    const d = await api("/api/dashboard");
    const changes = d.changes.length ? d.changes.map((c) => `
      <div class="invitem" data-dash-inv="${c.investigation_id}" data-dash-case="${c.case_id || ""}">
        <b>${esc(c.inv_type)}: ${esc(c.target)}</b>
        <span class="badge possible">${esc(c.summary)}</span>
        <div class="meta">${esc(c.case_title || t("no_case"))} · ${esc(c.checked_at)}</div>
      </div>`).join("")
      : `<p class="muted">${esc(t("dashboard_no_changes"))}</p>`;
    const corr = d.pending_correlations.length ? d.pending_correlations.map((c) => `
      <div class="invitem" data-dash-case="${c.case_id}"><b>${esc(c.case_title)}</b>
        <div class="meta">${esc(t("dashboard_corr_count", { count: c.count, confirmed: c.confirmed }))}</div></div>`).join("")
      : `<p class="muted">${esc(t("dashboard_no_corr"))}</p>`;
    const ret = d.retention || { counts: {}, expiring: [] };
    const retCount = (ret.counts.warning || 0) + (ret.counts.awaiting_grace || 0);
    const retBanner = retCount ? `<div class="banner" style="position:static">
      ${esc(t("retention_banner", { count: retCount }))}
      ${(ret.expiring || []).map((i) => `<div class="meta" data-dash-inv="${i.id}" data-dash-case="${i.case_id || ""}">
        ${esc(i.type)}: ${esc(i.target)} · ${esc(t("retention_expires_in",
          { days: Math.max(0, i.days_remaining), date: i.expires_at.slice(0, 10) }))}</div>`).join("")}
      </div>` : "";
    const assigned = (d.assigned_to_me || []).length
      ? d.assigned_to_me.map((c) => `
        <div class="invitem" data-dash-case="${c.id}"><b>${esc(c.title)}</b>
        <span class="badge">${esc(caseStatusLabel(c.status))}</span>
        <div class="meta">${esc(t("case_investigations_count", { count: c.investigation_count }))}${c.checklist_progress && c.checklist_progress.total ? ` · ☑ ${c.checklist_progress.percent}%` : ""}</div></div>`).join("")
      : `<p class="muted">${esc(t("dashboard_none"))}</p>`;
    const team = (d.team_activity || []).length
      ? d.team_activity.map((a) => `
        <div class="invitem" data-dash-case="${a.case_id || ""}"><b>${esc(a.actor)}</b>
        <span class="badge">${esc(a.action)}</span>
        <div class="meta">${esc(a.case_title || "")} · ${esc(a.ts)} · ${esc((a.details || "").slice(0, 120))}</div></div>`).join("")
      : `<p class="muted">${esc(t("dashboard_none"))}</p>`;
    box.innerHTML = `${retBanner}
      <h3>${esc(t("dashboard_assigned"))}</h3>${assigned}
      <h3>${esc(t("dashboard_team"))}</h3>${team}
      <h3>${esc(t("dashboard_changes"))}</h3>${changes}
      <h3>${esc(t("dashboard_corr"))}</h3>${corr}
      <h3>${esc(t("dashboard_recent_cases"))}</h3>
      ${d.recent_cases.length ? d.recent_cases.map((c) => `
        <div class="invitem" data-dash-case="${c.id}"><b>${esc(c.title)}</b>
        <span class="badge">${esc(caseStatusLabel(c.status))}</span>
        <div class="meta">${esc(t("case_investigations_count", { count: c.investigation_count }))}</div></div>`).join("")
        : `<p class="muted">${esc(t("no_case"))}</p>`}
      <h3>${esc(t("dashboard_recent_invs"))}</h3>
      ${d.recent_investigations.length ? d.recent_investigations.map((i) => `
        <div class="invitem" data-dash-inv="${i.id}" data-dash-case="${i.case_id || ""}">
        <b>${esc(i.type)}: ${esc(i.target)}</b>
        <div class="meta">${esc(i.case_title || t("no_case"))} · ${esc(i.created_at)}</div></div>`).join("") : ""}`;
    box.querySelectorAll("[data-dash-inv], [data-dash-case]").forEach((el) => {
      el.onclick = async () => {
        if (el.dataset.dashCase) {
          activeCaseId = Number(el.dataset.dashCase);
          await loadCases(); await refreshCaseViews(casesCache);
        }
        if (el.dataset.dashInv) await openInvestigation(Number(el.dataset.dashInv));
        else if (el.dataset.dashCase) showView("cases");
      };
    });
  } catch { /* dashboard is best-effort */ }
}

// --- Monitoring, e-mail and retention ---
async function loadMonitoring(canEdit) {
  try {
    const m = await api("/api/settings/monitoring");
    const last = m.last_cycle_at || t("mon_never");
    const next = m.next_cycle_at || "—";
    const result = m.last_result && m.last_result.checked !== undefined
      ? `<div class="muted">${esc(t("mon_result", m.last_result))}</div>` : "";
    $("monitoringbox").innerHTML = `
      <h3>${esc(t("mon_title"))}</h3>
      <div class="muted">${esc(t("mon_watched", { count: m.watched_count }))} ·
        ${esc(t("mon_last", { value: last }))} · ${esc(t("mon_next", { value: next }))}</div>
      ${result}
      ${m.last_error ? `<div class="error">${esc(t("mon_error", { value: m.last_error }))}</div>` : ""}
      ${canEdit ? `
      <label class="modtoggle"><input type="checkbox" id="mon_enabled" ${m.enabled ? "checked" : ""}>
        <span>${esc(t("mon_enabled"))}</span></label>
      <div class="row">
        <label>${esc(t("mon_interval"))}
          <select id="mon_interval">${m.intervals.map((h) =>
            `<option value="${h}" ${h === m.interval_hours ? "selected" : ""}>${h}h</option>`).join("")}</select></label>
        <label>${esc(t("mon_max"))}
          <input id="mon_max" type="number" min="1" max="200" value="${m.max_per_cycle}"></label>
      </div>
      <div class="row">
        <button id="mon_save" class="primary">${esc(t("mon_save"))}</button>
        <button id="mon_run">${esc(t("mon_run_now"))}</button>
      </div>` : `<p class="muted">${esc(t("module_readonly"))}</p>`}`;
    if (canEdit) {
      $("mon_save").onclick = async () => {
        try {
          await api("/api/settings/monitoring", { method: "PUT", body: JSON.stringify({
            enabled: $("mon_enabled").checked,
            interval_hours: Number($("mon_interval").value),
            max_per_cycle: Number($("mon_max").value) }) });
          $("settingsmsg").textContent = t("mon_saved");
          loadSettings();
        } catch (e) { alert(e.message); }
      };
      $("mon_run").onclick = async () => {
        $("mon_run").disabled = true;
        $("settingsmsg").textContent = t("mon_running");
        try {
          const r = await api("/api/settings/monitoring/run-now", { method: "POST" });
          $("settingsmsg").textContent = r.skipped ? r.skipped : t("mon_result", r);
          refreshNotifBadge(); loadDashboard();
          loadSettings();
        } catch (e) { alert(e.message); }
        $("mon_run").disabled = false;
      };
      await loadSmtp();
    } else {
      $("smtpbox").innerHTML = "";
    }
  } catch { /* not logged in yet */ }
}

async function loadSmtp() {
  const s = await api("/api/settings/smtp");
  const field = (id, label, value, type = "text") => `
    <label>${esc(t(label))}<input id="${id}" type="${type}" autocomplete="off"
      value="${esc(value || "")}"></label>`;
  $("smtpbox").innerHTML = `
    <h3>${esc(t("smtp_title"))}</h3>
    <p class="muted">${esc(t("smtp_intro"))}</p>
    ${s.password_configured ? `<span class="badge found">${esc(t("smtp_pass_set"))} · ${esc(s.password_masked)}</span>` : ""}
    <label class="modtoggle"><input type="checkbox" id="smtp_enabled" ${s.enabled ? "checked" : ""}>
      <span>${esc(t("smtp_enabled"))}</span></label>
    ${field("smtp_host", "smtp_host", s.host)}
    <div class="row">
      <label>${esc(t("smtp_port"))}<input id="smtp_port" type="number" min="1" max="65535" value="${s.port}"></label>
      <label class="modtoggle"><input type="checkbox" id="smtp_tls" ${s.use_tls ? "checked" : ""}>
        <span>${esc(t("smtp_tls"))}</span></label>
    </div>
    ${field("smtp_user", "smtp_user", s.username)}
    ${field("smtp_pass", "smtp_pass", "", "password")}
    ${field("smtp_from", "smtp_from", s.from_addr)}
    ${field("smtp_to", "smtp_to", s.to_addr)}
    ${field("smtp_app_url", "smtp_app_url", s.app_url)}
    <div class="row">
      <button id="smtp_save" class="primary">${esc(t("smtp_save"))}</button>
      <button id="smtp_test">${esc(t("smtp_test"))}</button>
    </div>
    <div class="muted" id="smtpmsg"></div>`;
  $("smtp_save").onclick = async () => {
    try {
      await api("/api/settings/smtp", { method: "PUT", body: JSON.stringify({
        enabled: $("smtp_enabled").checked, host: $("smtp_host").value,
        port: Number($("smtp_port").value), username: $("smtp_user").value,
        password: $("smtp_pass").value, from_addr: $("smtp_from").value,
        to_addr: $("smtp_to").value, use_tls: $("smtp_tls").checked,
        app_url: $("smtp_app_url").value }) });
      $("smtp_pass").value = "";
      $("settingsmsg").textContent = t("smtp_saved");
      loadSettings();
    } catch (e) { $("smtpmsg").textContent = e.message; }
  };
  $("smtp_test").onclick = async () => {
    try {
      const r = await api("/api/settings/smtp/test", { method: "POST" });
      $("smtpmsg").textContent = r.message;
    } catch (e) { $("smtpmsg").textContent = e.message; }
  };
}

/* ------------------------------------------- retention settings / trash */
const fmtBytes = (n) => n >= 1048576 ? (n / 1048576).toFixed(1) + " MB"
  : n >= 1024 ? (n / 1024).toFixed(1) + " KB" : n + " B";
async function loadRetention(canEdit) {
  const box = $("retentionbox");
  if (!box) return;
  try {
    const data = await api("/api/settings/retention");
    const st = data.settings;
    let trashHtml = "";
    if (canEdit) {
      const trash = await api("/api/admin/trash");
      trashHtml = `<h3>${esc(t("trash_title"))} (${trash.length})</h3>` +
        (trash.map((i) => `<div class="invitem" style="cursor:default">
          <b>[${i.id}] ${esc(typeLabel(i.type))} — ${esc(i.target)}</b>
          <div class="meta">${esc(i.deleted_at)} · purge ${esc((i.purge_after || "").slice(0, 10))}
            · ${esc(i.created_by)} · SHA-256 ${esc((i.sha256 || "").slice(0, 12))}…</div>
          <div class="row">
            <button data-trash-restore="${i.id}">${esc(t("trash_restore"))}</button>
            <button data-trash-purge="${i.id}">${esc(t("trash_purge"))}</button>
          </div></div>`).join("") || "");
    }
    const storage = data.storage ? `<h3>${esc(t("storage_title"))}</h3>
      <div class="muted">${esc(t("storage_line", {
        db: fmtBytes(data.storage.db_bytes),
        uploads: fmtBytes(data.storage.uploads_bytes),
        evidence: fmtBytes(data.storage.evidence_bytes),
        total: fmtBytes(data.storage.total_bytes) }))}</div>
      ${canEdit ? `<div class="row" style="flex-wrap:wrap">
        <button id="ret_orphan">${esc(t("orphan_cleanup"))}</button>
        <button id="ret_vacuum">${esc(t("vacuum_btn"))}</button></div>
        <div class="muted" id="sysmsg"></div>` : ""}` : "";
    const sysBox = $("systemstorage");
    if (sysBox) sysBox.innerHTML = storage;
    box.innerHTML = `
      <h3>${esc(t("retention_title"))}</h3>
      <p class="muted">${esc(t("retention_intro"))}</p>
      ${canEdit ? `
      <label class="modtoggle"><input type="checkbox" id="ret_enabled" ${st.enabled ? "checked" : ""}>
        <span>${esc(t("retention_enabled"))}</span></label>
      <div class="row">
        <label>${esc(t("retention_unassigned"))}<input id="ret_unassigned" type="number" min="7" value="${st.unassigned_days}"></label>
        <label>${esc(t("retention_closed"))}<input id="ret_closed" type="number" min="30" value="${st.closed_case_days}"></label>
      </div>
      <div class="row">
        <label>${esc(t("retention_warn"))}<input id="ret_warn" value="${esc(st.warn_days.join(","))}"></label>
        <label>${esc(t("retention_trash_days"))}<input id="ret_trash" type="number" min="1" value="${st.trash_days}"></label>
      </div>
      <div class="row" style="flex-wrap:wrap">
        <button id="ret_save" class="primary">${esc(t("retention_save"))}</button>
        <button id="ret_preview">${esc(t("retention_preview"))}</button>
        <button id="ret_run">${esc(t("retention_run"))}</button>
      </div>
      <div class="muted" id="retmsg"></div>` : `<p class="muted">${esc(t("module_readonly"))}</p>`}
      ${trashHtml}`;
    if (!canEdit) return;
    $("ret_save").onclick = async () => {
      try {
        await api("/api/settings/retention", { method: "PUT", body: JSON.stringify({
          enabled: $("ret_enabled").checked,
          unassigned_days: Number($("ret_unassigned").value),
          closed_case_days: Number($("ret_closed").value),
          warn_days: $("ret_warn").value.split(",").map((x) => Number(x.trim())).filter(Boolean),
          trash_days: Number($("ret_trash").value), grace_days: st.grace_days }) });
        $("retmsg").textContent = t("retention_saved");
        loadSettings();
      } catch (e) { alert(e.message); }
    };
    $("ret_preview").onclick = async () => {
      const r = await api("/api/settings/retention/preview");
      $("retmsg").textContent = t("retention_preview_result", {
        warning: r.counts.warning, due: r.counts.due,
        grace: r.counts.awaiting_grace, trash: r.counts.trash,
        purge: r.counts.purge_due });
    };
    $("ret_run").onclick = async () => {
      const r = await api("/api/settings/retention/run-now", { method: "POST" });
      $("retmsg").textContent = t("retention_run_result", {
        warned: r.warned, soft: r.soft_deleted, purged: r.purged });
      refreshNotifBadge(); loadDashboard(); loadInvestigations(); loadSettings();
    };
    if ($("ret_orphan")) $("ret_orphan").onclick = async () => {
      const dry = await api("/api/admin/orphan-cleanup?dry_run=true", { method: "POST" });
      if (dry.count && confirm(t("orphan_result",
          { count: dry.count, bytes: dry.bytes, removed: 0 }))) {
        const r = await api("/api/admin/orphan-cleanup?dry_run=false", { method: "POST" });
        ($("sysmsg") || $("retmsg")).textContent = t("orphan_result", r);
      } else {
        ($("sysmsg") || $("retmsg")).textContent = t("orphan_result", dry);
      }
    };
    if ($("ret_vacuum")) $("ret_vacuum").onclick = async () => {
      const r = await api("/api/admin/vacuum", { method: "POST" });
      ($("sysmsg") || $("retmsg")).textContent = `${fmtBytes(r.before_bytes)} → ${fmtBytes(r.after_bytes)}`;
    };
    box.querySelectorAll("[data-trash-restore]").forEach((btn) => {
      btn.onclick = async () => {
        await api(`/api/admin/trash/${btn.dataset.trashRestore}/restore`, { method: "POST" });
        loadSettings(); loadInvestigations();
      };
    });
    box.querySelectorAll("[data-trash-purge]").forEach((btn) => {
      btn.onclick = async () => {
        if (!confirm(t("trash_purge_confirm", { id: btn.dataset.trashPurge }))) return;
        await api(`/api/admin/trash/${btn.dataset.trashPurge}?force=true`, { method: "DELETE" });
        loadSettings();
      };
    });
  } catch { /* not logged in yet */ }
}

/* ------------------------------------------------ Sprint 11 workspace */
const ENTITY_ICONS = { username: "👤", email: "✉️", domain: "🌐", ip: "📍",
  url: "🔗", phone: "📞", wallet: "₿", iban: "🏦", taxid: "🧾",
  company: "🏢", person: "🧑", hash: "#️⃣", plate: "🚗", vin: "🚙",
  image: "🖼️", file: "📄" };
function entityIcon(type) { return ENTITY_ICONS[type] || "◆"; }
function tagChips(tags) {
  return (tags || []).map((tg) =>
    `<span class="tagchip tag-${esc(tg.color || "blue")}">#${esc(tg.name)}</span>`).join(" ");
}
function parseTagInput(value) {
  return (value || "").split(",").map((x) => x.trim()).filter(Boolean)
    .map((name) => ({ name, color: "blue" }));
}
/* Markdown-lite, XSS-safe: escape everything first, then **bold**,
   "- " lists and http(s) links only. */
function renderMarkdownLite(text) {
  const lines = String(text ?? "").split("\n");
  let html = "", inList = false;
  const inline = (line) => esc(line)
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/(https?:\/\/[^\s<]+)/g,
      '<a href="$1" target="_blank" rel="noopener noreferrer">$1</a>');
  for (const line of lines) {
    if (/^\s*[-*]\s+/.test(line)) {
      if (!inList) { html += "<ul>"; inList = true; }
      html += `<li>${inline(line.replace(/^\s*[-*]\s+/, ""))}</li>`;
    } else {
      if (inList) { html += "</ul>"; inList = false; }
      if (line.trim()) html += `<p>${inline(line)}</p>`;
    }
  }
  if (inList) html += "</ul>";
  return html;
}


/* ------------------------------------------- v2.15.0 investigation guidance */
const GUIDANCE_HAVE = ["phone", "email", "username", "person", "domain",
  "url", "plate", "wallet", "iban", "image", "document", "nothing"];
function guidanceActionLabel(action) {
  if (!action) return "";
  if (["pivot", "investigate", "watch", "checklist_done"].includes(action.kind))
    return t("guidance_run");
  if (["tab", "open_investigation", "capture", "focus_target"].includes(action.kind))
    return t("guidance_open");
  return "";
}
function guidanceSuggestionHtml(s, index) {
  const action = s.action || { kind: "manual" };
  const label = guidanceActionLabel(action);
  const steps = (s.manual_steps || []).length
    ? `<ol class="guidance-steps">${s.manual_steps.map((x) =>
        `<li>${esc(x)}</li>`).join("")}</ol>` : "";
  return `<article class="guidance-item" data-guidance-key="${esc(s.key)}">
    <div class="guidance-head">
      ${index !== null && index !== undefined
        ? `<span class="badge possible">${esc(t("guidance_step"))} ${index + 1}</span>` : ""}
      <b>${esc(s.title)}</b>
      <span class="badge ${s.priority === 1 ? "possible" : ""}">P${s.priority}</span>
    </div>
    <p><b>${esc(t("guidance_why"))}:</b> ${esc(s.why)}</p>
    <p><b>${esc(t("guidance_learn"))}:</b> ${esc(s.learn)}</p>
    <p class="meta">${esc(t("guidance_effort"))}: ${esc(t("guidance_effort_" + s.effort))}
      · ${esc(t("guidance_value"))}: ${esc(t("guidance_value_" + s.value))}</p>
    ${steps}
    ${s.warning ? `<div class="caveat">⚠️ ${esc(s.warning)}</div>` : ""}
    <div class="row guidance-actions">
      ${label ? `<button class="primary" data-guidance-run="${esc(s.key)}">${esc(label)}</button>` : ""}
      <button data-guidance-done="${esc(s.key)}">${esc(t("guidance_done_btn"))}</button>
      <button data-guidance-snooze="${esc(s.key)}">${esc(t("guidance_snooze"))}</button>
      <button data-guidance-dismiss="${esc(s.key)}">${esc(t("guidance_dismiss"))}</button>
      <span data-guidance-msg="${esc(s.key)}" class="muted"></span>
    </div>
  </article>`;
}
function guidanceHtml(data) {
  const prog = data.progress || { percent: 0, parts: [] };
  const parts = (prog.parts || []).map((part) =>
    `<span class="badge ${part.done >= part.total ? "found" : ""}">${esc(part.label)} ${part.done}/${part.total}</span>`).join(" ");
  const playbook = data.playbook || { steps: [], done: 0, total: 0 };
  const playbookHtml = playbook.total ? `<details class="guidance-playbook">
    <summary>${esc(t("guidance_playbook"))} (${playbook.done}/${playbook.total})</summary>
    ${playbook.steps.map((step) =>
      `<div class="checklist-item">${step.done ? "✅" : "⬜"} ${esc(step.label)}</div>`).join("")}
    </details>` : "";
  const wizard = `<details class="guidance-wizard">
    <summary>🧭 ${esc(t("guidance_stuck"))}</summary>
    <label>${esc(t("guidance_goal"))}
      <select data-guidance-goal style="width:100%">
        ${["identity", "location", "connection", "evidence", "monitoring"]
          .map((g) => `<option value="${g}">${esc(t("guidance_goal_" + g))}</option>`).join("")}
      </select></label>
    <fieldset class="guidance-have"><legend>${esc(t("guidance_have"))}</legend>
      ${GUIDANCE_HAVE.map((h) => `<label class="guidance-chip">
        <input type="checkbox" data-guidance-have="${h}">
        ${esc(h === "nothing" ? t("guidance_have_nothing")
          : h === "document" ? t("guidance_have_document") : typeLabel(h))}</label>`).join("")}
    </fieldset>
    <label>${esc(t("guidance_urgency"))}
      <select data-guidance-urgency style="width:100%">
        ${["low", "normal", "high", "critical"]
          .map((u) => `<option value="${u}" ${u === "normal" ? "selected" : ""}>${esc(t("guidance_urgency_" + u))}</option>`).join("")}
      </select></label>
    <button class="primary wide" data-guidance-plan>${esc(t("guidance_plan_btn"))}</button>
  </details>`;
  const plan = data.plan ? `<div class="guidance-plan">
      <p>${esc(data.plan.intro)}</p>
      ${(data.plan.steps || []).map((s, i) => guidanceSuggestionHtml(s, i)).join("")}
    </div>` : "";
  const list = data.plan ? "" : (data.suggestions || []).length
    ? data.suggestions.map((s) => guidanceSuggestionHtml(s, null)).join("")
    : `<p class="muted">${esc(t("guidance_none"))}</p>`;
  const dismissed = (data.dismissed || []).length
    ? `<details class="guidance-dismissed"><summary>${esc(t("guidance_dismissed_title"))} (${data.dismissed.length})</summary>
       ${data.dismissed.map((s) => `<div class="pivotitem"><span>${esc(s.title)}</span>
         <button data-guidance-restore="${esc(s.key)}">${esc(t("guidance_restore"))}</button></div>`).join("")}
       </details>` : "";
  return `<div class="guidance-panel">
    <h3>${esc(t("guidance_title"))}</h3>
    <p class="muted">${esc(t("guidance_intro"))}</p>
    <div class="guidance-progress">
      <b>${esc(t("guidance_progress"))}: ${prog.percent}%</b>
      <div class="progress-bar"><div style="width:${prog.percent}%"></div></div>
      <div class="row" style="flex-wrap:wrap">${parts}</div>
    </div>
    ${(data.warnings || []).map((w) => `<div class="caveat">⚠️ ${esc(w)}</div>`).join("")}
    ${wizard}${plan}${list}${playbookHtml}${dismissed}
  </div>`;
}
// --- Suggested next steps for a case ---
async function loadGuidance(box, caseId, params = {}) {
  if (!box || !caseId) return;
  box.dataset.guidanceCase = caseId;
  box.dataset.guidanceParams = JSON.stringify(params);
  box.innerHTML = `<p class="muted">${esc(t("guidance_loading"))}</p>`;
  try {
    const qs = new URLSearchParams({ lang });
    if (params.goal) qs.set("goal", params.goal);
    if (params.urgency) qs.set("urgency", params.urgency);
    if (params.have && params.have.length) qs.set("have", params.have.join(","));
    const data = await api(`/api/cases/${caseId}/guidance?${qs}`);
    box.innerHTML = guidanceHtml(data);
    bindGuidance(box, caseId, data);
  } catch (e) {
    box.innerHTML = `<p class="error">${esc(e.message)}</p>`;
  }
}
function bindGuidance(box, caseId, data) {
  const reload = () => loadGuidance(box, caseId,
    JSON.parse(box.dataset.guidanceParams || "{}"));
  const byKey = {};
  [...(data.suggestions || []), ...((data.plan || {}).steps || [])]
    .forEach((s) => { byKey[s.key] = s; });
  const planBtn = box.querySelector("[data-guidance-plan]");
  if (planBtn) planBtn.onclick = () => {
    const have = [...box.querySelectorAll("[data-guidance-have]:checked")]
      .map((x) => x.dataset.guidanceHave);
    loadGuidance(box, caseId, {
      goal: box.querySelector("[data-guidance-goal]").value,
      urgency: box.querySelector("[data-guidance-urgency]").value,
      have,
    });
  };
  const dismiss = async (key, state) => {
    await api(`/api/cases/${caseId}/guidance/dismiss`, {
      method: "POST",
      body: JSON.stringify({ key, state, snooze_days: 7 }) });
    reload();
  };
  box.querySelectorAll("[data-guidance-dismiss]").forEach((btn) => {
    btn.onclick = () => dismiss(btn.dataset.guidanceDismiss, "dismissed")
      .catch((e) => alert(e.message));
  });
  box.querySelectorAll("[data-guidance-snooze]").forEach((btn) => {
    btn.onclick = () => dismiss(btn.dataset.guidanceSnooze, "snoozed")
      .catch((e) => alert(e.message));
  });
  box.querySelectorAll("[data-guidance-done]").forEach((btn) => {
    btn.onclick = () => dismiss(btn.dataset.guidanceDone, "done")
      .catch((e) => alert(e.message));
  });
  box.querySelectorAll("[data-guidance-restore]").forEach((btn) => {
    btn.onclick = async () => {
      await api(`/api/cases/${caseId}/guidance/restore`, {
        method: "POST",
        body: JSON.stringify({ key: btn.dataset.guidanceRestore }) });
      reload();
    };
  });
  box.querySelectorAll("[data-guidance-run]").forEach((btn) => {
    btn.onclick = async () => {
      const suggestion = byKey[btn.dataset.guidanceRun];
      if (!suggestion) return;
      const action = suggestion.action || {};
      const msg = box.querySelector(
        `[data-guidance-msg="${CSS.escape(suggestion.key)}"]`);
      btn.disabled = true;
      try {
        if (action.kind === "pivot") {
          const r = await api(`/api/pivots/${action.pivot_id}/investigate`, {
            method: "POST",
            body: JSON.stringify({ profile: scanProfile(), lang }) });
          if (r.investigation) {
            $("result").innerHTML = renderInvestigation(r.investigation);
            bindInvestigationActions($("result"));
            scrollToResult();
          }
          await loadInvestigations(); loadPivots(); loadGraph(); reload();
        } else if (action.kind === "investigate") {
          const inv = await api("/api/investigate", {
            method: "POST",
            body: JSON.stringify({ target: action.value, type: action.type,
              case_id: caseId, lang, profile: scanProfile() }) });
          $("result").innerHTML = renderInvestigation(inv);
          bindInvestigationActions($("result"));
          scrollToResult();
          await loadInvestigations(); loadPivots(); loadGraph();
        } else if (action.kind === "watch") {
          await api(`/api/investigations/${action.investigation_id}/watch`, {
            method: "PUT", body: JSON.stringify({ value: true }) });
          reload();
        } else if (action.kind === "checklist_done") {
          await api(`/api/cases/${caseId}/checklist/${action.item_id}`, {
            method: "PUT",
            body: JSON.stringify({ label: "", note: "", done: true }) });
          loadCases(); reload();
        } else if (action.kind === "tab") {
          activateCaseTab(action.tab, true);
        } else if (action.kind === "capture") {
          $("captureurl").value = action.value;
          showView("tools", { scroll: false });
          $("captureurl").scrollIntoView({ behavior: "smooth", block: "center" });
          $("captureurl").focus();
        } else if (action.kind === "open_investigation") {
          const inv = await api(`/api/investigations/${action.investigation_id}`);
          $("result").innerHTML = renderInvestigation(inv);
          bindInvestigationActions($("result"));
          scrollToResult();
        } else if (action.kind === "focus_target") {
          if (action.type && $("type")) { explicitType = action.type; $("type").value = action.type; }
          showView("home", { scroll: false });
          $("target").scrollIntoView({ behavior: "smooth", block: "center" });
          $("target").focus();
        }
      } catch (e) {
        if (e.status === 409 && e.payload && e.payload.existing) {
          $("result").innerHTML = renderInvestigation(e.payload.existing);
          bindInvestigationActions($("result"));
          scrollToResult();
        } else if (msg) {
          msg.innerHTML = `<span class="error">${esc(e.message)}</span>`;
        }
      } finally { btn.disabled = false; }
    };
  });
}


/* Case tabs: memory + badges + summary/correlations/dossier panes. */
function activateCaseTab(name, focusPane = false, opts = {}) {
  if (!name || !document.querySelector(`.tabs button[data-tab="${name}"]`)) return;
  closeAllMenus();
  if (opts.view !== false) showView("cases", { scroll: false });
  document.querySelectorAll(".tabs button[data-tab]").forEach((b) => {
    const on = b.dataset.tab === name;
    b.classList.toggle("active", on);
    b.setAttribute("aria-selected", on ? "true" : "false");
  });
  document.querySelectorAll(".tabpane").forEach((p) =>
    p.classList.toggle("hidden", p.id !== `tab-${name}`));
  try { localStorage.setItem("osint-case-tab", name); } catch { /* noop */ }
  if (name === "summary") loadSummary();
  if (name === "correlations") loadCorrelationsTab();
  if (name === "dossier") renderDossierTab();
  if (name === "notes") loadNotes();
  if (name === "evidence") loadEvidence();
  if (name === "pivots") loadPivots();
  if (name === "graph") loadGraph();
  if (name === "timeline") { bindTimelineControls(); loadTimeline(); }
  if (name === "map") { bindMapControls(); loadMap(); }
  if (name === "audit") loadAudit();
  if (focusPane) {
    const pane = $(`tab-${name}`);
    if (pane) pane.scrollIntoView({ behavior: "smooth", block: "start" });
  }
}
document.querySelectorAll(".tabs button[data-tab]").forEach((btn) => {
  btn.addEventListener("click", () => activateCaseTab(btn.dataset.tab));
});
function setBadge(id, count) {
  const el = $(id);
  if (!el) return;
  el.textContent = count || "";
  el.classList.toggle("hidden", !count);
}
// --- Case tabs: summary, correlations, dossier ---
async function loadSummary() {
  const box = $("summarybox");
  if (!box) return;
  if (activeCaseId === null) {
    box.innerHTML = `<div class="empty-state">🗂️<p>${esc(t("summary_empty"))}</p>
      ${canManageDemoCase() ? `<button id="summary-demo" class="primary">${esc(t("demo_btn"))}</button>` : ""}</div>`;
    if ($("summary-demo")) $("summary-demo").onclick = createDemoCase;
    if ($("collabbox")) $("collabbox").innerHTML = "";
    if ($("guidancebox")) $("guidancebox").innerHTML = "";
    return;
  }
  box.innerHTML = `<div class="skeleton"></div>`;
  try {
    const detail = await api(`/api/cases/${activeCaseId}`);
    const c = detail.case;
    setBadge("badge-investigations", detail.investigations.length);
    setBadge("badge-notes", detail.notes.length);
    setBadge("badge-evidence", detail.evidence.length);
    box.innerHTML = `
      <h3>${esc(c.title)} ${c.is_demo ? `<span class="badge possible">${esc(t("demo_badge"))}</span>` : ""}
        <span class="badge">${esc(caseStatusLabel(c.status))}</span>
        <span class="badge possible">${esc(priorityLabel(c.priority || "κανονική"))}</span></h3>
      <p class="meta">${esc(c.reference || "")} · ${esc(c.created_by)} · ${esc(c.created_at)} UTC</p>
      <p>${esc(c.description || "")}</p>
      ${c.executive_summary ? `<p><b>${esc(t("exec_summary"))}:</b> ${esc(c.executive_summary)}</p>` : ""}
      <p class="meta">${esc(t("summary_counts", { inv: detail.investigations.length,
        notes: detail.notes.length, evidence: detail.evidence.length }))}
        ${c.assignee ? ` · 👤 ${esc(c.assignee)}` : ""}
        ${detail.checklist && detail.checklist.total ? ` · ${esc(t("checklist_progress", detail.checklist))}` : ""}</p>
      <div class="row"><b>${esc(t("tags_label"))}</b> ${tagChips(c.tags)}</div>
      <div class="row">
        <input id="case_tags_input" data-i18n-placeholder="tags_ph"
          placeholder="${esc(t("tags_ph"))}" style="flex:2"
          value="${esc((c.tags || []).map((x) => x.name).join(", "))}">
        <button id="case_tags_save">${esc(t("tags_save"))}</button>
        ${c.is_demo && canManageDemoCase() ? `<button id="demo_delete_btn">${esc(t("demo_delete"))}</button>` : ""}
      </div>
      <p class="muted" id="summarymsg"></p>`;
    $("case_tags_save").onclick = async () => {
      try {
        await api(`/api/cases/${activeCaseId}/tags`, { method: "PUT",
          body: JSON.stringify({ tags: parseTagInput($("case_tags_input").value) }) });
        $("summarymsg").textContent = t("tags_saved");
        loadCases(); loadSummary();
      } catch (e) { alert(e.message); }
    };
    renderCollab(detail);
    loadGuidance($("guidancebox"), activeCaseId);
    if ($("demo_delete_btn")) $("demo_delete_btn").onclick = async () => {
      if (!confirm(t("demo_confirm_delete"))) return;
      try {
        await api(`/api/cases/${activeCaseId}/demo`, { method: "DELETE" });
      } catch (e) { demoCaseError(e); return; }
      activeCaseId = null;
      await refreshCaseViews(); activateCaseTab("summary");
    };
  } catch (e) { box.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
}
async function loadCorrelationsTab() {
  const box = $("correlations-tab");
  if (!box) return;
  if (activeCaseId === null) {
    box.innerHTML = `<div class="empty-state">🕸️<p>${esc(t("select_case"))}</p></div>`;
    return;
  }
  box.innerHTML = `<div class="skeleton"></div>`;
  await loadCorrelations();
}
function renderDossierTab() {
  const box = $("dossierbox");
  if (!box) return;
  if (activeCaseId === null) {
    box.innerHTML = `<div class="empty-state">📁<p data-i18n="dossier_empty">${esc(t("dossier_empty"))}</p></div>`;
    return;
  }
  const c = casesCache.find((x) => x.id === activeCaseId);
  box.innerHTML = `<h3>${esc(c ? c.title : "")}</h3>
    ${exportProtectionSelectorHtml("dossier-export-protection", caseExportProtection(), "dossier")}
    <div class="exportgrid">
      <button class="primary wide" id="dossier-open">${esc(t("dossier_btn"))}</button>
      <button id="dossier-zip">${esc(t("export_zip"))}</button>
      <button id="dossier-redacted">${esc(t("dossier_redacted"))}</button>
      <button id="dossier-integrity">${esc(t("integrity_btn"))}</button>
    </div><div id="dossier-checklist"></div><p class="muted" id="dossiermsg"></p>`;
  const dossierProtection = () => selectedExportProtection(
    box, "dossier-export-protection");
  $("dossier-open").onclick = () =>
    window.open(`/api/cases/${activeCaseId}/report?format=dossier&lang=${lang}&${protectionQuery(dossierProtection())}`, "_blank");
  $("dossier-zip").onclick = () =>
    downloadCaseZip($("dossier-zip"), dossierProtection());
  $("dossier-redacted").onclick = () => {
    const protection = setExportProtection(box, "dossier-export-protection", "partial");
    window.open(`/api/cases/${activeCaseId}/report?format=dossier&lang=${lang}&${protectionQuery(protection)}`, "_blank");
  };
  $("dossier-integrity").onclick = async () => {
    const r = await api(`/api/cases/${activeCaseId}/integrity?lang=${lang}`,
      { method: "POST" });
    $("dossiermsg").innerHTML =
      `<span class="badge ${r.ok ? "found" : "unknown"}">${esc(r.summary)}</span>`;
  };
  loadChecklist();
}
/* Mirrors the server's require_admin(): an administrator (also the local
   user of an open, no-auth install) who is not a shared DEMO account. The
   server stays the authority; this only keeps the UI from offering an action
   that would be refused. */
function canManageDemoCase() {
  return !!(me && me.user && me.user.role === "admin" && !me.user.is_demo);
}
function applyDemoCaseAvailability() {
  const btn = $("democasebtn");
  if (!btn) return;
  const allowed = canManageDemoCase();
  btn.classList.toggle("hidden", !allowed);
  btn.disabled = !allowed;
}
function demoCaseError(e) {
  /* 403 and any other refusal: say what happened, in the UI language. */
  showToast(e && e.status === 403
    ? `${t("demo_case_admin_only")} ${e.message}`.trim()
    : `${t("demo_case_failed")} ${e && e.message ? e.message : ""}`.trim());
}
// --- Demo case and notes ---
async function createDemoCase() {
  if (!canManageDemoCase()) { showToast(t("demo_case_admin_only")); return; }
  try {
    const created = await api("/api/cases/demo", { method: "POST" });
    activeCaseId = created.id;
    await refreshCaseViews();
    activateCaseTab("summary", true);
  } catch (e) { demoCaseError(e); }
}
if ($("democasebtn")) $("democasebtn").onclick = createDemoCase;
$("case_filter_tag").addEventListener("input", (event) => {
  if (!event.target.value.trim()) loadCases();
});
["case_filter_priority", "case_filter_status", "case_filter_tag"].forEach((id) => {
  if ($(id)) $(id).addEventListener("change", () => loadCases());
});

/* Notes: rich CRUD overriding the plain Sprint-4 list. */
let editingNoteId = null;
async function loadNotes() {
  const params = new URLSearchParams();
  if (activeCaseId !== null) params.set("case_id", activeCaseId);
  if ($("notesearch") && $("notesearch").value.trim())
    params.set("q", $("notesearch").value.trim());
  if ($("notepinnedonly") && $("notepinnedonly").checked)
    params.set("pinned", "true");
  const notes = await api(`/api/notes?${params}`);
  setBadge("badge-notes", notes.length);
  $("noteslist").innerHTML = notes.length ? notes.map((n) => `
    <article class="invitem noteitem" style="cursor:default">
      <b>${n.pinned ? "📌 " : ""}${esc(n.title || "")}</b> ${tagChips(n.tags)}
      ${n.entity_ref ? `<span class="badge">${esc(n.entity_ref)}</span>` : ""}
      ${n.investigation_id ? `<span class="badge">#${n.investigation_id}</span>` : ""}
      <div class="notebody">${renderMarkdownLite(n.body)}</div>
      <div class="meta">${esc(n.created_at)} UTC · ${esc(n.author)}
        ${n.updated_at && n.updated_at !== n.created_at
          ? ` · ✏️ ${esc(n.updated_at)} ${esc(n.updated_by || "")}` : ""}</div>
      <div class="row">
        <button data-note-edit="${n.id}">${esc(t("note_edit"))}</button>
        <button data-note-del="${n.id}">${esc(t("note_delete"))}</button>
      </div>
    </article>`).join("")
    : `<div class="empty-state">📝<p>${esc(t("no_notes"))}</p></div>`;
  $("noteslist").querySelectorAll("[data-note-edit]").forEach((btn) => {
    btn.onclick = () => {
      const n = notes.find((x) => x.id === Number(btn.dataset.noteEdit));
      editingNoteId = n.id;
      $("notetitle").value = n.title || "";
      $("notebody").value = n.body || "";
      $("notetags").value = (n.tags || []).map((x) => x.name).join(", ");
      $("noteentity").value = n.entity_ref || "";
      $("notepin").checked = !!n.pinned;
      $("cancelnoteedit").classList.remove("hidden");
      $("notebody").focus();
    };
  });
  $("noteslist").querySelectorAll("[data-note-del]").forEach((btn) => {
    btn.onclick = async () => {
      if (!confirm(t("note_delete_confirm"))) return;
      await api(`/api/notes/${btn.dataset.noteDel}`, { method: "DELETE" });
      loadNotes(); loadTimeline();
    };
  });
}
$("addnote").onclick = async () => {
  const body = { title: $("notetitle").value, body: $("notebody").value,
    tags: parseTagInput($("notetags").value),
    entity_ref: $("noteentity").value, pinned: $("notepin").checked,
    case_id: activeCaseId };
  if (!body.body.trim()) return;
  try {
    if (editingNoteId) {
      await api(`/api/notes/${editingNoteId}`,
        { method: "PUT", body: JSON.stringify(body) });
    } else if (activeCaseId !== null) {
      await api(`/api/cases/${activeCaseId}/notes`,
        { method: "POST", body: JSON.stringify(body) });
    } else {
      await api("/api/notes", { method: "POST", body: JSON.stringify(body) });
    }
    editingNoteId = null;
    ["notetitle", "notebody", "notetags", "noteentity"].forEach((id) => { $(id).value = ""; });
    saveDraft("notetitle", ""); saveDraft("notebody", "");
    $("notepin").checked = false;
    $("cancelnoteedit").classList.add("hidden");
    loadNotes(); loadTimeline();
  } catch (e) { alert(e.message); }
};
$("cancelnoteedit").onclick = () => {
  editingNoteId = null;
  ["notetitle", "notebody", "notetags", "noteentity"].forEach((id) => { $(id).value = ""; });
  $("cancelnoteedit").classList.add("hidden");
};
if ($("notesearch")) $("notesearch").addEventListener("input", () => loadNotes());
if ($("notepinnedonly")) $("notepinnedonly").addEventListener("change", () => loadNotes());

/* Saved searches (per user). */
function currentFilters() {
  return { q: $("f_q").value, type: $("f_type").value,
    confidence: $("f_conf").value, tag: $("f_tag") ? $("f_tag").value : "",
    pinned: $("f_pinned").checked, watched: $("f_watched").checked,
    unassigned: $("f_unassigned").checked,
    expiring: $("f_expiring") ? $("f_expiring").checked : false };
}
async function loadSavedSearches() {
  const box = $("savedlist");
  if (!box) return;
  try {
    const saved = await api("/api/saved-searches");
    box.innerHTML = saved.length ? saved.map((s) =>
      `<span class="tagchip tag-blue"><button type="button" data-saved="${s.id}">${esc(s.name)}</button>
       <button type="button" data-saved-del="${s.id}" aria-label="delete">×</button></span>`).join("")
      : `<span class="muted">${esc(t("saved_none"))}</span>`;
    box.querySelectorAll("[data-saved]").forEach((btn) => {
      btn.onclick = () => {
        const s = saved.find((x) => x.id === Number(btn.dataset.saved));
        const f = s.filters || {};
        $("f_q").value = f.q || ""; $("f_type").value = f.type || "";
        $("f_conf").value = f.confidence || "";
        if ($("f_tag")) $("f_tag").value = f.tag || "";
        $("f_pinned").checked = !!f.pinned;
        $("f_watched").checked = !!f.watched;
        $("f_unassigned").checked = !!f.unassigned;
        if ($("f_expiring")) $("f_expiring").checked = !!f.expiring;
        loadInvestigations();
      };
    });
    box.querySelectorAll("[data-saved-del]").forEach((btn) => {
      btn.onclick = async () => {
        await api(`/api/saved-searches/${btn.dataset.savedDel}`,
          { method: "DELETE" });
        loadSavedSearches();
      };
    });
  } catch { /* auth transitions */ }
}
if ($("saved_save")) $("saved_save").onclick = async () => {
  const name = $("saved_name").value.trim();
  if (!name) return;
  await api("/api/saved-searches", { method: "POST",
    body: JSON.stringify({ name, filters: currentFilters() }) });
  $("saved_name").value = "";
  loadSavedSearches();
};

/* Command palette. */
let paletteItems = [];
let paletteIndex = 0;
// --- Command palette ---
function paletteActions() {
  const acts = [
    { kind: "action", id: "new", title: t("act_new_inv"), icon: "🔎" },
    { kind: "action", id: "quick", title: t("act_quick"), icon: "⚡" },
    { kind: "action", id: "case", title: t("act_new_case"), icon: "🗂️" },
    { kind: "action", id: "demo", title: t("act_demo"), icon: "🎓" },
    { kind: "action", id: "settings", title: t("act_settings"), icon: "⚙️" },
    { kind: "action", id: "guide", title: t("act_guide"), icon: "📖" },
    { kind: "action", id: "export", title: t("act_export"), icon: "📁" },
  ];
  if (me && me.user && me.user.role === "viewer")
    return acts.filter((a) => !["new", "case", "demo"].includes(a.id));
  return canManageDemoCase() ? acts : acts.filter((a) => a.id !== "demo");
}
function renderPalette() {
  const box = $("palettelist");
  box.innerHTML = paletteItems.length ? paletteItems.map((item, i) => `
    <button type="button" role="option" aria-selected="${i === paletteIndex}"
      class="palette-item ${i === paletteIndex ? "active" : ""}"
      data-palette="${i}">
      <span aria-hidden="true">${esc(item.icon || entityIcon(item.kind))}</span>
      <span class="palette-main"><b>${esc(item.title)}</b>
      ${item.subtitle ? `<small>${esc(item.subtitle)}</small>` : ""}</span>
      <span class="badge">${esc(item.kind)}</span>
    </button>`).join("")
    : `<div class="empty-state">⌘<p>${esc(t("palette_empty"))}</p></div>`;
  box.querySelectorAll("[data-palette]").forEach((btn) => {
    btn.onclick = () => runPaletteItem(paletteItems[Number(btn.dataset.palette)]);
  });
}
let paletteTimer = null;
async function refreshPalette() {
  const q = $("paletteinput").value.trim();
  const acts = paletteActions().filter((a) =>
    !q || a.title.toLowerCase().includes(q.toLowerCase()));
  let remote = [];
  try {
    const data = await api(`/api/palette?q=${encodeURIComponent(q)}`);
    remote = data.results.map((r) => ({ ...r,
      icon: r.kind === "case" ? "🗂️" : r.kind === "note" ? "📝"
        : r.kind === "tag" ? "🏷️" : entityIcon((r.entity || "").split(":")[0]) }));
  } catch { /* keep actions */ }
  paletteItems = [...acts, ...remote];
  paletteIndex = 0;
  renderPalette();
}
function openPalette() {
  closeAllMenus(); closeOverlays("palettepanel");
  $("palettepanel").classList.remove("hidden");
  $("paletteinput").value = "";
  refreshPalette();
  setTimeout(() => $("paletteinput").focus(), 30);
}
function closePalette() { $("palettepanel").classList.add("hidden"); }
async function runPaletteItem(item) {
  if (!item) return;
  closePalette();
  if (item.kind === "action") {
    if (item.id === "new") { showView("home"); heroMode = "investigate"; applyHeroMode(); clearNewInvestigation(); $("target").focus(); }
    if (item.id === "quick") { showView("home"); invalidateRun(); clearStaleResults(); clearRunMessages(); setLegacyRunRoute("home"); heroMode = "quick"; applyHeroMode(); $("target").focus(); }
    if (item.id === "case") { showView("cases"); $("newcasebtn").click(); }
    if (item.id === "demo") { createDemoCase(); }  /* re-checks permission */
    if (item.id === "settings") { openSettings(""); }
    if (item.id === "guide") { openGuide(""); }
    if (item.id === "export") { activateCaseTab("dossier", true); }
    return;
  }
  if (item.case_id) activeCaseId = item.case_id;
  if (item.kind === "tag") {
    if ($("f_tag")) $("f_tag").value = item.title.replace(/^#/, "");
    activateCaseTab("investigations", true);
    loadInvestigations();
    return;
  }
  await refreshCaseViews();
  if (item.kind === "investigation" && item.ref_id) {
    const inv = await api(`/api/investigations/${item.ref_id}`);
    $("result").innerHTML = renderInvestigation(inv);
    bindInvestigationActions($("result"));
    scrollToResult();
  } else if (item.kind === "note") {
    activateCaseTab("notes", true);
  } else if (item.kind === "entity") {
    activateCaseTab("graph", true);
  } else {
    activateCaseTab("summary", true);
  }
}
if ($("palettebtn")) $("palettebtn").onclick = openPalette;
if ($("paletteclose")) $("paletteclose").onclick = closePalette;
if ($("paletteinput")) {
  $("paletteinput").addEventListener("input", () => {
    clearTimeout(paletteTimer);
    paletteTimer = setTimeout(refreshPalette, 160);
  });
  $("paletteinput").addEventListener("keydown", (e) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      paletteIndex = Math.min(paletteItems.length - 1, paletteIndex + 1);
      renderPalette();
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      paletteIndex = Math.max(0, paletteIndex - 1);
      renderPalette();
    } else if (e.key === "Enter") {
      e.preventDefault();
      runPaletteItem(paletteItems[paletteIndex]);
    } else if (e.key === "Escape") {
      closePalette();
    }
  });
}
document.addEventListener("keydown", (e) => {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
    e.preventDefault();
    if ($("app").classList.contains("hidden")) return;
    openPalette();
  }
  if (e.key === "Escape" && !$("palettepanel").classList.contains("hidden"))
    closePalette();
});
/* Restore last case tab + saved searches once the app is up. */
setTimeout(() => {
  try {
    const saved = localStorage.getItem("osint-case-tab");
    if (saved && document.querySelector(`[data-tab="${saved}"]`))
      activateCaseTab(saved, false, { view: false });
  } catch { /* noop */ }
  loadSavedSearches();
}, 600);


/* ------------------------------------------- Sprint 12 map/timeline/gallery */
let mapPointsCache = [], mapView = null, mapSelectedId = null;
let timelineCache = [], galleryCache = [], galleryState = "nocase";
const MAP_KIND_KEYS = { exif: "map_kind_exif", ip_approx: "map_kind_ip",
  manual: "map_kind_manual", place: "map_kind_place", source: "map_kind_source" };
const MAP_COLORS = { exif: "#39c5cf", ip_approx: "#f85149", manual: "#3fb950",
  place: "#d29922", source: "#2f81f7" };
const canWrite = () => !(me && me.user && me.user.role === "viewer");

// --- Map: drawn on a canvas; mercator() and unmercator() convert between
// coordinates and map position ---
function mercator(lat, lon) {
  const x = (lon + 180) / 360;
  const s = Math.sin(Math.max(-85, Math.min(85, lat)) * Math.PI / 180);
  const y = 0.5 - Math.log((1 + s) / (1 - s)) / (4 * Math.PI);
  return [x, y];
}
function unmercator(x, y) {
  const lon = x * 360 - 180;
  const n = Math.PI - 2 * Math.PI * y;
  const lat = 180 / Math.PI * Math.atan(0.5 * (Math.exp(n) - Math.exp(-n)));
  return [lat, lon];
}
function filteredMapPoints() {
  const kind = $("map_filter") ? $("map_filter").value : "";
  const from = $("map_from") ? $("map_from").value : "";
  const to = $("map_to") ? $("map_to").value : "";
  return mapPointsCache.filter((p) =>
    (!kind || p.kind === kind) &&
    (!from || (p.created_at || "") >= from) &&
    (!to || (p.created_at || "") <= to + "T23:59:59Z"));
}
function fitMap(points) {
  const located = points.filter((p) => p.lat !== null && p.lat !== undefined);
  if (!located.length) { mapView = { cx: 0.56, cy: 0.38, scale: 900 }; return; }
  const pts = located.map((p) => mercator(p.lat, p.lon));
  const xs = pts.map((p) => p[0]), ys = pts.map((p) => p[1]);
  const spanX = Math.max(0.002, Math.max(...xs) - Math.min(...xs));
  const spanY = Math.max(0.002, Math.max(...ys) - Math.min(...ys));
  const canvas = $("map_canvas");
  const w = canvas.clientWidth || 800, h = 420;
  mapView = { cx: (Math.min(...xs) + Math.max(...xs)) / 2,
              cy: (Math.min(...ys) + Math.max(...ys)) / 2,
              scale: Math.min(w / spanX, h / spanY) * 0.82 };
}
function mapProject(lat, lon, w, h) {
  const [x, y] = mercator(lat, lon);
  return [w / 2 + (x - mapView.cx) * mapView.scale,
          h / 2 + (y - mapView.cy) * mapView.scale];
}
function drawMap() {
  const canvas = $("map_canvas");
  if (!canvas || !mapView) return;
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth || 800, h = 420;
  canvas.width = w * dpr; canvas.height = h * dpr;
  canvas.style.height = h + "px";
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.fillStyle = "#0d1520"; ctx.fillRect(0, 0, w, h);
  const tilesOn = $("map_tiles") && $("map_tiles").checked;
  if (tilesOn) {
    const zoom = Math.max(2, Math.min(18,
      Math.round(Math.log2(mapView.scale / 256))));
    const world = 256 * Math.pow(2, zoom);
    const scaleRatio = mapView.scale / world;
    const x0 = Math.floor((mapView.cx * world - (w / 2) / scaleRatio) / 256);
    const x1 = Math.floor((mapView.cx * world + (w / 2) / scaleRatio) / 256);
    const y0 = Math.floor((mapView.cy * world - (h / 2) / scaleRatio) / 256);
    const y1 = Math.floor((mapView.cy * world + (h / 2) / scaleRatio) / 256);
    for (let tx = x0; tx <= x1; tx++) {
      for (let ty = y0; ty <= y1; ty++) {
        if (ty < 0 || ty >= Math.pow(2, zoom)) continue;
        const wrapped = ((tx % Math.pow(2, zoom)) + Math.pow(2, zoom)) % Math.pow(2, zoom);
        const img = new Image();
        img.onload = () => {
          const px = w / 2 + (tx * 256 - mapView.cx * world) * scaleRatio;
          const py = h / 2 + (ty * 256 - mapView.cy * world) * scaleRatio;
          ctx.drawImage(img, px, py, 256 * scaleRatio + 1, 256 * scaleRatio + 1);
          drawMapPoints(ctx, w, h);
        };
        img.src = `https://tile.openstreetmap.org/${zoom}/${wrapped}/${ty}.png`;
      }
    }
    ctx.fillStyle = "rgba(255,255,255,.85)"; ctx.font = "11px sans-serif";
    ctx.fillText("© OpenStreetMap contributors", 8, h - 8);
  } else {
    ctx.strokeStyle = "rgba(120,160,200,.25)"; ctx.fillStyle = "rgba(180,200,220,.8)";
    ctx.font = "11px sans-serif";
    for (let lon = -180; lon <= 180; lon += 20) {
      const [x] = mapProject(0, lon, w, h);
      if (x < 0 || x > w) continue;
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, h); ctx.stroke();
      ctx.fillText(String(lon) + "°", x + 3, 14);
    }
    for (let lat = -80; lat <= 80; lat += 20) {
      const [, y] = mapProject(lat, 0, w, h);
      if (y < 0 || y > h) continue;
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(w, y); ctx.stroke();
      ctx.fillText(String(lat) + "°", 6, y - 4);
    }
  }
  drawMapPoints(ctx, w, h);
}
function drawMapPoints(ctx, w, h) {
  for (const p of filteredMapPoints()) {
    if (p.lat === null || p.lat === undefined) continue;
    const [x, y] = mapProject(p.lat, p.lon, w, h);
    if (x < -20 || x > w + 20 || y < -20 || y > h + 20) continue;
    ctx.beginPath();
    ctx.arc(x, y, String(p.id) === String(mapSelectedId) ? 10 : 7, 0, 7);
    ctx.fillStyle = MAP_COLORS[p.kind] || "#2f81f7"; ctx.fill();
    ctx.lineWidth = 2; ctx.strokeStyle = "#fff"; ctx.stroke();
    ctx.fillStyle = "#e6edf3"; ctx.font = "12px sans-serif";
    ctx.fillText((p.title || "").slice(0, 34), x + 11, y + 4);
  }
}
function mapPointRow(p) {
  const coords = (p.lat === null || p.lat === undefined)
    ? `${esc(t("map_unlocated"))}: ${esc(p.place || "")}`
    : `${Number(p.lat).toFixed(5)}, ${Number(p.lon).toFixed(5)}` +
      (p.approximate ? ` (${esc(t("map_approx"))})` : "");
  const osm = (p.lat !== null && p.lat !== undefined)
    ? `<a href="https://www.openstreetmap.org/?mlat=${p.lat}&mlon=${p.lon}#map=15/${p.lat}/${p.lon}" target="_blank" rel="noopener">${esc(t("map_open_osm"))}</a>
       <a href="https://www.google.com/maps?q=${p.lat},${p.lon}" target="_blank" rel="noopener">${esc(t("map_open_gmaps"))}</a>` : "";
  return `<div class="invitem" data-mappoint="${esc(p.id)}" style="cursor:pointer">
    <b><span class="entitydot" style="background:${MAP_COLORS[p.kind] || "#888"}"></span>
    ${esc(p.title)}</b> <span class="badge">${esc(t(MAP_KIND_KEYS[p.kind] || p.kind))}</span>
    <div class="meta">${coords}${p.place ? " · " + esc(p.place) : ""} · ${esc(p.created_at || "")} UTC · ${esc(p.created_by || "")}</div>
    ${p.note ? `<div>${esc(p.note)}</div>` : ""}
    <div class="row">${osm}
      ${p.investigation_id ? `<button data-mapinv="${p.investigation_id}">${esc(t("map_open_source"))}</button>` : ""}
      ${p.manual && canWrite() ? `<button data-mapdel="${p.id}">🗑</button>` : ""}
    </div></div>`;
}
function renderMapList() {
  const points = filteredMapPoints();
  $("map_list").innerHTML = points.length
    ? points.map(mapPointRow).join("")
    : `<div class="empty-state">🗺️<p>${esc(t("map_none"))}</p></div>`;
  $("map_list").querySelectorAll("[data-mappoint]").forEach((el) => {
    el.onclick = (e) => {
      if (e.target.closest("a,button")) return;
      mapSelectedId = el.dataset.mappoint;
      const p = mapPointsCache.find((x) => String(x.id) === String(mapSelectedId));
      if (p && p.lat !== null && p.lat !== undefined) {
        const [x, y] = mercator(p.lat, p.lon);
        mapView.cx = x; mapView.cy = y;
        mapView.scale = Math.max(mapView.scale, 60000);
      }
      drawMap();
      $("map_detail").innerHTML = p ? mapPointRow(p) : "";
      bindMapRowActions($("map_detail"));
    };
  });
  bindMapRowActions($("map_list"));
}
function bindMapRowActions(container) {
  if (!container) return;
  container.querySelectorAll("[data-mapinv]").forEach((btn) => {
    btn.onclick = async () => {
      const inv = await api(`/api/investigations/${btn.dataset.mapinv}`);
      $("result").innerHTML = renderInvestigation(inv);
      bindInvestigationActions($("result")); scrollToResult();
    };
  });
  container.querySelectorAll("[data-mapdel]").forEach((btn) => {
    btn.onclick = async () => {
      if (!confirm(t("map_delete_confirm"))) return;
      await api(`/api/cases/${activeCaseId}/map/points/${btn.dataset.mapdel}`,
                { method: "DELETE" });
      loadMap();
    };
  });
}
async function loadMap() {
  if (activeCaseId === null) {
    $("map_list").innerHTML = `<p class="muted">${esc(t("select_case"))}</p>`;
    return;
  }
  const data = await api(`/api/cases/${activeCaseId}/map`);
  mapPointsCache = data.points || [];
  setBadge("badge-map", mapPointsCache.length);
  $("map_geojson").href = `/api/cases/${activeCaseId}/map/export?format=geojson&lang=${lang}&${protectionQuery(caseExportProtection())}`;
  $("map_csv").href = `/api/cases/${activeCaseId}/map/export?format=csv&lang=${lang}&${protectionQuery(caseExportProtection())}`;
  if (!mapView) fitMap(mapPointsCache);
  drawMap(); renderMapList();
}
function bindMapControls() {
  const canvas = $("map_canvas");
  if (!canvas || canvas.dataset.bound) return;
  canvas.dataset.bound = "1";
  let drag = null, moved = false;
  canvas.addEventListener("pointerdown", (e) => {
    drag = { x: e.clientX, y: e.clientY, cx: mapView.cx, cy: mapView.cy };
    moved = false; canvas.setPointerCapture(e.pointerId);
  });
  canvas.addEventListener("pointermove", (e) => {
    if (!drag) return;
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if (Math.abs(dx) + Math.abs(dy) > 4) moved = true;
    mapView.cx = drag.cx - dx / mapView.scale;
    mapView.cy = drag.cy - dy / mapView.scale;
    drawMap();
  });
  canvas.addEventListener("pointerup", (e) => {
    const wasDrag = moved; drag = null;
    if (wasDrag) return;
    const rect = canvas.getBoundingClientRect();
    const px = e.clientX - rect.left, py = e.clientY - rect.top;
    const w = canvas.clientWidth || 800, h = 420;
    for (const p of filteredMapPoints()) {
      if (p.lat === null || p.lat === undefined) continue;
      const [x, y] = mapProject(p.lat, p.lon, w, h);
      if (Math.hypot(x - px, y - py) < 16) {
        mapSelectedId = p.id;
        $("map_detail").innerHTML = mapPointRow(p);
        bindMapRowActions($("map_detail")); drawMap(); return;
      }
    }
    const [lat, lon] = unmercator(
      mapView.cx + (px - w / 2) / mapView.scale,
      mapView.cy + (py - h / 2) / mapView.scale);
    $("map_lat").value = lat.toFixed(6);
    $("map_lon").value = lon.toFixed(6);
  });
  canvas.addEventListener("wheel", (e) => {
    e.preventDefault();
    mapView.scale *= e.deltaY < 0 ? 1.18 : 0.85;
    mapView.scale = Math.max(500, Math.min(5000000, mapView.scale));
    drawMap();
  }, { passive: false });
  ["map_filter", "map_from", "map_to"].forEach((id) => {
    $(id).onchange = () => { drawMap(); renderMapList(); };
  });
  $("map_tiles").onchange = () => {
    $("map_tiles_warn").classList.toggle("hidden", !$("map_tiles").checked);
    drawMap();
  };
  $("map_fit").onclick = () => { fitMap(filteredMapPoints()); drawMap(); };
  $("map_save").onclick = async () => {
    if (activeCaseId === null) { alert(t("select_case")); return; }
    try {
      await api(`/api/cases/${activeCaseId}/map/points`, { method: "POST",
        body: JSON.stringify({ title: $("map_title").value,
          note: $("map_note").value, lat: Number($("map_lat").value),
          lon: Number($("map_lon").value), place: $("map_place").value,
          entity_ref: $("map_entity").value }) });
      $("map_title").value = ""; $("map_note").value = "";
      loadMap();
    } catch (e) { alert(e.message); }
  };
}

/* visual timeline */
const TL_COLORS = { investigation: "#2f81f7", web_evidence: "#39c5cf",
  watch: "#d29922", note: "#3fb950", audit: "#8b949e", manual: "#f778ba",
  case: "#bc8cff" };
// --- Visual timeline ---
function filteredTimeline() {
  const kind = $("tl_filter") ? $("tl_filter").value : "";
  const zoom = $("tl_zoom") ? $("tl_zoom").value : "all";
  let events = timelineCache.filter((e) => !kind || e.kind === kind);
  if (zoom !== "all" && events.length) {
    const span = { day: 864e5, week: 6048e5, month: 2592e6 }[zoom];
    const latest = Math.max(...events.map((e) => Date.parse(e.ts) || 0));
    events = events.filter((e) => (Date.parse(e.ts) || 0) >= latest - span);
  }
  return events;
}
function drawTimelineCanvas(canvas, events, forExport) {
  const w = forExport ? 1400 : (canvas.clientWidth || 800);
  const h = forExport ? 420 : 220;
  const dpr = forExport ? 1 : (window.devicePixelRatio || 1);
  canvas.width = w * dpr; canvas.height = h * dpr;
  if (!forExport) canvas.style.height = h + "px";
  const ctx = canvas.getContext("2d");
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.fillStyle = "#0d1520"; ctx.fillRect(0, 0, w, h);
  if (!events.length) return;
  const times = events.map((e) => Date.parse(e.ts) || 0);
  let min = Math.min(...times), max = Math.max(...times);
  if (min === max) { min -= 36e5; max += 36e5; }
  const pad = (max - min) * 0.05; min -= pad; max += pad;
  const x = (ts) => 50 + (w - 100) * ((Date.parse(ts) || min) - min) / (max - min);
  ctx.strokeStyle = "rgba(160,190,220,.6)"; ctx.lineWidth = 2;
  ctx.beginPath(); ctx.moveTo(40, h / 2); ctx.lineTo(w - 40, h / 2); ctx.stroke();
  ctx.fillStyle = "#c9d6e3"; ctx.font = "12px sans-serif";
  ctx.fillText(new Date(min).toISOString().slice(0, 10), 40, h - 14);
  const maxLabel = new Date(max).toISOString().slice(0, 10);
  ctx.fillText(maxLabel, w - 40 - ctx.measureText(maxLabel).width, h - 14);
  events.forEach((e, i) => {
    const px = x(e.ts), up = i % 2 === 0;
    const py = up ? h / 2 - 46 : h / 2 + 46;
    ctx.strokeStyle = TL_COLORS[e.kind] || "#2f81f7";
    ctx.beginPath(); ctx.moveTo(px, h / 2); ctx.lineTo(px, py); ctx.stroke();
    ctx.beginPath(); ctx.arc(px, h / 2, 6, 0, 7);
    ctx.fillStyle = TL_COLORS[e.kind] || "#2f81f7"; ctx.fill();
    ctx.fillStyle = "#e6edf3"; ctx.font = "11px sans-serif";
    const label = (e.title || "").slice(0, 30);
    ctx.fillText(label, Math.max(4, Math.min(w - 190, px - 40)),
                 up ? py - 8 : py + 16);
    ctx.fillStyle = "#9aa7b4";
    ctx.fillText((e.ts || "").slice(0, 16).replace("T", " "),
                 Math.max(4, Math.min(w - 190, px - 40)),
                 up ? py - 22 : py + 30);
  });
}
function renderTimeline() {
  const events = filteredTimeline();
  drawTimelineCanvas($("tl_canvas"), events, false);
  $("timeline").innerHTML = events.length ? events.map((e) => `
    <div class="timeline-item" ${e.investigation_id ? `data-tlinv="${e.investigation_id}" style="cursor:pointer"` : ""}>
      <span class="entitydot" style="background:${TL_COLORS[e.kind] || "#888"}"></span>
      <b>${esc(e.ts)} UTC</b>${e.ends_at ? " → " + esc(e.ends_at) : ""} · ${esc(e.title)}
      ${e.note ? `<div>${esc(e.note)}</div>` : ""}
      <div class="muted">${esc(e.actor || "")} · ${esc(e.kind)}
      ${e.kind === "manual" && e.event_id && canWrite()
        ? `<button data-tldel="${e.event_id}">🗑</button>` : ""}</div>
    </div>`).join("")
    : `<div class="empty-state">🕘<p>${esc(t("tl_none"))}</p></div>`;
  $("timeline").querySelectorAll("[data-tlinv]").forEach((el) => {
    el.onclick = async (ev) => {
      if (ev.target.closest("button")) return;
      const inv = await api(`/api/investigations/${el.dataset.tlinv}`);
      $("result").innerHTML = renderInvestigation(inv);
      bindInvestigationActions($("result")); scrollToResult();
    };
  });
  $("timeline").querySelectorAll("[data-tldel]").forEach((btn) => {
    btn.onclick = async () => {
      if (!confirm(t("tl_delete_confirm"))) return;
      await api(`/api/cases/${activeCaseId}/timeline/events/${btn.dataset.tldel}`,
                { method: "DELETE" });
      loadTimeline();
    };
  });
}
async function loadTimeline() {
  if (activeCaseId === null) {
    $("timeline").innerHTML = `<p class="muted">${esc(t("select_case"))}</p>`;
    return;
  }
  timelineCache = await api(`/api/cases/${activeCaseId}/timeline`);
  renderTimeline();
}
function bindTimelineControls() {
  if (!$("tl_zoom") || $("tl_zoom").dataset.bound) return;
  $("tl_zoom").dataset.bound = "1";
  $("tl_zoom").onchange = renderTimeline;
  $("tl_filter").onchange = renderTimeline;
  $("tl_export_png").onclick = () => {
    const canvas = document.createElement("canvas");
    drawTimelineCanvas(canvas, filteredTimeline(), true);
    const a = document.createElement("a");
    a.href = canvas.toDataURL("image/png");
    a.download = `case-${activeCaseId}-timeline.png`;
    a.click();
  };
  $("tl_save").onclick = async () => {
    if (activeCaseId === null) { alert(t("select_case")); return; }
    try {
      await api(`/api/cases/${activeCaseId}/timeline/events`, { method: "POST",
        body: JSON.stringify({ title: $("tl_title").value,
          note: $("tl_note").value, starts_at: $("tl_starts").value,
          ends_at: $("tl_ends").value, entity_ref: $("tl_entity").value }) });
      $("tl_title").value = ""; $("tl_note").value = "";
      loadTimeline();
    } catch (e) { alert(e.message); }
  };
}

/* evidence gallery + compare */
function galleryCard(item) {
  const thumb = item.thumb_url
    ? `<img class="gallery-thumb" alt="" src="${esc(item.thumb_url)}" data-lightbox="${esc(item.kind)}:${item.id}">`
    : `<div class="gallery-thumb gallery-icon">${item.kind === "file" ? "📄" : "🌐"}</div>`;
  const hashes = Object.entries(item.hashes || {})
    .filter(([, v]) => v).map(([k, v]) => `${esc(k)}: ${esc(String(v).slice(0, 16))}…`).join("<br>");
  const exif = Object.entries(item.exif || {}).slice(0, 6)
    .map(([k, v]) => `${esc(k)}: ${esc(String(v).slice(0, 80))}`).join("<br>");
  return `<div class="gallery-card">${thumb}
    <b>${esc(item.title)}</b>
    <div class="meta">${esc(item.ts)} UTC · ${esc(item.actor)} · ${esc(item.kind)}</div>
    <div class="meta">${esc(item.subtitle || "")}</div>
    ${exif ? `<div class="meta">${exif}</div>` : ""}
    <div class="hash">${hashes}</div>
    <div class="row">
      <a href="${esc(safeHref(item.download_url))}"><button type="button">${esc(t("gallery_download"))}</button></a>
      <button type="button" data-galleryverify="${esc(item.kind)}:${item.id}">${esc(t("gallery_verify"))}</button>
      <span data-galleryverifyout="${esc(item.kind)}:${item.id}"></span>
    </div></div>`;
}
/* The gallery holds web captures + uploaded images/files of ONE case. Each
   way it can be empty has its own message, so "No evidence yet" is never
   shown when a case is unselected, a filter hides existing items, or the
   load failed. */
function galleryEmptyKey(state, totalItems) {
  if (state === "nocase") return "gallery_select_case";
  if (state === "error") return "gallery_load_failed";
  return totalItems ? "gallery_no_match" : "gallery_none";
}
function galleryEmptyState(key) {
  return `<div class="empty-state" role="status"><span aria-hidden="true">🖼️</span><p>${esc(t(key))}</p></div>`;
}
function renderGallery() {
  const filter = $("gallery_filter") ? $("gallery_filter").value : "";
  const items = galleryCache.filter((i) =>
    !filter || (filter === "images" && i.is_image) ||
    (filter === "files" && i.kind === "file") ||
    (filter === "web" && i.kind === "web_evidence"));
  $("gallerygrid").innerHTML = items.length
    ? items.map(galleryCard).join("")
    : galleryEmptyState(galleryEmptyKey(galleryState, galleryCache.length));
  const options = galleryCache.map((i) =>
    `<option value="${esc(i.kind)}:${i.id}">${esc(i.kind)} #${i.id} — ${esc(i.title.slice(0, 60))}</option>`).join("");
  $("compare_a").innerHTML = options;
  $("compare_b").innerHTML = options;
  if (galleryCache.length > 1) $("compare_b").selectedIndex = 1;
  $("gallerygrid").querySelectorAll("[data-lightbox]").forEach((img) => {
    img.onclick = () => openLightbox(img.dataset.lightbox);
  });
  $("gallerygrid").querySelectorAll("[data-galleryverify]").forEach((btn) => {
    btn.onclick = async () => {
      const [kind, id] = btn.dataset.galleryverify.split(":");
      const out = document.querySelector(
        `[data-galleryverifyout="${btn.dataset.galleryverify}"]`);
      try {
        const v = kind === "web_evidence"
          ? await api(`/api/evidence/${id}/verify`, { method: "POST" })
          : await api(`/api/investigations/${id}/verify`, { method: "POST" });
        out.innerHTML = v.match
          ? `<span class="badge found">${esc(t("evidence_hashes_match"))}</span>`
          : `<span class="badge" style="color:var(--bad)">${esc(t("evidence_hash_mismatch"))}</span>`;
      } catch (e) { out.textContent = e.message; }
    };
  });
}
function openLightbox(key) {
  const [kind, id] = key.split(":");
  const item = galleryCache.find((i) => i.kind === kind && String(i.id) === id);
  if (!item) return;
  $("lightbox_title").textContent = item.title;
  $("lightbox_img").src = kind === "image"
    ? `/api/investigations/${id}/file` : item.thumb_url;
  $("lightbox_img").style.width = "100%";
  $("lightbox_zoom").value = 100;
  $("lightbox_meta").textContent = Object.entries(item.hashes || {})
    .map(([k, v]) => `${k}: ${v}`).join("\n");
  $("lightbox").classList.remove("hidden");
}
/* Requests can finish out of order (fast case switching, a capture refresh
   racing a case change). Only the newest request may touch the UI, and only
   while its case is still the active one, so a late answer for another case
   can neither show stale evidence nor replace the real items with an
   empty-state. */
let galleryRequestSeq = 0;
// galleryRequestSeq discards answers that arrive out of order.
async function loadGallery() {
  const seq = ++galleryRequestSeq;
  const caseId = activeCaseId;
  if (caseId === null) {
    galleryCache = []; galleryState = "nocase"; renderGallery(); return;
  }
  const current = () => seq === galleryRequestSeq && caseId === activeCaseId;
  try {
    const data = await api(`/api/cases/${caseId}/gallery`);
    if (!current()) return;
    galleryCache = data.items || [];
    galleryState = "ok";
  } catch {
    if (!current()) return;
    galleryCache = []; galleryState = "error";  /* never keep another case's items */
  }
  renderGallery();
}
function bindGalleryControls() {
  if (!$("gallery_filter") || $("gallery_filter").dataset.bound) return;
  $("gallery_filter").dataset.bound = "1";
  $("gallery_filter").onchange = renderGallery;
  $("lightbox_close").onclick = () => $("lightbox").classList.add("hidden");
  $("lightbox").onclick = (e) => {
    if (e.target === $("lightbox")) $("lightbox").classList.add("hidden");
  };
  $("lightbox_zoom").oninput = () => {
    $("lightbox_img").style.width = $("lightbox_zoom").value + "%";
  };
  $("compare_run").onclick = async () => {
    const [aKind, aId] = ($("compare_a").value || "").split(":");
    const [bKind, bId] = ($("compare_b").value || "").split(":");
    if (!aKind || !bKind) { alert(t("compare_select")); return; }
    try {
      const r = await api("/api/compare", { method: "POST",
        body: JSON.stringify({ a_kind: aKind, a_id: Number(aId),
                               b_kind: bKind, b_id: Number(bId) }) });
      const side = (s) => `<div class="compare-side"><h4>${esc(s.title)}</h4>
        <div class="meta">${esc(s.ts)} UTC · ${esc(s.actor)}</div>
        ${s.image_url ? `<img class="gallery-thumb" alt="" src="${esc(s.image_url)}">` : ""}
        <div class="hash">${Object.entries(s.hashes || {}).map(([k, v]) =>
          `${esc(k)}: ${esc(v)}`).join("<br>")}</div>
        <div class="meta">${Object.entries(s.metadata || {}).slice(0, 12).map(([k, v]) =>
          `${esc(k)}: ${esc(String(v).slice(0, 120))}`).join("<br>")}</div></div>`;
      $("compareresult").innerHTML =
        (r.same_hash ? `<p><span class="badge found">${esc(t("compare_same"))}</span></p>` : "") +
        `<div class="compare-grid">${side(r.a)}${side(r.b)}</div>` +
        `<h4>${esc(t("compare_diff"))}</h4><pre class="excerpt diffbox">` +
        r.diff.map((d) => `<span class="diff-${d.kind}">${
          d.kind === "add" ? "+ " : d.kind === "del" ? "- " : "  "}${esc(d.text)}</span>`).join("\n") +
        `</pre>`;
    } catch (e) { alert(e.message); }
  };
}

/* --------------------------------- Sprint 13: templates/collab/STIX */
let templatesCache = [];
let usersLiteCache = [];

// --- Case templates, collaboration and entity exchange ---
async function loadTemplates() {
  try {
    const requestedLang = lang;
    const r = await api(`/api/case-templates?lang=${requestedLang}`);
    if (requestedLang !== lang) return;
    templatesCache = r.templates || [];
    const sel = $("case_template");
    if (sel) {
      const current = sel.value;
      sel.innerHTML = `<option value="" data-i18n="template_none">${esc(t("template_none"))}</option>` +
        templatesCache.map((x) =>
          `<option value="${esc(x.id)}"${x.custom ? "" : ` data-el="${esc(x.name_el)}" data-en="${esc(x.name_en)}"`}>${esc(x.name)}</option>`).join("");
      sel.value = current;
      renderTemplateDetails();
    }
  } catch { /* not logged in yet */ }
}

function renderTemplateDetails() {
  const box = $("template_details");
  const sel = $("case_template");
  if (!box || !sel) return;
  const tpl = templatesCache.find((x) => x.id === sel.value);
  if (!tpl) { box.innerHTML = ""; return; }
  box.innerHTML = `<p>${esc(tpl.description)}</p>
    ${(tpl.warnings || []).map((w) =>
      `<p class="error">⚠️ ${esc(w)}</p>`).join("")}
    <p><b>${esc(t("template_suggested"))}:</b> ${esc((tpl.suggested || []).map((x) => typeof x === "string" ? x : `${typeLabel(x.type)}${x.hint ? " — " + x.hint : ""}`).join(" · "))}</p>
    <p><b>${esc(t("template_entities"))}:</b> ${esc((tpl.key_entities || []).join(" · "))}</p>
    <p><b>${esc(t("template_checklist"))} (${(tpl.checklist || []).length}):</b></p>
    <ul>${(tpl.checklist || []).map((i) => `<li>${esc(i)}</li>`).join("")}</ul>`;
}
if ($("case_template")) $("case_template").addEventListener("change", renderTemplateDetails);
if ($("case_filter_mine")) $("case_filter_mine").addEventListener("change", () => loadCases());

async function loadUsersLite() {
  /* The directory is only for actions viewers/DEMO accounts cannot perform
     (assign, add member, share); the server refuses it for them too. */
  if (!canWrite() || isDemoUser()) { usersLiteCache = []; return usersLiteCache; }
  try {
    const r = await api("/api/users-lite");
    usersLiteCache = r.users || [];
  } catch { usersLiteCache = []; }
  return usersLiteCache;
}

function userOptions(selected, includeNone) {
  /* Keep the current value visible even when the directory is not loaded
     (read-only roles) or the user is no longer listed. */
  const listed = usersLiteCache.some((u) => u.username === selected);
  return (includeNone
    ? `<option value="">${esc(t("assignee_none"))}</option>` : "") +
    (selected && !listed
      ? `<option value="${esc(selected)}" selected>${esc(selected)}</option>` : "") +
    usersLiteCache.map((u) =>
      `<option value="${esc(u.username)}" ${u.username === selected ? "selected" : ""}>${esc(u.username)} (${esc(roleLabel(u.role))})</option>`).join("");
}

async function renderCollab(detail) {
  const box = $("collabbox");
  if (!box) return;
  if (activeCaseId === null || !detail) { box.innerHTML = ""; return; }
  const c = detail.case;
  const cl = detail.checklist || { items: [], done: 0, total: 0, percent: 0 };
  const canWrite = c.my_level === "editor";
  await loadUsersLite();
  box.innerHTML = `
    <h3>${esc(t("template_checklist"))}</h3>
    <p class="meta">${esc(t("checklist_progress", cl))}</p>
    <div class="progress"><div style="width:${cl.percent}%"></div></div>
    ${cl.items.map((i) => `
      <div class="checklist-item">
        <label class="modtoggle"><input type="checkbox" data-cl-done="${i.id}"
          ${i.done ? "checked" : ""} ${canWrite ? "" : "disabled"}>
          <span>${esc(i.label)}</span></label>
        ${i.done_by ? `<span class="meta">${esc(i.done_by)} · ${esc(i.done_at)}</span>` : ""}
        ${canWrite ? `<input data-cl-note="${i.id}" value="${esc(i.note || "")}"
          placeholder="${esc(t("checklist_note_ph"))}">
          <button type="button" data-cl-save="${i.id}">✓</button>
          <button type="button" data-cl-del="${i.id}" title="${esc(t("checklist_delete"))}">🗑</button>` : ""}
      </div>`).join("")}
    ${canWrite ? `<div class="row">
      <input id="cl_new" placeholder="${esc(t("checklist_add_ph"))}" style="flex:2">
      <button type="button" id="cl_add">${esc(t("checklist_add"))}</button></div>
    <div class="row">
      <select id="apply_template_sel">${templatesCache.map((x) =>
        `<option value="${esc(x.id)}">${esc(x.name)}</option>`).join("")}</select>
      <button type="button" id="apply_template_btn">${esc(t("apply_template_btn"))}</button>
      ${isAdminUser() ? `<input id="save_template_name" placeholder="${esc(t("save_template_name"))}">
      <button type="button" id="save_template_btn">${esc(t("save_template_btn"))}</button>` : ""}
    </div>` : ""}
    <h3>${esc(t("collab_title"))}</h3>
    <p class="meta">${esc(t("my_level"))}: ${esc(c.my_level || "—")}
      ${(c.members || []).length ? `<span class="badge possible">${esc(t("restricted_badge"))}</span>` : ""}</p>
    <div class="row">
      <label>${esc(t("assignee_label"))}
        <select id="assignee_sel" ${canWrite ? "" : "disabled"}>${userOptions(c.assignee || "", true)}</select></label>
      ${canWrite ? `<button type="button" id="assign_btn">${esc(t("assign_btn"))}</button>` : ""}
    </div>
    ${(detail.assignment_history || []).length ? `<p class="meta"><b>${esc(t("assignment_history"))}:</b>
      ${detail.assignment_history.slice(0, 5).map((h) =>
        `${esc(h.from_user || "—")} → ${esc(h.to_user || "—")} (${esc(h.actor)}, ${esc(h.created_at)})`).join(" · ")}</p>` : ""}
    <h4>${esc(t("members_title"))}</h4>
    ${(c.members || []).length ? c.members.map((m) => `
      <div class="invitem" style="cursor:default"><b>${esc(m.username)}</b>
        <span class="badge">${esc(roleLabel(m.role))}</span>
        <span class="meta">${esc(m.added_by)} · ${esc(m.created_at)}</span>
        ${canWrite ? `<button type="button" data-member-del="${esc(m.username)}">${esc(t("member_remove"))}</button>` : ""}
      </div>`).join("")
      : `<p class="muted">${esc(t("members_none"))}</p>`}
    ${canWrite ? `<div class="row">
      <select id="member_user">${userOptions("", false)}</select>
      <select id="member_role">
        <option value="viewer">${esc(t("member_role_viewer"))}</option>
        <option value="editor">${esc(t("member_role_editor"))}</option>
      </select>
      <button type="button" id="member_add">${esc(t("member_add"))}</button>
    </div>` : ""}
    <h4>${esc(t("comments_title"))}</h4>
    <div id="commentslist">${(detail.comments || []).map((cm) => `
      <div class="invitem" style="cursor:default"><b>${esc(cm.author)}</b>
        <span class="meta">${esc(cm.created_at)} UTC</span>
        <div>${esc(cm.body)}</div></div>`).join("")}</div>
    <div class="row">
      <input id="comment_input" placeholder="${esc(t("comment_ph"))}" style="flex:2">
      <button type="button" id="comment_btn" class="primary">${esc(t("comment_btn"))}</button>
    </div>
    <p class="muted" id="collabmsg"></p>`;
  const refresh = async () => { await loadCases(); await loadSummary(); loadDashboard(); };
  box.querySelectorAll("[data-cl-done]").forEach((el) => {
    el.onchange = async () => {
      try {
        await api(`/api/cases/${activeCaseId}/checklist/${el.dataset.clDone}`,
          { method: "PUT", body: JSON.stringify({ done: el.checked }) });
        await refresh();
      } catch (e) { alert(e.message); }
    };
  });
  box.querySelectorAll("[data-cl-save]").forEach((btn) => {
    btn.onclick = async () => {
      const note = box.querySelector(`[data-cl-note="${btn.dataset.clSave}"]`).value;
      try {
        await api(`/api/cases/${activeCaseId}/checklist/${btn.dataset.clSave}`,
          { method: "PUT", body: JSON.stringify({ note }) });
        await refresh();
      } catch (e) { alert(e.message); }
    };
  });
  box.querySelectorAll("[data-cl-del]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        await api(`/api/cases/${activeCaseId}/checklist/${btn.dataset.clDel}`,
          { method: "DELETE" });
        await refresh();
      } catch (e) { alert(e.message); }
    };
  });
  if ($("cl_add")) $("cl_add").onclick = async () => {
    try {
      await api(`/api/cases/${activeCaseId}/checklist`,
        { method: "POST", body: JSON.stringify({ label: $("cl_new").value }) });
      await refresh();
    } catch (e) { alert(e.message); }
  };
  if ($("apply_template_btn")) $("apply_template_btn").onclick = async () => {
    try {
      await api(`/api/cases/${activeCaseId}/template`,
        { method: "POST",
          body: JSON.stringify({ template_id: $("apply_template_sel").value }) });
      await refresh();
    } catch (e) { alert(e.message); }
  };
  if ($("save_template_btn")) $("save_template_btn").onclick = async () => {
    try {
      await api(`/api/cases/${activeCaseId}/save-template`,
        { method: "POST",
          body: JSON.stringify({ name: $("save_template_name").value }) });
      await loadTemplates();
      $("collabmsg").textContent = "✓";
    } catch (e) { alert(e.message); }
  };
  if ($("assign_btn")) $("assign_btn").onclick = async () => {
    try {
      await api(`/api/cases/${activeCaseId}/assignee`,
        { method: "PUT",
          body: JSON.stringify({ assignee: $("assignee_sel").value }) });
      await refresh();
    } catch (e) { alert(e.message); }
  };
  if ($("member_add")) $("member_add").onclick = async () => {
    try {
      await api(`/api/cases/${activeCaseId}/members`,
        { method: "POST", body: JSON.stringify({
          username: $("member_user").value, role: $("member_role").value }) });
      await refresh();
    } catch (e) { alert(e.message); }
  };
  box.querySelectorAll("[data-member-del]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        await api(`/api/cases/${activeCaseId}/members/${encodeURIComponent(btn.dataset.memberDel)}`,
          { method: "DELETE" });
        await refresh();
      } catch (e) { alert(e.message); }
    };
  });
  if ($("comment_btn")) $("comment_btn").onclick = async () => {
    try {
      await api(`/api/cases/${activeCaseId}/comments`,
        { method: "POST",
          body: JSON.stringify({ body: $("comment_input").value }) });
      await refresh();
    } catch (e) { alert(e.message); }
  };
}

function exportExchange(kind) {
  if (isDemoUser()) { showToast(t("demo_locked_action")); return; }
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  window.open(`/api/cases/${activeCaseId}/export/${kind}?lang=${lang}&${protectionQuery(caseExportProtection())}`, "_blank");
}
if ($("exportstix")) $("exportstix").onclick = () => exportExchange("stix");
if ($("exportcsv")) $("exportcsv").onclick = () => exportExchange("csv");
if ($("import_file")) $("import_file").addEventListener("change", async () => {
  const file = $("import_file").files[0];
  if (!file) return;
  $("import_content").value = await file.text();
  $("import_format").value = file.name.endsWith(".csv") ? "csv" : "stix";
});
async function runImport(confirm) {
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  try {
    const r = await api(`/api/cases/${activeCaseId}/import`, {
      method: "POST", body: JSON.stringify({
        format: $("import_format").value,
        content: $("import_content").value, confirm }) });
    const lines = (r.entities || []).slice(0, 50).map((e) =>
      `${esc(typeLabel(e.type))}: ${esc(e.value)} (${esc(localizedConfidence(e.confidence || "unknown"))})`).join("<br>");
    const errs = (r.errors || []).map((e) => `<div class="error">${esc(e)}</div>`).join("");
    $("import_result").innerHTML =
      `<p>${esc(t("import_preview_result", { count: r.entity_count,
        notes: (r.notes || []).length, links: (r.links || []).length,
        errors: (r.errors || []).length }))}</p>${lines}${errs}` +
      (confirm ? `<p>${esc(t("import_done", { created: r.created,
        skipped: r.skipped_duplicates, notes: r.notes_created,
        links: r.links_created }))}</p>` : "");
    $("import_confirm").classList.toggle("hidden", confirm);
    if (confirm) { await refreshCaseViews(); }
  } catch (e) { $("import_result").textContent = e.message; }
}
if ($("import_preview")) $("import_preview").onclick = () => runImport(false);
if ($("import_confirm")) $("import_confirm").onclick = () => runImport(true);
