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
let heroMode = "investigate";
let lastQuick = null;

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
    target_placeholder: "Επικόλλησε οτιδήποτε…",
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
        paste_anything: "Επικόλλησε οτιδήποτε: τηλέφωνο, email, ΑΦΜ/VAT, domain, IP, URL, wallet, IBAN, hash, εταιρεία, πρόσωπο ή username…",
    detected_type: "Ανίχνευση: {type}",
    type_taxid: "ΑΦΜ / VAT",
    type_company: "Εταιρεία/όνομα",
    type_person: "Πρόσωπο (social)",
    type_hash: "Hash",
    case_select_label: "Υπόθεση",
    quick_case: "+ Γρήγορη υπόθεση",
    quick_case_prompt: "Τίτλος νέας υπόθεσης:",
    recent_title: "Πρόσφατα & αγαπημένα",
    pinned_label: "📌 Αγαπημένα",
    recent_label: "Πρόσφατα",
    duplicate_title: "Ήδη ερευνημένο στην υπόθεση",
    duplicate_open: "Άνοιγμα υπάρχουσας",
    duplicate_rerun: "Εκτέλεση ξανά",
    next_steps: "Επόμενα βήματα",
    already_done: "ήδη ερευνημένο",
    source_badges: "Κατάσταση πηγών",
    src_answered: "απάντησε",
    src_failed: "δεν απάντησε",
    src_link_only: "σύνδεσμος",
    src_local: "τοπικός έλεγχος",
    copy_summary: "Αντιγραφή σύνοψης ερευνητή",
    copied: "Αντιγράφηκε ✓",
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
    nav_cases: "Υποθέσεις",
    nav_recent: "Πρόσφατα",
    nav_search: "Αναζήτηση",
    nav_export: "Εξαγωγή",
    graph_view_list: "Λίστα οντοτήτων",
    graph_view_graph: "Γράφημα",
    graph_relations: "Σχέσεις",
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
    target_placeholder: "Paste anything…",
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
        paste_anything: "Paste anything: phone, email, tax ID/VAT, domain, IP, URL, wallet, IBAN, hash, company, person or username…",
    detected_type: "Detected: {type}",
    type_taxid: "Tax ID / VAT",
    type_company: "Company/name",
    type_person: "Person (social)",
    type_hash: "Hash",
    case_select_label: "Case",
    quick_case: "+ Quick case",
    quick_case_prompt: "New case title:",
    recent_title: "Recent & favourites",
    pinned_label: "📌 Favourites",
    recent_label: "Recent",
    duplicate_title: "Already investigated in this case",
    duplicate_open: "Open existing",
    duplicate_rerun: "Run again",
    next_steps: "Next steps",
    already_done: "already investigated",
    source_badges: "Source status",
    src_answered: "answered",
    src_failed: "no answer",
    src_link_only: "link only",
    src_local: "local check",
    copy_summary: "Copy investigator summary",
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
    nav_cases: "Cases",
    nav_recent: "Recent",
    nav_search: "Search",
    nav_export: "Export",
    graph_view_list: "Entity list",
    graph_view_graph: "Graph",
    graph_relations: "Relations",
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
  const bnav = document.querySelector(".bottomnav");
  if (bnav) bnav.setAttribute("aria-label", t("nav_main"));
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
  if (!res.ok) {
    const err = new Error((data && data.detail) || t("error_status", { status: res.status }));
    err.status = res.status; err.payload = data;
    throw err;
  }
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
  $("userbox").innerHTML = `<span class="badge userbadge" title="${esc(u.username)} · ${esc(u.role)}">${esc(u.username)} · ${esc(u.role)}</span>
    ${me.auth_enabled ? `<button id="logout" class="logoutbtn">${esc(t("logout"))}</button>` : ""}`;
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
  loadEvidence(); loadPivots(); loadRecent();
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
    await api("/api/users", { method: "POST",
    body: JSON.stringify({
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
        ${c.priority && c.priority !== "κανονική" ? `<span class="badge possible">${esc(priorityLabel(c.priority))}</span>` : ""}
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
      $("case_priority").value = c.priority || "κανονική";
      $("case_inv_name").value = c.investigator_name || "";
      $("case_inv_unit").value = c.investigator_unit || "";
      $("case_exec").value = c.executive_summary || "";
      $("caseform").classList.remove("hidden");
    };
  });
  updateActiveCaseLabel();
  const sel = $("case_select");
  if (sel) {
    sel.innerHTML = `<option value="">${esc(t("no_case"))}</option>` +
      cases.map((c) => `<option value="${c.id}">${esc(c.title)}</option>`).join("");
    sel.value = activeCaseId === null ? "" : String(activeCaseId);
  }
  loadChecklist();
}

function priorityLabel(p) {
  return { "χαμηλή": t("prio_low"), "κανονική": t("prio_normal"), "υψηλή": t("prio_high") }[p] || p;
}

async function loadChecklist() {
  const box = $("checklistbox");
  if (!box) return;
  if (activeCaseId === null) { box.innerHTML = ""; return; }
  try {
    const r = await api(`/api/cases/${activeCaseId}/checklist?lang=${lang}`);
    box.innerHTML = `<h3>${esc(t("checklist_title"))}</h3>` + r.items.map((i) =>
      `<div class="checklist-item">${i.done ? "✅" : "⬜"} ${esc(i.label)}</div>`).join("");
  } catch { box.innerHTML = ""; }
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
    priority: $("case_priority").value,
    investigator_name: $("case_inv_name").value,
    investigator_unit: $("case_inv_unit").value,
    executive_summary: $("case_exec").value,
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
$("dossierredacted").onclick = () => {
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  window.open(`/api/cases/${activeCaseId}/report?format=dossier&redacted=true&lang=${lang}`, "_blank");
};
$("exportzipredacted").onclick = () => {
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  window.open(`/api/cases/${activeCaseId}/export.zip?redacted=true&lang=${lang}`, "_blank");
};
$("integritybtn").onclick = async () => {
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  $("exportmsg").textContent = t("integrity_running");
  try {
    const r = await api(`/api/cases/${activeCaseId}/integrity?lang=${lang}`, { method: "POST" });
    $("exportmsg").innerHTML = `<span class="badge ${r.ok ? "found" : "unknown"}">${esc(r.summary)}</span>`;
    loadChecklist();
  } catch (e) { $("exportmsg").textContent = e.message; }
};
$("deeppivotbtn").onclick = async () => {
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  try {
    const plan = await api(`/api/cases/${activeCaseId}/deep-pivot`, {
      method: "POST",
    body: JSON.stringify({ confirm_count: -1, lang }) });
    if (!plan.pending_count) { $("exportmsg").textContent = t("no_pivots"); return; }
    if (!confirm(t("deep_pivot_confirm", { count: plan.pending_count }))) return;
    $("exportmsg").textContent = t("run_in_progress");
    const r = await api(`/api/cases/${activeCaseId}/deep-pivot`, {
      method: "POST",
    body: JSON.stringify({ confirm_count: plan.pending_count, lang }) });
    $("exportmsg").textContent = t("deep_pivot_done", { done: r.done, failed: r.failed });
    await loadInvestigations(); loadGraph(); loadTimeline(); loadCases(); loadPivots(); loadEvidence();
  } catch (e) { $("exportmsg").textContent = e.message; }
};
$("case_select").onchange = () => {
  activeCaseId = $("case_select").value ? Number($("case_select").value) : null;
  refreshCaseViews();
};
$("quickcasebtn").onclick = async () => {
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
  btn.onclick = () => { $("target").value = btn.dataset.example; $("type").value = "";
    $("target").dispatchEvent(new Event("input")); };
});
$("target").addEventListener("keydown", (e) => { if (e.key === "Enter") $("run").click(); });

function detectTypeJS(raw) {
  const v = (raw || "").trim();
  if (!v) return "";
  if (/^https?:\/\//i.test(v)) return "url";
  if (/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(v)) return "email";
  if (/^(\d{1,3}\.){3}\d{1,3}$/.test(v) || /^[0-9a-f]*:[0-9a-f:]+$/i.test(v)) return "ip";
  if (/^(0x[0-9a-f]{40}|bc1[0-9a-z]{11,71}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})$/i.test(v)) return "wallet";
  const compact = v.replace(/[\s-]/g, "");
  if (/^[0-9a-f]{32}$|^[0-9a-f]{40}$|^[0-9a-f]{64}$|^[0-9a-f]{128}$/i.test(compact)) return "hash";
  if (/^[A-Z]{2}\d{2}[A-Z0-9]{11,30}$/i.test(compact)) return "iban";
  if (/^(EL|GR)\d{9}$/i.test(compact)) return "taxid";
  if (/^[A-Z]{2}[0-9A-Z]{8,14}$/.test(compact) && /\d/.test(compact)) return "taxid";
  if (/^\d{9}$/.test(compact)) return "taxid";
  const latin = v.replace(/[\s-.]/g, "").replace(/[ΑΒΕΖΗΙΚΜΝΟΡΤΥΧαβεζηικμνορτυχ]/g,
    (c) => "ABEHIKMNOPTXYZABEHIKMNOPTXYZ"["ΑΒΕΖΗΙΚΜΝΟΡΤΥΧαβεζηικμνορτυχ".indexOf(c)]).toUpperCase();
  if (/^[A-Z]{2}:[A-Z0-9]{4,10}$/.test(latin)) return "plate";
  if (/^[ABEHIKMNOPTXYZ]{3}\d{4}$/.test(latin)) return "plate";
  if (/^[A-HJ-NPR-Z0-9]{17}$/.test(latin) && /[A-Z]/.test(latin)) return "vin";
  if (/^[A-Z]{2}\d{2}[A-Z]{3}$/.test(latin)) return "plate";
  if (/^\d{4}[BCDFGHJKLMNPRSTVWXYZ]{3}$/.test(latin)) return "plate";
  if (/^(\d{2}[A-Z]{3}\d|[A-Z]{2}\d{3}[A-Z]|\d[A-Z]{3}\d{2})$/.test(latin)) return "plate";
  if (/^\+?[\d\s().-]{7,}$/.test(v) && (v.replace(/\D/g, "").length >= 10)) return "phone";
  if (/^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$/i.test(v)) return "domain";
  if (/\|/.test(v)) return "person";
  if (/\s/.test(v)) return /\b(ΑΕ|ΟΕ|ΕΕ|ΙΚΕ|LTD|LLC|GMBH|INC|GROUP|ΕΤΑΙΡΕΙΑ)\b/i.test(v) ? "company" : "person";
  return "username";
}
function typeLabel(type) {
  return { taxid: t("type_taxid"), company: t("type_company"), hash: t("type_hash"),
           phone: t("type_phone"), plate: t("type_plate"), person: t("type_person") }[type] || type.toUpperCase();
}
$("target").addEventListener("input", () => {
  const badge = $("detectedtype");
  const detected = $("type").value || detectTypeJS($("target").value);
  if (!detected) { badge.classList.add("hidden");
    $("plate_country").classList.add("hidden"); return; }
  badge.textContent = t("detected_type", { type: typeLabel(detected) });
  badge.className = "badge possible";
  $("plate_country").classList.toggle("hidden", detected !== "plate");
});
$("type").addEventListener("change", () => $("target").dispatchEvent(new Event("input")));


/* On phones the report sits below the hero controls: scroll to it, not top. */
function scrollToResult() {
  if (window.matchMedia("(max-width: 900px)").matches) {
    $("result").scrollIntoView({ behavior: "smooth", block: "start" });
  } else {
    scrollToResult();
  }
}

function renderInvestigation(inv) {
  const r = inv.result;
  const sections = (r.sections || []).map((s) => {
    const rows = (s.items || []).map((i) => {
      const starred = (inv.starred_findings || []).some(
        (f) => f.label === i.label && f.value === i.value);
      return `<tr><td>${esc(i.label)}</td><td>
      ${i.status ? `<span class="badge ${esc(i.status)}">${esc(i.value)}</span>` : esc(i.value)}
      ${i.url ? ` <a href="${esc(i.url)}" target="_blank" rel="noopener">↗</a>` : ""}
      ${inv.id ? `<button data-star="${inv.id}" data-starlabel="${esc(i.label)}" data-starvalue="${esc(i.value)}" title="${esc(starred ? t("unstar_finding") : t("star_finding"))}">${starred ? "⭐" : "☆"}</button>` : ""}
      </td></tr>`;
    }).join("");
    const links = (s.links || []).map((l) =>
      `<li><a href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.label)}</a></li>`).join("");
    return `<h3>${esc(s.title)}</h3>${rows ? `<table class="report-table">${rows}</table>` : ""}${links ? `<ul class="report-links">${links}</ul>` : ""}`;
  }).join("");
  const caveats = (r.caveats || []).map((c) => `<div class="caveat">⚠️ ${esc(c)}</div>`).join("");
  const seen = (inv.seen_before || []).length ? `<div class="seenbefore">
    🔁 <b>${esc(t("seen_before_label"))}</b> ${inv.seen_before.map((s) =>
      `${esc(t("seen_investigation", { id: s.id }))} ${s.case_id ? esc(t("seen_in_case", { title: s.case_title || s.case_id })) : esc(t("seen_without_case"))} (${esc(s.created_at)} UTC)`).join(" · ")}
    </div>` : "";
  const badges = (r.source_status || []).length ? `<div class="row" style="flex-wrap:wrap;margin:.3rem 0">
    <span class="muted">${esc(t("source_badges"))}:</span>
    ${r.source_status.map((x) => `<span class="badge ${x.status === "answered" ? "found" : x.status === "failed" ? "unknown" : ""}">${esc(x.name)} · ${esc(t("src_" + x.status.replace("-", "_")))}</span>`).join("")}
    </div>` : "";
  const nextSteps = (r.next_steps || []).length ? `<h3>${esc(t("next_steps"))}</h3>` +
    r.next_steps.map((n) => `<div class="pivotitem"><b>${esc(n.title || n.label || "")}</b>
      <span class="muted">${esc(n.detail || "")}</span>
      ${n.already ? `<span class="badge found">${esc(t("already_done"))}</span>` : ""}
      ${n.pivot_type && !n.already ? `<button data-nextpivot="${esc(n.pivot_type)}" data-nextvalue="${esc(n.pivot_value)}" class="primary">${esc(t("run_btn"))}</button>` : ""}
      </div>`).join("") : "";
  const foritotita = r.foritotita ? `<div class="seenbefore"><h3>${esc(t("foritotita_title"))}</h3>
    <p class="muted">${esc(t("foritotita_note"))}</p>
    <div class="row"><b>${esc(r.foritotita.national)}</b>
      <button data-copytext="${esc(r.foritotita.national)}">${esc(t("foritotita_copy"))}</button>
      <a href="${esc(r.foritotita.url)}" target="_blank" rel="noopener"><button type="button">${esc(t("foritotita_open"))}</button></a>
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
      <a href="${esc(r.opencar.url)}" target="_blank" rel="noopener"><button type="button">${esc(t("opencar_open"))}</button></a>
      <a href="${esc(r.opencar.url_alt)}" target="_blank" rel="noopener"><button type="button">gov.gr</button></a>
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
    inv.manual_checks.map((m) => `<div class="pivotitem">${esc(m.source || "")} ·
      ${esc(t("mc_port_provider"))}: <b>${esc(m.portability_provider || "—")}</b> ·
      ${esc(t("mc_orig_provider"))}: ${esc(m.original_provider || "—")} ·
      ${esc(t("mc_ported"))}: ${esc(m.ported === true ? t("mc_yes") : m.ported === false ? t("mc_no") : (m.ported || "—"))} · ${esc(m.checked_date || m.checked_at || "")}
      ${["vehicle_status","insured","insurance_from","insurance_to","make","model","color","vin","first_registration","kteo_result","kteo_date","kteo_next","mileage"].filter((k) => m[k]).map((k) => `· ${esc(k)}: <b>${esc(m[k])}</b>`).join(" ")}
      ${m.note ? `· ${esc(m.note)}` : ""} <span class="muted">(${esc(m.by || "")} ${esc(m.at || "")})</span></div>`).join("") : "";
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
  const quickBox = inv.ephemeral ? `<div class="quick-banner">${esc(t("quick_banner"))}</div>
    <div class="quick-save"><h3>${esc(t("quick_save_title"))}</h3>
      <div class="row">
        <select data-quicksave-case><option value="">${esc(t("no_case"))}</option>
          ${casesCache.map((c) => `<option value="${c.id}" ${c.id === activeCaseId ? "selected" : ""}>${esc(c.title)}</option>`).join("")}</select>
        <button data-quicksave class="primary">${esc(t("quick_save_btn"))}</button>
        <button data-quicksavenew>${esc(t("quick_save_new"))}</button>
        <button data-quickcopy>${esc(t("quick_copy"))}</button>
        <span data-quicksavemsg></span>
      </div></div>` : "";
  const ephemeralPivots = inv.ephemeral && (inv.pivots || []).length
    ? `<h3>${esc(t("suggested_pivots", { count: inv.pivots.length }))}</h3>` +
      inv.pivots.map((p) => `<div class="pivotitem"><span class="badge">${esc(p.type)}</span>
        <b>${esc(p.value)}</b>
        <button data-quickpivot="${esc(p.type)}" data-quickvalue="${esc(p.value)}" class="primary">${esc(t("quick_run"))}</button></div>`).join("")
    : "";
  return `<div class="invitem" style="cursor:default">${quickBox}${seen}
    <div class="reporthead"><b>${inv.id ? `[${inv.id}] ` : "⚡ "}${esc(inv.type.toUpperCase())} — ${esc(inv.target)}</b>
    ${inv.pinned ? '<span class="badge">📌</span>' : ""}${inv.watched ? '<span class="badge">👁</span>' : ""}</div>
    <span class="badge ${esc(confidenceCanonical(inv.confidence))}">${esc(confidenceLabel(inv.confidence))}</span>
    <div class="meta">${esc(inv.created_at)} UTC · ${esc(inv.created_by)} · ${esc(r.summary || "")}</div>
    ${inv.sha256 ? `<div class="hash">SHA-256: ${esc(inv.sha256)}</div>` : ""}
    ${inv.id ? `<div class="row report-actions" style="margin:.5rem 0">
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
      <button data-copysummary="${inv.id}">${esc(t("copy_summary"))}</button>
      <label>${esc(t("assign_case"))} <select data-assign="${inv.id}">${assignOptions}</select></label>
      <button data-assignbtn="${inv.id}">${esc(t("assign_btn"))}</button>
      <span data-actionmsg="${inv.id}"></span>
    </div>` : ""}
    ${badges}${nextSteps}${foritotita}${opencar}${manualChecks}${hashMatches}${watchHistory}${ephemeralPivots}
    ${sections}${caveats}
    <p class="muted">${esc(t("sources_label", { sources: (inv.sources || []).join(", ") }))}</p>
    ${inv.id && (inv.pivots || []).length ? `<h3>${esc(t("suggested_pivots", { count: inv.pivots.length }))}</h3>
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
      } catch (e) { out.textContent = e.message; }
    };
  });
  const msg = (id, text) => {
    const el = container.querySelector(`[data-actionmsg="${id}"]`);
    if (el) el.textContent = text;
  };
  container.querySelectorAll("[data-copytext]").forEach((btn) => {
    btn.onclick = async () => {
      try { await navigator.clipboard.writeText(btn.dataset.copytext); btn.textContent = t("copied"); }
      catch { prompt("", btn.dataset.copytext); }
    };
  });
  container.querySelectorAll("[data-nextpivot]").forEach((btn) => {
    btn.onclick = async () => {
      btn.disabled = true;
      try {
        if (heroMode === "quick") { await runQuick(btn.dataset.nextvalue, btn.dataset.nextpivot); return; }
        const inv = await api("/api/investigate", { method: "POST",
    body: JSON.stringify({
          target: btn.dataset.nextvalue, type: btn.dataset.nextpivot,
          case_id: activeCaseId, lang, country: $("plate_country").value }) });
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
      } catch (e) { alert(e.message); }
    };
  });
  container.querySelectorAll("[data-pin]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const r = await api(`/api/investigations/${btn.dataset.pin}/pin`, { method: "PUT",
          body: JSON.stringify({ value: btn.textContent === t("pin") }) });
        btn.textContent = r.pinned ? t("unpin") : t("pin");
        loadInvestigations(); loadRecent();
      } catch (e) { alert(e.message); }
    };
  });
  container.querySelectorAll("[data-watch]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const r = await api(`/api/investigations/${btn.dataset.watch}/watch`, { method: "PUT",
          body: JSON.stringify({ value: btn.textContent === t("watch") }) });
        btn.textContent = r.watched ? t("unwatch") : t("watch");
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
        msg(btn.dataset.recheck, r.summary);
        const inv = await api(`/api/investigations/${btn.dataset.recheck}`);
        $("result").innerHTML = renderInvestigation(inv);
        bindInvestigationActions($("result"));
      } catch (e) { msg(btn.dataset.recheck, e.message); }
      btn.disabled = false; btn.textContent = t("recheck_btn");
    };
  });
  container.querySelectorAll("[data-copysummary]").forEach((btn) => {
    btn.onclick = async () => {
      const inv = investigationsCache.find((i) => i.id === Number(btn.dataset.copysummary));
      const head = container.querySelector(".reporthead");
      const text = (head ? head.textContent.trim() + "\n" : "") +
        [...container.querySelectorAll("table tr")].slice(0, 12)
          .map((tr) => tr.textContent.trim().replace(/\s+/g, " ")).join("\n");
      try { await navigator.clipboard.writeText(text); msg(btn.dataset.copysummary, t("copied")); }
      catch { prompt("", text); }
    };
  });
  container.querySelectorAll("[data-assignbtn]").forEach((btn) => {
    btn.onclick = async () => {
      const sel = container.querySelector(`[data-assign="${btn.dataset.assignbtn}"]`);
      try {
        await api(`/api/investigations/${btn.dataset.assignbtn}/case`, { method: "PUT",
          body: JSON.stringify({ case_id: sel.value ? Number(sel.value) : null }) });
        msg(btn.dataset.assignbtn, t("mc_saved"));
        await loadInvestigations(); loadCases();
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
    btn.onclick = async () => {
      const head = container.querySelector(".reporthead");
      const text = (head ? head.textContent.trim() + "\n" : "") +
        [...container.querySelectorAll("table tr")].slice(0, 12)
          .map((tr) => tr.textContent.trim().replace(/\s+/g, " ")).join("\n");
      try { await navigator.clipboard.writeText(text); btn.textContent = t("copied"); }
      catch { prompt("", text); }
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

async function runQuick(target, type) {
  $("runerror").textContent = "";
  $("duplicatebox").innerHTML = "";
  $("run").disabled = true; $("run").textContent = t("run_in_progress");
  $("result").innerHTML = `<div class="skeleton"></div><p class="muted">${esc(t("loading"))}</p>`;
  const country = $("plate_country").value || "GR";
  try {
    const inv = await api("/api/quick", { method: "POST",
      body: JSON.stringify({ target: target ?? $("target").value,
        type: type ?? ($("type").value || null), country, lang }) });
    lastQuick = { target: inv.target, type: inv.type,
                  country: inv.result.plate_country || country };
    $("result").innerHTML = renderInvestigation(inv);
    bindInvestigationActions($("result"));
    scrollToResult();
  } catch (e) {
    $("result").innerHTML = "";
    $("runerror").textContent = e.message;
  }
  $("run").disabled = false; $("run").textContent = t("quick_run");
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
  $("run").textContent = t(quick ? "quick_run" : "run_btn");
}
$("mode-investigate").onclick = () => { heroMode = "investigate"; applyHeroMode(); };
$("mode-quick").onclick = () => { heroMode = "quick"; applyHeroMode(); $("target").focus(); };

async function runInvestigation(force = false) {
  if (heroMode === "quick") { await runQuick(); return; }
  $("runerror").textContent = "";
  $("duplicatebox").innerHTML = "";
  $("run").disabled = true; $("run").textContent = t("run_in_progress");
  $("result").innerHTML = `<div class="skeleton"></div><div class="skeleton"></div><p class="muted">${esc(t("loading"))}</p>`;
  try {
    const inv = await api("/api/investigate", { method: "POST",
    body: JSON.stringify({
      target: $("target").value, type: $("type").value || null,
      case_id: activeCaseId, confidence: $("confidence").value, lang, force,
      country: $("plate_country").value }) });
    $("result").innerHTML = renderInvestigation(inv);
    bindInvestigationActions($("result"));
    await loadInvestigations(); loadGraph(); loadTimeline(); loadCases(); loadPivots(); loadRecent();
  } catch (e) {
    $("result").innerHTML = "";
    if (e.status === 409 && e.payload && e.payload.existing) {
      const ex = e.payload.existing;
      $("duplicatebox").innerHTML = `<div class="seenbefore"><b>${esc(t("duplicate_title"))}</b>
        [${ex.id}] ${esc(ex.type)} — ${esc(ex.target)} <span class="muted">${esc(ex.created_at)} UTC</span>
        <div class="row"><button id="dupopen" class="primary">${esc(t("duplicate_open"))}</button>
        <button id="duprerun">${esc(t("duplicate_rerun"))}</button></div></div>`;
      $("dupopen").onclick = () => {
        $("result").innerHTML = renderInvestigation(ex);
        bindInvestigationActions($("result"));
      };
      $("duprerun").onclick = () => runInvestigation(true);
    } else { $("runerror").textContent = e.message; }
  }
  $("run").disabled = false; $("run").textContent = t("run_btn");
}
$("run").onclick = () => runInvestigation(false);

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
  const qs = params.toString();
  const path = "/api/investigations" + (qs ? `?${qs}` : "");
  investigationsCache = await api(path);
  $("invlist").innerHTML = investigationsCache.length
    ? investigationsCache.map((inv) => `
      <div class="invitem" data-inv="${inv.id}">
        <b>[${inv.id}] ${esc(inv.type)} — ${esc(inv.target)}</b>
        ${inv.pinned ? '<span class="badge">📌</span>' : ""}${inv.watched ? '<span class="badge">👁</span>' : ""}
        <span class="badge ${esc(confidenceCanonical(inv.confidence))}">${esc(confidenceLabel(inv.confidence))}</span>
        <div class="meta">${esc(inv.created_at)} UTC · ${esc(inv.created_by)} · ${esc(inv.result.summary || "")}</div>
      </div>`).join("")
    : `<p class="muted">${esc(t("no_investigations"))}</p>`;
  document.querySelectorAll("[data-inv]").forEach((el) => {
    el.onclick = async () => {
      let inv = investigationsCache.find((i) => i.id === Number(el.dataset.inv));
      try { inv = await api(`/api/investigations/${el.dataset.inv}`); } catch { /* cached */ }
      $("result").innerHTML = renderInvestigation(inv);
      bindInvestigationActions($("result"));
      scrollToResult();
    };
  });
}

$("f_apply").onclick = () => loadInvestigations();

async function loadRecent() {
  const box = $("recentbox");
  if (!box) return;
  try {
    const all = await api("/api/investigations");
    const pinned = all.filter((i) => i.pinned).slice(0, 5);
    const recent = all.slice(0, 5);
    const row = (inv) => `<div class="invitem" data-recent="${inv.id}">
      <b>[${inv.id}] ${esc(inv.type)} — ${esc(inv.target)}</b>
      <div class="meta">${esc(inv.created_at)} UTC · ${esc(inv.result.summary || "")}</div></div>`;
    box.innerHTML = (!pinned.length && !recent.length)
      ? `<p class="muted">${esc(t("no_investigations"))}</p>`
      : (pinned.length ? `<h3>${esc(t("pinned_label"))}</h3><div class="recentgrid">` + pinned.map(row).join("") + "</div>" : "") +
        (recent.length ? `<h3>${esc(t("recent_label"))}</h3><div class="recentgrid">` + recent.map(row).join("") + "</div>" : "");
    box.querySelectorAll("[data-recent]").forEach((el) => {
      el.onclick = async () => {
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
                      ip: "#f85149",
    phone: "#bc8cff",
    image: "#39c5cf",
    url: "#ff7b72",
                      wallet: "#e3b341",
    iban: "#79c0ff",
    taxid: "#ffa657",
                      company: "#7ee787",
    hash: "#a5d6ff",
    file: "#d2a8ff", plate: "#f778ba", vin: "#ffa657", person: "#ff9e64" };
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
  const byId = {};
  g.nodes.forEach((n) => { byId[n.id] = n; });
  const entityList = g.nodes.map((n) => `
    <button type="button" class="entityitem" data-node="${esc(n.id)}">
      <span class="entitydot" style="background:${TYPE_COLORS[n.type] || "#888"}"></span>
      <span class="entitymain"><b>${esc(n.value)}</b>
      <span class="meta">${esc(n.type)} · ${esc(t("case_investigations_count", { count: (n.investigations || []).length }))}</span></span>
    </button>`).join("");
  const relations = g.edges.length ? `<h3>${esc(t("graph_relations"))}</h3>` + g.edges.map((e) =>
    `<div class="pivotitem"><b>${esc(byId[e.source] ? byId[e.source].value : e.source)}</b>
     <span class="muted">— ${esc(e.relation || "")} →</span>
     <b>${esc(byId[e.target] ? byId[e.target].value : e.target)}</b></div>`).join("") : "";
  /* Phones default to the tappable entity list; the SVG stays one tap away. */
  const mobile = window.matchMedia("(max-width: 900px)").matches;
  box.innerHTML = `
    <div class="graph-toggle row" role="group">
      <button type="button" data-graphview="list" class="${mobile ? "primary" : ""}">${esc(t("graph_view_list"))}</button>
      <button type="button" data-graphview="graph" class="${mobile ? "" : "primary"}">${esc(t("graph_view_graph"))}</button>
    </div>
    <div class="graph-list ${mobile ? "" : "hidden"}">${entityList}${relations}</div>
    <div class="graph-svg ${mobile ? "hidden" : ""}">
      <svg viewBox="0 0 ${W} ${H}" style="width:100%;height:auto">${edges}${nodes}</svg>
      <p class="muted">${Object.entries(TYPE_COLORS).map(([t, c]) =>
        `<span style="color:${c}">●</span> ${t}`).join(" · ")}</p>
    </div>`;
  box.querySelectorAll("[data-graphview]").forEach((btn) => {
    btn.onclick = () => {
      const list = btn.dataset.graphview === "list";
      box.querySelector(".graph-list").classList.toggle("hidden", !list);
      box.querySelector(".graph-svg").classList.toggle("hidden", list);
      box.querySelectorAll("[data-graphview]").forEach((b) =>
        b.classList.toggle("primary", b === btn));
    };
  });
  box.querySelectorAll("[data-node]").forEach((el) => {
    el.onclick = () => {
      selectedGraphNodeId = el.dataset.node; renderGraphDetail();
      if (window.matchMedia("(max-width: 900px)").matches)
        $("graphdetail").scrollIntoView({ behavior: "smooth", block: "start" });
    };
  });
  renderGraphDetail();
}
$("addlink").onclick = async () => {
  if (activeCaseId === null) { alert(t("select_case")); return; }
  try {
    await api(`/api/cases/${activeCaseId}/links`, { method: "POST",
    body: JSON.stringify({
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
  const lines = $("bulktext").value.split("\n").map((x) => x.trim()).filter(Boolean).slice(0, 50);
  if (!lines.length) return;
  $("runbulk").disabled = true;
  let done = 0, ok = 0, duplicates = 0;
  const rows = [];
  const render = () => {
    $("bulkresult").innerHTML =
      `<p><b>${esc(t("bulk_progress", { done, total: lines.length }))}</b> · ${ok} ${esc(t("bulk_successful"))} · ${duplicates} ${esc(t("bulk_duplicates"))}</p>` +
      rows.join("");
  };
  render();
  for (const line of lines) {
    const parts = line.split(",");
    const target = parts[0].trim();
    const type = parts.length > 1 ? parts[parts.length - 1].trim() : null;
    try {
      const inv = await api("/api/investigate", { method: "POST",
    body: JSON.stringify({
        target, type: type || null, case_id: activeCaseId, lang }) });
      ok += 1;
      rows.push(`<div class="invitem" style="cursor:default">✓ ${esc(target)}
        <span class="badge">${esc(inv.type)}</span> <span class="muted">${esc(inv.result.summary || "")}</span>
        ${(inv.seen_before || []).length ? `<div class="seenbefore">${esc(t("bulk_seen_before", { count: inv.seen_before.length }))}</div>` : ""}</div>`);
    } catch (e) {
      if (e.status === 409) {
        duplicates += 1;
        rows.push(`<div class="invitem" style="cursor:default">🔁 ${esc(target)}
          <span class="muted">${esc(t("duplicate_title"))}</span></div>`);
      } else {
        rows.push(`<div class="invitem" style="cursor:default">✗ ${esc(target)}
          <span class="error">${esc(e.message)}</span></div>`);
      }
    }
    done += 1; render();
  }
  await loadInvestigations(); loadGraph(); loadTimeline(); loadCases(); loadPivots(); loadRecent();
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
    const res = await fetch("/api/image", { method: "POST",
    body: form,
      credentials: "same-origin",
    headers: { "X-Lang": lang } });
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
    <div class="row evidence-actions" style="margin:.5rem 0">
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
    const ev = await api("/api/capture", { method: "POST",
    body: JSON.stringify({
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
                           note: "kind_note",
    web_evidence: "kind_web_evidence",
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
  $("auditlist").innerHTML = `<table class="audit-table"><tr><th>${esc(t("audit_time"))}</th><th>${esc(t("audit_user"))}</th><th>${esc(t("audit_action"))}</th><th>${esc(t("audit_details"))}</th></tr>` +
    rows.map((a) => `<tr><td data-label="${esc(t("audit_time"))}">${esc(a.ts)}</td><td data-label="${esc(t("audit_user"))}">${esc(a.actor)}</td>
      <td data-label="${esc(t("audit_action"))}">${esc(a.action)}</td><td data-label="${esc(t("audit_details"))}">${esc(a.details)}</td></tr>`).join("") + "</table>";
}
$("loadaudit").onclick = loadAudit;


/* ------------------------------------------------------- mobile bottom nav */
(function setupBottomNav() {
  const nav = document.querySelector(".bottomnav");
  if (!nav) return;
  const buttons = [...nav.querySelectorAll("[data-nav]")];
  const setActive = (id) => buttons.forEach((b) =>
    b.classList.toggle("active", b.dataset.nav === id));
  buttons.forEach((btn) => {
    btn.onclick = () => {
      const target = $(btn.dataset.nav);
      if (!target) return;
      setActive(btn.dataset.nav);
      target.scrollIntoView({ behavior: "smooth", block: "start" });
      if (btn.dataset.mode === "quick") { heroMode = "quick"; applyHeroMode(); }
      else if (btn.dataset.nav === "section-new") { heroMode = "investigate"; applyHeroMode(); }
      if (btn.dataset.nav === "section-new")
        setTimeout(() => $("target").focus({ preventScroll: true }), 450);
      if (btn.dataset.nav === "section-search")
        setTimeout(() => $("globalsearch").focus({ preventScroll: true }), 450);
    };
  });
  if ("IntersectionObserver" in window) {
    const seen = new Map();
    const observer = new IntersectionObserver((entries) => {
      entries.forEach((e) => seen.set(e.target.id, e.intersectionRatio));
      let best = null, bestRatio = 0;
      seen.forEach((ratio, id) => { if (ratio > bestRatio) { bestRatio = ratio; best = id; } });
      if (best) setActive(best);
    }, { rootMargin: "-15% 0px -55% 0px", threshold: [0, .1, .25, .5] });
    buttons.forEach((b) => { const el = $(b.dataset.nav); if (el) observer.observe(el); });
  }
})();

init().catch((e) => { document.body.insertAdjacentHTML("beforeend",
  `<p class="error" style="padding:1rem">${esc(e.message)}</p>`); });

/* ------------------------------------------------------- file + shortcuts */
$("runfile").onclick = async () => {
  const file = $("evidencefile").files[0];
  if (!file) { alert(t("select_file")); return; }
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
    if (!res.ok) throw new Error(data.detail || t("error_status", { status: res.status }));
    $("fileresult").innerHTML = renderInvestigation(data);
    bindInvestigationActions($("fileresult"));
    await loadInvestigations(); loadCases(); loadRecent();
  } catch (e) { $("fileresult").innerHTML = `<p class="error">${esc(e.message)}</p>`; }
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
