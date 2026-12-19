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
let graphNewNodeIds = new Set();
let graphViewBox = null;
let editingLinkId = null;
let correlationsCache = [];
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
    profile_label: "Προφίλ σάρωσης",
    profile_full: "Πλήρες",
    profile_fast: "Γρήγορο",
    profile_passive: "Παθητικό μόνο",
    cancel_btn: "Ακύρωση",
    settings_title: "Ρυθμίσεις πηγών (modules)",
    settings_intro: "Κατάσταση πηγών έρευνας. Μόνο ο διαχειριστής αλλάζει modules και API keys· τα κλειδιά δεν εμφανίζονται ποτέ.",
    module_enabled: "ενεργό",
    module_disabled: "απενεργοποιημένο",
    module_passive: "παθητικό",
    module_active: "ενεργητικό",
    module_requires_key: "απαιτεί API key",
    module_optional_key: "προαιρετικό API key",
    module_readonly: "Μόνο προβολή — αλλαγές μόνο από διαχειριστή.",
    apikeys_title: "API keys (μόνο admin)",
    apikey_configured: "ορισμένο",
    apikey_not_configured: "δεν έχει οριστεί",
    apikey_env: "από περιβάλλον (env)",
    apikey_placeholder: "Νέο API key (δεν θα εμφανιστεί ξανά)",
    apikey_save: "Αποθήκευση κλειδιού",
    apikey_test: "Δοκιμή κλειδιού",
    apikey_delete: "Διαγραφή κλειδιού",
    apikey_get: "Απόκτησε κλειδί",
    apikey_saved: "Το API key αποθηκεύτηκε κρυπτογραφημένα.",
    apikey_deleted: "Το API key διαγράφηκε.",
    encryption_backend: "Κρυπτογράφηση αποθήκευσης",
    src_disabled: "απενεργοποιημένη από διαχειριστή",
    src_skipped_profile: "εκτός προφίλ σάρωσης",
    src_requires_key: "απαιτείται API key (ρυθμίσεις)",
    bulk_cancelled: "Η μαζική έρευνα ακυρώθηκε από τον χρήστη.",
    bulk_modules: "modules: {used} χρησιμοποιήθηκαν, {skipped} παραλείφθηκαν",
    deep_cancelled: "Το αίτημα deep pivot ακυρώθηκε από τον χρήστη· ο server μπορεί να ολοκληρώσει το τρέχον pivot.",
    deep_modules: "Deep pivot ({profile}): {done} εκτελέστηκαν, {failed} απέτυχαν.",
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
    corr_title: "Συσχετίσεις", corr_none: "Καμία συσχέτιση ακόμη.",
    corr_note: "Παρατηρήσεις, όχι συμπεράσματα ταυτότητας. «Επιβεβαιωμένο» = ακριβής ταύτιση κανονικοποιημένης τιμής/hash.",
    corr_filter_all: "Όλες οι βεβαιότητες", corr_evidence: "Αποδεικτικές έρευνες",
    corr_cross_case: "μεταξύ υποθέσεων",
    graph_search: "Αναζήτηση κόμβου…", graph_filter_type: "Όλοι οι τύποι",
    graph_filter_conf: "Όλες οι βεβαιότητες", graph_only_connected: "Μόνο συνδεδεμένοι",
    graph_central: "Κεντρικές οντότητες", graph_bridge: "γέφυρα",
    graph_degree: "βαθμός", graph_export_png: "Εξαγωγή PNG", graph_export_svg: "Εξαγωγή SVG",
    graph_fit: "Προσαρμογή", graph_new_node: "νέος κόμβος",
    tf_title: "Transforms", tf_investigate: "🔎 Έρευνα οντότητας",
    tf_pivots: "↪ Pivots / επόμενα βήματα", tf_cross_case: "🗂 Αναζήτηση σε άλλες υποθέσεις",
    tf_watch: "👁 Παρακολούθηση (watch)", tf_copy: "⧉ Αντιγραφή τιμής",
    tf_open: "📄 Άνοιγμα ερευνών", tf_link: "🔗 Χειροκίνητη σχέση",
    tf_copied: "Αντιγράφηκε ✓", tf_watched: "Μπήκε σε παρακολούθηση ✓",
    tf_no_pivots: "Κανένα εκκρεμές pivot για αυτή την οντότητα.",
    tf_no_matches: "Δεν βρέθηκε σε άλλη υπόθεση.",
    link_note_placeholder: "σημείωση (προαιρετικά)", link_edit: "Επεξεργασία",
    link_delete: "Διαγραφή", link_save: "Αποθήκευση σχέσης",
    link_confirm_delete: "Διαγραφή αυτής της χειροκίνητης σχέσης;",
    rel_works: "συνεργάζεται με",
    rel_owner: "ιδιοκτήτης",
    rel_relative: "συγγενής",
    rel_linked: "συνδεδεμένος λογαριασμός",
    rel_same: "ίδιο πρόσωπο (πιθανό)",
    rel_connected: "συνδέεται με",
    rel_other: "άλλο",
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
    welcome_start: "Ξεκίνα με τον οδηγό",
    welcome_later: "Αργότερα",
    welcome_dont: "Να μην εμφανίζεται ξανά",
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
    admin_users_csv: "Εξαγωγή χρηστών CSV",
    pw_policy_title: "Πολιτική κωδικού",
    pw_min_length: "Ελάχιστο μήκος",
    pw_expiry_days: "Λήξη κωδικού (ημέρες, 0=ποτέ)",
    pw_policy_save: "Αποθήκευση πολιτικής",
    pw_policy_saved: "Πολιτική κωδικού αποθηκεύτηκε ✓",
    user_status_active: "ενεργός", user_status_disabled: "απενεργοποιημένος",
    user_status_locked: "κλειδωμένος", user_status_expired: "ληγμένος",
    user_last_login: "τελευταία σύνδεση", user_sessions: "συνεδρίες",
    user_cases_invs: "{cases} υποθέσεις · {invs} έρευνες",
    user_reset: "Reset κωδικού", user_disable: "Απενεργοποίηση",
    user_enable: "Ενεργοποίηση", user_revoke: "Ανάκληση συνεδριών",
    user_unlock: "Ξεκλείδωμα", user_delete: "Διαγραφή προφίλ",
    user_history: "Ιστορικό συνδέσεων", user_expiry_btn: "Λήξη λογαριασμού",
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
    legal_hold: "⚖️ Legal hold", legal_hold_release: "⚖️ Άρση legal hold",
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
    trash_restore: "Επαναφορά", trash_purge: "Οριστική διαγραφή",
    trash_purge_confirm: "Οριστική διαγραφή έρευνας #{id}; Δεν αναιρείται.",
    storage_title: "Χώρος αποθήκευσης",
    storage_line: "DB {db} · uploads {uploads} · evidence {evidence} · σύνολο {total}",
    orphan_cleanup: "Καθαρισμός ορφανών αρχείων",
    orphan_result: "Ορφανά: {count} ({bytes} bytes), αφαιρέθηκαν: {removed}",
    vacuum_btn: "VACUUM βάσης",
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
    profile_label: "Scan profile",
    profile_full: "Full",
    profile_fast: "Fast",
    profile_passive: "Passive only",
    cancel_btn: "Cancel",
    settings_title: "Source settings (modules)",
    settings_intro: "Research source status. Only the administrator changes modules and API keys; keys are never shown.",
    module_enabled: "enabled",
    module_disabled: "disabled",
    module_passive: "passive",
    module_active: "active",
    module_requires_key: "requires API key",
    module_optional_key: "optional API key",
    module_readonly: "View only — changes by administrator only.",
    apikeys_title: "API keys (admin only)",
    apikey_configured: "configured",
    apikey_not_configured: "not configured",
    apikey_env: "from environment (env)",
    apikey_placeholder: "New API key (never shown again)",
    apikey_save: "Save key",
    apikey_test: "Test key",
    apikey_delete: "Delete key",
    apikey_get: "Get a key",
    apikey_saved: "API key stored encrypted.",
    apikey_deleted: "API key deleted.",
    encryption_backend: "Storage encryption",
    src_disabled: "disabled by administrator",
    src_skipped_profile: "outside scan profile",
    src_requires_key: "API key required (settings)",
    bulk_cancelled: "Bulk investigation cancelled by the user.",
    bulk_modules: "modules: {used} used, {skipped} skipped",
    deep_cancelled: "Deep-pivot request cancelled by the user; the server may finish the current pivot.",
    deep_modules: "Deep pivot ({profile}): {done} done, {failed} failed.",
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
    corr_title: "Correlations", corr_none: "No correlations yet.",
    corr_note: "Observations, not identity conclusions. “Confirmed” = exact match of a normalized value/hash.",
    corr_filter_all: "All confidence levels", corr_evidence: "Evidence investigations",
    corr_cross_case: "across cases",
    graph_search: "Search node…", graph_filter_type: "All types",
    graph_filter_conf: "All confidence levels", graph_only_connected: "Connected only",
    graph_central: "Central entities", graph_bridge: "bridge",
    graph_degree: "degree", graph_export_png: "Export PNG", graph_export_svg: "Export SVG",
    graph_fit: "Fit", graph_new_node: "new node",
    tf_title: "Transforms", tf_investigate: "🔎 Investigate entity",
    tf_pivots: "↪ Pivots / next steps", tf_cross_case: "🗂 Search other cases",
    tf_watch: "👁 Watch", tf_copy: "⧉ Copy value",
    tf_open: "📄 Open investigations", tf_link: "🔗 Manual relation",
    tf_copied: "Copied ✓", tf_watched: "Now watched ✓",
    tf_no_pivots: "No pending pivots for this entity.",
    tf_no_matches: "Not found in another case.",
    link_note_placeholder: "note (optional)", link_edit: "Edit",
    link_delete: "Delete", link_save: "Save relation",
    link_confirm_delete: "Delete this manual relation?",
    rel_works: "works with",
    rel_owner: "owner",
    rel_relative: "relative",
    rel_linked: "linked account",
    rel_same: "same person (probable)",
    rel_connected: "connected to",
    rel_other: "other",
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
    welcome_start: "Start with the guide",
    welcome_later: "Later",
    welcome_dont: "Do not show again",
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
    admin_users_csv: "Export users CSV",
    pw_policy_title: "Password policy",
    pw_min_length: "Minimum length",
    pw_expiry_days: "Password expiry (days, 0=never)",
    pw_policy_save: "Save policy",
    pw_policy_saved: "Password policy saved ✓",
    user_status_active: "active", user_status_disabled: "disabled",
    user_status_locked: "locked", user_status_expired: "expired",
    user_last_login: "last login", user_sessions: "sessions",
    user_cases_invs: "{cases} cases · {invs} investigations",
    user_reset: "Reset password", user_disable: "Disable",
    user_enable: "Enable", user_revoke: "Revoke sessions",
    user_unlock: "Unlock", user_delete: "Delete profile",
    user_history: "Login history", user_expiry_btn: "Account expiry",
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
    legal_hold: "⚖️ Legal hold", legal_hold_release: "⚖️ Release legal hold",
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
    trash_restore: "Restore", trash_purge: "Purge permanently",
    trash_purge_confirm: "Permanently purge investigation #{id}? This cannot be undone.",
    storage_title: "Storage",
    storage_line: "DB {db} · uploads {uploads} · evidence {evidence} · total {total}",
    orphan_cleanup: "Clean orphan files",
    orphan_result: "Orphans: {count} ({bytes} bytes), removed: {removed}",
    vacuum_btn: "Database VACUUM",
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
  if (!$("settingscard").classList.contains("hidden")) jobs.push(loadSettings());
  jobs.push(loadDashboard(), refreshNotifBadge());
  if (!$("guidepanel").classList.contains("hidden")) jobs.push(openGuide(guideSection));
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
    ${me.auth_enabled ? `<button id="changepwbtn" class="logoutbtn">${esc(t("change_password_btn"))}</button><button id="logout" class="logoutbtn">${esc(t("logout"))}</button>` : ""}`;
  if (me.auth_enabled) {
    $("logout").onclick = async () => { await api("/api/auth/logout", { method: "POST" }); location.reload(); };
    $("changepwbtn").onclick = () => openChangePassword(false);
  }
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
  $("settingscard").classList.remove("hidden"); loadSettings();
  $("guidebtn").classList.remove("hidden");
  $("notifbtn").classList.remove("hidden");
  refreshNotifBadge(); loadDashboard();
  if (u.force_password_change) openChangePassword(true);
  if (location.hash.startsWith("#guide")) {
    openGuide(location.hash.split("/")[1] || "");
  } else if (me.guide_should_show) {
    $("welcomepanel").classList.remove("hidden");
  }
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

function openChangePassword(forced) {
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
    alert(t("password_changed"));
    await init();
  } catch (e) { $("cp_error").textContent = e.message; }
};

async function loadUsers() {
  try {
    const users = await api("/api/users");
    $("userlist").innerHTML = users.map((u) => `
      <div class="invitem" style="cursor:default">
        <b>${esc(u.username)}</b> <span class="badge">${esc(u.role)}</span>
        <span class="badge ${u.status === "active" ? "found" : "not-found"}">${esc(t("user_status_" + u.status))}</span>
        ${u.force_password_change ? '<span class="badge possible">🔑</span>' : ""}
        <div class="meta">${esc(u.created_at)} · ${esc(t("user_last_login"))}: ${esc(u.last_login_at || "—")}
          · ${u.active_sessions} ${esc(t("user_sessions"))}
          · ${esc(t("user_cases_invs", { cases: u.case_count, invs: u.investigation_count }))}
          ${u.expires_at ? ` · ⏳ ${esc(u.expires_at)}` : ""}</div>
        <div class="row" style="flex-wrap:wrap">
          <button data-uact="reset" data-uid="${u.id}" data-uname="${esc(u.username)}">${esc(t("user_reset"))}</button>
          ${u.active
            ? `<button data-uact="disable" data-uid="${u.id}">${esc(t("user_disable"))}</button>`
            : `<button data-uact="enable" data-uid="${u.id}">${esc(t("user_enable"))}</button>`}
          <button data-uact="revoke" data-uid="${u.id}">${esc(t("user_revoke"))}</button>
          <button data-uact="unlock" data-uid="${u.id}">${esc(t("user_unlock"))}</button>
          <button data-uact="role" data-uid="${u.id}">${esc(t("user_role_btn"))}</button>
          <button data-uact="expiry" data-uid="${u.id}">${esc(t("user_expiry_btn"))}</button>
          <button data-uact="history" data-uid="${u.id}">${esc(t("user_history"))}</button>
          <button data-uact="delete" data-uid="${u.id}" data-uname="${esc(u.username)}">${esc(t("user_delete"))}</button>
        </div>
      </div>`).join("");
    $("userlist").querySelectorAll("[data-uact]").forEach((btn) => {
      btn.onclick = async () => {
        const id = btn.dataset.uid, act = btn.dataset.uact;
        try {
          if (act === "reset") {
            const r = await api(`/api/users/${id}/reset-password`, { method: "POST" });
            $("usermsg").textContent = t("user_temp_shown",
              { username: r.username, password: r.temporary_password });
          } else if (act === "role") {
            const role = prompt(t("user_role_prompt"));
            if (!role) return;
            await api(`/api/users/${id}/role`, { method: "PUT",
              body: JSON.stringify({ role: role.trim() }) });
          } else if (act === "expiry") {
            const value = prompt(t("user_expiry_prompt"), "");
            if (value === null) return;
            await api(`/api/users/${id}/expiry`, { method: "PUT",
              body: JSON.stringify({ expires_at: value.trim() ? value.trim() + "T23:59:59Z" : "" }) });
          } else if (act === "history") {
            const rows = await api(`/api/users/${id}/login-history`);
            $("usermsg").textContent = rows.map((r) =>
              `${r.ts} ${r.action}`).join(" · ") || "—";
            return;
          } else if (act === "delete") {
            const confirmName = prompt(t("user_delete_confirm",
              { username: btn.dataset.uname }));
            if (!confirmName) return;
            const mode = (prompt(t("user_delete_mode"), "keep") || "keep").trim();
            let transferTo = "";
            if (mode === "transfer") transferTo = prompt(t("user_transfer_to")) || "";
            await api(`/api/users/${id}`, { method: "DELETE", body: JSON.stringify({
              confirm_username: confirmName, data_mode: mode,
              transfer_to: transferTo }) });
          } else {
            await api(`/api/users/${id}/${act}`, { method: "POST" });
          }
          loadUsers();
        } catch (e) { alert(e.message); }
      };
    });
    try {
      const policy = await api("/api/settings/password-policy");
      $("pw_min").value = policy.min_length;
      $("pw_expiry").value = policy.expiry_days;
    } catch { /* ignore */ }
  } catch { /* not admin */ }
}
$("createuser").onclick = async () => {
  try {
    const expiry = $("new_expiry").value;
    const r = await api("/api/users", { method: "POST",
    body: JSON.stringify({
      username: $("new_username").value, password: $("new_password").value,
      role: $("new_role").value,
      expires_at: expiry ? expiry + "T23:59:59Z" : "" }) });
    if (r.temporary_password) {
      $("usermsg").textContent = t("user_temp_shown",
        { username: r.username, password: r.temporary_password });
    }
    $("new_username").value = ""; $("new_password").value = ""; $("new_expiry").value = "";
    loadUsers();
  } catch (e) { alert(e.message); }
};
$("userscsv").onclick = () => { window.location = "/api/admin/users.csv"; };
$("pwpolicy_save").onclick = async () => {
  try {
    await api("/api/settings/password-policy", { method: "PUT", body: JSON.stringify({
      min_length: Number($("pw_min").value),
      expiry_days: Number($("pw_expiry").value) }) });
    $("usermsg").textContent = t("pw_policy_saved");
  } catch (e) { alert(e.message); }
};

/* ---------------------------------------------------- settings: modules */
function scanProfile(id) {
  const el = $(id || "profile");
  return el ? el.value : "full";
}
let settingsCanEdit = false;
async function loadSettings() {
  try {
    const data = await api("/api/settings/modules");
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
    if (settingsCanEdit) await loadApiKeys(data.encryption_backend);
    else $("apikeybox").innerHTML = "";
    await loadMonitoring(settingsCanEdit);
    await loadRetention(settingsCanEdit);
  } catch { /* not logged in yet */ }
}
async function loadApiKeys(backend) {
  const data = await api("/api/settings/api-keys");
  $("apikeybox").innerHTML = `
    <h3>${esc(t("apikeys_title"))}</h3>
    <p class="muted">${esc(t("encryption_backend"))}: ${esc(backend || data.encryption_backend)}</p>
    ${data.providers.map((pr) => `
      <div class="moduleitem">
        <b>${esc(pr.name)}</b>
        <span class="badge ${pr.configured ? "found" : "unknown"}">${esc(t(pr.configured ? "apikey_configured" : "apikey_not_configured"))}${pr.masked ? " · " + esc(pr.masked) : ""}${pr.source === "env" ? " · " + esc(t("apikey_env")) : ""}</span>
        <a href="${esc(pr.signup_url)}" target="_blank" rel="noopener noreferrer">${esc(t("apikey_get"))}</a>
        <div class="row">
          <input type="password" autocomplete="off" data-apikey="${esc(pr.id)}"
                 placeholder="${esc(t("apikey_placeholder"))}" style="flex:2">
          <button data-apikey-save="${esc(pr.id)}">${esc(t("apikey_save"))}</button>
          <button data-apikey-test="${esc(pr.id)}">${esc(t("apikey_test"))}</button>
          <button data-apikey-delete="${esc(pr.id)}">${esc(t("apikey_delete"))}</button>
        </div>
        <div class="muted" data-apikey-msg="${esc(pr.id)}"></div>
      </div>`).join("")}`;
  const msg = (id, text) => {
    const el = $("apikeybox").querySelector(`[data-apikey-msg="${id}"]`);
    if (el) el.textContent = text;
  };
  const input = (id) => $("apikeybox").querySelector(`[data-apikey="${id}"]`);
  $("apikeybox").querySelectorAll("[data-apikey-save]").forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.dataset.apikeySave;
      try {
        await api(`/api/settings/api-keys/${id}`, { method: "PUT",
          body: JSON.stringify({ key: input(id).value }) });
        input(id).value = "";
        $("settingsmsg").textContent = t("apikey_saved");
        loadSettings();
      } catch (e) { msg(id, e.message); }
    };
  });
  $("apikeybox").querySelectorAll("[data-apikey-test]").forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.dataset.apikeyTest;
      try {
        const r = await api(`/api/settings/api-keys/${id}/test`, {
          method: "POST", body: JSON.stringify({ key: input(id).value }) });
        msg(id, r.message);
      } catch (e) { msg(id, e.message); }
    };
  });
  $("apikeybox").querySelectorAll("[data-apikey-delete]").forEach((btn) => {
    btn.onclick = async () => {
      const id = btn.dataset.apikeyDelete;
      try {
        await api(`/api/settings/api-keys/${id}`, { method: "DELETE" });
        $("settingsmsg").textContent = t("apikey_deleted");
        loadSettings();
      } catch (e) { msg(id, e.message); }
    };
  });
}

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
let deepAbort = null;
$("deepcancelbtn").onclick = () => { if (deepAbort) deepAbort.abort(); };
$("deeppivotbtn").onclick = async () => {
  if (activeCaseId === null) { alert(t("select_case_first")); return; }
  const profile = scanProfile("deep_profile");
  try {
    const plan = await api(`/api/cases/${activeCaseId}/deep-pivot`, {
      method: "POST",
    body: JSON.stringify({ confirm_count: -1, lang, profile }) });
    if (!plan.pending_count) { $("exportmsg").textContent = t("no_pivots"); return; }
    if (!confirm(t("deep_pivot_confirm", { count: plan.pending_count }))) return;
    $("exportmsg").textContent = t("run_in_progress");
    deepAbort = new AbortController();
    $("deepcancelbtn").classList.remove("hidden");
    $("deeppivotbtn").disabled = true;
    const r = await api(`/api/cases/${activeCaseId}/deep-pivot`, {
      method: "POST", signal: deepAbort.signal,
    body: JSON.stringify({ confirm_count: plan.pending_count, lang, profile }) });
    const used = (r.results || []).reduce((n, x) => n + (x.modules_used || []).length, 0);
    const skipped = (r.results || []).reduce((n, x) => n + (x.modules_skipped || []).length, 0);
    $("exportmsg").textContent =
      t("deep_modules", { profile: r.profile || profile, done: r.done, failed: r.failed })
      + " · " + t("bulk_modules", { used, skipped });
    await loadInvestigations(); loadGraph(); loadTimeline(); loadCases(); loadPivots(); loadEvidence();
  } catch (e) {
    $("exportmsg").textContent =
      e.name === "AbortError" ? t("deep_cancelled") : e.message;
    loadInvestigations(); loadPivots();
  } finally {
    deepAbort = null;
    $("deepcancelbtn").classList.add("hidden");
    $("deeppivotbtn").disabled = false;
  }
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
    ${r.source_status.map((x) => `<span class="badge ${x.status === "answered" ? "found" : x.status === "failed" ? "unknown" : ""}">${esc(x.name)} · ${esc(t("src_" + x.status.replace(/-/g, "_")))}</span>`).join("")}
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
    ${inv.pinned ? '<span class="badge">📌</span>' : ""}${inv.watched ? '<span class="badge">👁</span>' : ""}${inv.legal_hold ? '<span class="badge possible">⚖️</span>' : ""}</div>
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
      <button data-legalhold="${inv.id}">${esc(inv.legal_hold ? t("legal_hold_release") : t("legal_hold"))}</button>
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
  container.querySelectorAll("[data-legalhold]").forEach((btn) => {
    btn.onclick = async () => {
      try {
        const r = await api(`/api/investigations/${btn.dataset.legalhold}/legal-hold`,
          { method: "PUT", body: JSON.stringify({
            value: btn.textContent === t("legal_hold") }) });
        btn.textContent = r.legal_hold ? t("legal_hold_release") : t("legal_hold");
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

async function runQuick(target, type) {
  $("runerror").textContent = "";
  $("duplicatebox").innerHTML = "";
  $("run").disabled = true; $("run").textContent = t("run_in_progress");
  $("result").innerHTML = `<div class="skeleton"></div><p class="muted">${esc(t("loading"))}</p>`;
  const country = $("plate_country").value || "GR";
  try {
    const inv = await api("/api/quick", { method: "POST",
      body: JSON.stringify({ target: target ?? $("target").value,
        type: type ?? ($("type").value || null), country, lang,
        profile: scanProfile() }) });
    lastQuick = { target: inv.target, type: inv.type,
                  country: inv.result.plate_country || country,
                  profile: scanProfile() };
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
      country: $("plate_country").value, profile: scanProfile() }) });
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
  if ($("f_expiring") && $("f_expiring").checked) params.set("expiring", "true");
  const qs = params.toString();
  const path = "/api/investigations" + (qs ? `?${qs}` : "");
  investigationsCache = await api(path);
  $("invlist").innerHTML = investigationsCache.length
    ? investigationsCache.map((inv) => `
      <div class="invitem" data-inv="${inv.id}">
        <b>[${inv.id}] ${esc(inv.type)} — ${esc(inv.target)}</b>
        ${inv.pinned ? '<span class="badge">📌</span>' : ""}${inv.watched ? '<span class="badge">👁</span>' : ""}${inv.legal_hold ? '<span class="badge possible">⚖️</span>' : ""}
        ${inv.retention && inv.retention.days_remaining <= 30 ? `<span class="badge possible">⏳ ${esc(t("retention_expires_in", { days: Math.max(0, inv.retention.days_remaining), date: inv.retention.expires_at.slice(0, 10) }))}</span>` : ""}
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
function relationLabel(rel) {
  const map = { "συνεργάζεται με": "rel_works", "ιδιοκτήτης": "rel_owner",
    "συγγενής": "rel_relative", "συνδεδεμένος λογαριασμός": "rel_linked",
    "ίδιο πρόσωπο (πιθανό)": "rel_same", "συνδέεται με": "rel_connected",
    "άλλο": "rel_other" };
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
    (invs.length ? invs.map((i) => `<div class="invitem" data-openinv="${i.id}"><b>[${i.id}] ${esc(i.type)} — ${esc(i.target)}</b>
      <div class="meta">${esc(i.created_at)} UTC · ${esc(confidenceLabel(i.confidence))}</div></div>`).join("")
                 : `<p class="muted">${esc(t("graph_manual_no_inv"))}</p>`) + "</div>";
  $("graphdetail").querySelectorAll("[data-transform]").forEach((btn) => {
    btn.onclick = () => runTransform(node, btn.dataset.transform);
  });
  $("graphdetail").querySelectorAll("[data-openinv]").forEach((el) => {
    el.onclick = () => openInvestigation(Number(el.dataset.openinv));
  });
}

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
  const box = $("correlations");
  if (activeCaseId === null) { box.innerHTML = ""; return; }
  try {
    const data = await api(`/api/cases/${activeCaseId}/correlations` +
      (confidence ? `?confidence=${encodeURIComponent(confidence)}` : ""));
    correlationsCache = data.correlations;
    const rows = data.correlations.map((c) => {
      const ents = c.entities.map((e) => `${e.type}: ${e.value}`).join(" · ");
      const expl = lang === "en" ? c.explanation_en : c.explanation_el;
      const evidence = c.evidence.map((ev) =>
        `<div class="invitem" data-openinv="${ev.investigation_id}">
           <b>[${ev.investigation_id}] ${esc(ev.type)} — ${esc(ev.target)}</b>
           <div class="meta">${esc(ev.case_title || "")} · ${esc(ev.created_at)} UTC · ${esc(ev.via)}</div></div>`).join("");
      return `<details class="corritem">
        <summary><span class="badge ${esc(confidenceCanonical(c.confidence))}">${esc(confidenceLabel(c.confidence))}</span>
        <b>${esc(ents)}</b>${c.cross_case ? ` <span class="badge">${esc(t("corr_cross_case"))}</span>` : ""}
        <span class="muted">${esc(c.kind)}</span></summary>
        <p>${esc(expl)}</p>
        <h4>${esc(t("corr_evidence"))}</h4>${evidence}</details>`;
    }).join("");
    box.innerHTML = `<h3>${esc(t("corr_title"))} <span class="badge">${data.count}</span></h3>
      <p class="muted">${esc(t("corr_note"))}</p>
      <div class="row">
        <select id="corrfilter">
          <option value="">${esc(t("corr_filter_all"))}</option>
          ${["επιβεβαιωμένο", "πιθανό"].map((c) =>
            `<option value="${c}" ${c === confidence ? "selected" : ""}>${esc(confidenceLabel(c))}</option>`).join("")}
        </select>
      </div>` + (rows || `<p class="muted">${esc(t("corr_none"))}</p>`);
    $("corrfilter").onchange = () => loadCorrelations($("corrfilter").value);
    box.querySelectorAll("[data-openinv]").forEach((el) => {
      el.onclick = () => openInvestigation(Number(el.dataset.openinv));
    });
  } catch (e) { box.innerHTML = `<p class="error">${esc(e.message)}</p>`; }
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

async function loadGraph() {
  const box = $("graph");
  if (activeCaseId === null) {
    graphCache = null; renderGraphDetail();
    box.innerHTML = `<p class="muted">${esc(t("graph_select_case"))}</p>`;
    $("correlations").innerHTML = ""; $("linklist").innerHTML = ""; return;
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
        <span class="badge">${esc(inv.type)}</span> <span class="badge">${esc(scan.profile || profile)}</span>
        <span class="muted">${esc(inv.result.summary || "")}</span>
        <div class="muted">${esc(t("bulk_modules", {
          used: (scan.modules_used || []).length,
          skipped: (scan.modules_skipped || []).length }))}</div>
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
  $("cancelbulk").classList.add("hidden");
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
      note: $("capturenote").value, lang, profile: scanProfile() }) });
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
    `<li><a href="${esc(l.url)}" target="_blank" rel="noopener noreferrer">${esc(l.label)} ↗</a></li>`).join("")}</ul>`;
  if (block.type === "table") {
    const [head, ...rows] = c;
    return `<div class="guide-table-wrap"><table class="guide-table"><thead><tr>${
      head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${
      rows.map((r) => `<tr>${r.map((cell) => `<td>${esc(cell)}</td>`).join("")}</tr>`).join("")
      }</tbody></table></div>`;
  }
  return "";
}

function renderGuide(filter = "") {
  if (!guideCache) return;
  const q = filter.trim().toLowerCase();
  const sections = guideCache.sections.filter((sec) => {
    if (!q) return true;
    const hay = (sec.title + " " + JSON.stringify(sec.blocks)).toLowerCase();
    return hay.includes(q);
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
$("welcomestart").onclick = () => {
  $("welcomepanel").classList.add("hidden");
  openGuide("welcome");
};
$("welcomelater").onclick = () => $("welcomepanel").classList.add("hidden");
$("welcomedont").onclick = async () => {
  $("welcomepanel").classList.add("hidden");
  try { await api("/api/guide/seen", { method: "POST" }); } catch { /* ignore */ }
};

async function refreshNotifBadge() {
  try {
    const data = await api("/api/notifications?limit=1");
    const badge = $("notifbadge");
    badge.textContent = data.unread > 99 ? "99+" : String(data.unread);
    badge.classList.toggle("hidden", !data.unread);
  } catch { /* not logged in */ }
}

async function loadNotifications() {
  const data = await api("/api/notifications?limit=100");
  const badge = $("notifbadge");
  badge.textContent = data.unread > 99 ? "99+" : String(data.unread);
  badge.classList.toggle("hidden", !data.unread);
  $("notiflist").innerHTML = data.notifications.length
    ? data.notifications.map((n) => `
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
    };
  });
}

$("notifbtn").onclick = async () => {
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

async function loadDashboard() {
  const box = $("dashboardbox");
  if (!box || $("app").classList.contains("hidden")) return;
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
    box.innerHTML = `${retBanner}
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
      };
    });
  } catch { /* dashboard is best-effort */ }
}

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
  if (u.force_password_change) openChangePassword(true); loadSettings();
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
          <b>[${i.id}] ${esc(i.type)} — ${esc(i.target)}</b>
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
        total: fmtBytes(data.storage.total_bytes) }))}</div>` : "";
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
        <button id="ret_orphan">${esc(t("orphan_cleanup"))}</button>
        <button id="ret_vacuum">${esc(t("vacuum_btn"))}</button>
      </div>
      <div class="muted" id="retmsg"></div>` : `<p class="muted">${esc(t("module_readonly"))}</p>`}
      ${storage}${trashHtml}`;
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
    $("ret_orphan").onclick = async () => {
      const dry = await api("/api/admin/orphan-cleanup?dry_run=true", { method: "POST" });
      if (dry.count && confirm(t("orphan_result",
          { count: dry.count, bytes: dry.bytes, removed: 0 }))) {
        const r = await api("/api/admin/orphan-cleanup?dry_run=false", { method: "POST" });
        $("retmsg").textContent = t("orphan_result", r);
      } else {
        $("retmsg").textContent = t("orphan_result", dry);
      }
    };
    $("ret_vacuum").onclick = async () => {
      const r = await api("/api/admin/vacuum", { method: "POST" });
      $("retmsg").textContent = `${fmtBytes(r.before_bytes)} → ${fmtBytes(r.after_bytes)}`;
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
