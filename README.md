# OSINT Investigator v2.10.0 (Python)

Εργαλείο ερευνών ανοικτών πηγών (OSINT) για επαγγελματίες ερευνητές. Από το
Sprint 2 τρέχει **τοπικά στον υπολογιστή του κάθε ερευνητή** (Windows/Linux/macOS,
χωρίς Docker), με προϋπόθεση σύνδεση στο διαδίκτυο για τις πηγές έρευνας.
Παραμένει δυνατή και η φιλοξενία σε δικό σου server με Docker. Δίγλωσσο
περιβάλλον **ελληνικά/αγγλικά** (προεπιλογή ελληνικά), υποθέσεις, αποδεικτικό
υλικό με hash ακεραιότητας, audit log,
γράφημα οντοτήτων και αναφορές έτοιμες για φάκελο.

> **Σημαντικό:** Το εργαλείο χρησιμοποιεί αποκλειστικά δημόσιες πηγές. Δεν ταυτοποιεί
> κατόχους τηλεφώνων/email, δεν εμφανίζει κωδικούς ή δεδομένα διαρροών και κάθε εύρημα
> χρειάζεται επαλήθευση. Η χρήση του πρέπει να γίνεται με νόμιμη εξουσιοδότηση και
> τεκμηριωμένη νομική βάση (υπάρχει σχετικό πεδίο σε κάθε υπόθεση).

## English summary

OSINT Investigator is a local-first open-source intelligence tool for
professional investigators. It runs on each investigator's own computer
(Windows/Linux/macOS, no Docker required) and only queries public sources
over the internet: username, email, domain, IP, phone, URL, crypto wallet
(BTC/ETH), IBAN, tax ID/VAT (Greek AFM check digit + live EU VIES),
company/name, hash and image/file EXIF investigations, with cases, evidence hashing
(SHA-256 chain of custody), web evidence capture with screenshots, automatic
pivoting, cross-case search, an entity graph, an append-only audit log and
case reports (HTML/PDF/JSON/TXT + ZIP export). Findings carry an honest
status (found / probable / unknown / not found) and a confidence grade; a
source that does not answer is reported as unknown, never as "not found".
The interface is bilingual Greek/English (Greek by default); stored
evidence keeps the language it was produced in. It does not identify
phone/email/IBAN/wallet owners and shows no passwords or breach data. Use
only with lawful authorisation and a documented legal basis.

## Δίγλωσση λειτουργία (ελληνικά / αγγλικά)

- **Επιλογέας EL/EN** στο header της εφαρμογής· η επιλογή αποθηκεύεται στον
  browser (`localStorage`) και η αλλαγή γίνεται χωρίς reload.
  **Προεπιλογή: ελληνικά** — οι υπάρχοντες χρήστες δεν βλέπουν καμία αλλαγή.
- Σε EN mode μεταφράζονται όλο το περιβάλλον, τα αποτελέσματα νέων ερευνών
  (summary, ενότητες, ετικέτες, επιφυλάξεις, πηγές), τα σφάλματα, η ένδειξη
  online/offline και οι αναφορές (HTML/PDF/TXT/JSON και ZIP).
- **Αποθηκευμένο αποδεικτικό υλικό δεν ξαναγράφεται:** κάθε έρευνα
  αποθηκεύεται στη γλώσσα που παρήχθη (καταγράφεται `lang` στο αποτέλεσμα)
  και εμφανίζεται ως έχει, ακόμη κι αν αλλάξεις γλώσσα μετά. Το ίδιο ισχύει
  για τα ενσωματωμένα αποτελέσματα μέσα σε αναφορές — η μεθοδολογία της
  αναφοράς το δηλώνει ρητά.
- Οι βαθμοί βεβαιότητας αποθηκεύονται κανονικά στα ελληνικά
  (επιβεβαιωμένο/πιθανό/ανεπιβεβαίωτο)· το API δέχεται και αγγλικές τιμές
  (`confirmed`/`probable`/`unverified`) και τις αντιστοιχίζει.
- API: πεδίο `lang` (`el`/`en`) στα investigate/bulk/capture, query
  `?lang=` σε report/export.zip/connectivity, header `X-Lang` παντού.
- Κονσόλα τοπικής εκκίνησης: `python run_local.py --lang en` ή μεταβλητή
  περιβάλλοντος `OSINT_LANG=en` (προεπιλογή `el`).

## Τι νέο στη v2.10.0 (διαχείριση χρηστών + διατήρηση ερευνών)

- **Admin user management**: λίστα χρηστών με κατάσταση/τελευταία σύνδεση/
  συνεδρίες/πλήθη, δημιουργία με προσωρινό κωδικό (εμφανίζεται μία φορά,
  υποχρεωτική αλλαγή), reset κωδικού ερευνητή, ανάκληση credentials
  (απενεργοποίηση + άμεση ακύρωση συνεδριών), ανάκληση συνεδριών,
  ξεκλείδωμα, αλλαγή ρόλου με άμεση ισχύ, λήξη λογαριασμού, διαγραφή
  προφίλ με επιβεβαίωση username και επιλογή δεδομένων
  (μεταφορά/ορφανά/ρητή διαγραφή), πολιτική κωδικού, ιστορικό συνδέσεων,
  CSV χωρίς hashes. Προστασίες εαυτού/τελευταίου admin.
- **Retention**: πολιτική admin (προεπιλογή ενεργή: εκτός υπόθεσης 180
  ημέρες, κλειστή υπόθεση 730, προειδοποίηση 30+7 ημέρες, κάδος 30).
  Ανοικτές υποθέσεις/pinned/αστερισμένα/legal hold εξαιρούνται. Ειδοποίηση
  + dashboard banner πριν τη λήξη, grace πριν οποιαδήποτε διαγραφή,
  soft-delete κάδος με επαναφορά admin, οριστική διαγραφή με audit
  id/hash/ηλικία/πολιτική. Προεπισκόπηση καθαρισμού, στατιστικά χώρου,
  ορφανά αρχεία, VACUUM. Οδηγός: νέες ενότητες διαχείρισης χρηστών και
  διατήρησης EL/EN.

## Τι νέο στη v2.9.0 (Sprint 9: monitoring + ειδοποιήσεις + οδηγός χρήσης)

- **Αυτόματο monitoring:** οι έρευνες σε watch επανελέγχονται αυτόματα
  στο πρόγραμμα του διαχειριστή (ενεργό/ανενεργό, διάστημα 1/3/6/12/24
  ώρες, μέγιστο ανά κύκλο) από scheduler εντός εφαρμογής — στον server
  πάντα, τοπικά όσο η εφαρμογή είναι ανοικτή. Ο χειροκίνητος
  «Επανέλεγχος τώρα» παραμένει και χρησιμοποιεί την ίδια μηχανή.
  Σεβασμός προφίλ σάρωσης και ρυθμίσεων modules.
- **Κέντρο ειδοποιήσεων:** κουδούνι 🔔 με badge αδιάβαστων στο header,
  λίστα, σήμανση διαβασμένου/όλων, κλικ ανοίγει έρευνα/υπόθεση.
  Ειδοποίηση μόνο σε πραγματική αλλαγή πεδίων — αποτυχία πηγής
  («άγνωστο»), timestamps και εξαφάνιση πεδίου δεν ειδοποιούν· ίδιες
  αλλαγές αποδιπλασιάζονται. Παραλήπτες: admin + investigator.
- **Dashboard «Τι άλλαξε»:** τελευταίες αλλαγές watched, εκκρεμείς
  συσχετίσεις πρόσφατων υποθέσεων, πρόσφατες υποθέσεις/έρευνες.
- **Προαιρετικό SMTP email** (μόνο admin): host/θύρα/TLS/από/προς,
  κωδικός κρυπτογραφημένος όπως τα API keys (μόνο masked), δοκιμαστικό
  email. Το email περιέχει μόνο τίτλο υπόθεσης, τύπο αλλαγής και
  σύνδεσμο — ποτέ στόχους ή ευρήματα.
- **Πλήρης οδηγός χρήσης εντός εφαρμογής:** κουμπί «📖 Οδηγίες» στην
  πάνω μπάρα, καλωσόρισμα στην πρώτη σύνδεση κάθε χρήστη και μετά από
  μεγάλη αναβάθμιση («Ξεκίνα» / «Αργότερα» / «Να μην εμφανίζεται
  ξανά»), 24 ενότητες EL/EN με πίνακα περιεχομένων, αναζήτηση,
  αναδιπλούμενες ενότητες, deep-link `#guide/<ενότητα>` και
  εκτύπωση/PDF. Καλύπτει τα πάντα: όρια/νομιμότητα, βεβαιότητα, όλοι
  οι τύποι στόχων, προφίλ/modules, pivots, γράφημα/transforms,
  συσχετίσεις, monitoring, αποδεικτικά/φάκελος, foritotita/OpenCar,
  social/email→social, εξωτερικά API βήμα-βήμα (Shodan/VirusTotal/
  HIBP/urlscan/AbuseIPDB/SecurityTrails), Maltego/SpiderFoot, ρόλοι,
  mobile/PWA/τοπική λειτουργία, troubleshooting και FAQ. Δουλεύει
  offline, χωρίς εξωτερικά CDN.

## Τι νέο στη v2.8.0 (Sprint 8: modules + προφίλ σάρωσης + API keys)

- **Module registry (SpiderFoot-style):** κάθε πηγή/οικογένεια είναι module
  με τύπους στόχων, κατηγορία, passive/active, απαιτούμενο/προαιρετικό API
  key, timeout και συμμετοχή στο γρήγορο προφίλ. Κάρτα «Ρυθμίσεις πηγών»:
  ο investigator βλέπει την κατάσταση, μόνο ο admin ενεργοποιεί/
  απενεργοποιεί modules (αποθηκεύεται στη βάση, με audit). Απενεργοποιημένη
  πηγή παραλείπεται με ειλικρινές badge «απενεργοποιημένη από διαχειριστή»,
  όχι σφάλμα.
- **Προφίλ σάρωσης:** Γρήγορο (βασικά modules, μισά timeouts), Πλήρες
  (προεπιλογή, όλα) και Παθητικό μόνο (καμία απευθείας επαφή με τον στόχο:
  όχι URL fetch/capture/username probes σε πλατφόρμες· μόνο registries,
  DNS, αρχεία, third-party δεδομένα). Επιλογή σε νέα/γρήγορη έρευνα,
  bulk και deep pivot· προφίλ + modules που χρησιμοποιήθηκαν/παραλείφθηκαν
  με λόγους αποθηκεύονται στο αποτέλεσμα και στον φάκελο.
- **API keys (μόνο admin):** Shodan, VirusTotal, Have I Been Pwned,
  urlscan.io, AbuseIPDB, SecurityTrails. Αποθήκευση κρυπτογραφημένη
  (Fernet/`cryptography`, με stdlib fallback HMAC-SHA256 encrypt-then-MAC),
  μυστικό από `SETTINGS_SECRET` ή παραγόμενο `.settings_secret` στο
  DATA_DIR (0600). Το κλειδί δεν επιστρέφεται ποτέ στο frontend (μόνο
  masked `…last4`), ούτε σε logs/reports/audit (μόνο «ορίστηκε/
  διαγράφηκε»). Κουμπιά αποθήκευσης/δοκιμής/διαγραφής ανά πάροχο.
  **Backup:** κράτα μαζί βάση + `.settings_secret` (ή ίδιο
  `SETTINGS_SECRET`), αλλιώς τα αποθηκευμένα κλειδιά δεν
  αποκρυπτογραφούνται.
- **Πηγές με κλειδί:** Shodan host/domain (θύρες/υπηρεσίες/CVE/hostnames),
  VirusTotal domain/IP/URL/hash reputation, HIBP email (μόνο ονόματα/
  ημερομηνίες διαρροών, ποτέ κωδικοί), urlscan βαθύτερα (verdicts/servers),
  AbuseIPDB confidence/αναφορές, SecurityTrails υποτομείς. Χωρίς κλειδί:
  ένδειξη «απαιτείται API key (ρυθμίσεις)» — ποτέ «δεν βρέθηκε».
  429 = άγνωστο + backoff.
- **Νέες πηγές χωρίς κλειδί:** crt.sh βαθύτερα (υποτομείς, wildcards,
  εκδότες CA, παράθυρο λήξεων, πλήθος CT), passive-DNS ενδείξεις
  link-only (Robtex/HackerTarget/SecurityTrails — δεν επαληθεύτηκε δωρεάν
  API χωρίς κλειδί), ASN/BGP μέσω RIPEstat, dork packs ανά τύπο
  (Google/Bing/Yandex, EL/EN) και dark-web αναφορές μόνο μέσω δημόσιου
  ευρετηρίου Ahmia με προειδοποίηση — ποτέ πρόσβαση σε `.onion`.
- **Εκτέλεση:** πρόοδος bulk/deep με module status, ακύρωση bulk από UI
  (σταματά τα επόμενα) και ακύρωση αιτήματος deep pivot (ο server μπορεί
  να ολοκληρώσει το τρέχον pivot).

## Τι νέο στη v2.7.0 (Sprint 7: γράφημα + transforms + συσχετίσεις)

- **Interactive transforms (Maltego-style):** κλικ/παρατεταμένο πάτημα σε
  κόμβο ή οντότητα λίστας ανοίγει panel (bottom-sheet σε κινητό) με
  transforms ανά τύπο: έρευνα οντότητας μέσα στην υπόθεση, pivots/επόμενα
  βήματα, αναζήτηση σε άλλες υποθέσεις, watch, αντιγραφή, άνοιγμα ερευνών,
  χειροκίνητη σχέση. Το γράφημα ανανεώνεται ζωντανά και οι νέοι κόμβοι
  επισημαίνονται.
- **Correlation engine:** αυτόματες συσχετίσεις εντός και μεταξύ υποθέσεων
  (ίδια οντότητα, κοινό email/τηλέφωνο/username/domain/IP/wallet/πινακίδα/
  ΑΦΜ, ίδιο avatar/profile URL, ίδιο hash, οντότητες-γέφυρες). Κάθε
  συσχέτιση φέρει τύπο, οντότητες, αποδεικτικές έρευνες, εξήγηση EL/EN και
  βεβαιότητα: «επιβεβαιωμένο» μόνο για ακριβή ταύτιση κανονικοποιημένης
  τιμής/hash, «πιθανό» για username/avatar/όνομα. Ποτέ συμπέρασμα
  ταυτότητας. Panel «Συσχετίσεις» με badge και φίλτρο βεβαιότητας· το
  άνοιγμα καταγράφεται στο audit.
- **Χειροκίνητες σχέσεις:** δημιουργία/επεξεργασία/διαγραφή με τύπο
  (συνεργάζεται με/ιδιοκτήτης/συγγενής/συνδεδεμένος λογαριασμός/ίδιο
  πρόσωπο-πιθανό/άλλο), σημείωση, βεβαιότητα, δημιουργό/χρόνο και audit.
  Στο γράφημα εμφανίζονται με διακριτή διακεκομμένη γραμμή και ετικέτα.
- **Ανάλυση γραφήματος:** degree centrality, betweenness (Brandes),
  κόμβοι-γέφυρες (articulation), λίστα κεντρικών οντοτήτων, φίλτρα
  τύπου/βεβαιότητας/μόνο συνδεδεμένοι, αναζήτηση κόμβου, zoom/pan/fit και
  εξαγωγή PNG/SVG client-side, χωρίς εξωτερικά CDN.
- **Φάκελος:** νέες ενότητες συσχετίσεων, χειροκίνητων σχέσεων και
  κεντρικών οντοτήτων, με εφαρμογή redaction. Additive DB migration·
  αποθηκευμένες έρευνες αμετάβλητες.

## Τι νέο στη v2.6.1 (email → social + επαναφορά κωδικού)

- **Email → συνδεδεμένα social:** νέα ενότητα στο αποτέλεσμα email. Από το
  δημόσιο Gravatar profile JSON εξάγονται τα συνδεδεμένα accounts που ο
  κάτοχος δημοσίευσε (verified/μη επαληθευμένα με σήμανση βεβαιότητας),
  όνομα, βιογραφικό, τοποθεσία, θέση/εταιρεία και δημόσιοι σύνδεσμοι ως
  pivots. GitHub: δημόσια αναζήτηση με email, με επιβεβαίωση μόνο όταν το
  δημόσιο email του προφίλ ταυτίζεται (η αναζήτηση μόνη της δίνει false
  positives). Keybase: δεν υπάρχει email lookup· για ιδιωτικά domain
  γίνεται έλεγχος απόδειξης domain. Παραλλαγές Gmail (τελείες/+tag) και
  ενισχυμένα dorks αγγελιών/δημόσιων αναρτήσεων. Έλεγχοι εγγραφής
  Holehe-style **δεν** εκτελούνται, επίτηδες.
- **Επαναφορά κωδικού διαχειριστή:** `reset_admin.py` από shell/container
  (δες DEPLOY.md). Νέος κωδικός με getpass, ακύρωση συνεδριών, audit log.

## Τι νέο στη v2.6.0 (social sprint)

- **Username βαθύτερα:** 28 πλατφόρμες αυτόματου ελέγχου ομαδοποιημένες σε
  «επιβεβαιωμένα δημόσια προφίλ» / «πιθανά — χειροκίνητη επιβεβαίωση» /
  «άγνωστο / δεν βρέθηκε», + 18 χειροκίνητοι σύνδεσμοι (Facebook, LinkedIn,
  Snapchat, Threads, VK, OK.ru, Discord, Roblox, Strava, Untappd, Linktree,
  Beacons, OnlyFans/Fansly με ουδέτερη ετικέτα κ.λπ.). Αυτόματος έλεγχος
  μόνο όπου δημόσιο API ή επαληθευμένη απάντηση κατάστασης διακρίνει
  αξιόπιστα ύπαρξη χωρίς σύνδεση/CAPTCHA· timeout = άγνωστο.
- **Δημόσια metadata** από δημόσια API: GitHub, GitLab, Keybase, Hacker
  News, Reddit, **Bluesky, Mastodon, Chess.com, Roblox** και προεπισκόπηση
  Telegram (display name, bio, ακόλουθοι, ημερομηνία, σύνδεσμοι bio → pivots).
- **Παραλλαγές username** ως επόμενα βήματα με ένα κλικ.
- **Νέος τύπος: πρόσωπο (social)** — ονοματεπώνυμο με προαιρετικά
  «| Πόλη | Επάγγελμα | ηλικία», transliteration ελληνικά↔λατινικά με
  εκδοχές (Παπαδόπουλος → Papadopoulos/Papadopulos…), υποψήφια usernames
  ως pivots, έτοιμες αναζητήσεις ανά πλατφόρμα EL+EN, dorks, Διαύγεια
  ζωντανά, προειδοποίηση ομωνύμων. Εταιρικές επωνυμίες (ΑΕ/ΙΚΕ/LTD…)
  ανιχνεύονται ως εταιρεία.
- **Email/τηλέφωνο social ενδείξεις:** local-part ως username pivot,
  link-in-bio/social dorks, Signal σύνδεσμος, αγγελίες/δημόσιες αναρτήσεις.
- Μόνο δημόσια δεδομένα· καμία παράκαμψη προστασίας, κανένα breach data,
  καμία αναγνώριση προσώπου. Ίδιο username/όνομα ≠ ίδιο πρόσωπο.

## Τι νέο στη v2.5.0 (γρήγορη αναζήτηση + πινακίδα οχήματος)

- **⚡ Γρήγορη αναζήτηση** δίπλα στη «Νέα έρευνα» (segmented toggle +
  κουμπί στην κάτω μπάρα κινητού): επικόλλησε οτιδήποτε, δες αποτέλεσμα
  αμέσως, **χωρίς άνοιγμα υπόθεσης και χωρίς αποθήκευση στο ιστορικό**
  (εφήμερο). Pivots μένουν εφήμερα· στο audit καταγράφεται μόνο ο τύπος
  στόχου, ποτέ η τιμή/αποτέλεσμα. Με «Αποθήκευση σε υπόθεση» (υπάρχουσα
  ή γρήγορη δημιουργία) η έρευνα ξανατρέχει server-side και αποθηκεύεται
  κανονικά με SHA-256· υπάρχει και αντιγραφή σύνοψης.
- **Νέος τύπος: πινακίδα οχήματος** με επιλογέα χώρας και αυτόματη
  ανίχνευση (ελληνική XXX-0000 με ελληνικά/λατινικά γράμματα, GB, ES, NL).
  Ελλάδα: μορφή + ένδειξη περιοχής έκδοσης από πρόθεμα (με επιφύλαξη) και
  **ροή OpenCar gov.gr όπως foritotita** — δεν καλείται αυτόματα (δεν
  επαληθεύτηκε δημόσιο API χωρίς ταυτοποίηση· το API είναι για
  επιχειρήσεις): αντιγραφή πινακίδας, άνοιγμα OpenCar, δομημένη χειροκίνητη
  καταγραφή (κατάσταση, ασφάλιση+ημερομηνίες, κατασκευαστής/τύπος/χρώμα,
  VIN, πρώτη ταξινόμηση, ΚΤΕΟ+χιλιόμετρα) με audit.
- **Ολλανδία ζωντανά** μέσω RDW open data (δημόσιο API χωρίς κλειδί).
  Άλλες χώρες (GB DVLA/MOT, IT, PL, FR HistoVec, ES DGT, SE/DK/FI/NO,
  CY/BG/RO/AL/TR κ.λπ.): επίσημοι σύνδεσμοι/ροές με ειλικρινή σημείωση
  όπου απαιτείται κλειδί/ταυτοποίηση ή δεν υπάρχει δημόσια πηγή (DE, MK).
- **VIN** ως pivot/τύπος (έλεγχος ψηφίου ISO 3779 + NHTSA vPIC δημόσιο API).
  Ποτέ ιδιοκτήτης/ΑΦΜ κατόχου. Ένταξη σε υποθέσεις/γράφημα/χρονολόγιο/
  φάκελο/ανωνυμοποίηση (μάσκα πινακίδας+VIN)/bulk/duplicate/watch/checklist.

## Τι νέο στη v2.4.2 (mobile-first)

- **Σχεδιασμένο για κινητό** (οι περισσότεροι ερευνητές δουλεύουν από
  τηλέφωνο): μία στήλη με τη «Νέα έρευνα» πρώτη, καμία οριζόντια κύλιση
  σελίδας σε 360/390/430px, **κάτω μπάρα πλοήγησης** (Νέα · Υποθέσεις ·
  Πρόσφατα · Αναζήτηση · Εξαγωγή) με ενεργή ένδειξη και safe-area.
- Touch targets ≥44px παντού, πεδία 16px (χωρίς auto-zoom iOS), στοιβαγμένα
  selects και κουμπιά πλήρους πλάτους σε στενές οθόνες, συμπαγές header.
- Η αναφορά έρευνας σε κινητό γίνεται **κάρτες ετικέτα/τιμή** αντί για
  πίνακες με οριζόντιο scroll· το ίδιο το audit log. Μεγάλα tap targets σε
  pivots/επόμενα βήματα/αστέρια, sticky tabs, γράφημα οντοτήτων ως
  **λίστα οντοτήτων** προεπιλογή σε κινητό (το γράφημα παραμένει με ένα tap).
- **PWA ελαφρύ:** manifest + εικονίδια + theme-color, ώστε «Προσθήκη στην
  αρχική οθόνη» να δουλεύει σε Android/iOS. **Χωρίς service worker** επίτηδες:
  τίποτα από API/αυθεντικοποίηση/δεδομένα υποθέσεων δεν cache-άρεται.
- Desktop εμπειρία v2.4.1 ανέπαφη· καμία αλλαγή λειτουργιών ή δεδομένων.

## Τι νέο στη v2.4.1 (UI polish)

- Καθαρή οπτική ιεραρχία: η «Νέα έρευνα» είναι η πρωταγωνίστρια κάρτα με
  μεγάλη κεντρική μπάρα, τα παραδείγματα έγιναν διακριτικά chips, τα
  «Πρόσφατα & αγαπημένα» συμπαγή (χωρίς τεράστιο άδειο πάνελ), η αναζήτηση
  σε όλες τις υποθέσεις δεν κόβεται πλέον και τα κουμπιά εξαγωγής μπήκαν σε
  τακτοποιημένο πλέγμα. Sticky header, pill tabs, καθαρότερη αναφορά
  έρευνας, συνεπείς οθόνες σύνδεσης/ρύθμισης και mobile διάταξη με τη νέα
  έρευνα πρώτη. Καμία αλλαγή λειτουργιών ή δεδομένων.

## Τι νέο στη v2.4.0 (ισοτιμία με το Space, Sprint 4+5+6 + ΑΦΜ/VAT)

- **Εμπειρία ερευνητή:** μία κεντρική μπάρα «επικόλλησε οτιδήποτε» με ζωντανή
  ανίχνευση τύπου, επιλογή/γρήγορη δημιουργία υπόθεσης, πρόσφατα + αγαπημένα
  (pin), καθοδηγούμενα «επόμενα βήματα» με σήμανση ήδη-ερευνημένο, ανίχνευση
  διπλοεγγραφής (άνοιγμα υπάρχουσας ή ξανά), ανάθεση/μετακίνηση έρευνας σε
  υπόθεση, φίλτρα ιστορικού (κείμενο/τύπος/βεβαιότητα/pin/watch/χωρίς
  υπόθεση), συντομεύσεις `/` `?` `Esc`, sticky κεφαλίδα αναφοράς, loading
  skeletons, mobile polish, αντιγραφή σύνοψης ερευνητή.
- **Βάθος πηγών:** νέοι τύποι **ΑΦΜ/VAT** (ψηφίο ελέγχου ΑΦΜ, ζωντανός έλεγχος
  VIES Ευρωπαϊκής Επιτροπής με ειλικρινές «άγνωστο» σε timeout/μη διαθεσιμότητα,
  Διαύγεια ζωντανά, links ΑΑΔΕ/ΓΕΜΗ· εκτός ΕΕ GB/CH UID/NO/EIN μόνο
  μορφή+links), **εταιρεία/όνομα** (Διαύγεια ζωντανά, ΓΕΜΗ link-only),
  **hash** (MD5/SHA-1/SHA-256/SHA-512 + ταύτιση σε αποθηκευμένο υλικό),
  **αρχείο** αποδεικτικού (hashes, reverse-image links). Βαθύτερες πηγές:
  TLS/security headers/robots/takeover hints (domain), Tor/VPN/hosting flags
  (IP), SSRF-guarded ζωντανή λήψη URL με redirect chain/τίτλο, συναλλαγές +
  αντισυμβαλλόμενοι wallet, MX provider + ηλικία domain (email), δημόσια API
  προφίλ username (GitLab/Keybase/Hacker News/Reddit). Bulk με πρόοδο +
  dedupe, **deep pivot** με επιβεβαίωση πλήθους, **watch** με χειροκίνητο
  re-check/diff, source badges ανά πηγή.
- **Τηλέφωνο/foritotita.gr:** το πρόθεμα δηλώνεται «αρχική εκχώρηση (ένδειξη)»·
  για ελληνικούς αριθμούς σύσταση ερευνητή, αντιγραφή 10ψήφιου και link στην
  επίσημη εφαρμογή ΕΕΤΤ/ΕΒΔΑΦ. **Δεν καλείται αυτόματα** (CAPTCHA) — το
  αποτέλεσμα καταγράφεται χειροκίνητα με audit.
- **Φάκελος υπόθεσης:** print-ready HTML dossier (εξώφυλλο με στοιχεία
  ερευνητή, περιεχόμενα, εκτελεστική σύνοψη, βασικά ευρήματα με αστέρια +
  βεβαιότητα, οντότητες, χρονολόγιο, παραρτήματα, απογραφή αποδεικτικού,
  χειροκίνητοι έλεγχοι, παρακολούθηση, ακεραιότητα, checklist πληρότητας,
  audit, μεθοδολογία, δήλωση/υπογραφή), έλεγχος ακεραιότητας SHA-256, ZIP με
  manifest, **ανωνυμοποιημένη εξαγωγή** με υδατογράφημα (μάσκα
  τηλέφωνο/email/IBAN/wallet/ΑΦΜ-VAT· το ανωνυμοποιημένο ZIP δεν περιέχει
  μη-ανωνυμοποιημένες αναφορές/αποδεικτικά).
- **Deployment για δοκιμή από τρίτους:** `render.yaml` Blueprint (Docker,
  health check, persistent disk), διορθωμένο `docker-compose.yml` (volume,
  restart, localhost binding πίσω από HTTPS reverse proxy), Dockerfile
  healthcheck που σέβεται `$PORT`, καμία προεπιλεγμένη κωδικοποίηση
  credentials, οδηγός **[DEPLOY.md](DEPLOY.md)**.

Όλα δίγλωσσα EL/EN· αποθηκευμένες έρευνες μένουν στη γλώσσα παραγωγής τους.
Η αναβάθμιση DB είναι additive (νέες στήλες/πίνακες, χωρίς απώλεια δεδομένων).

## Λειτουργίες

**Έρευνες (αυτόματη ανίχνευση τύπου ή χειροκίνητη επιλογή):**
- **Username** — έλεγχος σε 27 πλατφόρμες με ειλικρινείς καταστάσεις
  βρέθηκε / πιθανό / άγνωστο / δεν βρέθηκε (περιλαμβάνει Codeberg, Tumblr,
  WordPress.com, επαληθευμένες ζωντανά). Όταν βρεθεί GitHub, δημόσια στοιχεία
  προφίλ από το GitHub API. Facebook/LinkedIn/Snapchat και
  Bitbucket/npm/PyPI/Behance μόνο ως χειροκίνητοι σύνδεσμοι, δηλωμένοι ως τέτοιοι
  (απαιτούν σύνδεση ή μπλοκάρουν τον αυτόματο έλεγχο).
- **Email** — MX/SPF/DMARC, ένδειξη disposable/δωρεάν παρόχου, Gravatar
  (avatar + εμφανιζόμενο όνομα/URL προφίλ), επιπλέον dork links, pivot στο domain.
- **Domain** — DNS (A/AAAA/MX/NS/TXT/CNAME/CAA και DS/DNSKEY για DNSSEC),
  RDAP/WHOIS, υποτομείς από certificate transparency (crt.sh), σύνοψη
  Wayback Machine (πρώτη/τελευταία καταγραφή, πλήθος) και urlscan.io.
- **IP** — γεωεντοπισμός, ASN/ISP (ipwho.is), reverse DNS, αναγνώριση ιδιωτικών IP,
  **Shodan InternetDB** (δωρεάν, χωρίς key: ανοικτές θύρες/tags/hostnames/CVEs)
  και **RIPEstat** (πρόθεμα δικτύου, ASN, επαφή abuse, αρμόδιο RIR).
- **URL** — ανάλυση δομής (host/domain ή IP ως οντότητες, path, query keys),
  Wayback Machine και urlscan.io σύνοψη. Η έρευνα **δεν επισκέπτεται** τη σελίδα·
  για διατήρηση περιεχομένου προτείνεται η καταγραφή web αποδεικτικού ως επόμενο βήμα.
- **Wallet** — BTC (legacy/SegWit/Taproot με έλεγχο checksum) και ETH (0x):
  δημόσια on-chain στοιχεία χωρίς key (mempool.space/Blockstream για BTC,
  Blockscout για ETH: υπόλοιπο, πλήθος συναλλαγών), links σε explorers.
  Διεύθυνση ≠ ταυτότητα προσώπου.
- **IBAN** — τοπική επικύρωση mod-97 (ISO 13616), χώρα, μορφοποίηση και για
  ελληνικά IBAN κωδικός τράπεζας (Εθνική/Alpha/Piraeus/Eurobank/CrediaBank/
  Optima/ΤτΕ) + κατάστημα. Καμία δήλωση κατόχου, κανένας δικτυακός έλεγχος.
- **Τηλέφωνο** — ανάλυση με τη βιβλιοθήκη `phonenumbers` (E.164/εθνική/διεθνής μορφή,
  χώρα, κινητό/σταθερό), ελληνικό πρόθεμα παρόχου με επιφύλαξη φορητότητας, περιοχή
  σταθερού, σύνδεσμοι δημόσιας αναζήτησης και WhatsApp/Telegram/Viber/11888.
- **Εικόνα** — μεταδεδομένα EXIF/GPS, hash αρχείου, διαστάσεις.
- **Μαζική εισαγωγή** — έως 50 στόχοι από λίστα/CSV, διαδοχική εκτέλεση με σύνοψη.
- **Καταγραφή web αποδεικτικού υλικού** — δίνεις URL και η εφαρμογή διατηρεί
  HTML, ορατό κείμενο και screenshot (Playwright/Chromium) της σελίδας όπως
  εμφανίστηκε, με τελικό URL μετά από redirects, headers, χρόνο UTC και
  SHA-256 για κάθε αρχείο + manifest hash. Επαλήθευση hashes με ένα κλικ,
  λήψη αρχείων, και **εξαγωγή ολόκληρης της υπόθεσης σε ZIP** με manifest.
  Αν το screenshot αποτύχει (π.χ. δεν υπάρχει browser), η καταγραφή ολοκληρώνεται
  κανονικά και δηλώνεται ειλικρινά «screenshot μη διαθέσιμο» — ποτέ δεν
  αποθηκεύεται σελίδα σφάλματος του browser ως αποδεικτικό.
- **Αυτόματο pivoting** — από κάθε έρευνα και καταγραφή εξάγονται υποψήφιες
  οντότητες (email, τηλέφωνα, domains, IP, URL, usernames από profile links).
  Με ένα κλικ τρέχεις έρευνα πάνω τους στην ίδια υπόθεση και συνδέονται στο
  γράφημα· ό,τι απορρίψεις δεν ξαναπροτείνεται.
- **Αναζήτηση σε όλες τις υποθέσεις** — στόχοι, οντότητες/pivots, τίτλοι
  υποθέσεων, σημειώσεις και καταγραφές web, ομαδοποιημένα ανά υπόθεση.
  Όταν ένας στόχος έχει ξαναερευνηθεί, εμφανίζεται ειδοποίηση
  «έχει ξαναεμφανιστεί» με υπόθεση και ημερομηνία.
- Ελληνικές δημόσιες πηγές ως έτοιμοι σύνδεσμοι: ΓΕΜΗ, Διαύγεια, 11888, μητρώο .gr.
- Προαιρετικές ενσωματώσεις με δικά σου API keys: Shodan API (IP — ξεχωριστό από
  το δωρεάν InternetDB), VirusTotal (domain), Have I Been Pwned (email — μόνο
  ονόματα/ημερομηνίες παραβιάσεων). Χωρίς keys απλώς δεν εμφανίζονται.
- **Έλεγχος συνδεσιμότητας**: badge online/offline στην κορυφή με επανέλεγχο.
  Οι έρευνες/πηγές απαιτούν διαδίκτυο· υποθέσεις, σημειώσεις, αναφορές και
  αποθηκευμένο υλικό παραμένουν διαθέσιμα τοπικά. Όταν μια πηγή δεν απαντά,
  το αποτέλεσμα δηλώνεται «άγνωστο — η πηγή δεν απάντησε», ποτέ «δεν βρέθηκε».

**Διαχείριση υποθέσεων & τεκμηρίωση:**
- Υποθέσεις με αριθμό αναφοράς, κατάσταση, νομική βάση/εξουσιοδότηση, σημειώσεις.
- Κάθε έρευνα αποθηκεύεται ως **αποδεικτικό υλικό** με χρόνο UTC, πηγές, πλήρες
  αποτέλεσμα και **SHA-256 hash**· κουμπί επαλήθευσης ξαναϋπολογίζει το hash
  (chain of custody). Οι έρευνες δεν διαγράφονται/επεξεργάζονται από το API.
- **Βαθμός βεβαιότητας** ανά εύρημα: επιβεβαιωμένο / πιθανό / ανεπιβεβαίωτο.
- **Audit log** append-only (ποιος, τι, πότε) — χωρίς δυνατότητα επεξεργασίας/διαγραφής.
- **Γράφημα οντοτήτων** ανά υπόθεση (τηλέφωνο/email/username/domain/IP/URL/wallet/IBAN) με
  χειροκίνητες συνδέσεις, και **χρονολόγιο** γεγονότων.
- **Αναφορά υπόθεσης** σε HTML (εκτυπώσιμη), **PDF** (ελληνικά με ενσωματωμένη
  γραμματοσειρά DejaVu), JSON και TXT — με μεθοδολογία, ευρήματα, πηγές, hashes,
  ενότητα αποδεικτικού υλικού web (με screenshot στο PDF/HTML) και σύνοψη audit.
- **Εξαγωγή ZIP υπόθεσης** — αναφορές σε όλες τις μορφές, φάκελοι αποδεικτικών
  web (`page.html`, `screenshot.png`, `text.txt`, `metadata.json`) και
  `manifest.json` με SHA-256 για κάθε αρχείο, για παράδοση φακέλου.

**Ασφάλεια:**
- Λογαριασμοί χρηστών με ρόλους `admin` / `investigator` / `viewer` (μόνο ανάγνωση),
  κωδικοί με PBKDF2-HMAC-SHA256, session cookie HttpOnly/SameSite.
- Rate limiting, όρια εισόδου/upload, security headers.
- **Προστασία SSRF στην καταγραφή web**: μόνο http/https, χωρίς διαπιστευτήρια
  στο URL, μπλοκάρισμα localhost/.local/.internal και ιδιωτικών/δεσμευμένων IP
  (συμπεριλαμβανομένων cloud metadata 169.254.169.254), έλεγχος DNS πριν από
  κάθε αίτημα και σε κάθε redirect hop, όρια χρόνου/μεγέθους/redirects, και
  αντίστοιχο φιλτράρισμα subresource αιτημάτων του browser screenshot.
  Οι μεταβλητές proxy του περιβάλλοντος αγνοούνται σκόπιμα ώστε να μην
  παρακάμπτουν τους ελέγχους· αν ο server σου βγαίνει μόνο μέσω egress proxy,
  όρισε ρητά `CAPTURE_PROXY_URL` (τότε ο proxy επιλύει hostnames και πρέπει
  ο ίδιος να μπλοκάρει ιδιωτικές διευθύνσεις). Παραμένει ένα μικρό παράθυρο
  DNS-rebinding μεταξύ ελέγχου και σύνδεσης — για εχθρικούς στόχους τρέξε την
  εφαρμογή σε δίκτυο με egress filtering.

## Τοπική εγκατάσταση σε υπολογιστή ερευνητή

Η εφαρμογή τρέχει τοπικά και ακούει **μόνο στο 127.0.0.1** — δεν εκτίθεται στο
δίκτυο. **Προϋπόθεση για τις έρευνες είναι η σύνδεση στο διαδίκτυο** (οι πηγές
είναι δημόσιες υπηρεσίες στο internet). Χωρίς σύνδεση, οι υποθέσεις, οι
σημειώσεις, οι αναφορές και το αποθηκευμένο αποδεικτικό υλικό παραμένουν
διαθέσιμα τοπικά· το badge στην κορυφή δείχνει online/offline.

**Πού μένουν τα δεδομένα** (εκτός φακέλου εγκατάστασης, ώστε να επιβιώνουν
αναβαθμίσεων):

| Σύστημα | Φάκελος δεδομένων |
|---|---|
| Windows | `%LOCALAPPDATA%\OSINT Investigator` |
| macOS | `~/Library/Application Support/OSINT Investigator` |
| Linux | `~/.local/share/osint-investigator` (ή `$XDG_DATA_HOME/osint-investigator`) |

**Backup = αντίγραφο του φακέλου δεδομένων** (βάση SQLite, uploads, evidence).
Κράτα αντίγραφα σε ασφαλές/κρυπτογραφημένο μέσο, σύμφωνα με την πολιτική της
υπηρεσίας σου. Με ρητό `DATA_DIR` μπορείς να ορίσεις άλλο φάκελο.

**Σύνδεση χρήστη:** στην πρώτη εκκίνηση η εφαρμογή ζητά δημιουργία διαχειριστή
και μετά απαιτεί login σε κάθε χρήση. Αυτό είναι σκόπιμο και τοπικά — σε
κοινόχρηστο υπολογιστή υπηρεσίας, κάθε ερευνητής πρέπει να έχει δικό του
λογαριασμό (ρόλοι admin/investigator/viewer) ώστε το audit log να δείχνει ποιος
έκανε τι.

### Τρόπος 1: εκτελέσιμο (χωρίς Python)

Από τα GitHub Actions artifacts (`build-local.yml`) ή από release με tag `v*`:
κατέβασε το `OSINT-Investigator.exe` (Windows) ή `OSINT-Investigator` (Linux)
και τρέξ' το. Ανοίγει ο browser στη διεύθυνση που τυπώνει η κονσόλα
(`http://127.0.0.1:3000` ή επόμενη ελεύθερη θύρα).

> **SmartScreen:** το `.exe` **δεν είναι υπογεγραμμένο** (δεν υπάρχει ακόμη
> πιστοποιητικό code signing), οπότε τα Windows εμφανίζουν προειδοποίηση
> «Windows protected your PC». Μέχρι να υπάρξει υπογραφή, επαλήθευσε ότι το
> αρχείο προέρχεται από το επίσημο repo/artifact πριν πατήσεις
> «More info → Run anyway». Το ίδιο ισχύει για τυχόν Gatekeeper προειδοποίηση
> σε macOS build.

### Τρόπος 2: launcher scripts (με Python 3.11+)

Διπλό κλικ / εκτέλεση, χωρίς Docker και χωρίς κατέβασμα Chromium:

- **Windows:** `start-windows.bat`
- **Linux:** `./start-linux.sh` (αν κατέβασες τον κώδικα από GitHub και δεν είναι εκτελέσιμο: `chmod +x start-linux.sh` μία φορά, ή τρέξ' το με `bash start-linux.sh`)
- **macOS:** διπλό κλικ στο `start-macos.command` (αν δεν ανοίγει: `chmod +x start-macos.command` μία φορά από Terminal)

Τα scripts δημιουργούν `venv` μία φορά, εγκαθιστούν μόνο τα core requirements
(`requirements.txt`) και τρέχουν `run_local.py`. Ισοδύναμα χειροκίνητα:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt   # Windows: .venv\Scripts\python
.venv/bin/python run_local.py                          # ανοίγει browser στο 127.0.0.1
```

**Screenshots καταγραφής τοπικά:** προαιρετικά εγκατάστησε το Playwright
(`pip install -r requirements-capture.txt`). Τότε χρησιμοποιείται αυτόματα ο
**εγκατεστημένος Chrome/Edge/Chromium** του υπολογιστή — δεν χρειάζεται
κατέβασμα browser. Αν δεν υπάρχει ούτε αυτό, οι καταγραφές ολοκληρώνονται
κανονικά με ειλικρινή ένδειξη «screenshot μη διαθέσιμο».

## Γρήγορη εκκίνηση (server)

### Με Docker (για server/ομάδα)

```bash
# 1. cp .env.example .env και συμπλήρωσε ADMIN_USER/ADMIN_PASS (ή setup screen)
docker compose up -d --build
# 2. Άνοιξε http://localhost:3000 και συνδέσου με τον admin
```

Τα δεδομένα (βάση SQLite, ανεβασμένες εικόνες, αποδεικτικά web) μένουν στο
named volume `osint-data`. Η εικόνα Docker περιλαμβάνει Chromium για τα
screenshots καταγραφής, οπότε είναι μεγαλύτερη (~400 MB επιπλέον).

### Χωρίς Docker σε server (Python 3.11+)

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements-capture.txt   # core + Playwright για screenshots
cp .env.example .env        # συμπλήρωσε ADMIN_USER / ADMIN_PASS
export $(grep -v '^#' .env | xargs)
python -m app.main          # http://localhost:3000 (HOST/PORT από env)
```

Αν δεν ορίσεις `ADMIN_USER`/`ADMIN_PASS` και δεν υπάρχουν χρήστες, η πρώτη επίσκεψη
σου ζητά να δημιουργήσεις τον αρχικό διαχειριστή.

Για screenshots σε server χωρίς εγκατεστημένο Chrome/Chromium:

```bash
playwright install --with-deps chromium   # μία φορά (θέλει sudo για deps)
```

Εναλλακτικά όρισε `CHROMIUM_EXECUTABLE_PATH` σε υπάρχον Chromium/Chrome/Edge —
αυτό δοκιμάζεται πρώτο, πριν το bundled Chromium του Playwright.

## Ρυθμίσεις (μεταβλητές περιβάλλοντος)

| Μεταβλητή | Προεπιλογή | Περιγραφή |
|---|---|---|
| `PORT` / `HOST` | `3000` / `0.0.0.0` | Θύρα/διεύθυνση για server mode (`python -m app.main`). Το `run_local.py` δένει πάντα μόνο `127.0.0.1` και βρίσκει ελεύθερη θύρα από την `--port` |
| `DATA_DIR` | `data` (server) / φάκελος χρήστη (τοπικά) | Φάκελος βάσης SQLite, uploads και evidence. Τοπικά προεπιλέγεται ο φάκελος χρήστη του πίνακα παραπάνω |
| `AUTH_ENABLED` | `true` | `false` = ανοικτή λειτουργία χωρίς σύνδεση (μόνο τοπικά!) |
| `ADMIN_USER` / `ADMIN_PASS` | — | Αρχικός διαχειριστής (μόνο αν δεν υπάρχουν χρήστες) |
| `COOKIE_SECURE` | `false` | `true` πίσω από HTTPS reverse proxy |
| `RATE_LIMIT_PER_MINUTE` | `30` | Όριο ερευνών ανά λεπτό ανά χρήστη/IP |
| `SHODAN_API_KEY` | — | Προαιρετική ενσωμάτωση Shodan |
| `VIRUSTOTAL_API_KEY` | — | Προαιρετική ενσωμάτωση VirusTotal |
| `HIBP_API_KEY` | — | Προαιρετική ενσωμάτωση Have I Been Pwned |
| `CAPTURE_MAX_BYTES` | `5242880` | Όριο μεγέθους HTML καταγραφής |
| `CAPTURE_MAX_SCREENSHOT_BYTES` | `10485760` | Όριο μεγέθους screenshot |
| `CAPTURE_TIMEOUT_SECONDS` | `30` | Timeout καταγραφής web |
| `OSINT_PROXY_URL` | — | Egress proxy για πηγές έρευνας/συνδεσιμότητα (αλλιώς τιμώνται τα `HTTPS_PROXY`/`HTTP_PROXY` του συστήματος· χρήσιμο σε δίκτυο υπηρεσίας) |
| `CAPTURE_PROXY_URL` | — | Egress proxy μόνο για καταγραφές (βλ. SSRF σημείωση) |
| `CHROMIUM_EXECUTABLE_PATH` | — | Δικό σου Chrome/Edge/Chromium για screenshots (προηγείται του αυτόματου εντοπισμού και του bundled Chromium) |
| `CAPTURE_NO_SANDBOX` | `false` | `true` μόνο αν το Chromium δεν ξεκινά με sandbox |

## Δημοσίευση πίσω από reverse proxy (HTTPS)

Μην εκθέτεις την εφαρμογή απευθείας στο internet χωρίς HTTPS και αυθεντικοποίηση.
Παράδειγμα με Caddy (αυτόματο Let's Encrypt):

```
osint.example.gr {
    reverse_proxy 127.0.0.1:3000
}
```

Με nginx χρειάζεσαι αντίστοιχο `proxy_pass http://127.0.0.1:3000;` και πιστοποιητικό.
Όρισε `COOKIE_SECURE=true` όταν τρέχεις πίσω από HTTPS.

## Ανέβασμα σε GitHub

Το GitHub φιλοξενεί τον κώδικα· η εκτέλεση γίνεται στον server σου (το GitHub Pages
είναι μόνο για static σελίδες και δεν μπορεί να τρέξει αυτή την εφαρμογή).

```bash
git init
git add .
git commit -m "OSINT Investigator v2 (Python)"
git branch -M main
git remote add origin https://github.com/<username>/osint-investigator.git
git push -u origin main
```

Το `.gitignore` εξαιρεί ήδη `data/`, `.env` και `venv/` — **μην ανεβάσεις ποτέ**
πραγματικά δεδομένα υποθέσεων ή API keys σε δημόσιο repo. Για εργαλείο ερευνών
προτίμησε **private** repository.

## API (σύνοψη)

Όλα τα endpoints δέχονται γλώσσα `lang=el|en` (body/query) ή header
`X-Lang`· προεπιλογή `el`. Οι έρευνες επιστρέφουν `result.lang`.

| Μέθοδος | Διαδρομή | Περιγραφή |
|---|---|---|
| GET | `/api/health`, `/api/me` | Κατάσταση, τρέχων χρήστης |
| GET | `/api/connectivity` | Online/offline πηγών (σταθερά δημόσια endpoints, cache ~15s· `?force=true` με login) |
| POST | `/api/auth/setup`, `/api/auth/login`, `/api/auth/logout` | Αυθεντικοποίηση |
| GET/POST | `/api/users` | Χρήστες (μόνο admin) |
| GET/POST | `/api/cases`, GET/PUT `/api/cases/{id}` | Υποθέσεις |
| POST | `/api/cases/{id}/notes` | Σημείωση |
| POST | `/api/investigate` | Νέα έρευνα `{target, type?, case_id?, confidence?}` — τύποι: username/email/domain/ip/phone/url/wallet/iban |
| GET | `/api/investigations`, `/api/investigations/{id}` | Έρευνες |
| PUT | `/api/investigations/{id}/confidence` | Βαθμός βεβαιότητας |
| POST | `/api/investigations/{id}/verify` | Επαλήθευση SHA-256 |
| GET | `/api/cases/{id}/graph`, POST `/api/cases/{id}/links` | Γράφημα οντοτήτων |
| GET | `/api/cases/{id}/timeline` | Χρονολόγιο |
| GET | `/api/audit` | Audit log (προαιρετικά `?case_id=`) |
| GET | `/api/cases/{id}/report?format=html\|pdf\|json\|txt` | Αναφορά |
| POST | `/api/image` | Ανάλυση εικόνας EXIF (multipart) |
| POST | `/api/bulk` | Μαζική εισαγωγή στόχων |
| POST | `/api/capture`, `/api/cases/{id}/capture` | Καταγραφή web αποδεικτικού `{url, case_id?, note?}` |
| GET | `/api/evidence`, `/api/evidence/{id}` | Καταγραφές web |
| GET | `/api/evidence/{id}/files/{page.html\|screenshot.png\|text.txt\|metadata.json}` | Λήψη αρχείου αποδεικτικού |
| POST | `/api/evidence/{id}/verify` | Επαλήθευση hashes αποδεικτικού |
| GET | `/api/pivots` | Προτάσεις pivot (`?case_id=&status=`) |
| POST | `/api/pivots/{id}/investigate`, `/api/pivots/{id}/dismiss` | Εκτέλεση / απόρριψη pivot |
| GET | `/api/search?q=` | Αναζήτηση σε όλες τις υποθέσεις |
| GET | `/api/cases/{id}/export.zip` | Εξαγωγή ZIP υπόθεσης με manifest |

## Δομή project

```
run_local.py    Τοπική εκκίνηση (127.0.0.1, ελεύθερη θύρα, φάκελος χρήστη, browser)
start-windows.bat / start-linux.sh / start-macos.command   Launchers για ερευνητή
osint-investigator.spec   PyInstaller build τοπικού εκτελέσιμου
.github/workflows/build-local.yml   CI: Windows .exe + Linux binary artifacts
app/
  main.py       FastAPI εφαρμογή, routes, auth enforcement, rate limiting
  paths.py      Τοπικοί φάκελοι δεδομένων, resources (και frozen/PyInstaller), θύρες
  connectivity.py Έλεγχος σύνδεσης στο διαδίκτυο (σταθερά δημόσια endpoints)
  db.py         SQLite σχήμα, audit, canonical SHA-256
  auth.py       Χρήστες, PBKDF2, sessions, bootstrap admin
  lookups.py    Έρευνες username/email/domain/IP/τηλέφωνο/URL/wallet/IBAN
  capture.py    Καταγραφή web αποδεικτικού (SSRF προστασία, system Chrome/Edge ή Playwright screenshot)
  entities.py   Εξαγωγή/κανονικοποίηση οντοτήτων για pivoting & αναζήτηση
  reports.py    Αναφορές HTML/PDF/JSON/TXT
static/         Ελληνικό UI (HTML/CSS/JS, χωρίς build step, χωρίς CDN)
assets/fonts/   DejaVu Sans για ελληνικά στα PDF (+ LICENSE.txt)
tests/          Unit tests (unittest): νέοι τύποι, parsers, τοπική λειτουργία, API
data/           Βάση SQLite, uploads και evidence/<id>/ καταγραφές web (εκτός git, server mode)
Dockerfile, docker-compose.yml, requirements.txt (core),
requirements-capture.txt (core + Playwright), .env.example
```

Εκτέλεση tests: `python -m unittest discover -s tests -v`

## Περιορισμοί & roadmap

- Πλατφόρμες όπως Instagram/X/TikTok μπλοκάρουν bots ή απαντούν 200 παντού —
  γι' αυτό «πιθανό/άγνωστο» αντί για βεβαιότητα. Bitbucket/npm/PyPI/Behance
  επαληθεύτηκαν ότι δεν ξεχωρίζουν αξιόπιστα υπάρχον/ανύπαρκτο προφίλ σε
  αυτόματο έλεγχο, γι' αυτό δίνονται μόνο ως χειροκίνητοι σύνδεσμοι.
- Το τοπικό εκτελέσιμο δεν είναι υπογεγραμμένο (SmartScreen/Gatekeeper
  προειδοποίηση) μέχρι να υπάρξει πιστοποιητικό code signing. Το screenshot
  με system Chrome/Edge χρειάζεται επαλήθευση σε πραγματικό Windows/macOS
  υπολογιστή ερευνητή· χωρίς browser η καταγραφή δηλώνει «screenshot μη διαθέσιμο».
- Το crt.sh και το RDAP ορισμένων TLD (π.χ. .org) είναι ασταθή· η εφαρμογή το
  δηλώνει και δίνει συνδέσμους χειροκίνητης επαλήθευσης.
- Γεωεντοπισμός IP κατά προσέγγιση· πάροχος τηλεφώνου μόνο αρχική εκχώρηση
  λόγω φορητότητας.
- Οι καταγραφές web αφορούν HTML/κείμενο· URL που επιστρέφουν PDF/εικόνα/άλλο
  binary περιεχόμενο απορρίπτονται με σαφές μήνυμα. Σελίδες που μπλοκάρουν bots
  καταγράφονται όπως απάντησαν (π.χ. σελίδα 403) με το πραγματικό status.
- Η εξαγωγή ZIP χτίζεται στη μνήμη· σε υποθέσεις με πολύ μεγάλα αποδεικτικά
  προτίμησε λήψη ανά αρχείο.
- Roadmap: TOTP 2FA, PostgreSQL για πολλές ταυτόχρονες ομάδες, προγραμματισμένη
  παρακολούθηση αλλαγών (alerts), εξαγωγή γραφήματος, περισσότερες ελληνικές πηγές.

## Νόμιμη χρήση

Χρησιμοποίησέ το μόνο με εξουσιοδότηση και για νόμιμους σκοπούς, τηρώντας GDPR και
την ισχύουσα νομοθεσία περί προστασίας δεδομένων (για αρχές επιβολής του νόμου,
ν. 4624/2019). Κατέγραψε τη νομική βάση σε κάθε υπόθεση και περιόρισε την πρόσβαση
με ρόλους. Τα ευρήματα OSINT είναι ενδείξεις που χρειάζονται διασταύρωση πριν από
οποιαδήποτε επιχειρησιακή ή δικονομική χρήση.
