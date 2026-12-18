# OSINT Investigator v2 (Python)

Εργαλείο ερευνών ανοικτών πηγών (OSINT) για επαγγελματίες ερευνητές, σχεδιασμένο για
φιλοξενία στον δικό σου server. Ελληνικό περιβάλλον, υποθέσεις, αποδεικτικό υλικό με
hash ακεραιότητας, audit log, γράφημα οντοτήτων και αναφορές έτοιμες για φάκελο.

> **Σημαντικό:** Το εργαλείο χρησιμοποιεί αποκλειστικά δημόσιες πηγές. Δεν ταυτοποιεί
> κατόχους τηλεφώνων/email, δεν εμφανίζει κωδικούς ή δεδομένα διαρροών και κάθε εύρημα
> χρειάζεται επαλήθευση. Η χρήση του πρέπει να γίνεται με νόμιμη εξουσιοδότηση και
> τεκμηριωμένη νομική βάση (υπάρχει σχετικό πεδίο σε κάθε υπόθεση).

## Λειτουργίες

**Έρευνες (αυτόματη ανίχνευση τύπου ή χειροκίνητη επιλογή):**
- **Username** — έλεγχος σε 24 πλατφόρμες με ειλικρινείς καταστάσεις
  βρέθηκε / πιθανό / άγνωστο / δεν βρέθηκε.
- **Email** — MX/SPF/DMARC, ένδειξη disposable/δωρεάν παρόχου, Gravatar.
- **Domain** — DNS (A/AAAA/MX/NS/TXT/CNAME), RDAP/WHOIS, υποτομείς από
  certificate transparency (crt.sh).
- **IP** — γεωεντοπισμός, ASN/ISP (ipwho.is), reverse DNS, αναγνώριση ιδιωτικών IP.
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
- Προαιρετικές ενσωματώσεις με δικά σου API keys: Shodan (IP), VirusTotal (domain),
  Have I Been Pwned (email — μόνο ονόματα/ημερομηνίες παραβιάσεων). Χωρίς keys
  απλώς δεν εμφανίζονται.

**Διαχείριση υποθέσεων & τεκμηρίωση:**
- Υποθέσεις με αριθμό αναφοράς, κατάσταση, νομική βάση/εξουσιοδότηση, σημειώσεις.
- Κάθε έρευνα αποθηκεύεται ως **αποδεικτικό υλικό** με χρόνο UTC, πηγές, πλήρες
  αποτέλεσμα και **SHA-256 hash**· κουμπί επαλήθευσης ξαναϋπολογίζει το hash
  (chain of custody). Οι έρευνες δεν διαγράφονται/επεξεργάζονται από το API.
- **Βαθμός βεβαιότητας** ανά εύρημα: επιβεβαιωμένο / πιθανό / ανεπιβεβαίωτο.
- **Audit log** append-only (ποιος, τι, πότε) — χωρίς δυνατότητα επεξεργασίας/διαγραφής.
- **Γράφημα οντοτήτων** ανά υπόθεση (τηλέφωνο/email/username/domain/IP) με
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

## Γρήγορη εκκίνηση

### Με Docker (προτείνεται για server)

```bash
# 1. Άλλαξε ADMIN_USER / ADMIN_PASS στο docker-compose.yml
docker compose up -d --build
# 2. Άνοιξε http://localhost:3000 και συνδέσου με τον admin
```

Τα δεδομένα (βάση SQLite, ανεβασμένες εικόνες, αποδεικτικά web) μένουν στο
named volume `osint-data`. Η εικόνα Docker περιλαμβάνει Chromium για τα
screenshots καταγραφής, οπότε είναι μεγαλύτερη (~400 MB επιπλέον).

### Χωρίς Docker (Python 3.11+)

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
cp .env.example .env        # συμπλήρωσε ADMIN_USER / ADMIN_PASS
export $(grep -v '^#' .env | xargs)
python -m app.main          # http://localhost:3000
```

Αν δεν ορίσεις `ADMIN_USER`/`ADMIN_PASS` και δεν υπάρχουν χρήστες, η πρώτη επίσκεψη
σου ζητά να δημιουργήσεις τον αρχικό διαχειριστή.

Για screenshots χωρίς Docker χρειάζεται και ο browser του Playwright:

```bash
playwright install --with-deps chromium   # μία φορά (θέλει sudo για deps)
```

Χωρίς αυτόν, οι καταγραφές web δουλεύουν κανονικά αλλά χωρίς screenshot.
Εναλλακτικά όρισε `CHROMIUM_EXECUTABLE_PATH` σε υπάρχον Chromium/Chrome.

## Ρυθμίσεις (μεταβλητές περιβάλλοντος)

| Μεταβλητή | Προεπιλογή | Περιγραφή |
|---|---|---|
| `PORT` / `HOST` | `3000` / `0.0.0.0` | Θύρα και διεύθυνση ακρόασης |
| `DATA_DIR` | `data` | Φάκελος βάσης SQLite και uploads |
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
| `CAPTURE_PROXY_URL` | — | Egress proxy μόνο για καταγραφές (βλ. SSRF σημείωση) |
| `CHROMIUM_EXECUTABLE_PATH` | — | Δικό σου Chromium αντί για του Playwright |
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

| Μέθοδος | Διαδρομή | Περιγραφή |
|---|---|---|
| GET | `/api/health`, `/api/me` | Κατάσταση, τρέχων χρήστης |
| POST | `/api/auth/setup`, `/api/auth/login`, `/api/auth/logout` | Αυθεντικοποίηση |
| GET/POST | `/api/users` | Χρήστες (μόνο admin) |
| GET/POST | `/api/cases`, GET/PUT `/api/cases/{id}` | Υποθέσεις |
| POST | `/api/cases/{id}/notes` | Σημείωση |
| POST | `/api/investigate` | Νέα έρευνα `{target, type?, case_id?, confidence?}` |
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
app/
  main.py       FastAPI εφαρμογή, routes, auth enforcement, rate limiting
  db.py         SQLite σχήμα, audit, canonical SHA-256
  auth.py       Χρήστες, PBKDF2, sessions, bootstrap admin
  lookups.py    Έρευνες username/email/domain/IP/τηλέφωνο
  capture.py    Καταγραφή web αποδεικτικού (SSRF προστασία, Playwright screenshot)
  entities.py   Εξαγωγή/κανονικοποίηση οντοτήτων για pivoting & αναζήτηση
  reports.py    Αναφορές HTML/PDF/JSON/TXT
static/         Ελληνικό UI (HTML/CSS/JS, χωρίς build step, χωρίς CDN)
assets/fonts/   DejaVu Sans για ελληνικά στα PDF (+ LICENSE.txt)
data/           Βάση SQLite, uploads και evidence/<id>/ καταγραφές web (εκτός git)
Dockerfile, docker-compose.yml, requirements.txt, .env.example
```

## Περιορισμοί & roadmap

- Πλατφόρμες όπως Instagram/X/TikTok μπλοκάρουν bots ή απαντούν 200 παντού —
  γι' αυτό «πιθανό/άγνωστο» αντί για βεβαιότητα.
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
