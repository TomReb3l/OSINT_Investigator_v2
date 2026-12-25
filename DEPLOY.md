# Deployment — OSINT Investigator v2.18.1 (δοκιμή από τρίτους)

> ⚠️ **Προειδοποίηση:** είναι εργαλείο έρευνας που αποθηκεύει προσωπικά
> δεδομένα υποθέσεων (τηλέφωνα, email, ΑΦΜ, αποδεικτικό υλικό). Μην το
> εκθέσεις ποτέ χωρίς HTTPS, χωρίς αυθεντικοποίηση (`AUTH_ENABLED=true`)
> και χωρίς ισχυρούς, μοναδικούς κωδικούς. Δώσε στους δοκιμαστές ρόλο
> `viewer` ή `investigator` ανάλογα με την ανάγκη, όχι `admin`. Μην βάζεις
> πραγματικά δεδομένα υπόθεσης σε free/ephemeral hosting.

Και στις δύο επιλογές η εφαρμογή ακούει στο `$PORT` (προεπιλογή 3000),
κρατά όλα τα δεδομένα στο `DATA_DIR` (SQLite + uploads + αποδεικτικά web)
και εκθέτει health check στο `/api/health`. Δεν υπάρχουν προεπιλεγμένα
credentials: ο πρώτος admin δημιουργείται είτε από `ADMIN_USER`/`ADMIN_PASS`
(μόνο αν δεν υπάρχουν χρήστες) είτε από το setup screen στην πρώτη επίσκεψη.

## Επιλογή Α: δικός σου server με Docker Compose

Προϋποθέσεις: Docker + Compose plugin, domain που δείχνει στον server.

```bash
git clone <private-repo> osint-investigator
cd osint-investigator
cp .env.example .env
# Συμπλήρωσε στο .env: ADMIN_USER/ADMIN_PASS (ή άφησέ τα κενά για setup
# screen), COOKIE_SECURE=true (πίσω από HTTPS), τυχόν API keys.
docker compose up -d --build
docker compose logs -f   # έλεγχος εκκίνησης
curl http://127.0.0.1:3000/api/health
```

Το compose δένει την εφαρμογή μόνο στο `127.0.0.1:3000`. Βάλε reverse proxy
με HTTPS μπροστά, π.χ. Caddy:

```
osint.example.gr {
    reverse_proxy 127.0.0.1:3000
}
```

ή Nginx με Let's Encrypt (`proxy_pass http://127.0.0.1:3000;` +
`proxy_set_header X-Forwarded-Proto $scheme;`). Η εφαρμογή σέβεται το
`X-Forwarded-Proto: https` για Secure cookies και HSTS.

Ενημέρωση: `git pull && docker compose up -d --build` (τα δεδομένα μένουν
στο volume `osint-data`).

### Χωρίς δικό σου domain: DuckDNS + Caddy (έτοιμο στο repo)

Αν δεν έχεις domain, φτιάξε δωρεάν subdomain στο
[duckdns.org](https://www.duckdns.org) που να δείχνει στην IP του server.
Στο repo υπάρχουν έτοιμα `docker-compose.caddy.yml` και `Caddyfile`: το Caddy
εκδίδει και ανανεώνει μόνο του πιστοποιητικό Let's Encrypt (HTTP challenge,
δεν χρειάζεται DuckDNS token) και σερβίρει σε συγκεκριμένη πόρτα.

```bash
# Στο .env:
#   OSINT_DOMAIN=το-όνομά-σου.duckdns.org
#   HTTPS_PORT=8443        # ή 443 αν είναι ελεύθερη
#   COOKIE_SECURE=true
docker compose -f docker-compose.yml -f docker-compose.caddy.yml up -d --build
```

Προϋποθέσεις: το subdomain δείχνει στην IP του server και οι πόρτες **80**
(έλεγχος Let's Encrypt) και **HTTPS_PORT** είναι ανοιχτές στο firewall/router.
Η εφαρμογή μένει δεμένη στο `127.0.0.1:3000`· προς τα έξω φαίνεται μόνο το
Caddy. Διεύθυνση δοκιμαστών: `https://το-όνομά-σου.duckdns.org:8443`.
Αν η IP του server αλλάζει, βάλε cron που ενημερώνει το DuckDNS με το token
σου (το token μένει μόνο στον server, ποτέ στο repo).

## Επιλογή Β: Render από private GitHub repo

Στο repo υπάρχει `render.yaml` (Blueprint): Docker web service, health check
`/api/health`, persistent disk 5 GB στο `/data` (= `DATA_DIR`), region
Frankfurt, `autoDeploy: false` (deploy χειροκίνητα, ελεγχόμενα).

**Τι πρέπει να ξέρεις για το Render (τεκμηρίωση Render, Δεκ 2026):**

- Το filesystem είναι **εφήμερο** από προεπιλογή· persistent disk γίνεται
  attach **μόνο σε paid instance**. Στο free tier δεν υπάρχει disk, η
  υπηρεσία **κοιμάται μετά από ~15 λεπτά αδράνειας** και ό,τι γράφτηκε
  (υποθέσεις, έρευνες, χρήστες) **χάνεται** σε redeploy/restart/ύπνο.
  Άρα: free tier μόνο για επίδειξη UI χωρίς δεδομένα· για δοκιμή από
  τρίτους με αποθήκευση χρειάζεται **paid instance + disk**.
- Το persistent disk δένεται σε **ένα** instance: δεν γίνεται horizontal
  scaling και τα deploys έχουν σύντομο downtime.
- Το Render δίνει HTTPS URL αυτόματα· γι' αυτό `COOKIE_SECURE=true`.

Βήματα:

1. Render Dashboard → New → Blueprint → σύνδεσε το **private** GitHub repo
   (δώσε πρόσβαση μόνο σε αυτό το repo).
2. Επιβεβαίωσε plan **paid** (π.χ. starter) ώστε να γίνει attach το disk.
3. Συμπλήρωσε τα secrets στο dashboard (`ADMIN_USER`, `ADMIN_PASS`,
   προαιρετικά API keys) — στο `render.yaml` είναι `sync: false`, δεν
   μπαίνουν ποτέ στο repo. Αν αφήσεις τα ADMIN_* κενά, δημιούργησε τον
   admin από το setup screen **αμέσως** μετά το πρώτο deploy, πριν δώσεις
   το URL σε οποιονδήποτε (όποιος προλάβει το setup γίνεται admin).
4. Deploy και έλεγχος: `https://<service>.onrender.com/api/health`.
5. Δημιούργησε χρήστες δοκιμαστών (δες παρακάτω) και μοίρασε το URL.

## Χρήστες δοκιμαστών

Ως admin, από την κάρτα «Χρήστες (admin)» στην αριστερή στήλη:

- `viewer`: μόνο ανάγνωση — κατάλληλος για επίδειξη/αξιολόγηση.
- `investigator`: έρευνες, υποθέσεις, εξαγωγές.
- `admin`: + διαχείριση χρηστών. Μην δίνεις admin σε δοκιμαστές.

Κάθε δοκιμαστής δικό του username/κωδικό (≥8 χαρακτήρες, μοναδικός), ώστε
το audit log να δείχνει ποιος έκανε τι. Στο τέλος της δοκιμής απενεργοποίησε
ή άλλαξε τους κωδικούς.

## Backup / restore του DATA_DIR

Το `DATA_DIR` περιέχει τα πάντα: `osint.db` (SQLite), `uploads/`,
`evidence/`. Backup = αντίγραφο όλου του φακέλου. Για συνεπές αντίγραφο
σταμάτα στιγμιαία την εφαρμογή ή χρησιμοποίησε το online backup της SQLite.

Docker Compose (server):

```bash
docker compose stop
docker run --rm -v osint-investigator_osint-data:/data -v "$PWD":/backup \
  alpine tar czf /backup/osint-backup-$(date +%F).tar.gz -C /data .
docker compose start
# Restore: αντίστροφο, σε άδειο volume, πριν την εκκίνηση.
```

Render: το disk δεν έχει αυτόματο snapshot στο Blueprint· πάρε backup μέσω
Shell (paid instances) με `tar` του `/data` και κατέβασέ το, ή εξήγαγε
τακτικά ZIP φακέλου ανά υπόθεση από την εφαρμογή. Δοκίμασε restore πριν
χρειαστεί πραγματικά.

## Ασφάλεια έκθεσης (τι ήδη κάνει η εφαρμογή)

- Login με PBKDF2 hashes, session cookie HttpOnly + SameSite=Lax, Secure
  όταν HTTPS/`COOKIE_SECURE=true`, HSTS πίσω από HTTPS.
- Rate limiting ανά IP (γενικό + αυστηρότερο στο login).
- Security headers (CSP, X-Content-Type-Options, X-Frame-Options κ.ά.).
- Όριο upload 15 MB· SSRF guards σε κάθε fetch (μόνο δημόσιες διευθύνσεις,
  επανέλεγχος σε ανακατευθύνσεις)· καμία αυτόματη κλήση σε CAPTCHA φόρμες.
- Audit log append-only για ενέργειες χρηστών.

Δικά σου: HTTPS, ισχυροί κωδικοί, ενημερώσεις, backup, περιορισμένη
πρόσβαση (π.χ. VPN/IP allowlist στον reverse proxy για δοκιμαστική περίοδο),
και σαφής οδηγία στους δοκιμαστές να μην ανεβάζουν πραγματικά δεδομένα
υπόθεσης στη δοκιμαστική εγκατάσταση.

## English summary

Two routes: (A) your own server with Docker Compose behind an HTTPS reverse
proxy (app bound to 127.0.0.1:3000, data in the `osint-data` volume), or
(B) Render via the included `render.yaml` Blueprint. On Render, persistent
disks require a paid instance; the free tier sleeps after ~15 min and its
filesystem is ephemeral, so stored cases/users would be lost — free is for UI
demo only. Secrets go in the Render dashboard / server `.env`, never in the
repo. Create the first admin immediately after deploy (or via ADMIN_* env),
give testers `viewer`/`investigator` accounts, back up `DATA_DIR`, and never
expose the tool without HTTPS + authentication: it holds personal case data.

## Ξέχασα τον κωδικό διαχειριστή (επαναφορά από shell)

Δεν χρειάζεται να σβήσεις δεδομένα. Από τον server, μέσα στο container:

```bash
cd ~/osint-investigator-python
sudo docker compose -f docker-compose.yml exec osint-investigator python reset_admin.py adminuser
```

Θα ζητήσει νέο κωδικό δύο φορές (δεν εμφανίζεται στην οθόνη, ≥8 χαρακτήρες),
θα ακυρώσει τις ενεργές συνεδρίες του χρήστη και θα γράψει audit entry.
Αν το username δεν υπάρχει, δείχνει τη λίστα χρηστών (username/ρόλος).
Για αγγλικά μηνύματα: `--lang en`. Τοπικά (εκτός Docker):
`DATA_DIR=/path/to/data python reset_admin.py <username>`.
Όποιος μπορεί να τρέξει αυτή την εντολή έχει ήδη πρόσβαση shell/container
στον server — αυτό είναι το όριο εμπιστοσύνης, όπως και η πρόσβαση στη βάση.



## Αναβάθμιση σε v2.23.0 (χωρίς floating μπάρα, Social Media)

Μόνο frontend/οδηγός, καμία migration: ενέργειες αποτελέσματος σταθερές
στη ροή, κεντραρισμένη κύρια πλοήγηση και νέο section Social Media
(46 πλατφόρμες, λογαριασμός έρευνας στον browser, κανένα social
credential στην εφαρμογή). Refresh μετά το deploy.

## Αναβάθμιση σε v2.22.2 (layout χωρίς άδεια στήλη)

Μόνο frontend, καμία migration/αλλαγή δεδομένων: αρχική μόνο πλαίσιο
γρήγορης έρευνας πλήρους πλάτους, όλες οι ενότητες πλήρους πλάτους
χωρίς άδεια αριστερή στήλη. Τα `styles.css`/`app.js` φορτώνονται με
`?v=2.22.2`, ώστε Firefox/κινητό να μη κρατούν παλιό layout από cache.

## Αναβάθμιση σε v2.22.1 (καθαρή αρχική μόνο έρευνα)

Μόνο frontend/οδηγός, καμία migration/αλλαγή δεδομένων: αρχική μόνο
πλαίσια έρευνας· υποθέσεις/πρόσφατα/δραστηριότητα/εργαλεία σε ειδικές
ενότητες με πλοήγηση desktop + κάτω μπάρα κινητού. Μετά το deploy
κάνε hard refresh στο κινητό.

## Αναβάθμιση σε v2.22.0 (καρτέλες αναζήτησης + μόνο ευρήματα)

Μόνο frontend/οδηγός, καμία migration/αλλαγή δεδομένων: καρτέλες ανά
είδος αναζήτησης στην αρχική και σελίδα αποτελέσματος μόνο με ευρήματα
(αριθμημένα επόμενα βήματα, λεπτομέρειες/τεχνικά/φόρμες συμπτυγμένα).
Μετά το deploy κάνε hard refresh στο κινητό ώστε να φορτώσει το νέο
`app.js`/`styles.css`.

## Αναβάθμιση σε v2.21.1 (μενού κλείνουν μόνα τους)

Μόνο frontend διόρθωση, καμία migration/αλλαγή δεδομένων: όλα τα μενού
(«⋯ Περισσότερα» κεφαλίδας/καρτελών/αποτελέσματος, κοινοποίηση, αριστερή
στήλη στο κινητό, overlays) κλείνουν αμέσως μόλις πατηθεί επιλογή, με
πάτημα έξω, Esc ή αλλαγή οθόνης. Μετά το deploy κάνε hard refresh στο
κινητό ώστε να φορτώσει το νέο `app.js`.

## Αναβάθμιση σε v2.21.0 (αυστηρή ιδιωτικότητα + καθαρισμός)

Μετά το deploy, κάθε ερευνητής βλέπει **μόνο τα δικά του** και ό,τι του
κοινοποιήθηκε ρητά· μόνο ο admin βλέπει όλα. Παλιές ανοιχτές υποθέσεις
κλείνουν αυτόματα στον δημιουργό/ανατεθειμένο/admin (migration additive,
κανένα δεδομένο δεν διαγράφεται). Για φρέσκο ξεκίνημα: Ρυθμίσεις →
Σύστημα → «Καθαρισμός όλων των ερευνών» (κρυπτογραφημένο backup πρώτα,
επιβεβαίωση `ΚΑΘΑΡΙΣΜΟΣ`) ή CLI στον server/container:
`python clear_investigations.py --dry-run` για counts, μετά
`OSINT_CLEAR_PASSPHRASE='...' python clear_investigations.py --keep-cases --confirm ΚΑΘΑΡΙΣΜΟΣ`.

## Αναβάθμιση σε v2.20.1 (AbstractAPI Phone Intelligence)

AbstractAPI: Phone Intelligence (`phoneintelligence.abstractapi.com/v1`,
κύριο) και Phone Validation (`phonevalidation.abstractapi.com/v1`, παλιό)
έχουν **ξεχωριστά κλειδιά** — λάθος προϊόν = HTTP 401. Μετά το deploy:
Ρυθμίσεις → Modules & API keys → AbstractAPI → «Δοκιμή κλειδιού» μία φορά
για αυτόματη αναγνώριση/αποθήκευση προϊόντος (ή διάλεξε προϊόν χειροκίνητα
και αποθήκευσε). Κάθε έρευνα καλεί μόνο το αποθηκευμένο προϊόν.

## Αναβάθμιση σε v2.7.0 (Sprint 7)

Αντικατάστησε τα αρχεία από το νέο zip (το `.env` και το Docker volume με
τα δεδομένα δεν αγγίζονται) και ξαναχτίσε:

```bash
cd ~/osint-investigator-python
sudo docker compose -f docker-compose.yml up -d --build
sleep 5 && curl https://osint-demo.duckdns.org:8443/api/health
```

Αναμενόμενο: `{"ok":true,"version":"2.7.0","auth_enabled":true}`.
Η migration είναι additive (νέες στήλες στις χειροκίνητες σχέσεις)·
υπάρχουσες υποθέσεις/έρευνες διατηρούνται. Μετά hard refresh στον browser.

## Αναβάθμιση σε v2.8.0 (Sprint 8)

Αντικατάστησε τα αρχεία από το νέο zip (το `.env` και το Docker volume με
τα δεδομένα δεν αγγίζονται) και ξαναχτίσε:

```bash
cd ~/osint-investigator-python
sudo docker compose -f docker-compose.yml up -d --build
sleep 5 && curl https://osint-demo.duckdns.org:8443/api/health
```

Αναμενόμενο: `{"ok":true,"version":"2.8.0","auth_enabled":true}`.
Η migration είναι additive (πίνακες `app_settings`/`api_keys`)· υπάρχουσες
υποθέσεις/έρευνες διατηρούνται. Μετά hard refresh στον browser.

### Modules, προφίλ σάρωσης και API keys

- Κάρτα «Ρυθμίσεις πηγών» στο UI: κατάσταση modules για όλους, αλλαγές
  μόνο admin. Προφίλ Γρήγορο/Πλήρες/Παθητικό σε νέα/γρήγορη έρευνα,
  bulk και deep pivot (προεπιλογή Πλήρες).
- API keys ορίζονται από το UI (μόνο admin), δωρεάν πρώτα: VirusTotal,
  AbuseIPDB, urlscan.io, Shodan, AlienVault OTX, Pulsedive (όλα «Δωρεάν
  πλάνο με όρια», έλεγχος 2026-12-20). HIBP/SecurityTrails είναι «ΕΠΙ
  ΠΛΗΡΩΜΗ προαιρετικό», εκτός σκορ και χωρίς προτροπή. Σύνδεσμος
  απόκτησης/τιμολόγησης δίπλα σε κάθε πάροχο. Αποθηκεύονται κρυπτογραφημένα· εμφανίζεται μόνο masked
  `…last4`. Ποτέ μην στέλνεις πραγματικά κλειδιά σε chat/email.
- Κρυπτογράφηση: Fernet (`cryptography`) με stdlib fallback. Μυστικό από
  `SETTINGS_SECRET` στο `.env` ή παραγόμενο αρχείο `.settings_secret`
  μέσα στο DATA_DIR (δικαιώματα 0600). Αν ορίσεις `SETTINGS_SECRET`,
  κράτα το σταθερό — αλλαγή του καθιστά τα αποθηκευμένα κλειδιά
  μη αποκρυπτογραφήσιμα.
- **Backup προειδοποίηση:** το backup πρέπει να περιλαμβάνει μαζί τη
  βάση δεδομένων **και** το `.settings_secret` (ή το ίδιο
  `SETTINGS_SECRET`). Χωρίς αυτό, τα αποθηκευμένα API keys χάνονται
  (οι υποθέσεις/έρευνες δεν επηρεάζονται).
- Εναλλακτικά τα κλειδιά μπορούν να δοθούν ως env στο `.env`
  (`VIRUSTOTAL_API_KEY`, `ABUSEIPDB_API_KEY`, `URLSCAN_API_KEY`,
  `SHODAN_API_KEY`, `OTX_API_KEY`, `PULSEDIVE_API_KEY`, και προαιρετικά
  επί πληρωμή `HIBP_API_KEY`, `SECURITYTRAILS_API_KEY`) —
  το env υπερισχύει της βάσης.


## Αναβάθμιση σε v2.9.0 (Sprint 9)

Αντικατάστησε τα αρχεία από το νέο zip (το `.env` και το Docker volume με
τα δεδομένα δεν αγγίζονται) και ξαναχτίσε:

```bash
cd ~/osint-investigator-python
sudo docker compose -f docker-compose.yml up -d --build
sleep 5 && curl https://osint-demo.duckdns.org:8443/api/health
```

Αναμενόμενο: `{"ok":true,"version":"2.9.0","auth_enabled":true}`.
Η migration είναι additive (πίνακες `notifications`/`user_prefs`)·
υπάρχουσες υποθέσεις/έρευνες διατηρούνται. Μετά hard refresh.

### Monitoring, ειδοποιήσεις, οδηγός

- Ρυθμίσεις monitoring στην κάρτα «Ρυθμίσεις πηγών» (μόνο admin):
  ενεργό/ανενεργό, διάστημα 1/3/6/12/24 ώρες, μέγιστο ανά κύκλο,
  «Έλεγχος τώρα», κατάσταση τελευταίου/επόμενου κύκλου και σφάλματα.
  Προεπιλογή: ενεργό, κάθε 6 ώρες, έως 20 ανά κύκλο. Ο scheduler
  τρέχει εντός εφαρμογής· απενεργοποίηση εντελώς με
  `MONITORING_SCHEDULER=false` στο `.env`.
- Ειδοποιήσεις: κουδούνι στο header για admin/investigator. Μόνο
  πραγματικές αλλαγές watched ερευνών· «άγνωστο»/αποτυχία πηγής δεν
  ειδοποιεί.
- SMTP email (προαιρετικό, μόνο admin από UI): κωδικός
  κρυπτογραφημένος όπως τα API keys — ισχύει η ίδια backup
  προειδοποίηση (βάση + `.settings_secret`). Εναλλακτικά env:
  `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM`,
  `SMTP_TO`, `APP_URL`. Το email δεν περιέχει στόχους/ευρήματα.
- Οδηγός χρήσης: κουμπί «📖 Οδηγίες» στο header· καλωσόρισμα στην
  πρώτη σύνδεση κάθε χρήστη και μετά από μεγάλη αναβάθμιση.

## Αναβάθμιση σε v2.13.0 (Sprint 13 πρότυπα/συνεργασία/STIX)

Additive migration μόνο (στήλες `cases.template_id/assignee`,
`pivots.note/confidence`, πίνακες `case_checklist`,
`case_templates_custom`, `case_members`,
`case_assignment_history`, `case_comments`)· υπάρχοντα
δεδομένα/hash αμετάβλητα, κανένα νέο env. Αντικατάσταση αρχείων
από το zip, rebuild, health `2.13.0`, hard refresh.
Προσοχή ACL: υπάρχουσες υποθέσεις χωρίς μέλη παραμένουν ανοικτές
σε όλους τους συνδεδεμένους· πρόσθεσε μέλη σε όσες θέλεις
περιορισμένες. Δοκίμασε: νέα υπόθεση από πρότυπο, ανάθεση,
σχόλιο με @αναφορά, εξαγωγή STIX.

## Αναβάθμιση σε v2.12.0 (Sprint 12 χάρτης/χρονολόγιο/gallery)

Additive migration μόνο (νέοι πίνακες `map_points`,
`timeline_events`)· υπάρχοντα δεδομένα/hash αμετάβλητα.
Αντικατάσταση αρχείων από το zip, rebuild, health `2.12.0`,
hard refresh. Τα tiles OpenStreetMap είναι κλειστά από
προεπιλογή· αν ενεργοποιηθούν από ερευνητή, ο browser του
ζητά tiles από `tile.openstreetmap.org` (CSP επιτρέπει μόνο
αυτόν τον πάροχο εικόνων) και η περιοχή χάρτη αποκαλύπτεται
σε αυτόν. Χωρίς tiles ο χάρτης δουλεύει offline.

## Αναβάθμιση σε v2.11.0 (Sprint 11 workspace)

Additive migration μόνο (σημειώσεις/tags/saved searches/is_demo)·
κανένα νέο env, υπάρχοντα δεδομένα/hash αμετάβλητα. Αντικατάστησε
αρχεία από το zip, rebuild, health `2.11.0`, hard refresh.
Δοκίμασε Ctrl+K, καρτέλες υπόθεσης, σημείωση με ετικέτα και
DEMO υπόθεση εκπαίδευσης.

## Αναβάθμιση σε v2.10.1 (αναδιοργάνωση UI)

Μόνο frontend/οδηγός — κανένα migration, κανένα νέο env. Αντικατάστησε
αρχεία από το zip, rebuild, health `2.10.1`, hard refresh
(Ctrl+Shift+R· κινητό κλείσε/ξανάνοιξε καρτέλα). Οι ρυθμίσεις είναι
πλέον σε ξεχωριστή σελίδα από το κουμπί «⚙️ Ρυθμίσεις» πάνω.

## Αναβάθμιση σε v2.10.0 (χρήστες + retention)

Αντικατάστησε τα αρχεία από το νέο zip (το `.env` και το Docker volume
δεν αγγίζονται) και ξαναχτίσε:

```bash
cd ~/osint-investigator-python
sudo docker compose -f docker-compose.yml up -d --build
sleep 5 && curl https://osint-demo.duckdns.org:8443/api/health
```

Αναμενόμενο: `{"ok":true,"version":"2.10.0","auth_enabled":true}`.
Migration additive (στήλες users/cases/investigations)· υπάρχοντα
δεδομένα διατηρούνται. Μετά hard refresh.

- Διαχείριση χρηστών: σελίδα «⚙️ Ρυθμίσεις» → καρτέλα «Χρήστες» — προσωρινοί κωδικοί
  εμφανίζονται μία φορά, ποτέ στο audit. Reset/disable ανακαλούν
  συνεδρίες αμέσως.
- Retention: Ρυθμίσεις → «Διατήρηση ερευνών & καθαρισμός». Προεπιλογή
  ενεργή (εκτός υπόθεσης 180 ημέρες, κλειστή υπόθεση 730, ειδοποίηση
  30+7, κάδος 30). Πρώτα τρέξε «Προεπισκόπηση καθαρισμού» για να δεις
  τι λήγει· καμία διαγραφή χωρίς ειδοποίηση + grace. Legal hold σε
  έρευνα/υπόθεση εξαιρεί από αυτόματο καθαρισμό.


## Αναβάθμιση σε v2.14.0 (Sprint 14 ασφάλεια)

Ίδια διαδικασία unzip + rebuild, health `2.14.0`, hard refresh.

## Αναβάθμιση σε v2.14.1 (διόρθωση UX 2FA)

Ίδια διαδικασία unzip + rebuild, health `2.14.1`, hard refresh. Το banner
απαίτησης 2FA έχει πλέον κουμπί «Ενεργοποίηση 2FA τώρα» που ανοίγει την
κάρτα εγγραφής στις Ρυθμίσεις → Ασφάλεια.
Migration additive (στήλες 2FA/session, πίνακες backup codes/pending 2FA)·
υπάρχοντα δεδομένα διατηρούνται.

- **2FA (TOTP):** προεπιλογή πολιτικής «υποχρεωτικό για admin» με 7 ημέρες
  χάρη εγγραφής. Ο admin εγγράφεται από Ρυθμίσεις → 🔐 Ασφάλεια (QR +
  εφεδρικοί κωδικοί μίας εμφάνισης). Μετά τη χάρη η σύνδεση admin χωρίς
  2FA περιορίζεται μόνο στην εγγραφή. Αλλαγή πολιτικής (προαιρετικό /
  admin / όλοι), αδράνεια/απόλυτη λήξη συνεδρίας: ίδια καρτέλα.
  Χαμένο κινητό: άλλος admin → Χρήστες → «Reset 2FA».
- **Backup/restore:** Ρυθμίσεις → 💾 Σύστημα. Κρυπτογραφημένο backup με
  φράση ≥10 περιλαμβάνει βάση/αποδεικτικά/`.settings_secret` με manifest
  SHA-256· χωρίς φράση το `.settings_secret` δεν περιλαμβάνεται.
  Προγραμματισμένα τοπικά backups + έλεγχος ακεραιότητας συστήματος.
  Restore με προεπισκόπηση + επιβεβαίωση RESTORE, αυτόματο pre-restore
  backup, αποσύνδεση στο τέλος.
- **Reverse proxy:** βάλε `TRUST_PROXY=true` στο `.env` ΜΟΝΟ όταν η
  εφαρμογή είναι πίσω από δικό σου Apache/Caddy που ορίζει
  X-Forwarded-Proto· αλλιώς το header αγνοείται (anti-spoofing).
  `COOKIE_SECURE=true` παραμένει σωστό πίσω από HTTPS.
- Dependencies αναβαθμισμένες σε patched εκδόσεις (pip-audit καθαρό
  2026-12-19)· το Docker rebuild τις φέρνει αυτόματα.

## Αναβάθμιση σε v2.14.2 (διόρθωση κομμένου QR 2FA)

Ίδια διαδικασία unzip + rebuild, health `2.14.2`, hard refresh. Το QR
εγγραφής 2FA εμφανίζεται ολόκληρο/τετράγωνο και σκανάρεται· αν κάποιος
είχε ξεκινήσει εγγραφή με το κομμένο QR, ξαναπατάει «Ενεργοποίηση 2FA
τώρα» για νέο QR/κλειδί.

## Αναβάθμιση σε v2.15.0 (καθοδηγητής έρευνας + accordion toggle)

Ίδια διαδικασία unzip + rebuild, health `2.15.0`, hard refresh.
Additive migration μόνο (πίνακας `guidance_dismissals`) — δεδομένα,
.env και ρυθμίσεις διατηρούνται. Ο καθοδηγητής είναι κανόνες offline
(χωρίς AI/εξωτερικές κλήσεις): πάνελ «🧭 Επόμενα βήματα» στη Σύνοψη
υπόθεσης και κάτω από κάθε έρευνα, wizard «Κόλλησα», playbooks,
απόρριψη/αναβολή προτάσεων ανά υπόθεση. Τα βελάκια αριστερής στήλης
κλείνουν πλέον με δεύτερο πάτημα.

## Αναβάθμιση σε v2.16.0 (μετρητής ικανότητας + wizard)
Ίδια διαδικασία unzip + rebuild, health `2.16.0`, hard refresh.
Χωρίς migration βάσης (ρυθμίσεις wizard/δοκιμών κλειδιών σε settings).

## Αναβάθμιση σε v2.16.1 (δωρεάν πηγές + σήμανση πλάνων)
Ίδια διαδικασία unzip + rebuild, health `2.16.1`, hard refresh.
Χωρίς migration βάσης. Νέα δωρεάν κλειδιά OTX/Pulsedive προαιρετικά
από το wizard· HIBP/SecurityTrails μόνο «Προαιρετικά επί πληρωμή».


## Αναβάθμιση σε v2.17.0 (AbstractAPI + IPQualityScore τηλέφωνο)
Ίδια διαδικασία unzip + rebuild, health `2.17.0`, hard refresh. Προαιρετικά:
admin βάζει δωρεάν bonus κλειδιά AbstractAPI Phone / IPQualityScore στις
Ρυθμίσεις → Modules & API keys (test & save). Χωρίς κλειδί καμία αλλαγή στα
αποτελέσματα τηλεφώνου. Με κλειδί ο αριθμός αποστέλλεται στον πάροχο·
απενεργοποίησε το module για ευαίσθητες υποθέσεις.

## Αναβάθμιση σε v2.18.1 (🧅 Dark Web — αναφορές μόνο)
Ίδια διαδικασία unzip + rebuild, health `2.18.1`, hard refresh. Νέα
ξεχωριστή ενότητα αναφορών μόνο: Hudson Rock μεταδεδομένα (ο στόχος
αποστέλλεται στην Hudson Rock· admin μπορεί να κλείσει τα modules
«🧅 Dark Web» στις Ρυθμίσεις για ευαίσθητες υποθέσεις), χειροκίνητοι
σύνδεσμοι Ahmia/IntelX/ransomware.live, τύπος .onion offline. Καμία
σύνδεση .onion/Tor, κανένα κατέβασμα. Δεν απαιτείται νέο API key,
migration ή αλλαγή .env. Η v2.18.1 διορθώνει επιπλέον layout bug
(μακρά caveat/badge κείμενα ξεχείλιζαν εκτός κάρτας και έσπαγαν τον
τίτλο κάθετα) σε όλες τις ενότητες ευρημάτων — μόνο CSS, hard refresh.

## Αναβάθμιση σε v2.26.0 (εκτεταμένο Dark Web section + οδηγός Tor)

Ίδια διαδικασία unzip + `docker compose up -d --build`, έλεγχος
`/api/health` = 2.26.0. Νέο ειδικό section Dark Web στην πλοήγηση,
κεντρική αναζήτηση αναφορών, έτοιμα queries, χρονολόγιο
ημερομηνία/πηγή/εμπιστοσύνη/caveat και οδηγός Tor EL/EN. Η εφαρμογή
δεν συνδέεται Tor/onion και δεν κατεβάζει τίποτα. Καμία αλλαγή
.env/migration/API key.

## Αναβάθμιση σε v2.25.1 (αναζήτηση απλού ονόματος/επωνύμου)

Ίδια διαδικασία unzip + `docker compose up -d --build`, έλεγχος
`/api/health` = 2.25.1. Απλό όνομα/επώνυμο (π.χ. ΠΑΠΑΔΟΠΟΥΛΟΣ) στο
«Όλα — επικόλληση» αναγνωρίζεται πλέον ως Όνομα, όχι username με
σφάλμα· η καρτέλα Όνομα/Εταιρεία επιβάλλει τύπο. Αποτέλεσμα στην
απλή ροή 1-4 με έτοιμα queries/Greeklish/social και προαιρετικό
στένεμα πόλη/επάγγελμα. Καμία αλλαγή .env/migration/API key.

## Αναβάθμιση σε v2.25.0 (crypto bonus Zerion/Alchemy/Etherscan)

Ίδια διαδικασία unzip + `docker compose up -d --build`, έλεγχος
`/api/health` = 2.25.0. Προαιρετικά δωρεάν bonus κλειδιά για EVM
wallet (Zerion portfolio, Alchemy token balances, Etherscan συναλλαγές
Ethereum), εκτός σκορ — 100% χωρίς. Κλειδιά μόνο από Ρυθμίσεις →
Modules & API keys (κρυπτογραφημένα, …last4), δοκιμή χωρίς πραγματικό wallet (Zerion chain lookup, Etherscan chainid=1).
Χωρίς κλειδί σιωπή· με κλειδί η διεύθυνση wallet φεύγει στον πάροχο.
Καμία αλλαγή .env/migration απαιτείται.

## Αναβάθμιση σε v2.24.1 (έλεγχος συνδέσμων + crypto wallet)

Ίδια διαδικασία unzip + `docker compose up -d --build`, έλεγχος
`/api/health` = 2.24.1. Wallet TRON/LTC/DOGE/XRP/SOL αναγνωρίζονται,
υπόλοιπο εμφανές, explorers, ποτέ κενό χωρίς εξήγηση.

## Αναβάθμιση σε v2.24.0 (απλή αριθμημένη ροή + εργαλεία τηλεφώνου)

Ίδια διαδικασία unzip + `docker compose up -d --build`. Έλεγξε
`/api/health` = 2.24.0. Αποτέλεσμα τηλεφώνου: 1 Τι βρήκαμε →
2 Ψάξε κι αλλού (Google/Bing/DuckDuckGo/Yandex) → 3 Εργαλεία
(Truecaller/tellows/Sync.me/Hiya/foritotita χειροκίνητα) →
4 Τι να κάνεις τώρα.
