# OSINT Investigator

**Version 2.16.1** · Bilingual (Greek / English) · Windows · macOS · Linux · Docker

OSINT Investigator is a local-first open-source intelligence (OSINT) workbench
built for professional investigators, including law-enforcement analysts. It
runs on each investigator's own computer (single-file executable, no Docker
required) or on an organisation's server with Docker, and it queries **public
sources only**. Cases, evidence, notes and reports stay on the investigator's
machine or server; an internet connection is needed only for the research
lookups themselves.

The design goal is evidentiary discipline: every finding carries an honest
status (**found / probable / unknown / not found**) and a confidence grade
(confirmed / probable / unverified). A source that does not answer is reported
as *unknown*, never as "not found". Evidence is preserved with SHA-256 hashes,
an append-only audit log records who did what, and reports are produced ready
for a case file.

> **Ethical and lawful use.** Use this tool only with lawful authorisation and
> a documented legal basis (there is a dedicated field on every case). It uses
> public sources only: it does **not** identify owners of phone numbers,
> e-mail addresses, IBANs, wallets or vehicle plates, it shows **no passwords
> or breach data**, it does not bypass login walls or CAPTCHAs, and it does
> not perform facial recognition. Findings always require independent
> verification before operational use.

## Screenshots

DEMO screenshots (dashboard, case summary, guidance, graph, map, timeline,
capability meter, in-app guide, mobile views) are distributed with the
submission pack; all use the built-in DEMO training case — fictitious data
only (example.com, +1 555 number, "Demo Person"). English interface shown;
Greek is the default and fully equivalent.

- **Dashboard — one paste-anything bar, case list, research-capability meter.**

- **Case summary — DEMO training case, progress and guidance.**

- **Next steps — offline rule-based guidance, no AI.**

- **Entity graph — transforms and bridge entities.**

- **Case map — offline grid by default, OSM tiles optional.**

- **Visual timeline — investigations and manual events.**

- **Research capability — 100% reachable without paid keys.**

- **In-app guide — bilingual, first steps start with 2FA.**

- **Mobile-first — bottom navigation, large touch targets.**

- **Mobile — case list and DEMO training case.**

## Features

### Investigations and sources
- One "paste anything" bar with live type detection. Target types: username
  (46 platforms, categorised confirmed/probable/manual), e-mail (incl.
  connected social accounts via public proofs), domain, IP, phone, URL,
  crypto wallet (BTC/ETH), IBAN, tax ID / VAT (Greek AFM check digit + live
  EU VIES), vehicle plate / VIN (incl. Netherlands RDW open data; Greek
  OpenCar as a guided manual flow), company/name (Greek Diavgeia live, GEMI
  link), person (Greek transliteration variants), hash, and image/file
  evidence (EXIF/GPS, reverse-image links).
- Greek phone portability (foritotita.gr) as an honest manual flow: the
  official site is CAPTCHA-protected, so the tool provides the recommendation,
  copy button, official link and structured manual-result capture with audit —
  it never automates or bypasses the CAPTCHA.
- Web evidence capture: screenshot, HTML, text, headers, redirect chain, UTC
  timestamp and SHA-256. Automatic pivoting, bulk import, deep pivot,
  cross-case search and "seen before" notices.
- Scan profiles (Fast / Full / Passive-only) and 38 toggleable source modules;
  what ran and what was skipped (and why) is stored with the result.
- Optional API-key sources, free-first: six **free-plan-with-limits** keys
  (VirusTotal, AbuseIPDB, urlscan, Shodan, AlienVault OTX, Pulsedive —
  plans checked on official pages 2026-12-20). Have I Been Pwned and
  SecurityTrails need paid plans, so they are **paid-optional only**:
  never prompted, outside the capability score, active only if an admin
  voluntarily adds a key. Without a key the tool says so honestly; rate
  limits and failures are reported as *unknown*.
- Quick search without creating a case or history (audit records only the
  target type, never the value).

### Cases and workspace
- Cases with summary, investigations, evidence, pivots, graph, timeline, map,
  correlations, notes, dossier, bulk and audit tabs; command palette
  (Ctrl/Cmd+K), tags, priorities, saved searches, investigator notes.
- **Case templates** (fraud, missing person, cyberattack, vehicle theft,
  extortion/sextortion, trafficking/illegal trade guidance, general) with
  checklists, progress tracking, suggested investigations and warnings;
  custom templates from existing cases (admin).
- **Collaboration**: case assignment with history and notifications, case
  members (viewer/editor per case), team comments with @mentions. A case with
  members becomes restricted to admin/creator/assignee/members and is hidden
  from everyone else; a case without members stays visible to all signed-in
  users (legacy behaviour, documented in the in-app guide).
- Print-ready case dossier, integrity verification, ZIP export with manifest,
  redacted export with watermark, starred findings, completeness checklist.
- Built-in DEMO training case with fictitious data and no external calls.

### Graph, correlations, map and timeline
- Interactive entity graph with Maltego-style transforms, manual relationships
  with audit, centrality/bridge analysis, filters and PNG/SVG export.
- Correlation engine within and across cases: "confirmed" only on exact
  normalised value/hash match, "probable" otherwise, always with the evidence
  investigations attached — never an identity conclusion.
- Case map: EXIF GPS points, IP geolocation (always marked approximate),
  declared locations (no guessed coordinates), manual points of interest;
  offline canvas map, optional OpenStreetMap tiles (off by default, with a
  privacy warning), GeoJSON/CSV export, coordinate rounding in redaction.
- Visual timeline with zoom/filters, manual events, PNG export; evidence
  gallery with thumbnails, lightbox, hash verification and A/B comparison.

### Monitoring, exchange and administration
- Watched targets with automatic re-check (default every 6 h), notifications
  only on meaningful change, "What changed" dashboard, optional SMTP e-mail
  (contains no findings — only case title, change type and link).
- **STIX 2.1** bundle export/import and **CSV** entity export/import, with
  preview, de-duplication, per-line error reporting and optional redaction.
  Imported entities become pending pivots; nothing is investigated
  automatically.
- Roles (admin / investigator / viewer), admin user management (create,
  reset, disable, revoke sessions, unlock, role, delete with data transfer),
  login rate limiting and lockout, retention policy with advance warnings,
  legal hold, soft-delete trash and audited cleanup.
- **Security (v2.14+)**: TOTP two-factor authentication with locally
  generated QR enrollment, 10 hashed one-time backup codes, replay
  protection and lockout; admin policy (optional / required for admins —
  the default, with a 7-day enrollment grace / required for everyone) and
  admin 2FA reset. Encrypted backup/restore (passphrase, SHA-256 manifest,
  preview, automatic pre-restore backup), scheduled local backups, system
  integrity check, idle/absolute session expiry with session revoke, CSRF
  origin checks and hardened security headers.
- **Investigation guidance** (offline rule engine, no AI): a
  “🧭 Next steps” panel in the case summary and under each investigation
  ranks what to do next from the case findings (per-type gaps, pending
  pivots, template checklist, correlations, dossier completeness) with
  why/expected gain/effort and one-click execution or manual steps; an
  “I'm stuck” wizard (goal / leads in hand / urgency) builds a numbered
  plan, scenario playbooks adapt to already-done steps, progress % is
  explainable, and dismissed/snoozed suggestions are remembered per case.
- **Research-capability meter + setup wizard** (v2.16): explainable
  0–100% score per category (sources/API keys, modules, monitoring,
  security, users, evidence capture, system) on the admin dashboard and
  in Settings. 100% needs no paid service — the six free-plan keys
  (VirusTotal, AbuseIPDB, urlscan, Shodan, AlienVault OTX, Pulsedive)
  carry the source weight and paid HIBP/SecurityTrails are bonus only
  under “Optional paid”. The wizard walks an admin
  step by step with official free-key links, live test-and-save of keys
  (rejected keys are not stored), one-click fixes and skip/later memory.
- Full **in-app user guide** (Greek/English, searchable, printable) covering
  every target type, profiles, modules, external APIs and troubleshooting.
- Mobile-first responsive UI / PWA (no service-worker caching of case or auth
  data), Greek by default with a persisted EL/EN switch. Stored evidence keeps
  the language it was produced in.

## Installation

### Option A — ready-made executable (recommended for investigators)

Download the archive for your operating system from the project's Releases
(or build artifacts), verify it against `SHA256SUMS`, unzip and run:

| OS | Archive | Run |
|---|---|---|
| Windows 10/11 (64-bit) | `OSINT-Investigator-v2.16.1-windows.zip` | `OSINT-Investigator.exe` |
| macOS | `OSINT-Investigator-v2.16.1-macos.zip` | `OSINT-Investigator.app` or the `OSINT-Investigator` binary |
| Linux (64-bit) | `OSINT-Investigator-v2.16.1-linux.tar.gz` | `./OSINT-Investigator` |

The macOS build is produced on the GitHub Actions `macos-latest` runner;
check the release notes for the exact architecture of a given build.

The executable binds only to `127.0.0.1`, picks the first free port from 3000,
opens your browser and prints the address in the console (Ctrl+C stops it).
No Python installation is needed.

**Unsigned binaries.** The executables are not code-signed yet. Windows
SmartScreen will warn ("More info" → "Run anyway") and macOS Gatekeeper will
block the first launch (right-click → Open, or System Settings → Privacy &
Security → "Open Anyway"). Always verify the SHA-256 checksum from
`SHA256SUMS` before running.

### Option B — run from source (Windows / macOS / Linux)

Requirements: **Python 3.11+** and internet access for research lookups.

```bash
git clone <repository-url>
cd osint-investigator-python
python -m venv .venv
# Windows:  .venv\Scripts\activate
# macOS/Linux:  source .venv/bin/activate
pip install -r requirements-capture.txt   # or requirements.txt (no screenshots)
python run_local.py                       # --lang en for English console
```

Convenience launchers are included: `start-windows.bat`,
`start-macos.command`, `start-linux.sh`.

### Option C — Docker (team server)

```bash
cp .env.example .env   # set a strong admin password and secret
docker compose up -d --build
```

See [DEPLOY.md](DEPLOY.md) for reverse-proxy (Apache/Caddy), HTTPS, firewall
and update instructions. Put the server behind HTTPS and restrict network
access to your organisation where possible.

### Building the executables yourself

One command on any of the three operating systems (see [BUILD.md](BUILD.md)):

```bash
python build.py
```

CI builds all three platforms via `.github/workflows/build-local.yml`
(manual *Run workflow*, or automatically on a `v*` tag, which also publishes
a GitHub Release with the archives and `SHA256SUMS`).

## First run — first steps (do these in order)

1. Start the application; your browser opens at `http://127.0.0.1:3000`
   (or the next free port shown in the console). On a team server, sign in
   with the account your administrator gave you.
2. Create the first administrator account when prompted (local edition), or
   change the temporary password immediately if one was issued to you.
   Keep the password safe; `reset_admin.py` can reset it locally if lost.
3. **Enable two-factor authentication (2FA) before any investigation.**
   Press “🔐 Enable 2FA now” in the yellow banner on the home screen (or
   Settings → Security → “Two-factor authentication (2FA)” card). Install
   an authenticator app (Google/Microsoft Authenticator, Aegis, 2FAS),
   type your account password in the card and press the big button — only
   then does the QR code appear. Scan it with the app (or type the secret
   key under the QR manually), confirm with the 6-digit code, and keep the
   10 backup codes shown once (download/print, not only on the phone).
   2FA is required for admins by default (7-day grace); an admin can
   require it for everyone.
4. Open the **Guide / Οδηγίες** in the top bar and read “First steps” — it
   explains the whole application. Create the DEMO training case to
   explore safely, then your first real case (or pick a case template).
5. Optionally, an admin can add API keys under Settings → Modules & API keys,
   or follow Settings → 🎯 Research capability: the setup wizard shows the
   capability score, links to each provider's free key page and tests/saves
   keys on the spot. Keys are stored encrypted and shown only as `…last4`.

### Where your data lives (local edition)

- Windows: `%LOCALAPPDATA%\OSINT Investigator`
- macOS: `~/Library/Application Support/OSINT Investigator`
- Linux: `~/.local/share/osint-investigator`

Case data survives upgrades/reinstalls. Local cases, notes and reports remain
available offline; only source lookups need the internet.

## Security, privacy and data handling

- Public sources only; no owner identification, no breach/password data, no
  CAPTCHA or login-wall bypass, no facial recognition (see the notice above).
- Passwords are hashed; **TOTP 2FA** (QR enrollment, backup codes, admin
  policy with grace, reset) protects sign-in on any address/port; sessions
  expire on idle/absolute limits and can be revoked; login and 2FA attempts
  are rate-limited with lockout. Security headers, CSRF origin checks and
  SSRF guards are built in; uploads are size-limited.
- **Encrypted backup/restore** (admin): passphrase-protected backup with a
  SHA-256 manifest, preview before restore and an automatic pre-restore
  backup; scheduled local backups with retention.
- Optional API keys and the SMTP password are encrypted at rest
  (Fernet/`cryptography`, with a stdlib fallback) and never appear in logs,
  reports, audit entries or the frontend beyond the last 4 characters.
- **Backup warning:** the encrypted backup includes `.settings_secret`;
  a plain copy must keep the database **together with** `.settings_secret`
  in the data directory. Without that file, stored API keys, the SMTP
  password and 2FA secrets cannot be decrypted. The backup passphrase
  cannot be recovered — store it separately from the backup file.
- Map tiles are off by default because the viewed area would be revealed to
  the tile provider; enabling them shows an explicit warning.
- Quick search stores no target value or result. Notification e-mails contain
  no findings. Redacted exports mask identifiers and round coordinates.
- Retention: investigations outside a case expire after 180 days and closed
  cases after 730 days by default (admin-configurable), always with 30- and
  7-day warnings, a 30-day trash, and exemptions for pinned items, starred
  findings and legal hold. Open cases are never auto-deleted.

## Optional API keys

All core features work without any key. Free-plan keys (checked on
official pages 2026-12-20; limits shown in Settings/wizard/guide):

| Provider | Plan | Documented free limits |
|---|---|---|
| VirusTotal | Free plan with limits | Public API 500 requests/day, 4/minute, non-commercial |
| AbuseIPDB | Free plan with limits | Individual, no card, 1,000 IP checks/day, non-commercial |
| urlscan.io | Free plan with limits | API Only $0, daily quotas |
| Shodan | Free plan with limits | Free API plan, limited credits |
| AlienVault OTX | Free plan with limits | Free account+key, up to 10,000 requests/hour |
| Pulsedive | Free plan with limits | Free Account 50/day, 500/month, non-commercial |
| Have I Been Pwned | **Paid optional** | API by subscription only (from ~$4.39/month); web search free |
| SecurityTrails | **Paid optional** | From $500/month; no free plan published |

Paid-optional providers are never prompted and do not count toward the
capability score; they work only if an admin voluntarily adds a key.
Each provider's terms and rate limits apply; failures are reported as
*unknown*, never as "not found".

## Development and tests

```bash
pip install -r requirements-capture.txt
MONITORING_SCHEDULER=false python -m unittest discover -s tests
node --check static/app.js
```

The v2.16.1 suite passes **235/235 tests** (with the monitoring scheduler
disabled during the run, as above). The frontend is dependency-free
(no CDN), so the UI works offline apart from the lookups themselves.

## Changelog

See [CHANGELOG.md](CHANGELOG.md).

## Ελληνικά (σύνοψη)

Το OSINT Investigator είναι εργαλείο ερευνών ανοικτών πηγών για
επαγγελματίες ερευνητές. Τρέχει τοπικά στον υπολογιστή του κάθε ερευνητή
(Windows/macOS/Linux, χωρίς Docker) ή σε server ομάδας με Docker, με
προϋπόθεση σύνδεση στο διαδίκτυο για τις πηγές έρευνας. Δίγλωσσο
περιβάλλον ελληνικά/αγγλικά (προεπιλογή ελληνικά), υποθέσεις με πρότυπα
και checklist, συνεργασία ομάδας, γράφημα οντοτήτων με transforms και
συσχετίσεις, χάρτης και οπτικό χρονολόγιο, αποδεικτικό υλικό με hash
ακεραιότητας SHA-256, audit log, monitoring, ανταλλαγή STIX 2.1/CSV,
πλήρης οδηγός χρήσης εντός εφαρμογής και αναφορές έτοιμες για φάκελο.
Χρησιμοποιεί αποκλειστικά δημόσιες πηγές: δεν ταυτοποιεί κατόχους
τηλεφώνων/email/IBAN/πορτοφολιών/πινακίδων, δεν εμφανίζει κωδικούς ή
δεδομένα διαρροών, δεν παρακάμπτει CAPTCHA και δεν κάνει αναγνώριση
προσώπου. Κάθε εύρημα έχει ειλικρινή κατάσταση
(βρέθηκε/πιθανό/άγνωστο/δεν βρέθηκε) και βαθμό βεβαιότητας· πηγή που δεν
απαντά αναφέρεται ως «άγνωστο», ποτέ ως «δεν βρέθηκε». Η χρήση γίνεται
μόνο με νόμιμη εξουσιοδότηση και τεκμηριωμένη νομική βάση.

Εγκατάσταση: κατέβασε το εκτελέσιμο για το λειτουργικό σου από τα
Releases (έλεγξε το SHA-256 στο `SHA256SUMS`), ή τρέξε από πηγαίο κώδικα
με Python 3.11+ (`pip install -r requirements-capture.txt`, μετά
`python run_local.py`), ή με Docker για server ομάδας (βλ. DEPLOY.md).
Πρώτα βήματα: άλλαξε τυχόν προσωρινό κωδικό και **ενεργοποίησε το 2FA**
πριν από κάθε έρευνα (κουμπί «🔐 Ενεργοποίηση 2FA τώρα» στο κίτρινο
μήνυμα· εφαρμογή authenticator, QR, φύλαξη 10 εφεδρικών κωδικών), μετά
διάβασε τον οδηγό εντός εφαρμογής και δημιούργησε την DEMO υπόθεση.
Περιλαμβάνει επίσης καθοδηγητή έρευνας «🧭 Επόμενα βήματα» (offline
κανόνες, όχι AI), μετρητή ερευνητικής ικανότητας με wizard ρύθμισης
(100% χωρίς πληρωμή, με τα 6 δωρεάν API keys· HIBP/SecurityTrails μόνο προαιρετικά επί πληρωμή) και κρυπτογραφημένο
backup/restore. Τα δεδομένα μένουν
στον φάκελο χρήστη· στο backup κράτα μαζί τη βάση και το
`.settings_secret`, αλλιώς API keys και μυστικά 2FA δεν αποκρυπτογραφούνται.

## License

Copyright (c) 2026 TomReb3l. Licensed under the EUPL.

This software is licensed under the **European Union Public Licence v. 1.2
(EUPL-1.2)**. The full licence text is in the [LICENSE](LICENSE) file; the
official text and translations are published by the European Commission at
<https://joinup.ec.europa.eu/page/eupl-text-11-12>.

Άδεια: **EUPL-1.2** (European Union Public Licence v. 1.2) — πλήρες κείμενο
στο αρχείο [LICENSE](LICENSE).
