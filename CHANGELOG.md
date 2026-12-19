# Changelog — OSINT Investigator

All notable changes, newest first. Versions 2.x are the Python edition
(local investigator app + Docker server), bilingual Greek/English.

## 2.13.0 — Templates, collaboration, STIX/CSV
- 7 case templates (fraud, missing person, cyberattack, vehicle theft,
  extortion/sextortion, trafficking/illegal-trade guidance, general) with
  checklists, progress %, suggested investigations, warnings; custom
  templates (admin).
- Collaboration: case assignment with history/notifications, case members
  (viewer/editor), team comments with @mentions; cases with members become
  restricted and hidden from non-members.
- STIX 2.1 bundle export/import and CSV entity export/import with preview,
  de-duplication, per-line errors and optional redaction.
- Professional English-first README, unified Windows/macOS/Linux builds
  (`build.py`, BUILD.md, CI matrix + release job), EPE submission pack.
- 175/175 tests.

## 2.12.0 — Map, visual timeline, evidence gallery
- Case map (EXIF GPS, approximate IP geolocation, manual points; offline
  canvas, optional OSM tiles off by default, GeoJSON/CSV, redaction rounding).
- Visual timeline with manual events and PNG export; evidence gallery with
  thumbnails, lightbox, hash verification and A/B comparison. 161/161 tests.

## 2.11.0 — Investigator workspace
- Command palette (Ctrl/Cmd+K), case tabs, investigator notes, tags/
  priorities, saved searches, DEMO training case. 154/154 tests.

## 2.10.1 — UI reorganisation
- Separate Settings page with tabs, compact user-action panel, accordion
  investigator sidebar, mobile settings tabs. 148/148 tests.

## 2.10.0 — Admin user management and retention
- Full user lifecycle (create/reset/disable/revoke/unlock/role/delete with
  data transfer), password policy, login history; retention policy with
  30/7-day warnings, legal hold, trash, audited cleanup. 142/142 tests.

## 2.9.0 — Monitoring, notifications, in-app guide
- Watched targets with automatic re-check (default 6 h), change-only
  notifications, optional SMTP (no findings in e-mail); full bilingual
  in-app user guide. 135/135 tests.

## 2.8.0 — Modules, scan profiles, API keys
- 36 toggleable source modules, Fast/Full/Passive-only profiles, encrypted
  admin API keys (Shodan/VirusTotal/HIBP/urlscan/AbuseIPDB/SecurityTrails,
  shown as …last4), deeper keyless sources. 126/126 tests.

## 2.7.0 — Graph transforms and correlations
- Interactive graph transforms, cross-case correlation engine (confirmed only
  on exact match, always with evidence), manual relationships, graph
  analysis. 116/116 tests.

## 2.6.1 — E-mail → connected social, admin reset
- Gravatar verified accounts, GitHub public-e-mail search with caveats,
  Keybase domain proof; `reset_admin.py` CLI. 109/109 tests.

## 2.6.0 — Social search
- Username across 46 platforms (confirmed/probable/manual), person type with
  Greek transliteration variants. 104/104 tests.

## 2.5.0 — Quick search, vehicle plate/VIN
- Quick search without case/history; plate formats/issuing-area hints,
  Netherlands RDW live, Greek OpenCar manual flow, VIN decoding (NHTSA).

## 2.4.x — Deployment, mobile-first/PWA
- Docker/Apache/Caddy deployment preparation, security headers, login rate
  limiting, SSRF guards; mobile-first UI and PWA.

## 2.4.0 — Cases, evidence, dossier (Sprints 4–6 port)
- Cases/workspace/graph/timeline/audit, image/file EXIF evidence, hash and
  company/name lookups, bulk/deep pivot/watch, print-ready dossier with
  integrity verification, redacted export; foritotita.gr manual flow and
  AFM/VAT with live EU VIES.

## 2.3.0 — Bilingual Greek/English
- Full EL/EN UI, results and reports; stored evidence keeps its language.

## 2.2.x — Local investigator edition
- Runs on each investigator's computer (127.0.0.1, per-user data directory),
  Windows/Linux executables via PyInstaller + GitHub Actions, URL/wallet/IBAN
  types, Shodan InternetDB, RIPEstat, Wayback/urlscan.

## 2.1.0 — Web evidence capture
- Screenshot/HTML/text/headers/redirect chain with UTC timestamp and SHA-256,
  integrity verification, case ZIP manifest, automatic pivoting, cross-case
  search.

## 2.0.0 — Python edition
- Cases, SHA-256 evidence hashing, audit log, entity graph, timeline,
  Greek PDF reports, EXIF, bulk targets, user roles.
