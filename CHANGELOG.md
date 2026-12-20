# Changelog — OSINT Investigator

All notable changes, newest first. Versions 2.x are the Python edition
(local investigator app + Docker server), bilingual Greek/English.

## 2.16.1 — Free as possible: plan labels, OTX + Pulsedive
- Every API source is labelled **Free plan with limits** or **PAID
  optional** in the wizard, Settings, guide and README, with documented
  limits, official pricing link and check date 2026-12-20 (official
  pages: VirusTotal Public API 500/day·4/min non-commercial; AbuseIPDB
  Individual free/no card 1,000 IP checks/day; urlscan API Only $0 with
  daily quotas; Shodan free API plan with limited credits; HIBP API by
  subscription from ~$4.39/month; SecurityTrails from $500/month, no
  free plan published).
- HIBP/SecurityTrails removed from wizard steps, next-step prompts and
  keyless investigation results; they remain only under “Optional
  paid”, bonus outside the score, and run only if an admin voluntarily
  configured a key.
- New free alternatives: AlienVault OTX (pulses/reputation/passive DNS,
  free key, up to 10,000/hour) and Pulsedive (indicator risk, Free
  Account 50/day·500/month) for domain/IP/URL/hash. Source score
  rebalanced across the six free keys (7/5/5/5/5/3 + keyed modules 5);
  100% still needs no payment. 38 modules total.

## 2.16.0 — Research-capability meter + setup wizard
- Explainable capability score (0–100) per category: sources/API keys
  35, modules 15, monitoring/alerts 10, security 15, users/roles 5,
  evidence/capture 10, system 10. 100% is reachable without paying:
  the four free-tier keys (VirusTotal 9, AbuseIPDB 7, urlscan 7,
  Shodan 7) carry the source weight; paid HIBP/SecurityTrails are
  bonus only and never count against the core score. Configured but
  untested keys earn 80%, tested keys 100%; key values are never
  shown, only configured/tested/missing state.
- Admin setup wizard (Settings → 🎯 Research capability): step by
  step with what you gain, official free-key links, on-the-spot
  test-and-save (rejected keys are not stored), one-click fixes
  (modules on, monitoring, 2FA-for-all, scheduled backup, retention),
  skip/later remembered, restore/restart. Dashboard capability card
  for admins; non-admins see a read-only percentage summary.
- Guide: new EL/EN section on maximum capability.

## 2.15.0 — Investigation guidance + sidebar toggle fix
- New rule-based investigation guide (offline, deterministic, no AI):
  “🧭 Next steps” panel in the case Summary tab and under each new
  investigation. It analyses investigations/entities, pending pivots,
  template checklist, evidence, watch state, manual recordings,
  correlations and dossier completeness, then proposes ranked next
  steps with why / expected gain / effort / value and one-click
  execution (pivot, investigation, watch, checklist, tab, capture)
  or manual steps where automation is not allowed
  (foritotita/OpenCar/reverse image).
- Gap rules per type: phone without foritotita recording, plate
  without OpenCar, email without username/domain, domain without
  IP/evidence capture, wallet without watch, image without reverse
  search or with EXIF GPS, probable profiles needing manual
  verification, company↔tax-ID, unreviewed correlations, dossier
  completeness (legal basis, summary, integrity, export).
- “I'm stuck — guide me” wizard: goal (identity/location/connection/
  evidence/monitoring), leads already in hand, urgency → numbered
  plan. Scenario playbooks (fraud/missing/cyber/vehicle/extortion/
  trafficking) adapt to already-done steps and never re-suggest them.
- Investigation progress % with explainable parts; dismiss/snooze/
  done remembered per case (`guidance_dismissals`, additive) with
  restore and audit entries. Warnings: probable ≠ confirmed, second
  source, preserve evidence, public sources/lawful authorisation,
  authorities first for missing persons.
- Fix: left-sidebar accordion arrows now toggle — pressing the open
  section closes it (all-closed state remembered). Native <details>
  collapsibles already toggled; also fixed a desktop infinite
  recursion in scrollToResult().
- Guide gained the guidance section (EL/EN parity, 31 sections).

## 2.14.2 — Cropped 2FA QR fix
- The enrollment QR was clipped on the right/bottom and could not be
  scanned: segno's SVG has a fixed pixel size and no viewBox, so CSS
  resizing shrank the viewport without scaling the drawing. The SVG
  root now carries a square viewBox (fixed size dropped), the quiet
  zone is the standard 4 modules, and the QR box is square
  (aspect-ratio 1/1, max min(320px, 90vw)) with quiet-zone padding.
- Verified by rasterising the served SVG at phone/desktop sizes and
  decoding it back to the exact otpauth URI (OpenCV); regression test
  pins viewBox/quiet-zone/CSS.

## 2.14.1 — 2FA enrollment UX fix
- The home-screen 2FA-required banner now has a large “Enable 2FA now”
  button that opens Settings → Security and highlights the enrollment
  card (previously the banner was plain text and enrollment hid in the
  fifth settings tab with no hint; the QR only appears after entering
  the account password and pressing Enable).
- Settings → Security starts with a visible “Two-factor authentication
  (2FA)” card: status badge, plain-language explanation, steps 1–4
  (install authenticator app → password + button → scan QR or type the
  secret → confirm 6-digit code → keep backup codes).
- Backup codes can be copied or downloaded as .txt; secret key has a
  copy button; errors are shown in-page (EL/EN) instead of alerts;
  guide 2FA section rewritten as detailed non-technical steps.

## 2.14.0 — Security completion (Sprint 14)
- Docker build fix: `libatomic1` (+ `ca-certificates`) installed before
  `playwright install --with-deps` — the Playwright 1.66 driver node
  binary needs `libatomic.so.1` just to start (build died with exit 127
  on `python:3.12-slim-bookworm`).
- TOTP two-factor authentication: QR enrollment (locally generated),
  encrypted secret, 10 hashed one-time backup codes, replay protection,
  lockout, admin policy (optional / admins / everyone) with enrollment
  grace and enroll-only restricted sessions, admin 2FA reset.
- Encrypted backup/restore (passphrase, PBKDF2+Fernet, SHA-256 manifest,
  preview, automatic pre-restore backup), scheduled local backups with
  retention, system integrity check.
- Hardening: idle/absolute session expiry, session list/revoke, CSRF
  Origin/Sec-Fetch checks, security headers, request body limits,
  SSRF-validated redirects with size caps on source fetches, restricted
  case leak fixes (seen-before/correlations/audit scope), CSV formula
  and safe-href guards, stronger password policy, dependency upgrades
  (pip-audit clean).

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
