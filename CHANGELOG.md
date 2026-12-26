# Changelog — OSINT Investigator

## 2.31.24 — Privacy & Reliability Corrections

- Shared protected clipboard processing, conflict rejection, strict dossier
  selection and final HTML/PDF checks. Retain the previous successful
  image result on retry and clarify profile-dependent social availability.

## 2.31.23 — Privacy, data integrity & reporting

- Centralized field-aware export protection: Standard / Partial redaction / Strict redaction across HTML/PDF/JSON/TXT/dossier/ZIP/STIX/CSV/map, final validation blocking unsafe protected exports, legacy `redacted=true` maps to strict.
- Image analysis recovery, crt.sh classification, authoritative source statuses (partial/local/manual), social transparency, stale-result prevention, cancellation feedback.
- Professional PDF, localization completeness, local-check counters, report traceability and normalized UTC timestamps.

## 2.31.22 — 2026-12-26

- Build/release hardening (BUILD-001..005): one shared packaging
  implementation (`tools/release_tools.py`) for build.py and GitHub
  Actions; archives validated before and after creation (required
  platform files, non-empty, executable bits, macOS .app bundle with
  valid Info.plist, Mach-O architecture report, symlink preservation),
  checksums only after validation; smoke test uses strict JSON health
  validation (HTTP 200, ok exactly true, exact version) with isolated
  data dir, occupied-port refusal and premature-termination detection;
  post-packaging acceptance extracts each archive clean, launches it,
  verifies health/homepage/assets/Greek UTF-8/DB init/synthetic PDF,
  clean shutdown and restart with the same data directory (macOS:
  standalone + bundle binary); browser opens only after a bounded
  local readiness check instead of a fixed delay.

## 2.31.21 — 2026-12-26

- Independent QA RUN 02 remediation (QA-005..QA-008): language switch
  re-renders dynamic results locally from EL/EN display variants with no
  repeated external requests and stored evidence untouched; clipboard
  summary is generated from the structured investigation model (target,
  type, UTC time, findings, key/values, source statuses, caveats,
  version, DEMO/redaction) instead of DOM text; copy button label
  restores after ~2s with single-timer repeated-click handling and
  explicit failure feedback; provider statuses now distinguish
  authentication-error (HTTP 401) and quota-exceeded (429/402/credits)
  from non-response, with evidence-based HTTP 403 classification,
  consistent badges/counters/clipboard/exports.
- Workflow: archive names are dynamic from VERSION (no hardcoded
  version in the workflow, no manual workflow upload per release);
  stale tests asserting hardcoded archive names updated, and the
  email-offline test is isolated from real network (deep/social mocked).

## 2.31.20 — 2026-12-26

- CI workflow fix (run 51931609837): setup-python now runs before the
  version-consistency preflight and the preflight reads files with
  explicit UTF-8 (Windows cp1252 default died on Greek/em-dash bytes
  in app/paths.py before tests could start). Test step now tees its
  log, emits ::error:: annotations naming FAIL/ERROR tests, and
  uploads the log as an artifact on failure, so a runner-specific
  failure is diagnosable from annotations/artifacts.

## 2.31.19 — 2026-12-26

- Live-retest fixes: image-analysis button is never disabled by the
  sample/manual flow (aria-busy + re-entry guard; follow-up reloads no
  longer hold it). urlscan.io carries one explicit provider status
  (success/no-result/timeout/unavailable/skipped/failed) used by both
  the per-source badge and the answered summary. Roblox shows an ID
  only after exactly one requestedUsername+name exact match and an
  ID-to-name verification call; any mismatch is unknown with no ID.
- ARGOS-QA-004: centralized generation-safe search-button lifecycle
  (begin/invalidate/finish/settle -> syncRunButtons) for Home/Quick,
  Social and Dark Web; stale settles cannot re-enable a newer run.

## 2.31.18 — 2026-12-26

- Independent QA remediation: search results use an immutable routing
  context captured at start (Dark Web/Social/Quick/New Investigation);
  switching view/card or starting another search aborts and
  generation-invalidates pending work, so late responses cannot render in
  a hidden container. Empty/whitespace targets are rejected client-side
  and server-side, and structured API validation errors (string/object/
  array) are normalized — no raw [object Object]. DNS/RDAP provider
  statuses are explicit: success / no-result / timeout / unavailable /
  skipped / failed, without changing providers or timeouts.

## 2.31.17 — 2026-12-26

- DEMO fixes: Roblox is now one automatic confirmed-category platform
  (official username API), never also manual; 13 auto + 33 manual = 46,
  headline/next step name confirmed profiles. Image sample analysis is
  awaited and always re-enables its button. Dynamic simple-flow numbering
  (no missing step for special IPs), invalid/unknown tax-ID next steps,
  stale results clear on search-card/view switch, Settings back label
  follows the return view, and toasts no longer block/cover forms.

## 2.31.16 — 2026-12-26

- Full OSINT safety guide (EL/EN) for non-technical investigators, placed
  before First steps: neutral research mail/social/API accounts (never
  personal/official), separate browser profile, 2FA and unique passwords,
  platform terms, no false identity/contact/monitoring without a legal
  basis and approval, device/network/VPN limits, metadata/EXIF, downloads
  and malware, screenshots, reverse image, dark web, crypto and phone/e-mail
  pivots, correlation is not identity, bias and false positives, evidence
  hash and chain of custody, privacy/GDPR, retention and sharing, a
  before/during/after checklist and incident steps if exposed.

## 2.31.15 — 2026-12-26

- Username false positives fixed: soft-200 platforms (Bluesky, Reddit, X,
  Instagram, TikTok, YouTube, Telegram, Twitch, Pinterest, Medium, Steam,
  Spotify, SoundCloud, Flickr, Gravatar, About.me) are manual-only links,
  no automatic possible/found (kofas13 report). 12 auto + 34 manual = 46.
  Bluesky/Telegram/Reddit metadata auto-checks removed; Roblox remains.

## 2.31.14 — 2026-12-25

- New neutral OSINT Investigator badge artwork across the public repository edition: header, login, welcome, guide, favicon/PWA icons, README and report exports. All web derivatives are generated from `assets/osint-badge-original.png` by `tools/make_icons.py` and kept under the 150 KB web-asset budget.

## 2.31.13 — 2026-12-25

- Neutral public-repository edition: generic magnifier/shield icon, no deployment-specific branding, domains or personal examples in UI, guide, exports, README or assets. Copyright remains TomReb3l under EUPL-1.2.

## 2.31.12 — 2026-12-25

- Remaining DEMO fixes: image-analysis button re-enables as soon as the result/error renders (follow-up reloads cannot leave it disabled after the DEMO sample), and selecting/cropping an image enables it.
- Redacted export checkbox is exactly 18px (width/height/min/max/flex pinned, cannot stretch).
- Settings Modules & API keys show a loading spinner with aria-busy instead of an empty panel while loading.
- Synthetic placeholders/examples only: username demo.user.example (not torvalds), plate ΑΒΓ-1234 (not ΙΥΑ-1234), narrowing "Πόλη | επάγγελμα" (not Πόλη αστυνομία), phone/IP/email/company examples synthetic.
- Phone DEMO is +1 202-555-0123: valid NANP fictional 555-01xx range, country shown as ΗΠΑ (USA) with a synthetic/no-subscriber note (the old +1 555 area code had no country).
- IPQualityScore insufficient-credits is labelled an admin issue (check/renew credits or plan in Settings), never a negative finding and not fixable by the investigator/DEMO.

## 2.31.11 — 2026-12-25

- Full DEMO retest fixes: demo notifications return the normal object shape; Recent/Activity show explicit DEMO empty states; one DEMO banner stays visible and wraps without clipping through connectivity/settings/language changes.
- IP special ranges are classified precisely (192.0.2.1 is TEST-NET-1 documentation, not RFC1918; CGNAT/benchmarking/ULA/multicast/reserved audited).
- Stale file/image/other results and toasts clear before Dark Web/Social/new investigations; reverse-photo DEMO sample explicitly enables image analysis.
- Synthetic placeholders only: name example is not a real person, BTC DEMO is the burn/inert address with no external call (not genesis), phone DEMO is +1 555; AbstractAPI invalid on a synthetic number is explained as expected.
- Capability card/settings show a loading indicator; redacted export checkbox is fixed at 22px and cannot stretch.

## 2.31.10 — 2026-12-25

- macOS CI fix: build jobs get an explicit 35-minute timeout (macOS was cancelled after 15m while Windows/Linux passed, so the release was skipped); fail-fast stays off so one OS never cancels the others.
- Faster CI tests, same coverage: tools/run_ci_tests.py lowers the PBKDF2 cost only inside the test process for disposable test users (locally ~201s -> ~87s); production password/backup defaults stay 600,000 iterations, pinned by regression tests. No pip self-upgrade in CI.

## 2.31.9 — 2026-12-25

- Windows CI fix: every subprocess text capture decodes explicitly as UTF-8 (errors replaced), so Greek child output cannot crash the cp1252 reader thread or leave stdout as None; regression audit covers all subprocess.run(text=True) calls.

## 2.31.8 — 2026-12-25

- CI fix: make_icons preserves optimized neutral icon derivatives and quantizes regenerated photographic icons below 150 KB.
- Windows fix: clear_investigations reconfigures stdout/stderr/stdin to UTF-8 so Greek output cannot crash on cp1252 consoles.

## 2.31.7 — 2026-12-25

- Reverse-photo sample/upload preview uses a local data: URL (production CSP img-src allows data:, not blob:) and waits for decode, so the image is actually visible in the browser.
- Exactly one global DEMO banner: result/API-keys/capture/quick secondary banners removed or hidden; local locked/read-only notes remain plain text.
- Settings back restores the exact previous section and scroll position, keeping the current result visible instead of forcing Research/home.

## 2.31.6 — 2026-12-25

- Reverse-photo preview waits for real image decode, shows dimensions, and reports undecodable formats clearly; old preview object URLs are revoked.
- Main navigation pill is centred and hugs its buttons (no full-width empty halves); phone bottom nav stays centred/equal.
- Settings back (and leaving the settings hash) returns to Research/home with focus on the target field.
- Duplicate DEMO banners removed: one global banner, short section/result notes, settings-specific copy only inside Settings.
- Social search button always resets (success, duplicate, cancel, setup error, quick mode).

## 2.31.5 — 2026-12-25

- Reverse photo: safe locally-generated DEMO sample image (no person), preview/crop/analysis; demo ephemeral, not stored.
- Demo controls/copy ephemeral without evidence/case; API-keys demo banner; Tools web evidence capture locked UI/API 403.
- No empty demo navigation in Tools; no double numbering in Dark Web/reverse-photo steps.
- Hudson Rock/IPQualityScore failures/credits are clear unknown, never not-found.

## 2.31.4 — 2026-12-25
- Full DEMO fixes: visible version in header/footer/guide; demo copy never promises saved/Recent history; demo UI/API blocks quick-case creation, 2FA enrolment, revoke-other-sessions and case exports (403).
- Dark Web standalone search returns a mentions-only result (Hudson Rock metadata + manual links/queries/timeline), DEMO example included, lock chip says Dark Web (not Domain).
- Social search shows progress in its own section and restores its button; Zerion zero/burn address is a clean unknown/not-applicable row without a provider call; IPQualityScore credit exhaustion and Hudson Rock failure are clear unknown states.
- Personal API keys per investigator (encrypted, personal → central priority, per-user/source quota, admin status/usage only, DEMO cannot store). Guided reverse photo search: upload EXIF/GPS/hash, local crop region (download/use), manual Google Lens/Yandex/TinEye/Bing steps, researcher-recorded possible social URL/username candidates with username/social + URL pivots; no face recognition/identification, possible only with human confirmation, demo ephemeral with no photo stored.

## 2.31.3 — 2026-12-24
- Test/demo accounts cannot change their own password: header/Security button hidden, direct `/api/auth/change-password` call rejected 403 EL/EN with contact-administrator message.
- Admin password reset remains available for demo accounts and never sets forced change; legacy demo forced-change flags clear at sign-in/marking and password-expiry policy does not trap shared demo accounts. Normal investigators unchanged.

## 2.31.2 — 2026-12-24
- Ephemeral test/demo accounts: admin marking/demo role, no stored investigations/recents/activity/cases/notes/evidence/pivots/notifications/shares/drafts, no leakage between testers, current-session export only, minimal audit (type/count/format), old demo history cleanup only via admin dry-run counts + exact username + `ΚΑΘΑΡΙΣΜΟΣ DEMO`.
- Correct IP/IBAN/tax-id lock chips; export panel stays open; redacted exports verifiable with banner/masked-field count in HTML/PDF/JSON/TXT/dossier and marked STIX/CSV.
- OTX pulses with no visible target link are not named; social-bio domains are not pivots and GitHub blog pivots carry provenance.

## 2.31.1 — Remaining DEMO fixes + export audit

- Email/domain null MX (`0 .`) correctly shown as no mail service in
  summary and DNS table (root exchange no longer stripped to `0 `).
- Crypto/IBAN card accepts a valid IBAN (and vice versa); DEMO buttons
  for both wallet and IBAN. Name/Company card has visible DEMO ΑΦΜ/VAT
  button and tax-id targets route to tax-id lookup.
- DEMO file button uploads safe `osint-demo.txt` via `/api/file` and
  renders the result; file-upload button scrolls to the evidence input.
  Realistic phone examples replaced with fictional 6900000000.
- Source counters mark unknown rows failed by label/section tokens;
  OTX pulse names labelled community reports, not pivots; social-profile
  bio domains excluded from pivot extraction.
- Export audit: case HTML/PDF/JSON/TXT/dossier/ZIP (manifest SHA-256
  verified), STIX/CSV, map GeoJSON/CSV, redacted variants — redaction
  now actually applies to HTML/PDF/JSON/TXT (screenshots excluded from
  redacted PDF) with `-redacted` filenames. New per-investigation export
  buttons + ACL-checked `/api/investigations/{id}/export`
  (HTML/PDF/JSON/TXT, redacted option, audit log).
- Static cache-busting bumped to v2.31.1.

## 2.31.0 — Live DEMO findings fixes

- Social: exactly 28 auto checks (12 confirmed-category + 16 probable, incl. Hacker News/Keybase/Mastodon/Tumblr/WordPress/Patreon) + 18 manual = 46; all auto statuses visible.
- Domain/IP card accepts IP; Greek plate ΑΒΓ1234 without hyphen accepted.
- Email null MX consistent; phone carrier conflict + likely fictional number explained.
- Dark Web non-onion selectors not labelled invalid onion; Social/Dark Web results stay in-section.
- New investigation clears; stale errors removed; per-card input; source counters include unknown; pivots documented only, raw URLs hidden.
- Duplicate wording without case assumption; guide search HackerNews; safe DEMO tax-id/file/wallet examples.
- Static cache-busting bumped to v2.31.0.

## 2.30.0 — Application icon

- New application icon in header, sign-in, welcome,
  guide, favicon/PWA/apple-touch icons, README and HTML/dossier/PDF
  reports (small embedded copy, alt text everywhere).
- Original 1254×1254 emblem preserved at
  `assets/neutral-icon-original.png`; web derivatives are circularly
  masked with transparent corners and optimised
  (512/256/128/64 logo, 32/16 favicon, 192/512/maskable PWA icons).
- `tools/make_icons.py` regenerates PWA icons from the emblem.
- Static cache-busting bumped to v2.30.0.

## 2.29.1 — Hacker News false-positive fix + social audit

- Hacker News profile HTML returns HTTP 200 with “No such user.” for
  missing users, so it is no longer treated as proof of existence.
  The profile check now uses the official Hacker News Firebase API
  (`/v0/user/<id>.json?shallow=true`): an object with the exact
  case-sensitive id = found, JSON `null` = not found, non-200 or an
  unexpected payload = unknown. Public metadata follows the same rule.
- Audited all 46 social platforms (12 confirmed / 16 probable /
  18 manual, all HTTPS templates): reliable platforms now also reject
  soft-404 title/heading wording (“user/page not found”, “no such
  user”, …) as not found, and a profile URL redirecting to home/login
  is unknown instead of found. Probable/manual categories unchanged.
- Static cache-busting bumped to v2.29.1.

## 2.29.0 — Investigator chooses the search type

- Search-type cards now lock the type: the investigator's choice is
  enforced and shown as “🔒 Your choice”. In “All — paste anything”
  autodetect is only a suggestion badge and never blocks.
- Greek name/surname (ΠΑΠΑΔΟΠΟΥΛΟΣ) is always a person suggestion in
  frontend and backend, never a username error. An ambiguous bare
  lowercase Latin word shows Name/Username chips instead of an error;
  a stale Username choice with a Greek name offers a one-tap switch
  to Name. Explicit person/username choices are never overridden.
- All Unicode scripts (Cyrillic, Arabic, Hebrew, Armenian, Georgian,
  CJK, kana, Hangul, accented Latin) are person names, never username;
  exact-name queries plus safe transliteration where letter-based
  (CJK/kana/Hangul exact only, no invented romanisation). Root cause
  fixed: JS \W is ASCII-only, now \p{L}\p{M}.
- Static cache-busting bumped to v2.29.0.

## 2.28.2 — Zerion/Etherscan key acceptance fix

- Zerion key test no longer uses the zero/burn address, which Zerion
  now rejects as untrackable with HTTP 400 (official changelog
  2026-12-15); it uses authenticated `GET /v1/chains/ethereum`
  (Basic auth, key as username, empty password).
- Etherscan `getapilimit` now sends `chainid=1` with module/action
  and apikey, per Etherscan API V2.
- Pasted keys are cleaned of whitespace/newlines/surrounding quotes
  before test/save. Settings button is “Test & save”: an accepted
  typed key is stored encrypted immediately and status refreshes;
  a rejected key stays in the box. Provider error detail is shown
  sanitized, never with the key.
- Welcome modal is compact again (max 680px) with Start guide /
  Later / Do not show again in one row on phone and desktop;
  smaller buttons/fonts on very narrow screens, no overflow.

## 2.28.1 — API-key cards redesign

- Replaced the wide 6-column API-key status table (narrow columns,
  actions clipped on the right, very tall rows) with compact cards:
  one per site in a full-width grid (phone 1 column, desktop 2–3
  columns by width), prominent ✅/⚠️/❌ status, short plan line,
  remaining quota in one line with a bar, last test and get-a-key
  link, comfortable key input and save/test/delete always visible.
- Full plan text, detailed quota/use and admin limit controls move
  behind closed "Plan & quota details" (progressive disclosure).
  Summary, filters and provider search unchanged; EL/EN; no
  function removed and keys still only shown as …last4.

## 2.28.0 — Clear API-key status table

- Settings → Modules & API keys and the setup wizard now open with a
  plain summary (free core X/6, free bonus X/5, paid optional X/2 with
  key) and one table of every keyed site: ✅ has key · tested
  (…last4), ⚠️ has key with no successful test, ❌ no key — plus
  plan (free/bonus/paid), remaining quota/use, last test date/result
  and the official get-a-key link.
- Filters All / With key / Without key and provider search; rows
  keep the existing save/test/delete actions and quota controls.
  Keys are still only ever shown masked as …last4. Full-width on
  desktop, stacked rows on phone, EL/EN.

## 2.27.2 — Full-width responsive layout

- Removed the 1120px centred tidy cap and other narrow page caps.
  Header, navigation, search, results, Social/Dark Web/Activity/
  Tools, Settings and Guide now use the whole available width on
  phone, tablet, desktop and ultrawide screens, with only a small
  fluid safety margin (safe-area aware on phones).
- Card grids reflow to the extra width instead of leaving large
  side gaps. No function changed.

## 2.27.1 — Header account visible, Guide before Settings

- The account badge (username · role) is always visible in the slim
  header, outside “⋯ More”, on desktop and phone (truncated safely
  on narrow screens, full value in the tooltip).
- Inside “⋯ More”, Guide now comes before Settings; language,
  connectivity, recheck, palette and the account actions (change
  password / sign out, at the end) keep their previous order.

## 2.27.0 — Tidier UX, one central search

- Slim header: brand, notifications and “⋯ More” only; language,
  connectivity, recheck, palette, settings, guide and account move
  into the More menu on desktop and phone alike.
- Grouped pill navigation: Investigate/Cases/Recent · Social/Dark
  Web · Activity/Tools. Home puts the single search box first;
  search-type cards become compact chips below it (horizontal scroll
  on phone), options/details/Tor guide start closed.
- Consistent spacing, cards, typography and touch targets;
  Social/Dark Web/Activity/Tools centred at readable width.
  No function removed; result flow stays 1 What we found →
  2 Search elsewhere → 3 Tools → 4 What to do now.
- Design models documented in docs/UX_MODELS_EL.md (Maltego,
  SpiderFoot, Hunchly, OSINT Framework, IntelTechniques,
  Sherlock/Maigret: what was kept and rejected).

## 2.26.0 — Extended Dark Web section + Tor guide

- Dedicated Dark Web section in the main navigation (desktop and phone
  bottom bar), like Social Media: central mention search for email,
  username, domain, phone, wallet, name or .onion, with ready exact
  queries and a simple 1–4 flow for non-technical investigators.
- Results keep mentions separate and clearly labelled “a mention, not
  a confirmed finding”, with a metadata-only timeline carrying date,
  source, confidence and caveat. Hudson Rock metadata remains the only
  automated clearnet call; Ahmia / Intelligence X / ransomware.live
  remain manual links per their terms.
- EL/EN Tor guide in the section and in-app guide: separate
  research-only computer/VM, official updated Tor Browser, Safest
  security level where possible (JavaScript off), no add-ons, no
  personal/agency accounts or case details, public mentions only,
  record source/date/selector/metadata/SHA-256, legal basis and agency
  procedure. Official Tor Project links verified 2026-12-24.
- Hard limits unchanged: the app never connects to Tor/.onion, never
  downloads, and does no login, purchase, contact, credentials or
  leaked-content handling. 402 tests.

## 2.25.1 — Bare name/surname search fix

- A bare name or surname (ΠΑΠΑΔΟΠΟΥΛΟΣ, Γιώργος Παπαδόπουλος, Papadopoulos,
  Giorgos Papadopoulos; Greek any case/tonos, hyphen/apostrophe, Latin
  Titlecase/ALL-CAPS) is now detected as a person search in "All —
  paste anything", never a username error. Lowercase Latin without
  spaces (torvalds, demo-investigator) stays a username; the
  Username card forces that reading, the Name/Company card forces
  person (company hints still route to company).
- Person results join the simple numbered flow: 1 What we found
  (name, Greeklish variants, candidate usernames, narrowing) →
  2 Search elsewhere Google/Bing/DuckDuckGo/Yandex with ready exact/
  reversed/Greeklish queries and optional city/profession narrowing
  fields → 3 Social/platform manual searches → 4 What to do now.
  Namesake warning stays prominent: same name ≠ same person.
- Guide EL/EN + what's-new updated. 393 tests.

## 2.25.0 — Crypto bonus keys: Zerion + Alchemy + Etherscan

- Free-plan bonus keys for EVM (0x…) wallets, official docs/pricing
  checked 2026-12-24, outside the capability score (100% without):
  Zerion Developer $0, 2,000 requests/day, 3/sec (DeFi positions/PnL/
  chart ≤25% of quota) — portfolio/tokens/DeFi positions across chains,
  USD total, spam/trash labelled and excluded from the total;
  Alchemy Free 30M Compute Units/month, 15/sec — token balances on
  Ethereum/Base/Arbitrum/Optimism/Polygon with metadata/USD prices,
  no-metadata/price tokens labelled possible spam/unverified, partial
  network errors stay unknown; Etherscan API V2 free 3 calls/sec, up to
  100,000/day, selected chains only (Base/BNB paid), no PRO endpoints —
  recent Ethereum transactions + official quota remaining
  (getapilimit) in the meter.
- One call per provider per investigation; silent without a key;
  provider error = unknown, never "not found"; key test uses the zero
  address; keys encrypted, shown only as …last4; wizard/settings bonus
  steps last; quota meter: Zerion estimate, Etherscan official +
  estimate, Alchemy local calls only (CU limit, remaining in dashboard).
- Privacy: the wallet address is sent to the provider only when the
  admin configured a key and the module is enabled. Wallet ≠ identity;
  USD values are provider estimates at check time; spam labelling is a
  hint, not proof. 44 modules. Guide EL/EN updated.

## 2.24.1 — External-links audit + crypto wallet fix

- Wallet: TRON (USDT-TRC20), LTC, DOGE, XRP and SOL are now recognised
  as wallets (checksum-validated where the chain has one) instead of
  falling through to a username scan with no results; wallet URIs
  (bitcoin:…) and pasted whitespace are normalised.
- ETH balance falls back to a public JSON-RPC when Blockscout is
  Cloudflare-blocked (403 on datacenter IPs).
- Wallet/IBAN results join the simple numbered flow: balance/network
  visible in «1. What we found», search engines, explorers, next steps.
  API failure shows an explicit unknown state, never a blank result.
- Link audit: Discord/Strava manual templates no longer pretend a
  username works where a numeric ID is required.
- LTC/DOGE balance via litecoinspace/BlockCypher first (Blockchair
  blacklists datacenter IPs, HTTP 430); ETH RPC fallback tries
  Cloudflare then PublicNode.
- Research requests through an operator egress proxy no longer fail
  the SSRF DNS check on the proxy's private DNS answer (IP-literal
  and blocked-name checks still apply; web capture unchanged).

## 2.24.0 — Simple numbered flow + phone tools

- Phone/e-mail/username/domain/IP result: **1. What we found** →
  **2. Search elsewhere** (Google/Bing/DuckDuckGo/Yandex ready queries;
  phone +30/0030/national/spaced) → **3. Tools** → **4. What to do now**.
- Phone tools manual official links: foritotita.gr, Truecaller, tellows,
  Sync.me, Hiya, NumLookup, PhoneValidator (checked 2026-12-23).
  Truecaller: no free/public lookup API for this use, manual only,
  sign-in/research-account/terms warnings, no automatic finding/owner ID.

## 2.23.0 — No floating bar, centred nav, Social Media section

- Result actions (Save to case / Dossier / Share / Delete) are no
  longer floating/sticky on desktop or phone: they sit in the normal
  flow after findings, next steps and details.
- Main navigation (Investigate / Cases / Recent / Activity /
  Social Media / Tools) is centred; adding items grows it
  symmetrically around the centre. Phone bottom bar likewise centred
  with six equal items.
- New dedicated **Social Media** section: one username search across
  46 platforms grouped confirmed (12) / probable (16) / manual (18),
  with per-category guidance. Recommends signing in in the browser
  with a separate research account (not personal) for more findings;
  warns never to violate platform terms, never use a false identity
  or contact/monitor without legal basis, and never give social
  passwords to the app — no social credentials are stored.

## 2.22.2 — Layout fix, no empty column

- Explicit single-column grid areas for every top-level section:
  navigation, section panel and content each span the full width.
  No reserved/empty left sidebar column on Home, Cases, Recent,
  Activity or Tools, desktop or phone.
- Home is only the full-width quick-investigation box with the
  search-type cards and short case selector; nothing below it.
  Case filters live only in Cases; export only in Tools.
- `styles.css`/`app.js` are versioned (`?v=2.22.2`) and served
  `no-cache`, so Firefox/phone cannot mix new HTML with stale
  CSS/JS layout from cache.

## 2.22.1 — Clean home, investigation only

- Home shows only the search-type cards, investigation box/button and
  the short case selector. Nothing else is visible on entry.
- Team activity, what changed, assigned cases, capability card,
  recent/favourites, the case list/workspace, export and
  search-across-all moved to dedicated sections: **Cases**,
  **Recent**, **Activity** and **Tools** (export + web capture).
- Clear EL/EN navigation on desktop (main nav) and phone (5-item
  bottom bar); choosing a section closes every menu. Opening an
  investigation returns to the findings on Home; case tabs open the
  Cases workspace; capture actions open Tools.
- Privacy unchanged (v2.21): activity/team data still only for those
  entitled; admin keeps the central picture.

## 2.22.0 — Search-type cards + findings-only result

- Home screen summary cards per search kind (Phone, E-mail,
  Username/Social, Domain/IP, Name/Company, Vehicle, Crypto/IBAN,
  File/Image, and 🧅 Dark Web separate): each card states what you
  search, what you will find, the sources, the limits/warnings and
  the next steps; selecting a card adapts the field example/hint and
  target type. Paste-anything with automatic detection remains
  («Όλα — επικόλληση»).
- Result page shows findings only: target → «Τι βρήκαμε» →
  numbered «Τι να κάνεις τώρα» steps (next steps + pivots unified,
  run buttons kept) → Dark Web section separate as before →
  «Λεπτομέρειες ανά πηγή» closed (source badges, sections, caveats,
  manual checks, hash matches, watch history, source list).
- Technical metadata (id/type/date/user/confidence/SHA-256), manual
  foritotita/OpenCar forms and secondary actions are collapsed
  («⋯ Περισσότερα — Τεχνικά στοιχεία & ενέργειες»,
  «Χειροκίνητος έλεγχος»); share panel stays a closed details.
  No backend/data changes.
- In-app guide EL/EN: new «search-cards» section (34 sections),
  whats-new v2.22.0.

## 2.21.1 — Menu auto-close

- Every menu/dropdown/popover now disappears as soon as a choice is
  made: header «⋯ Περισσότερα» (e.g. More → Settings on phone no
  longer leaves the menu covering the screen), case-tabs
  «⋯ Περισσότερα», result «⋯ Περισσότερα» actions and the share
  panel. Sidebar accordion choices (case / recent / export) collapse
  the accordion on phone; forms, filters and search inside it stay
  open while in use.
- Menus also close on a tap outside, on Esc and on any screen/tab
  change; opening one menu closes the others. Overlays (guide,
  notifications, command palette, welcome, change password) close on
  backdrop tap/Esc and opening one closes the others (a forced
  password change still cannot be dismissed).
- Select choices close their menu once the value is chosen (language,
  confidence); step-towards-a-choice selects (share recipient/level,
  assign-to-case) stay open until the action button.
- Result-menu actions (pin/watch/legal hold/verify/copy/assign/
  recheck) and share send/revoke now confirm with a toast, since the
  menu itself closes.
- Fixed a duplicate case-tab click handler that also fired for the
  «⋯ Περισσότερα» button (no data-tab) and hid every tab pane.

## 2.21.0 — Strict investigator privacy + sharing + clear-all

- Investigators no longer see each other's work anywhere (backend
  ACL, not just UI): investigations, cases, notes, evidence, pivots,
  graph, map, timeline, correlations, seen-before, palette,
  dashboard, search, exports, notifications and monitoring.
  Only the administrator has the central picture of everything.
- Legacy open cases (no members) close automatically to
  creator/assignee/admin; unassigned investigations belong to their
  creator. DEMO cases: admin or explicit share only.
- «🔒 Κοινοποίηση / Share» on investigations and cases: send to a
  specific investigator/administrator with view or edit level,
  revoke any time, recipient notification carries no target/case
  content, audit-logged. Sharing one investigation shows only that
  investigation; sharing a case shows the case.
- Admin Settings → System → «Καθαρισμός όλων των ερευνών»: fresh
  start with mandatory encrypted backup first (or explicit skip),
  typed ΚΑΘΑΡΙΣΜΟΣ confirmation, keep-empty-cases or delete-cases
  choice; users/settings/API keys/2FA preserved, audit replaced by
  one counts-only record. Equivalent CLI: `clear_investigations.py`
  (--dry-run supported).

## 2.20.1 — AbstractAPI Phone Intelligence (401 product mismatch fix)

- Root cause: AbstractAPI phone lookup is two products with separate
  keys/endpoints (official docs checked 2026-12-23) — Phone
  Intelligence `phoneintelligence.abstractapi.com/v1/` (main, Bearer
  header, grouped blocks) and Phone Validation
  `phonevalidation.abstractapi.com/v1/` (legacy, api_key param, flat
  fields). The app only called Validation, so an Intelligence key
  that worked from PowerShell got HTTP 401 in the UI.
- Phone Intelligence is now the default/main product. Settings show a
  product selector; “Test key” tries Intelligence first and falls
  back to Validation only on 401/403, reports which product the key
  belongs to, and stores it (wizard test-and-save too). Research
  calls only the stored product — one call, no double quota.
- Whitelist parser for both response shapes (validity, carrier as
  reported with the same porting caveat, line type, country/location;
  Intelligence adds line status/VoIP/minimum age/risk hints).
  Registration/owner name, messaging e-mail and breach content are
  never requested (Intelligence `fields` whitelist) or stored.
- Plain EL/EN 401 guidance in results and key test: likely key of the
  other product, where to get/test the right one. Free limits
  unchanged (100 requests at signup, 3/sec, 190+ countries).

## 2.20.0 — API-key usage meter / remaining quota

- Per-provider remaining-quota bar in Settings → Modules & API keys,
  capability meter and wizard, plus a low-quota warning on results:
  used X/Y, ~Z remaining, reset date (UTC), warning below 20% and on
  HTTP 429 (result = unknown, never "not found").
- Local counter (DB, UTC day/month) records every real keyed call from
  this installation — success, 429 and other statuses; no key and no
  target stored. Key tests count as real calls.
- Official remaining when the provider documents it: AbuseIPDB
  X-RateLimit-* and urlscan X-Rate-Limit-* headers, Shodan api-info
  query credits and SecurityTrails account usage on key test.
  Otherwise an honest estimate from local use vs the known free-plan
  limit (VirusTotal 500/day, AbuseIPDB 1,000/day, OTX 10,000/hour,
  Pulsedive 50/day+500/month, AbstractAPI 100 total at signup,
  IPQualityScore 35/day+1,000/month; urlscan/Shodan/HIBP/
  SecurityTrails plan-dependent = unknown until admin sets a limit).
  Use of the same key in other tools is invisible to the estimate.
- Admin can override the assumed limit/period or reset the counter
  (audited). Investigator read-only; viewer sees no key/quota detail.

## 2.19.2 — General aesthetic alignment pass

- Design tokens: one spacing scale, one control height per context
  (44px desktop / 48px phone rows, 56px hero search), consistent card
  padding/radius/borders and heading hierarchy on every screen.
- Header controls all the same height on one line; hero target/button
  equal height; case select/button/detected-type share one baseline.
- Case filters are a 2-column grid with fully visible labels (was three
  squeezed boxes with truncated text); history filters are grid cells
  instead of one squeezed row. Checkboxes are fixed squares aligned with
  their label text (no longer stretched tall).
- Case tabs are equal grid cells; settings modules use two aligned
  columns on wide screens; guide/dialog/auth controls aligned, confirm
  dialog buttons equal width/height; badges/chips/tables/pivots/sticky
  bars aligned. Mobile header menu one line, segmented control equal
  height. Full-width layout retained, no horizontal overflow.
- CSS only. No functional or wording changes.

## 2.19.1 — Responsive full-width layout

- The app now uses the whole available screen width on desktop and phone:
  the old 1560px centred column (large empty margins on wide monitors) is
  gone. Layout is fluid with proportional padding; sidebar scales
  320–420px, content/cards/tables/results fill the rest. Width is capped
  only at 2560px on ultrawide monitors so text lines stay readable.
- Phone (320–430px): full width, tighter padding, no horizontal overflow;
  tablet keeps a narrower sidebar. Guide/settings overlays widened.
- No functional changes.

## 2.19.0 — Simple UI for the average investigator + delete investigation

- Delete button next to every investigation (lists, recent, result sticky bar):
  plain EL/EN confirmation, soft-delete to the existing trash (30 days),
  Undo toast + restore endpoint, viewer cannot delete, case ACL enforced,
  audit without content. Pinned / starred / legal-hold / DEMO items are
  refused with a plain-language explanation.
- Home on one phone screen: “Τι ψάχνεις;” paste → Έρευνα visible without
  scroll; type/confidence/depth options and examples collapsed; compact
  header with “⋯ Περισσότερα” menu on mobile.
- Result order: “Τι βρήκαμε” conclusions → “Τι να κάνεις τώρα” (next steps +
  next items) → collapsed “Λεπτομέρειες ανά πηγή”; Dark Web section stays
  separate and clearly labelled; sticky Save-to-case / Dossier / Delete;
  secondary actions under “⋯ Περισσότερα”.
- Case tabs: frequent first (Summary, Investigations, Next items, Notes,
  Dossier), advanced under “⋯ Περισσότερα” on mobile; history filters collapsed.
- Toasts instead of alert in basic flows, draft autosave (target + note,
  per user, cleared on logout), search progress with elapsed time + cancel,
  plain-language labels with ? explanations.

All notable changes, newest first. Versions 2.x are the Python edition
(local investigator app + Docker server), bilingual Greek/English.

## 2.18.1 — Layout fix: long finding values wrap inside the card
- Fixed a result-layout bug seen on the server (Dark Web section, also
  other checks): a long caveat/value rendered inside a `nowrap` badge
  squeezed the label column to one character per line ("Manual mention
  checks" vertical) and overflowed the card horizontally.
- General fix for every findings section, not only Dark Web: badges wrap
  (`white-space: normal`, `max-width: 100%`, `overflow-wrap: anywhere`),
  report tables use fixed layout with `min-width: 0` cells, caveats /
  warnings / links / chips / pivot rows wrap long URLs and tokens, guide
  tables scroll inside their wrapper on phones, and dossier/report HTML
  tables get the same fixed-layout + wrap rules. No functionality or
  source changes.
- Intelligence X manual link now only for validated strong selectors
  (official IntelX product page, checked 2026-12-23: email, domain,
  URL, IP/CIDR v4+v6, international phone, Bitcoin/Ethereum, MAC, IPFS
  hash, IBAN; domain normalised without path, Greek phone to +30).
  Names/usernames/companies/plates/tax IDs/generic hashes get EL/EN
  guidance instead of a failing link, plus a suggested selector from
  the findings when one exists.

## 2.18.0 — 🧅 Dark Web mentions only (separate section)
- New separate, clearly labelled **“🧅 Dark Web — mentions only”** section
  in results and dossiers, visually distinct with a permanent warning:
  no .onion access, no Tor, no downloads of files/credentials, no
  purchases/bypasses. Mentions are possible/unverified and never mixed
  with confirmed findings; correlation of the same .onion address is
  probable-mention only, never identity.
- Hudson Rock Cavalier community endpoints (free, no key; provider limit
  50 req/10 s, local cap 1/s + 30-min cache) for e-mail/username/domain:
  infostealer-log metadata only (counts, stealer families, compromise
  dates, login hosts). The target is sent to Hudson Rock (clearnet third
  party; also in Passive profile — no target/.onion contact; admin can
  disable the module). Whitelist parser discards passwords, credentials,
  cookies, computer names, IPs, malware paths and third-party
  e-mails/usernames. Source failure = unknown, never "not found".
- Ahmia / Intelligence X / ransomware.live are **manual links only**,
  verified against their terms 2026-12-22: Ahmia publishes no
  API/scraping licence; IntelX forbids free-tier API integration into
  services; ransomware.live legacy API is personal-use/relay-restricted
  (claims unverified, Source: Ransomware.live). The query leaves to a
  third party only on investigator click.
- New target type **.onion**: paste-anything detection, offline Tor v3
  validation (56-char base32, SHA3-256 checksum, version 0x03; legacy
  v2 flagged deprecated), no network contact. Redacted exports mask
  .onion addresses. 41 modules, separate admin on/off for dark-web
  modules, bilingual in-app guide section.

## 2.17.0 — Phone validation: AbstractAPI + IPQualityScore (free bonus)
- Two new phone-only modules (40 total) with admin API keys (encrypted,
  …last4, test & save in Settings/wizard, official links/limits/check
  date). Official pages checked 2026-12-22: AbstractAPI Phone Validation
  free = 100 requests at signup, no card, 3/sec, 190+ countries (monthly
  renewal not promised on the pricing page); IPQualityScore free =
  1,000 lookups/month, 35/day, business e-mail required, 150+ countries.
- Results: validity, line type, country/location, VoIP/prepaid/fraud
  score (IPQS), and carrier **as reported by the source**. AbstractAPI
  documents carrier as "registered with", IPQS as "assigned to" —
  neither guarantees the current/ported carrier. Greek numbers still
  need foritotita.gr confirmation; reported-vs-prefix-allocation
  mismatch is flagged as possible porting, not certainty.
- Privacy: silent without a key; with a key + module enabled the number
  is sent to the provider (also in quick search and Passive profile —
  third-party lookup, no target contact; admin can disable the module).
  Owner name / associated e-mails from IPQS are discarded by whitelist
  parsing and never shown or stored. Errors/quota (422/429/401/403/
  network) are *unknown*, never "not found".
- Capability: both are free bonus outside the core score (small
  quotas/business e-mail), shown last as skippable wizard steps; 100%
  still needs no payment and no bonus registration.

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
