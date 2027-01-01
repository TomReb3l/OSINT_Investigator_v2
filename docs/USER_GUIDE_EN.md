# OSINT Investigator — User guide

<!-- Generated from app/guide.py by tools/export_guide.py. -->

Version 1.9.15 · 2027-01-01

## Welcome — what OSINT Investigator is

OSINT Investigator is an open-source intelligence (OSINT) tool for professional investigators. You paste a target — phone, email, username, domain, IP, URL, vehicle plate, tax ID, wallet, IBAN, a person or company name, a hash or a file — and the tool queries public sources, organises findings into a case, links them in an entity graph, detects correlations and produces a case dossier ready to print/PDF with integrity hashes and an audit log.

It runs in two ways: on a shared service server (like the one you are using now) or locally on each investigator's own computer (.exe / launcher), where data stays on their disk. Either way, research needs internet because sources are external; stored cases, notes and dossiers remain available offline.

- One central bar: paste anything, the type is detected automatically.
- Cases with investigations, web evidence, entity graph, timeline, notes and audit.
- Quick search without a case and without saving, for field checks.
- Watch monitoring with automatic re-checks and change notifications.
- Bilingual Greek/English interface (EL/EN selector, top right).
- Mobile-first: designed for phones first, installable as an app (PWA).

> ⚠️ Before anything else: if 2FA is not enabled on your account, enable it now from the “🔐 Enable 2FA now” button in the yellow banner on the home screen (or Settings → Security). Without it, anyone who steals your password gets into every case.

> 💡 Start with “First steps”, then read “Confidence levels” — that is the key to interpreting every result correctly.

## What it does NOT do — limits, legality, ethics

> ⚠️ Public sources only. The tool does not identify owners of phones, emails, IBANs, wallets or plates, shows no passwords or breach contents, bypasses no logins/CAPTCHAs and performs no facial recognition.

- Every investigation needs lawful authorisation and a documented legal basis — fill in that field on each case (e.g. prosecutor order number).
- An OSINT finding is an indication, not proof. Verify before any operational use and cross-check with independent sources.
- Do not enter data you are not entitled to process. Third-party personal data (e.g. name/address from VIES) must be handled under your service's rules and data-protection law.
- Do not use the tool to monitor people without an official reason. Every action is written to the audit log with user and time.
- Search links (dorks) open in search engines; what you open there is your responsibility. Never download illegal content.
- The separate “🧅 Dark Web — mentions only” section gives metadata/mentions from clearnet indexes and manual links; the tool never connects to .onion services, downloads no files/credentials and does not use Tor.

When a source does not answer, the result says “unknown” — never “not found”. Absence of a result does not prove absence of activity.

## 🛡️ OSINT safety — neutral accounts and OPSEC

> ⚠️ Read this before your first investigation, even if you are not technical. In OSINT the risk is not only finding the wrong fact: you can reveal who you are, alert the target, infect your device, or harm an innocent namesake. If you do not understand something, stop and ask the responsible person/admin before clicking.

A neutral research account is an account created only for research, with organisational approval, without personal or official details that identify you. It does not mean a false identity: do not impersonate another real person, create fake documents, bypass age/identity checks, or violate platform terms.

- Use a separate neutral e-mail for research only, separate social accounts and separate API accounts. Never a personal e-mail/social account and never an official e-mail/account showing unit, rank, full name or phone, unless service procedure explicitly requires it.
- Every neutral account: a unique long password in a password manager, 2FA on, backup codes off the phone, no personal photo, contacts, location, date of birth or recovery details leading back to you. Do not sync contacts and do not link personal accounts together.
- A separate browser profile for OSINT only, with no personal bookmarks, autofill, saved cards or personal sessions. Before opening a link, check which account you are signed in as; a like, follow, view, join or message can alert the target.
- No contact, friend/follow, message, call, purchase, sign-up or monitoring without a legal basis, organisational approval and a recorded reason. “It is public” does not automatically make collecting, keeping or sharing it lawful.
- API keys only from a neutral/approved account, never a personal card for official use without approval. A key is a secret like a password: never in chat, screenshots, e-mail, case notes or shared files.

- Device: updated OS/browser, antivirus, screen lock, encrypted disk. For risky links/files prefer a separate device or a VM that can be wiped, per service policy.
- Network/VPN: a VPN mainly hides your IP from the website; it does not make you anonymous. It does not hide your account, cookies, browser fingerprint, behaviour mistakes or data you give away. Do not trust unknown free VPNs/proxies and do not bypass your organisation's network policy.
- Links and downloads: check the domain before clicking, do not open attachments/executables/macros from a target, and do not install a “viewer/codec” a page asks for. Download only when needed, in isolation, scan it and keep its hash. If it asks for a password, payment or installation, stop.
- Metadata/EXIF: photos/files can hide GPS, device, time and author. Before uploading or sending your own file, strip metadata from a copy; keep the original untouched for evidential value. Reverse image search can reveal that you are searching the image and does not prove identity; never facial identification from it alone.
- Screenshots: they can show notifications, names, passwords, 2FA QR codes, API keys, other cases and location. Crop/cover what is not needed and inspect the screenshot before sending. Never screenshot a secret key/QR.

- Phone/e-mail pivots: carrier, caller-ID name, Gravatar or a linked social account is an indication, not the owner. Do not call/message or trigger password recovery to “confirm” an account; you may alert or lock out the owner.
- Crypto/IBAN: a wallet or IBAN is not a person. Do not send a test amount, connect your own wallet, sign a transaction/message, or download “proof” from a stranger. Labels/explorers can be wrong or stale.
- Dark web: mentions/metadata only here. Do not visit .onion services from a personal/official device or account, do not download, buy, contact anyone, or open leaks/credentials. If ever required, only under official procedure, in isolation, with approval.
- Correlation ≠ identity: the same username, photo, e-mail variant, IP or wallet may belong to someone else, be shared, stolen or old. Actively look for evidence against your hypothesis (bias) and record false positives/namesakes. Never write “this is the offender” from an OSINT indication.
- Sources can lie, be SEO/spam, stale or compromised. “Not found” only when the source explicitly answered; error/403/CAPTCHA/credits = unknown. Cross-check with an independent source before operational use.

- Evidence: keep the URL, date/time and time zone, screenshot/capture, original file and SHA-256 hash. Do not edit the original; work on a copy. Record who collected what, when, from where, and who it was handed to (chain of custody).
- Privacy/GDPR: collect only what the lawful purpose needs, keep it only as long as service/retention rules say, share only with those entitled, and prefer redacted exports. Never put sensitive data in personal cloud, e-mail or chat.
- If you are exposed or make a mistake (clicked a malicious link, sent from a personal account, gave away a password/key, downloaded a suspicious file): stop, do not delete traces, disconnect the network if infection is suspected, change passwords/revoke keys from a clean device, and tell the admin/security officer immediately. A fast report protects you and the case.

1. BEFORE: legal basis/approval recorded? Neutral account and browser profile? 2FA? Do I know what I am looking for and what I will NOT click/download/send?
2. DURING: Did I check account/domain? No contact/follow/like without approval; record source, time, confidence and contrary evidence; no unknown downloads.
3. AFTER: Saved capture/hash and chain of custody; cleaned downloads/screenshots of secrets; shared only with entitled people/redacted; signed out of neutral accounts.

> 💡 Pocket rule: neutral account, separate profile, no contact, no unknown downloads, every finding is an indication until verified.

## First steps in 5 minutes

> ⚠️ Step zero, before any investigation: enable 2FA. It is the first job of every new account — a password alone is not enough for case data.

> ⚠️ Before opening any external link: neutral research account and separate browser profile, never personal/official. Read the “🛡️ OSINT safety” section right before this one.

1. Sign in with the account your administrator gave you. If you were given a temporary password, the app will ask you to change it immediately — set your own, at least 8 characters, not used anywhere else.
2. ENABLE 2FA (do it now, it takes 2 minutes): press “🔐 Enable 2FA now” in the yellow banner on the home screen — or Settings → “🔐 Security / passwords” tab → “Two-factor authentication (2FA)” card. Install an authenticator app on your phone (Google/Microsoft Authenticator, Aegis, 2FAS), type your account password in the card and press the big button: only then does a QR code appear. Scan it with the app (on the same phone: “enter a setup key” with the secret key under the QR), type the 6-digit code the app shows and press “Confirm and enable”.
3. Keep the 10 backup codes shown once: download the .txt or copy them, print/paper in a folder, not only on the phone. From your next sign-in the 6-digit app code will also be required.
4. Pick your language (EL/EN at the top) and open the DEMO training case (“🎓 DEMO” button under Cases) to see a full case with fictitious data, risk-free.
5. For a quick check: tap “⚡ Quick search”, paste the target, press Investigate. Nothing is saved.
6. For real work: create a case (+ New case) with title, reference number and legal basis — or pick a template (fraud, missing person…) for a ready step checklist.
7. Inside the case, run investigations from the central bar. Every result suggests pivots and the “🧭 Next steps” panel in Summary guides what to do next — if you get stuck, press “I'm stuck — guide me”.
8. Star ⭐ important findings, add notes and manual relationships in the graph.
9. When done: Export → Case dossier (HTML/PDF) or ZIP with a hash manifest. For sharing outside the service, use the redacted version or STIX/CSV with redaction.

> 💡 The main navigation has Investigate, Cases, Recent, Social Media, Dark Web, Activity and Tools (on a phone it is the bottom bar). Settings open on a separate page from the “⚙️ Settings” button at the top. Add the page to your home screen so it opens like an app.

## Confidence levels and source states

Every finding and correlation carries a confidence grade. Do not confuse it with the source state:

| Grade | Meaning | Example |
| --- | --- | --- |
| Confirmed | Exact match or an official source answered positively | Same email in two cases; valid VAT in VIES |
| Probable | Strong indication, needs confirmation | Same username on a platform; profile with same avatar |
| Unverified | Mere indication or manual recording | Search link; investigator note |

| Source state | Meaning |
| --- | --- |
| Answered | The source returned data |
| No answer / Unknown | Timeout, error or rate limit (429). It does not mean “does not exist” — retry later |
| Link-only | The source forbids automation (e.g. CAPTCHA); you open it and record the result |
| Disabled | The administrator turned this module off in Settings |
| API key required | The source gives depth only with a key; without one you see a link/basics |

> ⚠️ “Not found” appears only when the source explicitly answered negatively (e.g. 404 on a platform). Everything else is “unknown”.

## Quick search or case?

|  | ⚡ Quick search | Case investigation |
| --- | --- | --- |
| Storage | None — ephemeral result | Permanent, with SHA-256 hash |
| Audit | Target type only, never the value | Full action log |
| Graph/correlations | No | Yes |
| Use | Field check, phone report | Documented investigation, dossier |

If a quick search turns out important, press “Save to case”: the investigation re-runs on the server so the stored hash matches the stored result exactly, together with any manual recordings you made.

Investigations without a case are stored as “General” and can be moved into a case later. If the same target was already investigated in the case, the tool warns about the duplicate and lets you open the existing one or re-run.

## All target types with examples

Paste the target as you have it; the type is detected automatically and you can correct it from the menu. Formats and what you get:

| Type | Example format | What is checked |
| --- | --- | --- |
| Username | demo.user.example | 46 core platforms plus an extended check of 360+ more, public profile data, GitHub/Bluesky/Telegram |
| Email | support@github.com | MX/SPF/DMARC, Gravatar, linked socials, HIBP (with key) |
| Domain | wikipedia.org | DNS, RDAP, certificates, Wayback, Common Crawl, urlscan, TLS/headers, security.txt, favicon, lookalike domains, technology hints |
| IP | 8.8.8.8 | Geolocation, ASN/BGP, Shodan InternetDB, RIPEstat, Tor/VPN hints, Spamhaus DROP, AWS/Cloudflare ranges |
| URL | https://example.com/page | Structure, redirects, Wayback, urlscan, safe fetch |
| Phone | 6971234567 or +306971234567 | Country/line type, original prefix allocation, foritotita.gr manually |
| Plate | ΑΒΓ-1234 | Issuing area, OpenCar manually (Greece), RDW live (Netherlands), official links for other countries |
| VIN | 17 characters | ISO 3779 check digit, NHTSA decoding (not the owner) |
| Tax ID / VAT | EL + 9 digits or bare 9 digits | Check digit, live VIES, registry name/address where published |
| IBAN | GR16 0110 1250 … | Mod-97, country, bank from code (not the holder) |
| Wallet | bc1q…, 0x…, T… (TRON) | Bitcoin, Ethereum, TRON (with USDT), Litecoin, Dogecoin, XRP, Solana: format check, public on-chain data, Ransomwhere and the OFAC list (not identity) |
| Person | First Last \| City \| Job | Transliteration, candidate usernames, social searches, Diavgeia, sanctions lists, FBI Wanted, INTERPOL (manual) |
| Company/name | NATIONAL BANK | Diavgeia, GLEIF, TED procurement notices, sanctions lists, GEMI/directory links, dorks |
| Hash | MD5/SHA-1/SHA-256 hex | Match against stored files, VirusTotal (with key), database links |
| File/image | Upload up to 15 MB | Hashes, EXIF/GPS, reverse-image links |

> 💡 For a person give everything you know separated by | : “Giorgos Papadopoulos | Demo City | driver | 40-50”. The tool warns about homonyms — same name does not mean same person.

## Scan profiles: Fast / Full / Passive

| Profile | When | What it does |
| --- | --- | --- |
| Fast | First check, many targets, weak connection | Core modules only, half timeouts |
| Full (default) | Normal investigation | All enabled modules |
| Passive only | Sensitive target that must not “feel” the research | No direct contact: no URL fetch, no capture, no platform probes. Registries, DNS, archives, third-party data only |

The profile is chosen per investigation (new, quick, bulk, deep pivot) and stored in the result together with modules used or skipped and why — it also appears in the dossier, so the reader knows what was checked.

> ⚠️ Passive does not mean invisible: registries and third parties see the server's requests. It only means the target itself (site/platform) receives no direct visit.

## Modules: sources as switches (SpiderFoot-style)

Every source or source family is a module with a name, description, target types, category, passive/active flag and any API-key requirement. On the “⚙️ Settings” page (top button), “Modules & API keys” tab, you see the status of all of them; only the administrator enables/disables them.

- Disabled module = the source is skipped with a “disabled by administrator” badge. It is not an error and does not mean “not found”.
- Active modules touch the target (e.g. platform probes, URL fetch). Passive ones ask third parties (registries, DNS, archives).
- If a source keeps returning unknown/429, tell the administrator; they can switch it off temporarily instead of it clouding results.

> 💡 Before complaining a source is “missing”, check the source-status badges in the result: they say whether it answered, did not answer, was skipped or needs a key.

## Pivots, next steps, deep pivot and bulk

Every finding spawns entities: an email gives a domain, a domain gives IPs and subdomains, a profile gives links. These appear as “Next steps” in the result and as pivots in the “Next items” tab, ranked by value, marked if already investigated.

1. Tap a pivot to investigate it in the same case — it links into the graph automatically.
2. Dismiss pivots you do not care about; they stay dismissed and are not suggested again.
3. Deep pivot: follows pending pivots up to 3 levels deep, ranked by expected gain and cost, within limits on lookups and time. It runs in the background, shows progress and can be stopped. Every resulting investigation records its provenance chain.
4. Bulk: paste a target list (one per line, up to 50, optionally “target,type”) in the Bulk tab. Duplicates are skipped, progress shows live, you can cancel.

> ⚠️ Deep pivot multiplies requests to external sources. On large graphs run it with the Fast or Passive profile and at quiet hours.

## Entity graph and transforms (Maltego-style)

The Graph tab shows case entities as colour-coded nodes (by type) and their connections. On a phone the default is an entity list; you can switch to the graph with zoom/pan.

- Clicking/tapping a node opens a transform panel: investigate entity, pivots, search other cases, watch, copy, open related investigations, manual relationship.
- After a transform the graph refreshes live and new nodes are highlighted with a green ring.
- Manual relationships: link two entities with a type (works with / owner / relative / linked account / same person-probable), a note and confidence. They enter the audit and dossier, as a dashed line in the graph.
- Central entities: analysis shows which node connects everything (centrality) and which are bridges between groups — the key to the case often hides there.
- Filters by type/confidence, node search and PNG/SVG graph export for the dossier.

> 💡 Start from the most central node and ask: “what around it have I not investigated yet?” Its pending pivots are usually the answer.

## Correlations: how to read them

The correlation engine automatically looks for shared elements within and across cases: same entity, shared email/phone/username/domain/IP/wallet/plate/tax ID, same avatar or profile URL, same file hash, and bridge entities connecting cases or people.

- “Confirmed” only for an exact match of a normalised value or hash. “Probable” for username/avatar/name — it may be coincidence or a homonym.
- Every correlation shows its evidence investigations; tap to open them and judge for yourself.
- Similar names (Greek/Latin spelling) and timeline contradictions are reported as “probable”. Nothing is merged automatically.
- Correlation is not identity. The same username on two platforms does not prove the same person without more.
- Correlations respect strict privacy: another investigator’s investigation/case never leaks into correlations, search or “seen before” for users without access; only the administrator sees everything. Viewing is audit-logged.

> ⚠️ If two cases share a bridge entity, coordinate with your colleague before acting — you may be running parallel investigations on the same target.

## Watch, monitoring and notifications

1. On an investigation press “Watch”. From then on the system re-checks it automatically on the administrator's schedule (e.g. every 6 hours).
2. You can also do it manually: “Re-check now” on the investigation. The original result never changes; each check is stored in watch history with its diff.
3. A notification is created only for a real field change (DNS, vehicle status, wallet balance, profile, VAT validity, etc.). Source failure (“unknown”) and timestamps never notify.
4. The 🔔 bell at the top shows unread notifications. Tap for the list, mark read, tap a notification to open the investigation/case.
5. The “What changed” dashboard summarises latest changes, pending correlations and recent cases.

Monitoring settings (admin only, on the “⚙️ Settings” page, “Monitoring & notifications” tab): on/off, interval 1/3/6/12/24 hours, maximum per cycle, last/next check status and errors. Optional SMTP e-mail alerts: the e-mail contains only the type of each change and a link to the app — never case titles, targets or findings.

> ⚠️ Monitoring runs while the app is open (server: always; local .exe: while it runs). Computer off = no checks, and the next cycle will catch the changes then.

## Web evidence capture and integrity

Web capture preserves a public page as evidence: HTML, text, screenshot (where available), headers, redirect chain, UTC time and SHA-256 for each element. Private/internal addresses are rejected (SSRF protection).

1. Select a case, paste the URL in “Web evidence capture”, add a note (why you are capturing) and press Capture.
2. Check the screenshot and final URL (after redirects). If the screenshot is missing, the capture says so honestly — HTML/text/headers are still there.
3. Pivots are suggested from the capture (domain, emails, phones in the text).
4. “Integrity check” recomputes hashes of stored investigations/evidence and shows pass/fail per item. Run it before handing over a dossier.

> ⚠️ A capture does not mean the content is true — it means the page looked like that at that moment, with a hash proving it was not altered afterwards.

## Case dossier, exports, redaction

The case dossier is the deliverable: cover with investigator/unit/reference, contents, executive summary, key findings (⭐ with confidence), entities, correlations, manual relationships, timeline, per-investigation annexes with hashes, evidence, manual checks, watch history, integrity, audit, methodology/limitations and an investigator declaration for signature.

- Formats: dossier HTML (print → PDF), HTML/PDF/JSON/TXT reports, case ZIP with a SHA-256 manifest per file.
- Completeness checklist: summary, ⭐ findings, integrity, exports, re-checks, manual results where needed.
- Three export levels: “Standard” (everything as stored, internal use only), “Partial redaction” (identifiers and names are partly masked) and “Strict redaction” (they are removed, together with investigator details). If an identifier survives redaction, the export is blocked. Stored data is never changed.
- Automatic redaction is rule-based and can miss something in free text. Always read the file before sharing it.
- Investigations inside the dossier stay in the language they were produced in; the dossier chrome follows the UI language.

> 💡 Write the executive summary as if a prosecutor with no technical background will read it: what we looked for, what we found, what was not confirmed, what is proposed.

## Manual flows: foritotita.gr and OpenCar

Two Greek official sources forbid automation (CAPTCHA / authentication). The tool does not bypass them; it guides you and records the result you saw in structured form, with audit and a “manually recorded” label.

Phone → foritotita.gr (number portability, EETT):

1. In the phone investigation, copy the 10-digit number and open the foritotita.gr link.
2. Solve the CAPTCHA and submit the number. Note: portability provider (current), original allocation provider, whether ported.
3. Return to the tool and fill in the manual recording form. The prefix shows original allocation only — due to portability it does not prove the current network.

Plate → OpenCar (gov.gr):

1. In the plate investigation, copy the plate and open OpenCar.
2. Note: circulation/immobilisation/stolen status, insurance (from–to), make/model/colour, VIN, first registration, KTEO (result/date/next/mileage).
3. Record them in the form; the VIN becomes an investigation pivot. The owner is never shown — that requires other lawful procedures.

Anything you saw through a ready query or a link can be recorded on the investigation itself (address plus “found”, “possible” or “not found”). The record enters the audit log and the exports.

Person names: the INTERPOL Red Notices link opens for a manual check; the app receives no result from there.

- [foritotita.gr — portability lookup](https://www.foritotita.gr/?page_id=362)
- [OpenCar (gov.gr)](https://opencar.services.gov.gr)
- [OpenCar data](https://opencar.data.gov.gr/)

## Social media: categories and limits

Username investigation checks 46 platforms in two honest categories: 13 automatically confirmed (incl. Roblox official API) + 33 manual. The extended check (a module you can switch off) adds over 360 automatically checked platforms and further manual links.

| Category | Meaning |
| --- | --- |
| Automatic confirmed | The platform reliably answers 200/404 (e.g. GitHub, GitLab, Mastodon, Keybase) |
| Manual link | The platform returns 200 for nonexistent profiles too, or blocks automation (e.g. Reddit, TikTok, YouTube, Twitch, Steam, X, Instagram, Facebook); you check yourself, no automatic “probable” |

- Where a public API exists you get display name, bio, followers, date, bio links → email/domain pivots.
- Username variants (dots/underscores/numbers) are suggested as pivots.
- Person investigation: Greek-name transliteration (Παπαδόπουλος → Papadopoulos/Papadopulos), candidate usernames, per-platform EL/EN searches, dorks, Diavgeia. Homonym warning always.
- Phone → Signal/directory links are indications; account existence is not confirmed without opening the app.

Dedicated Social Media section in the main navigation: one username search with per-category guidance. For more findings, sign in in your browser with your own research-only account, not your personal one; sign-in stays in the browser and the app never asks for or stores social credentials.

> ⚠️ Do not violate platform terms, create a false identity, or contact/monitor anyone without a legal basis and authorisation. Never give social passwords to the app.

## Email → linked socials: what you see, what you do not

- Gravatar: public profile and verified accounts the owner themselves published (Gravatar-verified or declared-unverified). Hidden accounts are not shown.
- GitHub: public search by email. “Strong indication” only when the profile's public email matches exactly; otherwise “probable” (false positives exist).
- Keybase: domain proof for private domains — proves domain control, not the mailbox.
- Gmail variants: dots and +tags reach the same mailbox; useful for correlation, not proof of identity.
- The email local part (before @) is suggested as a username pivot, unless role-based (info@, support@).

> ⚠️ No Holehe-style registration/password-recovery checks are performed: they are unreliable and may alert the owner. Only publicly published data.

## External APIs and API keys — the full guide

What is an API key? It is a personal “key” (a long string) a service issues to your account so programs can query it on your behalf. Without a key many services give only basics or a link; with a key they give depth: services/vulnerabilities on an IP, domain/file reputation, email breaches, etc.

You do not need keys for the tool to work. They are an optional enhancement. There are central keys set by the administrator and personal keys per investigator (Settings → Modules & API keys → “My personal API keys”). Your personal key is used first, then the central one. Personal keys are stored encrypted and shown to their owner only as the last 4 characters; the administrator sees status and usage per user and source, never the value. Quotas are counted separately. The owner can test and delete them. Viewer and DEMO accounts cannot store personal keys, and marking an account as DEMO deletes them.

| Service | API-key plan (checked 2026-12-20) | What a key gives | Without a key |
| --- | --- | --- | --- |
| VirusTotal | Free plan with limits: Public API 500/day, 4/minute, non-commercial | Domain/IP/URL/hash reputation: detections, categories, last analysis | Search link |
| AbuseIPDB | Free plan with limits: Individual, no card, 1,000 IP checks/day, non-commercial | IP: abuse confidence, report count | Check link |
| urlscan.io | Free plan with limits: API Only $0 with daily quotas | Deeper scan results: verdicts, servers, history | Public basic search |
| Shodan | Free plan with limits: free API plan with limited credits | Host/domain: open ports, services, banners, CVEs, hostnames | Shodan InternetDB basics + link |
| AlienVault OTX | Free plan with limits: free account+key, up to 10,000/hour | Pulses/reputation for domain/IP/hash, passive DNS where available | OTX link |
| Pulsedive | Free plan with limits: Free Account 50/day, 500/month, non-commercial | Indicator risk/reputation for IP/domain/URL/hash | Pulsedive link |
| AbstractAPI Phone Intelligence (bonus, checked 2026-12-23) | Free plan with limits: 100 requests at signup, no card (monthly renewal not promised), 3/sec, 190+ countries. SEPARATE key per product: Intelligence (phoneintelligence…) ≠ Validation (phonevalidation…), wrong product = HTTP 401; Test key auto-detects | Phone: validity, line type, country/location, carrier as reported (no current-carrier guarantee); owner name/e-mails discarded | Silent — no section without a key |
| IPQualityScore Phone (bonus, checked 2026-12-22) | Free plan with limits: 1,000 lookups/month, 35/day, business e-mail, 150+ countries | Phone: validity, type, VoIP/prepaid, fraud score, carrier as reported; owner name always discarded | Silent — no section without a key |
| Zerion Wallet (crypto bonus, checked 2026-12-24) | Free plan with limits: Developer $0, 2,000 requests/day, 3/sec (DeFi positions/PnL/chart up to 25% of quota) | EVM wallet: portfolio/tokens/DeFi positions across chains, USD total, spam/trash labelling (excluded from total). The address is sent to Zerion; wallet ≠ identity | Silent — no section without a key |
| Alchemy Token API (crypto bonus, checked 2026-12-24) | Free plan with limits: Free 30M Compute Units/month, 15 requests/sec | EVM wallet: token balances on Ethereum/Base/Arbitrum/Optimism/Polygon with metadata/USD prices; tokens without metadata/price are labelled possible spam/unverified. The address is sent to Alchemy | Silent — no section without a key |
| Etherscan API V2 (crypto bonus, checked 2026-12-24) | Free plan with limits: 3 calls/sec, up to 100,000/day, selected chains only (Base/BNB paid), no PRO endpoints | EVM wallet: recent Ethereum transactions + official quota remaining in the meter. One key across 50+ chains. The address is sent to Etherscan | Silent — no section without a key |
| Have I Been Pwned | PAID optional: API by subscription only (from ~$4.39/month) | Email: breach names and dates (never passwords) | Free web search (link) |
| SecurityTrails | PAID optional: from $500/month, no free plan published | Subdomains and domain DNS history | Passive DNS links + OTX with a free key |

> ⚠️ The tool is built to work for free: the first 6 keys are free plans with limits and suffice for 100% research capability. AbstractAPI/IPQualityScore phone keys and Zerion/Alchemy/Etherscan crypto keys are free bonus outside the score; Have I Been Pwned and SecurityTrails are NOT recommended — they remain only as “Optional bonus”, outside the score, for whoever already has a subscription. Limits/prices change — check official pricing (links in Settings) before committing. Do not put a personal card down for official use without approval.

How to get a key (general steps, same logic everywhere):

1. The administrator (or the investigator, for a personal key) creates an approved, neutral research account on the service's official site.
2. Confirms the e-mail and enables 2FA where available.
3. In the account's “API” / “API Key” area, copies the key (or creates a new one).
4. In OSINT Investigator: Settings → “Modules & API keys” → paste into the matching field → Save key.
5. Presses “Test” — the tool asks the service and honestly shows whether the key works, was rejected, or the service did not answer.
6. From then on investigations use the key automatically. The key is shown only as …last 4, never in full.

- [Shodan — account/API key](https://account.shodan.io/)
- [VirusTotal — my API key](https://www.virustotal.com/gui/my-apikey)
- [Have I Been Pwned — API key](https://haveibeenpwned.com/API/Key)
- [urlscan.io — profile/API](https://urlscan.io/user/profile/)
- [AbuseIPDB — API](https://www.abuseipdb.com/account/api)
- [AlienVault OTX — account/API key](https://otx.alienvault.com/)
- [Pulsedive — API](https://pulsedive.com/about/api)
- [AbstractAPI — Phone Intelligence (main)](https://docs.abstractapi.com/api/phone-intelligence)
- [AbstractAPI — Phone Validation (legacy, separate key)](https://docs.abstractapi.com/api/phone-validation)
- [IPQualityScore — Phone Validation](https://www.ipqualityscore.com/solutions/phone-validation)
- [Zerion — developers/API key](https://developers.zerion.io/)
- [Alchemy — dashboard/API key](https://dashboard.alchemy.com/)
- [Etherscan — API key](https://etherscan.io/apis)
- [SecurityTrails — credentials (paid)](https://securitytrails.com/app/account/credentials)

Key security:

- Keys are stored encrypted in the database (Fernet), never returned to the browser, never placed in reports/audit/logs.
- Never share a key in chat/e-mail/a case file. If it leaks, revoke it at the service and set a new one.
- Backup: the database and the .settings_secret file (or the same SETTINGS_SECRET) go together; without the secret, stored keys cannot be decrypted.
- Rate limits: if you see 429/“unknown”, the service hit its limit. Wait, reduce bulk/deep pivot, or upgrade the plan. It never means “not found”.
- Each service sees the targets you query it about. For sensitive investigations consider whether a third party should be asked, or use the Passive profile / disable the module.
- AbstractAPI 401; “the key works in PowerShell but not in the app”: almost always a key for the other product — Phone Intelligence and Phone Validation have separate keys/endpoints. Settings → AbstractAPI → Test key: tries Intelligence first and Validation only on 401, stores which product you have, and each investigation calls only that one (one call, no double quota).
- Phone (AbstractAPI/IPQualityScore): if the admin sets a key and the module is enabled, the number is sent to the provider on every phone investigation (including quick) — there is no target contact, so it also runs in the Passive profile. The “carrier” is as reported by the source, not a current/ported guarantee; for Greece, confirm only via foritotita.gr. Owner name/associated e-mails are always discarded. Without a key: silent.
- Crypto bonus (Zerion/Alchemy/Etherscan): EVM (0x…) wallets only, one call per provider per investigation, silent without a key, provider error = unknown, never “not found”. The address is sent to the provider only if the admin set a key and the module is enabled — disable the module for sensitive work. USD prices are provider estimates with check time; spam labelling is a hint, not proof; never interact with unknown tokens/airdrops; wallet ≠ identity. Key tests use no real wallet (Zerion chain lookup, Alchemy zero address, Etherscan getapilimit chainid=1). Meter: Zerion estimate 2,000/day, Etherscan official remaining (getapilimit) + 100,000/day estimate, Alchemy local calls only (the limit is Compute Units; remaining only in the Alchemy dashboard).

## Relation to Maltego and SpiderFoot

You do not need to install Maltego or SpiderFoot. OSINT Investigator borrowed their best ideas and brought them into a tool built for police investigators, in Greek, mobile-first:

| Idea | From | Here |
| --- | --- | --- |
| Transforms on an entity graph | Maltego | Click node → investigate/pivot/watch/relate, live refresh |
| Correlations/centrality | Maltego | Correlation engine + central entities/bridges |
| Per-source modules on/off | SpiderFoot | 57 modules with categories, passive/active |
| Scan profiles | SpiderFoot | Fast / Full / Passive only |
| Provider API keys | Both | Encrypted, admin only, test key |

- Differences: here there are cases with legal basis, a prosecutor-ready dossier, hashes/audit, Greek sources (foritotita, OpenCar, tax ID/VIES, Diavgeia) and honest “unknown/probable/confirmed” states on every finding.
- If your service already has Maltego/SpiderFoot, this tool complements them: do daily work and the dossier here, specialised scans there.

## User roles and account security

| Role | Can | Cannot |
| --- | --- | --- |
| admin | Everything + users, modules, API keys, monitoring/SMTP | — |
| investigator | Cases, investigations, exports, watch, personal API keys | Central API keys, modules, users |
| viewer | Read only | No writing/investigating |

- Password at least 8 characters; never share it — and enable 2FA from your first sign-in (see “First steps”). Every action is audit-logged under your name.
- Many failed logins temporarily lock the account (15 minutes). If you forgot your password, the administrator resets it from the server (reset_admin) with no data loss.
- Sign out on shared computers. Sessions expire on idle and at an absolute limit (admin-configurable); in Settings → Security you can revoke your other sessions.

## User management (administrator only)

From the “⚙️ Settings” page (top button, admin only), “Users” tab, the administrator sees every account in a compact list with search and role/status filters. Actions are not repeated per user: in the “Action on an account” panel you pick the account from a dropdown, then the action (reset, disable/enable, revoke sessions, unlock, role, expiry, history, delete) and press “Run action”. User creation is in a collapsible form on the same tab. Accounts: role, status (active/disabled/locked/expired), creation, last login, active sessions and case/investigation counts.

- Create user: name + role (investigator/viewer/admin) and optional account expiry. If you give no password, a temporary one is generated and shown exactly once — hand it to the investigator securely. They must change it at first login.
- Password reset: the “Reset password” action in the panel → new temporary password shown once, all sessions revoked, forced change at login. The password is never written to the audit log.
- Credential revocation: “Disable” closes the account and immediately revokes all sessions; “Revoke sessions” signs the user out everywhere without disabling (e.g. lost phone). “Unlock” reopens an account after many failed logins.
- Role changes take effect on the user's next action. Safeguards: you cannot disable/delete/demote yourself or the last active administrator.
- Delete profile: type the username to confirm and choose what happens to their data — transfer cases/investigations to another user, keep them orphaned (created_by stays in the audit), or explicitly delete their investigations. Sessions/notifications/preferences are always cleaned.
- Password policy: minimum length and optional password expiry in days. Every normal user changes their own password from the button next to their name at the top; test/demo accounts cannot change password — admin reset only, with no forced change.
- Per-user login history and CSV export of the user list (no hashes) for review. Every management action is audit-logged.

## 🧪 Test/demo accounts — ephemeral, no history

The administrator can mark an account as test/demo (create with the “Test/demo” checkbox or the “Mark test/demo” user action; role demo means investigator+demo, never admin). The demo user sees a permanent “🧪 DEMO ephemeral” badge and banner.

- No demo investigation is stored: no investigations, recents, activity, cases, notes, evidence, pivots, notifications, shares or browser drafts. The result lives only in the current session/screen.
- Another tester sees nothing from a previous demo: duplicate/seen-before/search/history return empty for demo, and a demo account cannot receive shares/assignments/case membership.
- Only the current result may be exported (HTML/PDF/JSON/TXT, redacted too) from the export panel, which stays open for the next format. Redacted exports carry a banner and masked-field count.
- Minimal security audit: type/count/export format only, never a demo target or result.
- Old history (e.g. test-account before marking) is not auto-deleted: admin → “DEMO cleanup — counts preview” (dry-run, counts only) → “DEMO history cleanup” with the exact username and phrase ΚΑΘΑΡΙΣΜΟΣ DEMO. It deletes only the demo account's data.
- Existing test accounts in bulk: Settings → Users → “Existing test/demo accounts (bulk)” → tick the test accounts → “Mark selected DEMO” → “Cleanup preview (counts)” → type ΚΑΘΑΡΙΣΜΟΣ DEMO and the number selected → “Clean old history of selected DEMO”. If an admin/normal account is selected for cleanup, the whole action is rejected with no change.
- A demo account cannot change its password: the button is hidden and the API rejects a direct call. Only the administrator resets the password, with no forced change at sign-in, so a shared test account cannot be trapped or locked away from the others.
- Normal investigators are unchanged: their investigations are stored and visible only to them/share recipients/admin.

## Investigation retention, expiry warnings and trash

So the server does not fill up, a retention policy set by the administrator in Settings applies. Default: investigations outside a case are kept 180 days, investigations in a closed/archived case 730 days. Investigations in an open case are never auto-deleted.

- Manual deletion: an investigator with write access can move an investigation to the trash and undo it. Pinned, starred, legal-hold and DEMO-case investigations cannot be deleted.
- Exemptions (never auto-deleted): open case, pinned investigation, investigation with starred findings, and legal hold on the investigation or its case — legal hold is set by an investigator/admin when there is a legal duty to preserve, audit-logged.
- Warning before expiry: 30 and 7 days ahead, an in-app notification and a dashboard banner “X investigations expire in N days”, with a list. No deletion without prior warning and a grace period.
- To keep an expiring investigation: export it (dossier/ZIP), move it to an open case, pin it or set legal hold — before it expires.
- Trash: expired investigations move to trash for 30 days (soft delete). Only the administrator sees the trash, restores an investigation or purges it earlier. After 30 days deletion is permanent and audit-logged with id/hash/age/policy, never content.
- Administrator: “Cleanup preview” shows what will expire/be deleted and how much space is freed, before any execution; “Run now” runs the cycle manually. Storage stats, orphan-file cleanup and database VACUUM are on the “System / storage” tab of the Settings page.
- The “Expiring soon” history filter shows your investigations nearing expiry. Optional summary e-mail to the admin if SMTP is configured — counts only, never investigation content.

## Mobile, PWA and local operation (.exe)

Mobile: open the address in the browser, menu → “Add to Home screen” (Android) or Share → “Add to Home Screen” (iPhone). It opens like an app, without the browser bar. For safety, no case data is cached on the device (no service-worker cache).

- Bottom menu: Investigate / Cases / Recent / Social / Dark Web / Activity / Tools. Large ≥48px buttons, tables become cards.
- Local operation: on Windows run OSINT-Investigator.exe, on macOS OSINT-Investigator.app, on Linux ./OSINT-Investigator (or the start-windows.bat / start-macos.command / start-linux.sh launchers from source). Executables are not code-signed yet — verify SHA256SUMS and bypass SmartScreen/Gatekeeper as the README describes. It opens only on your computer's 127.0.0.1.
- Local data: Windows %LOCALAPPDATA%\OSINT Investigator, macOS ~/Library/Application Support/OSINT Investigator, Linux ~/.local/share/osint-investigator. For backup prefer the encrypted backup in Settings → System (admin); a plain folder copy only together with .settings_secret.
- First local launch asks you to create an administrator — a service computer may be shared, hence the login.
- Offline: you can view stored cases/dossiers; new investigations need internet and the tool says so with the Online/Offline indicator at the top.

## Troubleshooting

| Symptom | Explanation / fix |
| --- | --- |
| Source “unknown” | The source did not answer (timeout/429/error). Retry later; it does not mean “does not exist” |
| 429 / request limit | Source or app rate limit. Wait a minute, reduce bulk/deep pivot |
| Offline indicator | No internet to sources. Check connection; stored data works |
| “API key required” | The source needs a key for depth. Ask the admin to set it in Settings (API section) |
| Locked account | 10 failed logins → wait 15 minutes or admin reset |
| Forgot admin password | On the server: docker compose exec … python reset_admin.py <user> — no data loss |
| Capture screenshot missing | No browser started on the server. HTML/text/headers were captured; tell the admin |
| VIES “unknown” | The member state did not answer in time. Retry; “invalid” is never claimed without an answer |
| Page down after server reboot | Check firewall/HTTPS port and that Apache + container run (admin/DEPLOY.md) |
| Old look after upgrade | Hard refresh: Ctrl+Shift+R (phone: close and reopen the tab) |
| Yellow 2FA banner on home screen | You have not enabled 2FA. Press “🔐 Enable 2FA now” next to the banner and follow the steps; after the grace period sign-in is restricted to enrollment only |
| I cannot see a 2FA QR | The QR appears only after you type your account password in the 2FA card and press “Enable 2FA now” (Settings → Security) |
| QR cropped / will not scan | Hard refresh (Ctrl+Shift+R) for fresh code; if it persists, type the secret key under the QR manually into the authenticator app and tell the admin. Never send a screenshot showing the secret key — if you did, restart enrollment for a new key |
| 2FA code rejected | Check the phone clock is automatic/correct, wait for the next 6-digit code, make sure you scanned this account's QR. 5 failures lock verification for 15 minutes |
| Lost phone/authenticator app | Sign in with a backup code; if you have none, an admin runs Reset 2FA from user management and you re-enrol |
| The guide suggests a wrong step | It is rules over stored data, not AI. Dismiss/snooze the suggestion — remembered per case — and fill in what is missing (e.g. a manual recording) |
| Docker build: libatomic.so.1 (admin) | Playwright needs libatomic1 before install; the current Dockerfile installs it. If building an old version, update the Dockerfile (see DEPLOY.md) |

## Frequently asked questions (FAQ)

- “Can I find who owns this phone/email/plate?” — Not from public sources, and the tool does not attempt it. It gives indications (provider, profiles, correlations) for lawful further investigation.
- “Why is the same username probable but not confirmed?” — The platform does not answer automation reliably; open the link and confirm visually.
- “Can an investigation be deleted?” — Yes, it goes to the trash (no immediate permanent deletion) and the action is audit-logged. Protected investigations cannot be deleted; see the retention section.
- “Who sees my cases/investigations?” — Only you, the assignee, people you explicitly shared with (view/edit) and the administrator, who has the central picture of everything. Investigators never see each other’s work in lists, search, dashboard, correlations or notifications. Sharing an investigation shows only that investigation; sharing a case shows the case. Revoke any time. Viewers only read.
- “Is 2FA mandatory?” — For admins yes by default, with a 7-day grace; an admin can require it for everyone. Enable it from your first sign-in whatever your role.
- “Is the investigation guide AI?” — No: offline rules over the case data, with an explanation per suggestion. It does not read notes/documents and never identifies people.
- “Do I need Maltego/SpiderFoot?” — No. See the relation section; here you have transforms, modules, profiles and dossier in one.
- “What if I close the phone/computer?” — On the server nothing is lost. Locally, data stays on disk; monitoring runs only while the app is open.
- “Can I export for another service?” — ZIP with manifest, redacted dossier, or STIX 2.1/CSV with preview and redaction, depending on what may be shared.

## Investigator workspace: palette, tabs, notes, tags, DEMO

The workspace organises daily work around the case. None of this changes stored findings or their hashes.

- Command palette: Ctrl/Cmd+K or the “⌘ Search” button at the top. Type a case, target, entity, note or action (new investigation, quick search, settings, guide, dossier) and press Enter. Arrows navigate, Esc closes. On a phone use the button.
- Case tabs: Summary (with the “🧭 Next steps” panel) · Investigations · Evidence · Next items · Graph · Map · Timeline · Correlations · Notes · Dossier · Bulk · Audit. Your last tab is remembered; badges show counts.
- Notes: title, text with **bold**, lists with - and https:// links, tags, pinning, linking to an investigation/entity, and search. General notes without a case are allowed. Only the author or an admin edits/deletes. Notes enter the dossier as investigator-authored content and are masked in redacted exports.
- Tags: on cases and investigations with colours, history/case filters by tag/priority/status, and per-user saved searches for one-tap filter sets.
- DEMO training case: the “🎓 DEMO” button under Cases. Clearly fabricated data (example.com, 555 phone, Demo Person) with no external calls, DEMO marking everywhere, exempt from retention, easy deletion from Summary. Ideal for training new investigators.

> 💡 Start the day with Ctrl+K and the case name; continue from the tab you left open.

## Map, visual timeline and evidence gallery

“Map” tab: points from image EXIF GPS, IP geolocation (always “approximate” — never an exact address), declared cities/places from sources and manual points of interest. A city without coordinates appears in the list as “no coordinates” — the tool never guesses a map position.

- Without tiles the map works offline on a coordinate grid (drag to pan, wheel to zoom, “Fit” for all points).
- OpenStreetMap tiles are optional and off by default. If you enable them, the map area is revealed to the tile provider — leave them off in sensitive investigations.
- Clicking a point opens details and its source; clicking empty space fills lat/lon in the new-point form.
- Type/date filters, GeoJSON/CSV export, OpenStreetMap/Google Maps links per point.
- The dossier includes a points table; in the redacted version coordinates are rounded (~11 km grid).

“Timeline” tab: horizontal axis with day/week/month/all zoom and filters (investigations, evidence, watch, notes, audit, manual). Add manual events with start/end and entity link, click to open the source and export a PNG image for the dossier. On a phone the chronological list below is equivalent.

“Evidence” tab: gallery with screenshot/image thumbnails and files, hashes, EXIF summary, filters, lightbox with zoom, original download (audit-logged) and hash verification. A/B compare: pick two captures/investigations for side-by-side images, a metadata/hash table and highlighted text differences.

> ⚠️ IP location and EXIF GPS are indications, not proof of a person's presence: IP shows provider/network area, EXIF can be altered. Cross-check before operational use.

## Case templates, collaboration and STIX/CSV exchange

Templates: when creating a case, pick a template (fraud, missing person, cyberattack, vehicle theft, extortion/sextortion, trafficking/illicit trade, general) and review its description, warnings, suggested investigations/entities and step checklist before saving. The case starts with a stored checklist and a notes skeleton. In the “Summary” tab you tick steps, add a note per step, add/delete steps and see progress % (also in the case list and dashboard). An admin can save an existing case as a custom template.

- Assignment: in “Summary”, assign the case to an investigator; assignment history is kept and the assignee is notified. “Mine / assigned to me” filter in the case list and an “Assigned to me” dashboard section.
- Sharing: send a case or a single investigation to a specific investigator/administrator with view or edit level, from the “🔒 Share” button. Strict privacy: access only for administrator, creator, assignee and explicit share recipients — legacy open cases closed automatically, DEMO admin/explicit share only. Hidden from other users’ lists/search/palette/dashboard/correlations/notifications. The global viewer role always stays read-only.
- Team comments with @username: the mentioned user gets a notification. “Team activity” on the dashboard shows recent actions on cases you can see.
- Export a STIX 2.1 bundle (identity, report, indicator/observed-data for domain/IP/email/url/hash and other entities, relationship, note) and an entity CSV (type,value,relation,confidence,note), with an optional redaction toggle before export.
- Import STIX/CSV from the “Export” section: preview first (entities/notes/relationships and per-line or per-object errors), then confirm. Entities become pending pivots, deduplicated against existing pivots/investigations — nothing is investigated automatically.

Templates are public-source guidance, not an operational protocol: for a missing person time is critical and official authorities come first; for extortion/sextortion and trafficking, never contact suspects and never download illegal content.

> ⚠️ Before sharing STIX/CSV outside your service, review the content and use redaction where needed: the export contains the case's entities and notes. Import does not verify truth — imported entities start as unverified pivots.

## Security: 2FA, sessions, backup/restore

Sign-in is protected — optionally or mandatorily — by two-factor authentication (TOTP): after the password, a 6-digit code from an authenticator app on your phone is required (Google/Microsoft Authenticator, Aegis, 2FAS, etc.). It works on any address/port (DuckDNS, localhost, your own domain) and offline on the phone — only a correct device clock is needed.

1. If you see a yellow banner on the home screen saying 2FA is required, press the “🔐 Enable 2FA now” button next to it — it takes you straight to the right card. Otherwise: Settings → “🔐 Security / passwords” tab → “Two-factor authentication (2FA)” card at the top.
2. Step 1: install a free authenticator app on your phone if you do not have one — Google Authenticator or Microsoft Authenticator (Android/iPhone), Aegis (Android), 2FAS (Android/iPhone). This app will show your 6-digit code.
3. Step 2: in the 2FA card type your account password (the one you sign in with) and press the big “Enable 2FA now” button. Only then does the QR code appear — a white square with black shapes. Before pressing the button there is no QR to scan.
4. Step 3: open the authenticator app on your phone, tap “+” or “Add account” and choose QR scanning; point the camera at the QR on screen. If you are on the same phone and cannot scan your own screen, choose “Enter a setup key” in the app and type (or paste with the copy button) the secret key shown under the QR.
5. Step 4: the authenticator app now shows a 6-digit code that changes every 30 seconds. Type it in the confirmation field and press “Confirm and enable”. Only then is 2FA enabled.
6. Right after that, 10 backup codes are shown, only once. Press “Download as .txt file” or “Copy codes”, print them or write them on paper in a folder — not only on the phone. Each works once if you lose the phone. Then press “I saved them — finish”.
7. From your next sign-in: first username + password, then the 6-digit code from the authenticator app (or a backup code). If the code is rejected, check the phone clock is automatic/correct and wait for the next code.

- Policy (admin, Settings → Security): 2FA optional / required for admins (default) / required for everyone, with an enrollment grace period. After grace, sign-in is restricted to 2FA enrollment only until completed.
- Lost phone and backup codes: an admin runs “Reset 2FA” from user management (sessions are revoked too). Disabling 2FA requires password + 2FA code and is blocked when policy requires it for your role.
- Sessions: idle auto sign-out and absolute lifetime are admin-configurable. In Settings → Security you can see your sessions and revoke the others.
- Wrong 2FA codes temporarily lock verification (15 minutes) and are audit-logged — never the codes or secrets themselves.

Backup/restore (admin, Settings → 💾 System): an encrypted backup with a passphrase of ≥10 characters contains the database, evidence/uploads and .settings_secret, with a per-file SHA-256 manifest. Without a passphrase the backup does NOT contain .settings_secret — after restore, stored API keys and 2FA secrets will not decrypt. Scheduled local backups keep the latest N. Restore: preview/manifest verification first, then type RESTORE to confirm; an automatic pre-restore backup is taken and you are signed out. The system integrity check verifies the database, investigation hashes, secret permissions and disk space.

> ⚠️ The backup encryption passphrase cannot be recovered: if lost, the encrypted backup is useless. Store it separately from the backup file. Backups contain all case data — handle them like the evidence itself.

## 🧭 Investigation guide: next steps and “I'm stuck”

In every case's Summary tab — and under each new investigation — there is the “🧭 Next steps” panel. It reads what is already in the case (investigations, entities, pending pivots, template checklist, evidence, watch state, manual recordings, correlations, dossier completeness) and proposes ranked next steps: what to do, why, what you will learn, how much effort it takes and how valuable it is. Where possible, execution is one click (pivot, investigation, watch, open tab); where automation is not allowed (foritotita, OpenCar, reverse image), it gives manual steps.

> ⚠️ The guide is rules, not artificial intelligence: it works offline, is deterministic and every suggestion is explained by the case data. It knows nothing beyond that data and never identifies people — probable stays probable until you verify with a second source.

1. Open a case → Summary tab → “🧭 Next steps” panel. See investigation progress % and which parts are missing (legal basis, pivots, checklist, evidence, summary…).
2. Start with the P1 suggestion. Press Run/Open or follow the manual steps and press “Done ✓”.
3. If you are stuck: open “I'm stuck — guide me”, choose what you are looking for (identity/location/connection/evidence/monitoring), what you already have and how urgent it is → you get a numbered step plan.
4. A suggestion that does not fit: Dismiss or Snooze 7 days. It is remembered per case and not suggested again; restore it anytime from “Dismissed”.
5. The scenario playbook (fraud/missing person/cyberattack/vehicle theft/extortion/trafficking) shows which steps are already done — completed steps are never re-suggested.

- Examples of gaps it detects: phone without a foritotita recording, plate without OpenCar, email without username/domain lookup, domain without IP/evidence capture, wallet without watch, image without reverse search, probable profiles without manual verification, unreviewed correlations, dossier without summary/integrity.
- The warnings at the top of the panel are part of the guidance: never identify from probable matches, preserve evidence before it changes, public sources and lawful authorisation only. For missing persons/critical cases, competent authorities first.
- Every dismissal/snooze/completion of a suggestion is written to the audit log.

> 💡 Example flow: a fraud case with one phone and one IBAN. The guide puts foritotita for the phone first (provider for an official request), then email/username pivots if found, watch on the wallet/IBAN correlation bridge, evidence capture of the listing, and finally summary+dossier. Each completed step changes the next suggestions.

## 🎯 Maximum research capability: meter & setup wizard

The research-capability meter (dashboard for admins, Settings → “🎯 Research capability” for everyone) shows as a percentage how fully the installation is configured: sources/API keys 35, modules 15, monitoring/alerts 10, security 15, users/roles 5, evidence/capture 10, system 10. Every point is explained — you see exactly what is missing and what it is worth.

> ⚠️ 100% is reachable without paying anything. The six free-plan keys (VirusTotal, AbuseIPDB, urlscan, Shodan, AlienVault OTX, Pulsedive — all “Free plan with limits”, checked 2026-12-20) carry the source points; bonus keys (paid HIBP/SecurityTrails, free phone AbstractAPI/IPQualityScore and free crypto Zerion/Alchemy/Etherscan) appear last in the wizard as optional, under “Optional bonus”, and do not count toward the core score. With no keys at all, every free public source already works — keys unlock the deeper reputation/history layer.

1. As admin, open Settings → “🎯 Research capability” and see the score and per-category bars.
2. In the wizard, follow the “Get a free key” link for the provider, create a free account on its official page and copy the API key.
3. Paste the key into the wizard and press “Test & save”: it is tested live against the provider and stored encrypted only if accepted (or if the provider does not answer, with an honest warning). A rejected key is not stored. The key is never shown again, only configured/tested/missing state.
4. Continue with the one-click steps: all modules ON, monitoring every ≤6 hours, 2FA required for everyone, scheduled encrypted backup, retention. For SMTP/users/2FA enrollment the wizard takes you to the right tab.
5. Skip/Later remembers your choice; “Restore skipped” or “Restart wizard” brings steps back. Non-admins see only a percentage summary, without sensitive detail.

- A configured but untested key earns 80% of its points; a tested one earns 100%. Test it from Modules & API keys or pass it through the wizard again.
- Example: a fresh install with no keys starts around 40–50% (free sources/modules/system). The 6 free keys, tested, fill the sources category; monitoring+SMTP, 2FA-for-all+backup and separate accounts close the rest toward 100%.
- Quota meter: each key shows a bar with used, remaining and the renewal time (UTC). An official balance appears only where the provider reports it; otherwise it is an estimate from this installation's calls. Below 20% or on a 429 the result warns you; 429 means unknown, not “not found”. The administrator sets plan limits and resets counters; investigators only view them.
- Never send API keys over chat/email — they go only into the app's field.

## 🧅 Dark Web — mentions only (separate section)

> ⚠️ Clearly: the tool does NOT open .onion services, does NOT download files or credentials, does NOT connect via Tor and does NO purchases/bypasses. The “🧅 Dark Web — mentions only” section appears separately, with a permanent warning, and contains only metadata/mentions from clearnet indexes and manual links.

| Source | What happens | Why this way |
| --- | --- | --- |
| Hudson Rock Cavalier (email/username/domain) | Automatic infostealer-log metadata: counts, stealer families, dates, login hosts. The target is sent to Hudson Rock (clearnet third party). | Free community endpoints with an integration invitation; provider limit 50/10s, local cap 1/s + 30-min cache. Credentials/passwords/computer/IP are always discarded. |
| Ahmia | Manual mention-search link only. | No published API/scraping licence; the query leaves to a third party only on your click. |
| Intelligence X | Manual link only for a valid selector: email, domain, URL, IP/CIDR, phone +…, Bitcoin/Ethereum, MAC, IPFS hash, IBAN (official page, checked 2026-12-23). Names/usernames/companies/plates/tax IDs/generic hashes are rejected — instead of a failing link you get guidance and, when available, a suggested selector from the findings. | Terms forbid free-tier API integration into services; free search limits apply. |
| Ransomware.live | Manual victim-claim link only (company/domain). | Legacy API personal-use/relay restrictions; claims are unverified. Source: Ransomware.live. |
| .onion address as target | Offline v3 format check (56 chars, checksum/version) or legacy v2. | No connection; the checksum proves neither legality/ownership nor online status. |

- A mention = possible/unverified indicator, never proof of identity or involvement. Do not mix it with confirmed findings; in the dossier it stays in its own section with warning, source, check date and investigation hash.
- Passive profile: dark-web checks are clearnet third parties with no target/.onion contact, so they also run passively — but the target is sent to Hudson Rock. For sensitive cases the admin disables the “🧅 Dark Web” modules in Settings.
- Source failure = “unknown”, never “not found”. “No mention” only means that index had no record at check time.
- Same .onion address across cases = possible mention link only, never identity/ownership.
- In redacted exports .onion addresses are masked.

There is a dedicated “🧅 Dark Web” section in the main navigation, like Social Media: central search for email/username/domain/phone/wallet/name/.onion, ready queries, sources with limits and a Tor guide. Results show a mention timeline with date, source, confidence and the caveat “a mention, not a confirmed finding”.

1. Open Dark Web from the navigation (phone: bottom bar).
2. Enter one item and read the ready queries.
3. Press “Search mentions”.
4. Read the timeline: date, source, confidence, caveat.
5. Manual links only on your own click; record metadata only.

> ⚠️ Tor guide — outside the app and outside the server only: separate research-only computer/VM, no personal/agency accounts or case details; official Tor Browser from the Tor Project only, updated; Security Level Safest where possible (JavaScript off everywhere), otherwise Safer with a recorded reason; no extra add-ons/plugins; public mentions only, no login/purchase/message/contact/download/opening files; record only source, date/time, selector, metadata and SHA-256 of any screenshot/note; legal basis/authorisation/agency procedure before anything. If you see illegal content, stop and follow agency procedure.

- [Tor Project — official Tor Browser download](https://www.torproject.org/download)
- [Tor Project — Tor Browser manual/support](https://support.torproject.org/tor-browser/)
- [Tor Project — Tor Browser security](https://support.torproject.org/tor-browser/security/)

> ⚠️ Any .onion visit happens only outside the tool: Tor Browser, isolated environment, legal basis and agency procedures. Never download files/credentials, never purchase, never contact offenders from a personal account.

## Search-type cards & findings page

On the home screen, above the search field, there are summary cards per item kind: Phone, E-mail, Username/Social, Domain/IP, Name/Company, Vehicle, Crypto/IBAN, File/Image and, separately, 🧅 Dark Web. Tapping a card shows what you search, what you will find, from which sources, the limits and the next steps; the field example and hint adapt. If you do not know the kind, pick “All — paste anything”: automatic detection remains.

1. Pick a card (or paste directly).
2. Paste the item and press “Investigate”.
3. Read “1. What we found”.
4. In “2. Search elsewhere” tap Google/Bing/DuckDuckGo/Yandex (new tab, ready search).
5. In “3. Tools” check Truecaller/tellows/foritotita etc. manually — the app receives no result from there.
6. Follow “4. What to do now”.
7. Open “Details by source” only if you need per-source documentation.

- The result page shows findings only: technical details (id, date, user, SHA-256), manual-check forms and secondary actions are collapsed under “⋯ More” / “Manual check”.
- The Dark Web section always stays separate and labelled, with its warning — mentions only, never a .onion connection.
- Home shows investigation only. Everything else lives in its own section from the navigation: Cases, Recent (with search across all), Activity (what changed/assigned/team/capability) and Tools (export/web capture). On a phone the same navigation is at the bottom.
- Every card states its limits: phone carrier ≠ current-carrier guarantee, e-mail/username/wallet ≠ person identity, name ≠ identification.

> 💡 For a presentation/training use DEMO data only (e.g. +1 202-555-0123, demo@example.com, example.com) and narrate the numbered steps out loud.

## Public lists and newer sources

The sources below work without an API key. A name that matches a list is “possible”, never an identification.

| Source | What it gives | Where the item goes |
| --- | --- | --- |
| EU, UN, UK and OFAC sanctions | Name screening (OFAC also wallet addresses) | Nowhere: the list is downloaded and searched locally |
| FBI Wanted | Wanted and missing people, requests for information | Nowhere: searched locally |
| Ransomwhere, Spamhaus DROP, AWS/Cloudflare ranges | Wallet reports, abused or cloud networks | Nowhere: searched locally |
| GLEIF, TED | Legal entities (LEI), EU public procurement | To the source |
| Bluesky, GitHub, Telegram | Public profiles, repositories, channel preview | To the source |
| Common Crawl, favicon, lookalike domains | Pages/hosts, icon fingerprint, similar domains | To the source, the target site or DNS |
| INTERPOL | Manual Red Notices link | Only when you click the link |

> 💡 Setting the environment variable OSINT_LIST_DOWNLOADS=false turns list downloads off. Each source also has its own switch in Modules.

## Privacy notice

The controller is the organisation or person who operates the installation. The app does not set the legal basis: the controller decides and documents it.

| Data | Where it is kept |
| --- | --- |
| Targets, findings, cases, notes, evidence, files | In the installation's data directory (server or your computer). The database is not encrypted as a whole |
| Accounts, audit log, sign-in history | In the same installation. Passwords are stored as hashes |
| API keys, 2FA secrets, SMTP password | Encrypted in the installation |
| Session cookie, language, form drafts | In your browser. Drafts may contain targets; none are kept for DEMO |

- When you investigate, the item is sent to the live sources for its type so they can answer. This also applies to quick search, which does not store it.
- For e-mail, username and domain the item is also sent automatically to Hudson Rock (infostealer mentions), unless the administrator switches that module off.
- Outside the EU: many sources are in third countries. The controller decides which modules are allowed.
- The app sends no telemetry or usage statistics to its author.
- Server or reverse-proxy logs may contain search terms taken from request addresses. The administrator sets access to them and their retention.
- Retention, deletion, export: see the retention and dossier sections. Data-subject requests go to the controller of the installation.

> ⚠️ This notice describes what the app does technically. It does not replace your organisation's data-protection policy or impact assessment.

## Licence, copyright and artificial intelligence

- Licence: European Union Public Licence v. 1.2 (EUPL-1.2). The full text is in the LICENSE file.
- Copyright notice as it stands in the NOTICE file: “Copyright (c) 2026 TomReb3l”.
- Third-party software and data (e.g. the Sherlock and Maigret site lists, Python libraries, DejaVu fonts) keep their own licences: see THIRD_PARTY_NOTICES.md.
- The app is provided without warranty, on the terms of the licence. Third-party sources have their own terms of use.

Artificial intelligence: at run time the app neither runs nor calls any AI or machine-learning model. The guidance, correlations and pivot ranking are fixed rules.

AI tools were used as programming assistants while developing the code and documentation.

- [EUPL 1.2 text](https://joinup.ec.europa.eu/page/eupl-text-11-12)

## What's new (v1.9.15)

- v1.9.15 — Updated guide: newer sources, privacy notice, licence and AI statement.
- v1.9.14 — Fix protected exports with abbreviated company names.
- v1.9.13 — Fix exports, correlations and checklist status.
- v1.9.12 — Fix protected DEMO case exports.
- v1.9.11 — Protect registry identities in exports.
- v1.9.10 — Mask and check generated name variants in protected exports.
- v1.9.9 — Mask names in free text and hide recorded finding hosts in Strict exports.
- v1.9.8 — Mask company names in Partial exports and refresh case translations.
- v1.9.7 — Preserve search text when choosing an investigation type.
- v1.9.6 — Faster ZIP exports and a visible INTERPOL link.
- v1.9.5 — Manual INTERPOL Red Notices check.
- v1.9.4 — Localized the empty dossier and Cases tablist.
- v1.9.3 — Wallet masking in Partial exports and translation fixes on the Cases screen.
- v1.9.2 — Fixes to wallet summaries, mobile navigation and username checks.
- v1.9.1 — Fixes to protected exports, the «possible» wording and the checklist language.
- v1.9.0 — 98 more username platforms checked automatically.
- v1.8.0 — FBI Wanted name check and lookalike domains that resolve in DNS.
- v1.7.0 — UN and UK sanctions lists, ransomware reports, Spamhaus DROP, AWS/Cloudflare ranges and a full temporary-mail list, all checked locally.
- v1.6.0 — USDT transfers for TRON wallets, hand-recorded findings and technology hints from HTML.
- v1.5.7 — Phone navigation icons are no longer clipped.
- v1.5.6 — Better layout on narrow phone screens.
- v1.5.5 — The pending lead count updates as soon as a deep pivot ends.
- v1.5.4 — Fixes for deep pivot, evidence links and the duplicate notice.
- v1.5.3 — Instant language switch and per-platform counts.
- v1.5.2 — Language and source counter fixes.
- v1.5.1 — Fixes: background Deep pivot with Stop, IPv6 addresses, company names.
- v1.5.0 — Deeper pivots with limits and a provenance chain; similar names and timeline contradictions.
- v1.4.0 — Extended username check on hundreds of further platforms.
- v1.3.0 — Favicon fingerprint and Common Crawl search.
- v1.2.1 — Masking fixes in protected exports.
- v1.2.0 — EU sanctions list, EU public procurement (TED), Telegram channel preview, tax ids from Diavgeia and DuckDuckGo links.
- v1.1.0 — GLEIF, Bluesky, GitHub repositories, OFAC sanctions list, security.txt and further hosts from the TLS certificate.
- v1.0.0 — First public release: public-source investigations, cases with evidence and audit log, graph, map and timeline, protected exports, 2FA and encrypted backup.
