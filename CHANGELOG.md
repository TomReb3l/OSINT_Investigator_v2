# Changelog — OSINT Investigator

## 1.9.14 — Protected exports with abbreviated company names

- Initials and connectives alone (the «i.d.» in a TED buyer name) no longer count as a company name.

## 1.9.13 — Case QA fixes

- Recheck company boundaries after masking adjacent identifiers.
- Distinguish extracted leads from confirmed matches and deduplicate bridge anchors.
- Fix Greek correlation labels, case tag filtering, search submission and checklist status.

## 1.9.12 — DEMO export validation

- Allow protected DEMO exports while checking person names in data and links.

## 1.9.11 — Registry identity redaction

- Protect related legal names and registry identifiers in exports.

## 1.9.10 — Generated name variants

- Mask and validate reordered, joined, abbreviated and encoded name variants across protected exports.

## 1.9.9 — Protected export corrections

- Mask and validate company and person labels even without the original investigation.
- Hide recorded finding hosts in Strict exports. Partial still retains domains.

## 1.9.8 — Company privacy and case translations

- Mask and validate company names throughout Partial exports.
- Respect the Company selection and refresh case labels and templates on language changes.

## 1.9.7 — Search type selection

- Preserve typed text when switching search cards and offer Person for full names.

## 1.9.6 — Case ZIP and person results

- Reuse username patterns during export and show ZIP preparation and errors.
- Show the manual INTERPOL link above the collapsed search sections.

## 1.9.5 — INTERPOL Red Notices

- Add a manual Red Notices link to person-name investigations.

## 1.9.4 — Cases translations

- Localize the empty dossier prompt and Cases tablist label.

## 1.9.3 — Protected wallet exports and Cases translations

- Remove wallet targets and shortened previews from Partial reports and ZIP files.
- Translate cached case rows immediately when the interface language changes.

## 1.9.2 — Wallet summaries and mobile navigation

- Remove wallet previews from both Strict and Partial summaries.
- Fit navigation labels on narrow screens.
- Remove StackOverflow username searches that matched partial names.

## 1.9.1 — Protected exports and labels

- Shortened wallet addresses in summaries are removed (strict) or shortened
  further (partial).
- A redacted URL no longer ends in a doubled bracket.
- Lookalike domain and FBI rows say that the match is only possible.
- The dossier checklist follows a language change.

## 1.9.0 — More username platforms

- 98 further sites, from the Maigret list, are checked automatically.

## 1.8.0 — FBI Wanted and lookalike domains

- Names are checked against a local copy of the FBI Wanted list; a match is
  only "possible" and states its category.
- Domain results list lookalike domains that resolve in DNS.

## 1.7.0 — UN, UK and local network lists

- Names are also screened against the UN and UK sanctions lists.
- Bitcoin addresses are checked against Ransomwhere reports.
- IP addresses are checked against Spamhaus DROP and the AWS/Cloudflare ranges.
- The temporary-mail domain list is much wider.
- All lists are searched locally; the target is not sent to their publishers.

## 1.6.0 — Transfers, recorded findings, page fingerprint

- TRON wallets show their recent USDT (TRC20) transfers.
- What a search or a link showed can be recorded on the investigation; it is
  audited and included in exports.
- Domain results add technology indications and analytics ids from the HTML.
- Protected exports also mask TRON, LTC, DOGE and XRP addresses in free text.
- More than 300 handled leads no longer hide pending ones.

## 1.5.7 — Bottom navigation icons

- The icons of the phone navigation bar are no longer clipped at the top.

## 1.5.6 — Narrow phones

- The app name and the case filter labels are no longer cut on narrow screens.

## 1.5.5 — Lead count after a deep pivot

- "Next items" is refreshed before the deep pivot status line appears, so both
  state the same number of pending leads.

## 1.5.4 — Deep pivot reruns, evidence links, duplicate notice

- A deep pivot starts again in a case with more than 100 pending pivots.
- Duolingo, Freelancer and Topcoder finds link to the site's API answer, since
  their profile pages show no account.
- The "already investigated" notice follows the language switch.

## 1.5.3 — Language switch and username counts

- Switching language redraws the results and the case list at once, without
  waiting for the server.
- Username results also count the core platform checks one by one; the source
  counters say that a group of checks counts once.

## 1.5.2 — Language and counters

- Deep pivot buttons are released as soon as the run ends.
- Profile API answers (Bluesky, Telegram and others) lead "What we found".
- Source counters name partial and local checks, so they add up.
- Results recorded in English now keep a Greek display copy; badges, draft
  note and help texts follow the language switch.

## 1.5.1 — Fixes from testing

- Deep pivot runs in the background, so a reverse proxy no longer answers 502;
  progress is shown, Stop works and pending pivots show their score.
- Bracketed IPv6 addresses and IPv6 URLs are accepted.
- The Name/Company card sends a company when the name carries a legal form.
- The Social Media counter no longer mixes API rows into platform checks.
- Username hits confirmed only through a site's API say so.

## 1.5.0 — Deeper pivoting

- Deep pivot follows new leads up to three levels, within limits on depth,
  lookups and time, ranked by expected gain and cost. It can be stopped.
- Every investigation started from a pivot records its provenance chain.
- Similar names (Greek/Latin spelling) and timeline contradictions are
  reported as probable; nothing is merged automatically.

## 1.4.0 — Many more username platforms

- Extended username check: over 250 further platforms verified automatically,
  and further manual links. A module you can switch off.
- A hit counts only if the same site does not also "find" a made-up username.
- Site list derived from the Sherlock Project (MIT).

## 1.3.0 — Favicon fingerprint and Common Crawl

- Fingerprint of a site's favicon (Shodan hash and SHA-256) as a pivot to
  related hosts.
- Pages and hosts of a domain in the newest Common Crawl index.

## 1.2.1 — Export masking fixes

- A URL with a bracketed IPv6 address no longer makes a protected export fail.
- Tax ids, VINs, plates, wallet and MAC addresses next to "_" are masked.
- The username "id" no longer blocks a protected export.
- The macOS app shows the version in "Get Info".

## 1.2.0 — EU sanctions, procurement and Telegram

- EU consolidated sanctions list, downloaded and searched locally.
- EU public procurement notices (TED) that name a company as winner.
- Public preview of a Telegram channel for a username.
- Tax ids shown by Diavgeia next to the same company name (possible match).
- DuckDuckGo search links.
- The macOS and Linux launchers are executable after a clone.
- Fixed: partial and strict exports of a person investigation could still
  show parts of the name (other word order, derived usernames, Latin
  spellings of a Greek name).

## 1.1.0 — First research-depth sources

- GLEIF legal entity records, Bluesky public profiles and recent GitHub
  repositories.
- OFAC SDN sanctions list, downloaded and searched locally (names and wallet
  addresses).
- `security.txt` check and further hosts from TLS certificate names.
- Each of these sources shows when it was last verified.
- Fixed: a strict PDF export could be blocked when a removed URL path wrapped
  onto a new line.
- Every pull request is tested automatically.

## 1.0.0 — First public release

- Public-source investigations for phone, e-mail, username, domain/IP, name,
  vehicle, crypto/IBAN, file/image and dark-web mentions.
- Cases with evidence (SHA-256), audit log, entity graph, correlations, map
  and timeline.
- Standard, partial and strict export protection (HTML, PDF, JSON, TXT,
  dossier, ZIP, STIX, CSV, map).
- Roles, TOTP two-factor authentication, encrypted backup and retention
  policy.
- Bilingual Greek / English interface; Windows, macOS, Linux and Docker.
