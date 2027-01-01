# Architecture: a map for new developers

OSINT Investigator is a FastAPI application with a plain JavaScript front end
and a SQLite database. There is no front-end build step and no ORM.

## Layout

| Path | What it holds |
| --- | --- |
| `app/main.py` | All HTTP routes, the access checks and the request flow |
| `app/lookups.py` | Type detection and one `lookup_*` function per target type |
| `app/social.py`, `registry.py`, `plate.py`, `darkweb.py`, `deep.py` | Lookups for people, companies, plates, dark web mentions and extra checks |
| `app/keyed_sources.py` | Sources that need an API key |
| `app/extra_sources.py` | Live key-less APIs: GLEIF, Bluesky, GitHub, TED, Telegram |
| `app/sanctions.py` | OFAC and EU sanctions lists, downloaded and searched locally |
| `app/source_items.py` | What the two above share: result items, rate cap, name matching |
| `app/modules.py` | Catalogue of lookup modules, scan profiles, API key storage |
| `app/provider_status.py`, `api_usage.py`, `capability.py` | Source failure classes, quota counting, setup score |
| `app/redaction.py` | Masking for "partial" and "strict" exports |
| `app/pivot_engine.py` | Pivot ranking, run budget and provenance chain |
| `app/entity_resolution.py` | Similar names and timeline contradictions |
| `app/platforms.py`, `app/platforms.json` | Extended username check and its verified site list |
| `app/favicon.py` | Favicon fingerprint (Shodan-compatible hash) |
| `app/person_names.py` | Finds a person target's name in any order, spelling or username |
| `app/reports.py` | TXT, JSON, HTML, PDF and dossier output |
| `app/i18n.py`, `guide.py` | Greek to English text, and the user manual (`tools/export_guide.py` copies it to `docs/`) |
| `app/auth.py`, `security.py`, `admin_users.py`, `privacy.py` | Login, 2FA, user management, who may see what |
| `app/collab.py`, `workspace.py`, `guidance.py`, `correlation.py`, `geo_timeline.py`, `entities.py` | Cases, notes, suggestions, graph, map and timeline |
| `app/capture.py` | Web evidence capture with SSRF protection |
| `app/monitoring.py`, `retention.py`, `backup.py` | Scheduled re-checks, deletion policy, backups |
| `app/db.py` | SQLite schema and additive migrations |
| `static/` | `index.html`, `app.js`, `styles.css`, icons |
| `tests/` | `unittest` suite |

## How an investigation runs

1. The browser posts to `POST /api/investigate` (`main.investigate`).
2. `require_write` checks the session; a rate limit and duplicate check follow.
3. `lookups.investigate` detects the type and calls the matching lookup. Each
   external call is gated by `modules.allowed(...)`.
4. `main.store_investigation` saves the result with a SHA-256 of its content,
   writes the audit log and creates pivot suggestions. Demo accounts skip this
   step: nothing they search is stored.
5. `renderInvestigation` in `static/app.js` draws the report.

## Rules to keep

- **Access:** every route that reads or changes data starts with a `require_*`
  check (only health, login and first-run setup are open). Data belonging to
  others is filtered through `app/privacy.py`.
- **Unknown is not "not found":** a source that fails must be reported as
  unknown.
- **Exports:** anything leaving in "partial" or "strict" mode goes through
  `app/redaction.py`, which refuses the export if identifiers remain.
- **Outbound requests to user-supplied addresses** go through
  `capture.safe_get`.
- **Language:** user-facing text is written in Greek and translated through
  `app/i18n.py` (server) and the `I18N` table (`app.js`). Stored values stay
  Greek.
- **Secrets:** API keys and 2FA secrets are stored encrypted and never logged.

## Running and testing

    python run_local.py             # local server
    python tools/run_ci_tests.py    # full test suite

Many tests read `app.js`, `index.html` and `styles.css` as text, so even a
cosmetic edit there needs a test run. Some tests need `node`.

Deployment is described in `DEPLOY.md`, desktop builds in `BUILD.md`.
