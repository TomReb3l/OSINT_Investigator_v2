# Building OSINT Investigator (Windows / macOS / Linux)

One unified build for all three operating systems. PyInstaller cannot
cross-compile, so each binary is built on its own OS — either locally with
`build.py` or in CI with the GitHub Actions workflow, which builds all three.

## Local build (same command everywhere)

Requirements: Python 3.11+.

```bash
python build.py
```

This installs dependencies (`requirements-capture.txt` + PyInstaller), runs
the unit tests, builds with `osint-investigator.spec` and packages:

| Build host | Output in `dist/` |
|---|---|
| Windows | `OSINT-Investigator-v<version>-windows.zip` (`.exe`) |
| macOS | `OSINT-Investigator-v<version>-macos.zip` (`.app` + binary) |
| Linux | `OSINT-Investigator-v<version>-linux.tar.gz` (binary) |

plus `dist/SHA256SUMS` with the archive's SHA-256. Options:
`python build.py --no-deps` (skip pip install), `--skip-tests`,
`--skip-acceptance`.

Packaging is one shared implementation (`tools/release_tools.py`) used by
both `build.py` and GitHub Actions: the PyInstaller output is validated
(required platform files, non-empty, executable bits, macOS `.app` bundle
with valid `Info.plist` and Mach-O architecture report), the archive is
built and re-validated, and checksums are written only after validation.
After packaging, post-packaging acceptance extracts the archive into a
clean directory, launches it (macOS: standalone binary and bundle binary),
verifies strict JSON health, homepage, JS/CSS/assets, Greek UTF-8, local
database initialisation and a synthetic Greek PDF, then restarts with the
same data directory.

Manual smoke test of a built binary:

```bash
python tools/release_tools.py smoke --binary dist/OSINT-Investigator
# Windows: --binary dist\OSINT-Investigator.exe
```

## CI build (GitHub Actions)

`.github/workflows/build-local.yml`:

- **Manual:** repository → Actions → *Build local executables* → Run workflow.
  Produces three artifacts (Windows zip, macOS zip, Linux tar.gz), each
  smoke-tested against `/api/health` on its runner.
- **Release:** push a tag `v*` (e.g. `v1.0.0`). The same three builds run,
  then a release job publishes a GitHub Release with the three archives and
  a combined `SHA256SUMS`.

The matrix is `windows-latest` / `macos-15` / `ubuntu-latest` with
Python 3.12 and pip caching. `macos-15` is Apple Silicon (arm64), so no Intel
macOS build is produced; that would need a `macos-15-intel` runner added to
the matrix.

The full test suite also runs on every pull request and on pushes to `main`
(*Tests* workflow, Linux).

## Unsigned binaries — SmartScreen / Gatekeeper

The executables are **not code-signed** yet:

- **Windows:** SmartScreen shows "Windows protected your PC" →
  *More info* → *Run anyway*.
- **macOS:** Gatekeeper blocks the first launch → right-click the app →
  *Open*, or System Settings → Privacy & Security → *Open Anyway*.
  If the app was downloaded via a browser, the quarantine flag can also be
  removed with `xattr -dr com.apple.quarantine OSINT-Investigator.app`.
- **Linux:** `chmod +x OSINT-Investigator` if the executable bit was lost.

Always verify downloads against `SHA256SUMS`
(`sha256sum -c SHA256SUMS` / `shasum -a 256 -c SHA256SUMS` /
`Get-FileHash` on Windows). Code signing (Windows Authenticode certificate,
Apple Developer ID + notarisation) is the recommended next step before wide
distribution.

## What is inside the executable

- `run_local.py` entry point; binds `127.0.0.1` only, first free port from
  3000, opens the browser unless `--no-browser`.
- Bundled data: `static/` (UI, PWA icons) and `assets/` (DejaVu fonts for
  Greek PDF reports). Case data is **not** in the executable; it lives in the
  per-user data directory (see README) and survives upgrades.
- Playwright package is included without a Chromium download: web-evidence
  screenshots use an installed Chrome/Edge when present, otherwise run
  `playwright install chromium` once. Without it, captures honestly report
  "screenshot unavailable" and everything else works.

## Docker (server) build

```bash
docker compose up -d --build
```

The Dockerfile pins `python:3.12-slim-bookworm` (required for Playwright
system dependencies). See DEPLOY.md for reverse proxy/HTTPS.
